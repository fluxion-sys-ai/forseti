//! `/oauth/consent` — Hydra's consent challenge handler (GET renders or
//! auto-grants; POST processes the allow/deny decision and folds identity
//! traits into the id_token claims).

use askama::Template;
use axum::extract::{Query, State};
use axum::http::HeaderMap;
use axum::response::{IntoResponse, Redirect, Response};
use serde::Deserialize;

use crate::audit::{self, AuditCtx, AuditEvent, action, severity, target_kind};
use crate::audit_metadata;
use crate::backend::IdentityBackend;
use crate::backend::OAuthBackend;
use crate::backend::identity::{Identity, WhoamiOutcome};
use crate::backend::oauth::GrantPath;
use crate::csrf::CsrfForm;
use crate::extractors::{Csrf, OptionalSession};
use crate::locale::LanguageIdentifier;
use crate::oauth::claims_request::{ClaimNames, ClaimsRequest, GrantedClaims, effective_scope};
use crate::oauth::continue_nav;
use crate::oauth_client_metadata;
use crate::page_chrome::PageChrome;
use crate::render::render;
use crate::state::AppState;

/// One audience the token will be addressed to: its registered name when
/// there is one, with the raw identifier alongside.
struct AudienceView {
    name: String,
    id: String,
}

/// The display name an operator registered for an audience in the resource
/// registry. Never a client-chosen name: this line is what tells the user who
/// the token is for.
async fn audience_name(state: &AppState, audience: &str) -> Option<String> {
    crate::resource_registry::find_by_resource(&state.db, audience)
        .await
        .ok()
        .flatten()
        .map(|row| row.display_name)
        .filter(|n| !n.is_empty())
}

/// View-model for a single requested OAuth2 scope on the consent screen.
struct ConsentScopeView {
    name: String,
    description: String,
    /// `true` when un-checking would break the protocol (only `openid`); the
    /// template disables the checkbox and emits a hidden duplicate so it's
    /// still POSTed.
    required: bool,
    /// A covering scope shown for the `claims` names in `claims` only; it posts
    /// `grant_claim_scope`, never `grant_scope`.
    claims_only: bool,
    claims: Vec<String>,
}

/// One remembered account offered in the consent-screen chooser.
struct ConsentAccountView {
    id: String,
    label: String,
}

#[derive(Template)]
#[template(path = "consent.html")]
struct ConsentTemplate {
    chrome: PageChrome,
    consent_intro: String,
    client_name: String,
    challenge: String,
    scopes: Vec<ConsentScopeView>,
    /// True only when a Forseti OPERATOR vouched for the client
    /// (`source = admin`) or reviewed its CIMD row, verification on. Drives
    /// the "Reviewed by your administrator" checkmark only, never the policy.
    /// A missing metadata row is not trusted.
    verified: bool,
    /// The owning org vouched for it, but no operator did, and its word counts
    /// for the subject (see [`org_label_applies`]). Display only.
    org_vouched: bool,
    /// The audiences the access token will carry, resolved by the same
    /// function the grant uses. Empty for the common no-audience consent.
    granted_audience: Vec<AudienceView>,
    /// Client id, for the logo URL. Empty when Hydra didn't give us one,
    /// which also forces `has_logo` false.
    client_id: String,
    /// True when an operator uploaded a logo for this client. Independent of
    /// `verified`: an unverified client still shows its logo, the caution
    /// banner carries the trust signal.
    has_logo: bool,
    /// Other accounts remembered on this device (current subject excluded);
    /// each offers a one-click switch via the OAuth restart.
    known_accounts: Vec<ConsentAccountView>,
    /// The client_id URL's host for a `source='cimd'` client — the primary
    /// identity (`client_name` then carries it too). Empty for non-CIMD
    /// clients or when the client_id fails URL parse; both render as before.
    cimd_host: String,
    /// Show "remember my decision": only where a remembered consent is
    /// honoured (operator- or org-vouched, non-CIMD clients).
    can_remember: bool,
    /// The CIMD document's self-asserted `client_name`, demoted to a
    /// secondary line. Empty when absent or outside the CIMD rendering.
    cimd_client_name: String,
    /// A device flow outside the PAM client, whose verify page names the host.
    is_device: bool,
    /// Offer the account switch; see [`may_switch_account`].
    can_switch_account: bool,
    /// Where the response goes; `None` leaves the line out.
    return_to: Option<RedirectTarget>,
}

#[derive(Debug, Deserialize)]
pub(crate) struct OAuthConsentQuery {
    consent_challenge: String,
}

pub(crate) async fn oauth_consent(
    State(state): State<AppState>,
    Query(query): Query<OAuthConsentQuery>,
    uri: axum::http::Uri,
    headers: HeaderMap,
    csrf: Csrf,
    session: OptionalSession,
    actx: AuditCtx,
) -> Response {
    let challenge = query.consent_challenge;
    let req = match state.oauth.get_consent_request(&challenge).await {
        Ok(r) => r,
        Err(e) => {
            if let Some(gone) = e.downcast_ref::<crate::backend::oauth::ChallengeGone>() {
                return Redirect::to(&gone.redirect_to).into_response();
            }
            return super::unreadable_challenge(&e, "hydra get_consent_request failed");
        }
    };

    // Compute display locale honoring ui_locales (D1): ?lang= > ui_locales > cookie > trait > Accept-Language > en.
    let ui_locales: Option<Vec<String>> = req
        .oidc_context
        .as_ref()
        .and_then(|ctx| ctx.ui_locales.clone());
    let locale = {
        let (mut p, _) = axum::http::Request::new(()).into_parts();
        p.uri = uri;
        p.headers = headers.clone();
        crate::page_chrome::resolve_locale_for_flow(&p, &session, ui_locales.as_deref())
    };

    let requested_scope = req.requested_scope.clone().unwrap_or_default();
    let requested_audience = req
        .requested_access_token_audience
        .clone()
        .unwrap_or_default();
    let subject = req.subject.clone().unwrap_or_default();
    let claims_request = claims_request_of(&req);
    let extra_claims = claims_request.extra_names(&requested_scope);

    let client_skip_consent = req
        .client
        .as_ref()
        .and_then(|c| c.skip_consent)
        .unwrap_or(false);
    let hydra_skip = req.skip.unwrap_or(false);

    // Verification lookup must run before the auto-grant decision: an
    // unverified client shows the caution banner on every consent, so neither
    // Hydra `skip` nor client-side `skip_consent` may bypass it. Only an
    // operator's word (`source = admin`) counts as verified; an org owner's
    // gets a weaker label, and a missing row is not trusted at all. A
    // reviewed CIMD row only changes what the page shows.
    let client_id_lookup = req
        .client
        .as_ref()
        .and_then(|c| c.client_id.as_deref())
        .unwrap_or_default();
    let (admin_vouched, org_vouched, is_cimd, reviewed_cimd, client_org) = if client_id_lookup
        .is_empty()
    {
        (false, false, false, false, String::new())
    } else {
        match oauth_client_metadata::get(&state.db, client_id_lookup).await {
            Ok(Some(row)) => (
                row.is_admin_vouched(),
                row.is_org_vouched(),
                row.source == oauth_client_metadata::source::CIMD,
                row.is_reviewed_cimd(),
                row.org_id,
            ),
            // A client Hydra knows but Forseti has no row for is NOT trusted.
            // Hydra's `/oauth2/register` is publicly routed in this
            // deployment, so "no row" includes "registered itself a minute
            // ago". Existing operator clients are stamped by the one-shot
            // `reconcile-client-metadata` verb before this ships.
            Ok(None) => (false, false, false, false, String::new()),
            Err(e) => {
                // Fail closed: a DB blip must not silently auto-grant a
                // DCR-registered client that hasn't been admin-reviewed.
                tracing::error!(
                    error = ?e,
                    client_id = %client_id_lookup,
                    "consent: oauth_client_metadata lookup failed; treating client as unverified"
                );
                let ev = AuditEvent::new(action::CONSENT_VERIFICATION_LOOKUP_FAILED)
                    .target(target_kind::OAUTH_CLIENT, client_id_lookup.to_string())
                    .with_ctx(&actx)
                    .severity(severity::WARNING)
                    .failed(e.to_string());
                let _ = audit::log(&state.db, ev).await;
                (false, false, false, false, String::new())
            }
        }
    };

    let is_pam_client =
        !client_id_lookup.is_empty() && client_id_lookup == state.cfg.posix.pam_client_id;
    let request_url = req.request_url.as_deref().unwrap_or_default();
    let is_device = request_is_device(request_url);

    let ConsentPolicy {
        can_remember,
        auto_grant,
    } = consent_policy(
        is_pam_client || !request_may_skip(request_url),
        is_cimd,
        admin_vouched,
        org_vouched,
        hydra_skip,
        client_skip_consent,
    );
    if session.is_upstream_error() {
        return reject_upstream_unavailable(&state, &challenge, &locale).await;
    }
    // The consent screen and an auto-grant both belong to the challenge's
    // subject only; the page would otherwise show their email and the
    // requested scopes to whoever holds the challenge.
    if let Some(rejected) = reject_unless_session_subject(&subject, &session) {
        return rejected;
    }
    // Enforce `[auth].session_assurance_policy` on consent as well as login so
    // an existing or direct consent challenge cannot auto-grant or render for
    // a session that still owes a second factor.
    if session
        .ok()
        .is_some_and(|s| s.requires_second_factor_step_up(state.cfg.auth.session_assurance_policy))
    {
        if req
            .oidc_context
            .as_ref()
            .is_some_and(|c| c.prompt.iter().any(|p| p == "none"))
        {
            return reject_to_client(
                &state,
                &challenge,
                "login_required",
                "Step-up authentication is required.",
                &locale,
            )
            .await;
        }
        return consent_step_up_redirect(&challenge);
    }
    let audience_approved = auto_grant
        && ((admin_vouched && client_skip_consent)
            || audience_already_approved(
                &state,
                client_id_lookup,
                &subject,
                &requested_audience,
                request_url,
            )
            .await);
    if audience_approved {
        let requested_org_id =
            crate::oauth::login::parse_organization_id_param(request_url).filter(|s| !s.is_empty());
        return finalize_consent(
            &state,
            ConsentGrant {
                challenge: &challenge,
                client_id: client_id_lookup,
                subject: &subject,
                grant_scope: requested_scope,
                requested_audience,
                request_url,
                path: GrantPath::Auto,
                headers: &headers,
                requested_org_id: requested_org_id.as_deref(),
                consent_locale: locale,
                login_session_id: req.login_session_id.as_deref(),
                consent_request_id: req.consent_request_id.as_deref(),
                claims: &claims_request,
                granted_claims: extra_claims,
            },
        )
        .await
        .into_response();
    }

    // Past the auto-grant, consent needs the user, which `prompt=none` rules out.
    if req
        .oidc_context
        .as_ref()
        .is_some_and(|c| c.prompt.iter().any(|p| p == "none"))
    {
        return reject_to_client(
            &state,
            &challenge,
            "consent_required",
            "The user has not consented to this client.",
            &locale,
        )
        .await;
    }

    // Hydra never lists a consent given on a skipped request, so the page alone would show every time.
    if auto_grant && let Some(target) = with_prompt_consent(request_url) {
        tracing::info!(
            client_id = %client_id_lookup,
            "consent: audience not approved by this user; restarting with prompt=consent"
        );
        return Redirect::to(&target).into_response();
    }

    let self_asserted_name = req
        .client
        .as_ref()
        .and_then(|c| c.client_name.clone().filter(|n| !n.is_empty()));
    // A parse failure falls back to the regular rendering.
    let cimd_host = if is_cimd {
        crate::oauth::cimd::cimd_host(client_id_lookup).unwrap_or_default()
    } else {
        String::new()
    };
    let (client_name, cimd_client_name) = if cimd_host.is_empty() {
        (
            self_asserted_name
                .or_else(|| req.client.as_ref().and_then(|c| c.client_id.clone()))
                .unwrap_or_else(|| "this application".to_string()),
            String::new(),
        )
    } else {
        (cimd_host.clone(), self_asserted_name.unwrap_or_default())
    };
    let return_to = if is_device || is_pam_client {
        None
    } else {
        let registered = req
            .client
            .as_ref()
            .and_then(|c| c.redirect_uris.as_deref())
            .unwrap_or_default();
        consent_redirect_target(request_url, registered)
    };

    // Resolved before the scope list, so the page never shows a registry
    // scope the grant would drop for this audience.
    let request_url = req.request_url.as_deref().unwrap_or_default();
    let client_audience =
        client_audience_if_requested(&state, client_id_lookup, &requested_audience, request_url)
            .await;
    let resolved_audience = resolve_consent_audience(
        &state,
        client_id_lookup,
        &requested_audience,
        request_url,
        &client_audience,
    )
    .await;
    let shown_scope = downscope_for_audience(
        &state,
        client_id_lookup,
        requested_scope,
        &resolved_audience,
    )
    .await;
    let mut scopes: Vec<ConsentScopeView> = shown_scope
        .iter()
        .map(|s| ConsentScopeView {
            name: s.clone(),
            description: scope_description(&state, &locale, s),
            // `openid` is mandatory: Hydra rejects the accept if it's missing
            // from `grant_scope`, so the template disables the checkbox and
            // emits a hidden duplicate to keep it in the POST.
            required: s == "openid",
            claims_only: false,
            claims: Vec::new(),
        })
        .collect();
    scopes.extend(
        claim_rows(&extra_claims)
            .into_iter()
            .map(|(scope, claims)| ConsentScopeView {
                name: scope.to_string(),
                description: scope_description(&state, &locale, scope),
                required: false,
                claims_only: true,
                claims,
            }),
    );

    // Operator-uploaded, so it's safe to show before the user has decided;
    // a probe failure just falls back to the generic icon.
    let has_logo = !client_id_lookup.is_empty()
        && crate::client_logo::exists(&state.db, client_id_lookup)
            .await
            .unwrap_or_else(|e| {
                tracing::warn!(
                    error = ?e,
                    client_id = %client_id_lookup,
                    "consent: client logo probe failed; falling back to the generic icon"
                );
                false
            });

    let known_ids = crate::accounts::cookie::remove(
        crate::accounts::cookie::read_known_account_ids(
            &headers,
            &state.cookie_secret,
            state.cfg.accounts.known_accounts_cookie_ttl_seconds,
        ),
        &subject,
    );
    let known_accounts: Vec<ConsentAccountView> = crate::accounts::resolve(&state, &known_ids)
        .await
        .into_iter()
        .map(|a| ConsentAccountView {
            id: a.id,
            label: if a.email.is_empty() {
                a.display_name.clone()
            } else {
                a.email.clone()
            },
        })
        .collect();

    // Theme from the active-org cookie, same source `finalize_consent` reads
    // for the `org` claim; falls back to the global theme when absent or the
    // org hasn't opted in (enabled), gated by `public_branding_by_id`.
    let active_org_id = crate::orgs::cookie::read_active_org_cookie(
        &headers,
        &state.cookie_secret,
        state.cfg.orgs.active_org_cookie_ttl_seconds,
    );
    let chrome = crate::theming::theme_chrome_for_org_id(
        &state.db,
        &state.cfg.brand,
        PageChrome::from_parts(
            &state,
            session.email().unwrap_or_default().to_string(),
            session.addresses(),
            csrf.0,
            locale,
        ),
        active_org_id.as_deref(),
    )
    .await;

    // Show what the token will actually be addressed to. An RP can request an
    // audience the user never sees otherwise, and "approve" should not mean
    // approving an unnamed third party.
    let audience_ids = third_party_audience(resolved_audience, client_id_lookup);
    let mut granted_audience = Vec::with_capacity(audience_ids.len());
    for id in audience_ids {
        let name = audience_name(&state, &id)
            .await
            .unwrap_or_else(|| id.clone());
        granted_audience.push(AudienceView { name, id });
    }

    let consent_intro = if state.cfg.brand.consent_intro.is_empty() {
        chrome.t("consent-intro-default")
    } else {
        state.cfg.brand.consent_intro.clone()
    };
    let org_label = org_vouched && org_label_applies(&state.db, &subject, &client_org).await;
    render(&ConsentTemplate {
        chrome,
        granted_audience,
        consent_intro,
        client_name,
        challenge,
        scopes,
        verified: admin_vouched || reviewed_cimd,
        org_vouched: org_label,
        client_id: client_id_lookup.to_string(),
        has_logo,
        known_accounts,
        cimd_host,
        cimd_client_name,
        can_remember,
        is_device: is_device && !is_pam_client,
        can_switch_account: may_switch_account(is_pam_client, request_url),
        return_to,
    })
}

/// Anyone can own a named org, so its word counts for its own members only.
async fn org_label_applies(db: &crate::db::DbPool, subject: &str, client_org: &str) -> bool {
    client_org == crate::orgs::DEFAULT_ORG_ID
        || crate::orgs::is_member(db, subject, client_org).await
}

/// The scope's operator-supplied description, else its translated built-in one, else its name.
fn scope_description(state: &AppState, locale: &LanguageIdentifier, scope: &str) -> String {
    state
        .cfg
        .oauth
        .scope_descriptions
        .get(scope)
        .cloned()
        .or_else(|| {
            // Built-in scope: look up the locale-aware description.
            // Unknown scopes (no default_scope_description entry) fall through to the raw name.
            // Operator-supplied scope_descriptions (above) stay English per spec decision D3.
            super::default_scope_description(scope)
                .map(|_| crate::i18n::lookup(locale, &format!("consent-scope-{scope}")))
        })
        .unwrap_or_else(|| scope.to_string())
}

/// The request's `claims` parameter; always empty on the Ory build.
fn claims_request_of(req: &crate::backend::oauth::ConsentRequest) -> ClaimsRequest {
    req.oidc_context
        .as_ref()
        .map(|c| c.claims.clone())
        .unwrap_or_default()
}

/// `extra`'s names of either target grouped by covering scope, in [`SCOPE_CLAIMS`] order.
fn claim_rows(extra: &ClaimNames) -> Vec<(&'static str, Vec<String>)> {
    SCOPE_CLAIMS
        .iter()
        .filter_map(|(scope, names)| {
            let named: Vec<String> = names
                .iter()
                .filter(|n| {
                    extra
                        .id_token
                        .iter()
                        .chain(&extra.userinfo)
                        .any(|e| e == *n)
                })
                .map(|n| (*n).to_string())
                .collect();
            (!named.is_empty()).then_some((*scope, named))
        })
        .collect()
}

#[derive(Debug, Deserialize)]
pub(crate) struct OAuthConsentForm {
    consent_challenge: String,
    // Defaulted so a body without a submitter (e.g. the switch-account form
    // posted with no button) yields a friendly error, not a raw 422.
    #[serde(default)]
    decision: String,
    /// `Vec` because the field repeats once per granted scope.
    #[serde(default, rename = "grant_scope")]
    grant_scope: Vec<String>,
    /// The covering scopes of the ticked `claims` rows; only a filter over the stored request.
    #[serde(default)]
    grant_claim_scope: Vec<String>,
    remember: Option<String>,
    remember_account: Option<String>,
}

#[derive(Debug, Deserialize)]
pub(crate) struct ConsentSwitchForm {
    consent_challenge: String,
    identity_id: String,
}

/// Restart the same OAuth flow with prompt=login so the downstream app still completes after a session switch.
pub(crate) async fn consent_switch(
    State(state): State<AppState>,
    headers: HeaderMap,
    session: OptionalSession,
    actx: AuditCtx,
    CsrfForm(form): CsrfForm<ConsentSwitchForm>,
) -> Response {
    switch_account(
        &state,
        &headers,
        &session,
        &actx,
        &form.consent_challenge,
        Some(&form.identity_id),
    )
    .await
}

pub(crate) async fn oauth_consent_submit(
    State(state): State<AppState>,
    uri: axum::http::Uri,
    headers: HeaderMap,
    session: OptionalSession,
    actx: AuditCtx,
    crate::page_chrome::ReqLocale(req_locale): crate::page_chrome::ReqLocale,
    CsrfForm(form): CsrfForm<OAuthConsentForm>,
) -> Response {
    if form.decision == "switch_account" {
        return switch_account(
            &state,
            &headers,
            &session,
            &actx,
            &form.consent_challenge,
            None,
        )
        .await;
    }

    // The browser's session must own the challenge before any decision on it,
    // deny included.
    let req = match state
        .oauth
        .get_consent_request(&form.consent_challenge)
        .await
    {
        Ok(r) => r,
        Err(e) => {
            return super::unreadable_challenge(
                &e,
                "hydra get_consent_request failed during submit",
            );
        }
    };
    let subject = req.subject.clone().unwrap_or_default();
    if session.is_upstream_error() {
        return reject_upstream_unavailable(&state, &form.consent_challenge, &req_locale).await;
    }
    if let Some(rejected) = reject_unless_session_subject(&subject, &session) {
        return rejected;
    }

    // A device flow is never remembered, so its grant can't skip a later consent.
    let remember = form.remember.as_deref() == Some("true")
        && request_may_skip(req.request_url.as_deref().unwrap_or_default());

    if form.decision == "deny" {
        let client_id = req
            .client
            .as_ref()
            .and_then(|c| c.client_id.clone())
            .unwrap_or_default();
        match state
            .oauth
            .reject_consent_request(
                &form.consent_challenge,
                "access_denied",
                "The resource owner denied the request.",
            )
            .await
        {
            Ok(redirect) => {
                let mut ev = AuditEvent::new(action::OAUTH_CONSENT_DENIED).with_ctx(&actx);
                if !subject.is_empty() {
                    ev = ev.actor_user(&subject, session.email().unwrap_or_default());
                }
                if !client_id.is_empty() {
                    ev = ev.target(target_kind::OAUTH_CLIENT, client_id);
                }
                let _ = audit::log(&state.db, ev).await;
                return continue_nav::continue_to(&redirect.redirect_to, &req_locale);
            }
            Err(e) => {
                tracing::error!(error = ?e, "hydra reject_consent_request failed");
                return Redirect::to("/error").into_response();
            }
        }
    }

    // Only "accept" reaches the grant path; "deny" and "switch_account" are
    // handled above. Anything else (empty from a submitterless POST, or a
    // tampered value) is a friendly error, never an implicit grant.
    if form.decision != "accept" {
        tracing::warn!(decision = %form.decision, "consent: unrecognized decision; rejecting");
        return reject_to_client(
            &state,
            &form.consent_challenge,
            "server_error",
            "The consent form was incomplete.",
            &req_locale,
        )
        .await;
    }

    if session
        .ok()
        .is_some_and(|s| s.requires_second_factor_step_up(state.cfg.auth.session_assurance_policy))
    {
        return consent_step_up_redirect(&form.consent_challenge);
    }

    let client_id = req
        .client
        .as_ref()
        .and_then(|c| c.client_id.clone())
        .unwrap_or_default();
    let requested_audience = req
        .requested_access_token_audience
        .clone()
        .unwrap_or_default();
    // Snapshot for the lazy `resource_url` capture below. `request_url` is
    // the original `/oauth2/auth` URL where RFC 8707 clients send
    // `?resource=<url>`; `requested_audience` is the fallback for clients
    // that used Hydra's non-standard `audience=` param instead.
    let request_url = req.request_url.clone().unwrap_or_default();
    let captured_audience = requested_audience.clone();
    let requested_scope = req.requested_scope.clone().unwrap_or_default();
    let grant_scope = intersect_requested_scope(form.grant_scope, &requested_scope);
    let claims_request = claims_request_of(&req);
    let granted_claims =
        ticked_claim_names(&claims_request, &requested_scope, &form.grant_claim_scope);

    // Re-compute the consent locale from the same inputs the GET handler used
    // so the locale claim fallback is consistent between both code paths.
    let consent_locale = {
        let ui_locales: Option<Vec<String>> = req
            .oidc_context
            .as_ref()
            .and_then(|ctx| ctx.ui_locales.clone());
        let (mut p, _) = axum::http::Request::new(()).into_parts();
        p.uri = uri;
        p.headers = headers.clone();
        crate::page_chrome::resolve_locale_for_flow(&p, &session, ui_locales.as_deref())
    };

    let requested_org_id =
        crate::oauth::login::parse_organization_id_param(&request_url).filter(|s| !s.is_empty());
    let outcome = finalize_consent(
        &state,
        ConsentGrant {
            challenge: &form.consent_challenge,
            client_id: &client_id,
            subject: &subject,
            grant_scope,
            requested_audience,
            request_url: &request_url,
            path: GrantPath::Interactive { remember },
            headers: &headers,
            requested_org_id: requested_org_id.as_deref(),
            consent_locale,
            login_session_id: req.login_session_id.as_deref(),
            consent_request_id: req.consent_request_id.as_deref(),
            claims: &claims_request,
            granted_claims,
        },
    )
    .await;

    let (mut redirect, granted_scope, granted_names, groups_count, groups_truncated) = match outcome
    {
        FinalizeOutcome::Granted {
            redirect,
            scope,
            claims,
            groups_count,
            groups_truncated,
        } => (redirect, scope, claims, groups_count, groups_truncated),
        FinalizeOutcome::Rejected { redirect } => return redirect,
    };

    if form.remember_account.as_deref() == Some("true") && !subject.is_empty() {
        let ttl = state.cfg.accounts.known_accounts_cookie_ttl_seconds;
        let ids =
            crate::accounts::cookie::read_known_account_ids(&headers, &state.cookie_secret, ttl);
        let next = crate::accounts::cookie::add_mru(
            ids,
            &subject,
            crate::accounts::cookie::KNOWN_ACCOUNTS_CAP,
        );
        let set_cookie = crate::accounts::cookie::set_known_accounts_cookie(
            &state.cookie_secret,
            ttl,
            &next,
            state.cfg.self_.is_https(),
        );
        crate::web::append_set_cookie(&mut redirect, Some(set_cookie));
    }

    let mut metadata = audit_metadata!(
        "scope" => granted_scope.join(" "),
        "remember" => remember,
        "groups_count" => groups_count as i64,
        "groups_truncated" => groups_truncated,
    );
    if !granted_names.is_empty() {
        metadata = metadata.merge(audit_metadata!("claims" => granted_names));
    }
    let mut ev = AuditEvent::new(action::OAUTH_CONSENT_GRANTED)
        .actor_user(&subject, session.email().unwrap_or_default())
        .with_ctx(&actx)
        .metadata(metadata);
    if !client_id.is_empty() {
        ev = ev.target(target_kind::OAUTH_CLIENT, client_id.clone());
    }
    let _ = audit::log(&state.db, ev).await;

    // Lazy provenance: record the resource URL being granted, if any, when
    // the row doesn't already carry one. First-writer-wins (see
    // `upsert_resource_url_if_missing`). Fires for every client.
    if !client_id.is_empty()
        && let Some(url) = extract_resource_url(request_url.as_str(), captured_audience.as_slice())
        && let Err(e) =
            oauth_client_metadata::upsert_resource_url_if_missing(&state.db, &client_id, &url).await
    {
        tracing::error!(
            error = ?e,
            client_id = %client_id,
            "consent: failed to capture resource_url provenance",
        );
    }
    redirect
}

struct ConsentPolicy {
    /// A remembered consent takes effect, so offer the checkbox.
    can_remember: bool,
    /// Grant without showing the consent screen, given [`audience_already_approved`].
    auto_grant: bool,
}

/// Operator-vouched clients skip consent on `skip_consent` or a remembered
/// consent; org-vouched ones only on a consent the user chose to remember.
/// Unverified clients never skip, and neither do CIMD clients, whatever
/// their verification: their identity is a fetched URL, so the host must be
/// shown on every consent (spec invariant D.5). `never_skip` (a device flow,
/// RFC 8628 sections 3.3 and 5.4, or the PAM client) always shows the screen.
fn consent_policy(
    never_skip: bool,
    is_cimd: bool,
    verified: bool,
    org_vouched: bool,
    hydra_skip: bool,
    client_skip_consent: bool,
) -> ConsentPolicy {
    let can_remember = !never_skip && !is_cimd && (verified || org_vouched);
    let auto_grant = can_remember
        && ((verified && (hydra_skip || client_skip_consent)) || (org_vouched && hydra_skip));
    ConsentPolicy {
        can_remember,
        auto_grant,
    }
}

/// Whether `request_url` is a device flow's verification URL: `/oauth/device`
/// on the built-in server, `/oauth2/device/verify` on Hydra.
fn request_is_device(request_url: &str) -> bool {
    url::Url::parse(request_url).is_ok_and(|u| is_device_path(u.path()))
}

/// Whether consent for `request_url` may be skipped or remembered at all. An
/// unreadable URL may not: it can't be told apart from a device flow.
fn request_may_skip(request_url: &str) -> bool {
    url::Url::parse(request_url).is_ok_and(|u| !is_device_path(u.path()))
}

/// A device flow's restart lands on its already used user code, a dead end.
fn may_switch_account(is_pam_client: bool, request_url: &str) -> bool {
    !is_pam_client && !request_is_device(request_url)
}

fn is_device_path(path: &str) -> bool {
    path.ends_with("/oauth/device") || path.ends_with("/oauth2/device/verify")
}

/// Where a redirect URI sends the user, as the consent screen names it.
#[derive(Debug, Clone, PartialEq, Eq)]
enum RedirectTarget {
    /// An app on the user's own device, over `localhost` or a loopback IP.
    Loopback,
    /// A private-use URI scheme (RFC 8252 section 7.1).
    Scheme(String),
    /// `scheme://host[:port]`, the host in its ASCII (punycode) form.
    Origin(String),
}

fn redirect_target(raw: &str) -> Option<RedirectTarget> {
    let url = url::Url::parse(raw).ok()?;
    match url.scheme() {
        "http" | "https" => {
            if crate::oauth::cimd::is_loopback_host(url.host_str()?) {
                Some(RedirectTarget::Loopback)
            } else {
                Some(RedirectTarget::Origin(url.origin().ascii_serialization()))
            }
        }
        scheme => Some(RedirectTarget::Scheme(scheme.to_string())),
    }
}

/// Where this request's response goes, `None` unless the request URL alone settles it.
fn consent_redirect_target(request_url: &str, registered: &[String]) -> Option<RedirectTarget> {
    let url = url::Url::parse(request_url).ok()?;
    let mut sent = Vec::new();
    let mut has_client_id = false;
    for (key, value) in url.query_pairs() {
        match key.as_ref() {
            "redirect_uri" => sent.push(value),
            "client_id" => has_client_id = true,
            // Hydra lets a request object override `redirect_uri`; a form-POST's isn't in the URL.
            "request" | "request_uri" => return None,
            _ => {}
        }
    }
    if !has_client_id {
        return None;
    }
    match (sent.as_slice(), registered) {
        ([only], _) => redirect_target(only),
        ([], [only]) => redirect_target(only),
        _ => None,
    }
}

/// Reject the consent challenge back to the relying party (OIDC Core
/// 3.1.2.6), or land on `/error` when Hydra can't take the rejection either.
async fn reject_to_client(
    state: &AppState,
    challenge: &str,
    error: &str,
    description: &str,
    locale: &LanguageIdentifier,
) -> Response {
    match state
        .oauth
        .reject_consent_request(challenge, error, description)
        .await
    {
        Ok(redirect) => continue_nav::continue_to(&redirect.redirect_to, locale),
        Err(e) => {
            tracing::error!(error = ?e, "hydra reject_consent_request failed");
            Redirect::to("/error").into_response()
        }
    }
}

/// Gate the consent page, every consent decision and the account switch on
/// "the consent subject IS the signed-in identity": a consent link bound to one subject and opened by another would
/// otherwise mint tokens for the link's owner while the clicking user believes
/// they authorised their own account (CWE-384 at the relying party). Returns a
/// redirect to `/error` on mismatch and leaves the challenge untouched, so the
/// owner's browser can still decide it; `None` when the decision may proceed.
/// An empty subject never passes.
fn reject_unless_session_subject(subject: &str, session: &OptionalSession) -> Option<Response> {
    // InsufficientAal means a session exists we couldn't read here; treating
    // it as "no subject" keeps the mismatch check conservative.
    let session_subject = session.identity_id().unwrap_or_default();
    if subject_is_signed_in(session_subject, subject) {
        return None;
    }
    tracing::warn!(
        consent_subject = %subject,
        session_subject = %session_subject,
        "rejecting consent: session subject mismatch"
    );
    Some(Redirect::to("/error").into_response())
}

/// The grant predicate behind [`reject_unless_session_subject`]: an empty
/// consent subject, or one that isn't the session's identity, never grants.
fn subject_is_signed_in(session_subject: &str, consent_subject: &str) -> bool {
    !consent_subject.is_empty() && session_subject == consent_subject
}

/// Drop granted scopes the client never asked for. The consent checkboxes are
/// only a UI affordance, so a tampered POST must not widen the grant past the
/// challenge's `requested_scope` (RFC 6749 §3.3).
fn intersect_requested_scope(granted: Vec<String>, requested: &[String]) -> Vec<String> {
    granted
        .into_iter()
        .filter(|s| requested.iter().any(|r| r == s))
        .collect()
}

/// The stored request's extra claim names whose covering scope the user ticked.
fn ticked_claim_names(
    claims: &ClaimsRequest,
    requested_scope: &[String],
    ticked: &[String],
) -> ClaimNames {
    claims.extra_names(requested_scope).within(ticked)
}

/// Tear down the Kratos session and restart the OAuth flow with
/// `prompt=login` so the user lands on `/login` to authenticate as someone
/// else. Only the challenge's subject may switch: the restart URL carries the
/// owner's authorize parameters. A device flow is refused with `/error` and
/// keeps its challenge. Teardown is best-effort.
async fn switch_account(
    state: &AppState,
    headers: &axum::http::HeaderMap,
    session: &OptionalSession,
    actx: &AuditCtx,
    challenge: &str,
    login_hint: Option<&str>,
) -> Response {
    let req = match state.oauth.get_consent_request(challenge).await {
        Ok(r) => r,
        Err(e) => {
            return super::unreadable_challenge(
                &e,
                "hydra get_consent_request failed during account switch",
            );
        }
    };
    let subject = req.subject.clone().unwrap_or_default();
    if let Some(rejected) = reject_unless_session_subject(&subject, session) {
        return rejected;
    }
    let client_id = req
        .client
        .as_ref()
        .and_then(|c| c.client_id.clone())
        .unwrap_or_default();
    let request_url = req.request_url.clone().unwrap_or_default();
    let is_pam_client = !client_id.is_empty() && client_id == state.cfg.posix.pam_client_id;
    if !may_switch_account(is_pam_client, &request_url) {
        tracing::warn!(client_id = %client_id, "consent: refusing an account switch on a device flow");
        return Redirect::to("/error").into_response();
    }

    let cookie = crate::cookies::cookie_header(headers);
    let kratos_session_id = match state.identity.whoami(Some(&cookie)).await {
        Ok(WhoamiOutcome::Ok(s)) => Some(s.id.clone()),
        _ => None,
    };
    state.identity.tear_down_session(&cookie).await;
    if !subject.is_empty()
        && let Some(ksid) = &kratos_session_id
    {
        super::op_sessions::end_op_sessions_for_browser(
            &state.db,
            &state.oauth,
            &subject,
            ksid,
            super::op_sessions::GrantRevocation::Keep,
        )
        .await;
    }

    let mut ev = AuditEvent::new(action::OAUTH_ACCOUNT_SWITCH).with_ctx(actx);
    if !subject.is_empty() {
        ev = ev.actor_user(&subject, session.email().unwrap_or_default());
    }
    if !client_id.is_empty() {
        ev = ev.target(target_kind::OAUTH_CLIENT, client_id);
    }
    let _ = audit::log(&state.db, ev).await;

    match with_prompt_login(&request_url, login_hint) {
        Some(target) => Redirect::to(&target).into_response(),
        None => Redirect::to("/login").into_response(),
    }
}

/// Pick a single resource-URL to stamp on
/// `oauth_client_metadata.resource_url`. RFC 8707 clients send
/// `?resource=<url>` on the auth URL (Hydra's `request_url`); others use
/// Hydra's non-standard `audience=`, which falls back to the first
/// `requested_access_token_audience` entry. `None` when neither yields a
/// value. Not normalised or validated: this is "what we observed".
fn extract_resource_url(request_url: &str, requested_audience: &[String]) -> Option<String> {
    resource_params(request_url).into_iter().next().or_else(|| {
        requested_audience
            .iter()
            .map(|s| s.trim())
            .find(|s| !s.is_empty())
            .map(str::to_string)
    })
}

/// Every RFC 8707 `resource` value on the original `/oauth2/auth` URL, in the
/// order the client sent them (§2 permits more than one). Trimmed but
/// otherwise verbatim — canonicalisation is the caller's business.
fn resource_params(request_url: &str) -> Vec<String> {
    let Ok(url) = url::Url::parse(request_url) else {
        return Vec::new();
    };
    url.query_pairs()
        .filter(|(k, _)| k == "resource")
        .map(|(_, v)| v.trim().to_string())
        .filter(|v| !v.is_empty())
        .collect()
}

/// The audiences a consent is allowed to grant, from the union of both
/// carriers: Hydra/fosite fills `requested_access_token_audience` from its
/// non-standard `audience=` form parameter, and RFC 8707 clients put
/// `resource=` on the auth URL (which fosite ignores entirely, so an MCP client
/// would otherwise get `aud: []`).
///
/// A requested value is granted when it is on `allowed` — the enabled
/// `resource_registry` rows (see [`crate::resource_registry::list_enabled`]) —
/// or on `registered` — the client's own registered `audience`, passed in only
/// when Forseti knows an operator wrote that record (see
/// [`ClientAudience::policy`]). Default deny: everything else is dropped.
///
/// Both arms compare verbatim first, because an audience is an opaque
/// identifier and need not be a URI (Stackpit's web SSO uses a bare hostname,
/// which no amount of canonicalisation can match). The canonical comparison is
/// the fallback, so an RFC 8707 §2 resource still matches its allow-list entry
/// across a trailing slash or fragment.
fn resolve_granted_audience(
    client_id: &str,
    requested_audience: &[String],
    request_url: &str,
    allowed: &[String],
    registered: &[String],
) -> Vec<String> {
    let allowed_canonical: Vec<String> = allowed
        .iter()
        .filter_map(|a| crate::oauth::canonical_resource(a))
        .collect();
    let mut granted: Vec<String> = Vec::new();
    for raw in requested_audience
        .iter()
        .cloned()
        .chain(resource_params(request_url))
    {
        let raw = raw.trim();
        let permitted_verbatim =
            registered.iter().any(|r| r == raw) || allowed.iter().any(|a| a.trim() == raw);
        let resolved = if permitted_verbatim {
            raw.to_string()
        } else {
            match crate::oauth::canonical_resource(raw) {
                Some(resource) if allowed_canonical.contains(&resource) => resource,
                _ => {
                    tracing::warn!(
                        client_id,
                        requested = %raw,
                        "consent: dropping requested audience; neither operator-registered on the \
                         client nor an enabled resource registry entry",
                    );
                    continue;
                }
            }
        };
        if !granted.contains(&resolved) {
            tracing::info!(client_id, audience = %resolved, "consent: granting access-token audience");
            granted.push(resolved);
        }
    }
    granted
}

/// The granted audiences worth showing the user: a client addressing tokens
/// to itself (its own `client_id` as audience) is not a third party, and its
/// id is an opaque string the user can't act on.
fn third_party_audience(granted: Vec<String>, client_id: &str) -> Vec<String> {
    granted.into_iter().filter(|a| a != client_id).collect()
}

/// Resolve the audiences this consent would grant, for both the interactive
/// page and the grant itself, so the two cannot disagree about what the user
/// is being asked to approve. Costs nothing when no audience was requested.
async fn resolve_consent_audience(
    state: &AppState,
    client_id: &str,
    requested_audience: &[String],
    request_url: &str,
    client_audience: &ClientAudience,
) -> Vec<String> {
    if !audience_requested(requested_audience, request_url) {
        return Vec::new();
    }
    // Fail closed: an unreadable registry denies every requested audience.
    let allowed = crate::resource_registry::list_enabled(&state.db)
        .await
        .unwrap_or_else(|e| {
            tracing::error!(
                error = ?e,
                client_id,
                "consent: resource registry read failed; denying all requested audiences",
            );
            Vec::new()
        });
    resolve_granted_audience(
        client_id,
        requested_audience,
        request_url,
        &allowed,
        &client_audience.policy,
    )
}

/// Whether every audience the page would show is in a consent `subject` gave `client_id` and
/// chose to remember, or was written on the client by an operator. A registry row on the client,
/// disabled ones included, proves neither: consent puts it there for any user. Fails closed.
async fn audience_already_approved(
    state: &AppState,
    client_id: &str,
    subject: &str,
    requested_audience: &[String],
    request_url: &str,
) -> bool {
    if !audience_requested(requested_audience, request_url) {
        return true;
    }
    let rows = match crate::resource_registry::list_all(&state.db).await {
        Ok(rows) => rows,
        Err(e) => {
            tracing::error!(error = ?e, client_id, "consent: resource registry read failed; audience counts as not approved");
            return false;
        }
    };
    let (enabled, disabled): (Vec<_>, Vec<_>) = rows.into_iter().partition(|r| r.enabled);
    let mut registry: Vec<String> = enabled.into_iter().map(|r| r.resource).collect();
    let policy = read_client_audience(state, client_id).await.policy;
    let resolved = resolve_granted_audience(
        client_id,
        requested_audience,
        request_url,
        &registry,
        &policy,
    );
    registry.extend(disabled.into_iter().map(|r| r.resource));
    let mut unapproved = third_party_audience(resolved, client_id);
    unapproved
        .retain(|a| !policy.contains(a) || crate::oauth::held_audience(&registry, a).is_some());
    if unapproved.is_empty() {
        return true;
    }
    let sessions = match state.oauth.list_consent_sessions_by_subject(subject).await {
        Ok(s) => s,
        Err(e) => {
            tracing::warn!(error = ?e, client_id, "consent: listing consents failed; audience counts as not approved");
            return false;
        }
    };
    let approved: Vec<String> = sessions
        .into_iter()
        .filter(|s| {
            s.remember == Some(true)
                && s.consent_request
                    .as_ref()
                    .and_then(|r| r.client.as_ref()?.client_id.as_deref())
                    == Some(client_id)
        })
        .flat_map(|s| s.grant_access_token_audience.unwrap_or_default())
        .collect();
    unapproved
        .iter()
        .all(|a| crate::oauth::held_audience(&approved, a).is_some())
}

/// One read of the client's Hydra `audience`, split by what a caller may do
/// with it. The two are not interchangeable: only `policy` may grant, only
/// `on_record` may dedup.
#[derive(Default)]
struct ClientAudience {
    /// The array as Hydra stores it, whoever wrote it. Dedup and cap
    /// accounting for the write-back, never grounds for a grant.
    on_record: Vec<String>,
    /// The same array, but only for a client Forseti knows an operator created
    /// (`oauth_client_metadata.source = 'admin'`). Empty for anything else,
    /// which leaves the allow-list as the only policy.
    policy: Vec<String>,
}

impl ClientAudience {
    /// `operator_written` is the only thing that turns a record into policy.
    fn split(on_record: Vec<String>, operator_written: bool) -> Self {
        Self {
            policy: if operator_written {
                on_record.clone()
            } else {
                Vec::new()
            },
            on_record,
        }
    }
}

fn audience_requested(requested_audience: &[String], request_url: &str) -> bool {
    !requested_audience.is_empty() || !resource_params(request_url).is_empty()
}

/// [`read_client_audience`], skipped when nothing was requested so a consent
/// with no audience carrier costs no extra round-trips.
async fn client_audience_if_requested(
    state: &AppState,
    client_id: &str,
    requested_audience: &[String],
    request_url: &str,
) -> ClientAudience {
    if client_id.is_empty() || !audience_requested(requested_audience, request_url) {
        ClientAudience::default()
    } else {
        read_client_audience(state, client_id).await
    }
}

/// Read the client's `audience` once and split it (see [`ClientAudience`]).
///
/// A CIMD or DCR client can rewrite its own Hydra record — including
/// `audience` — so `source = 'cimd'`/`'dcr'` is caller-controlled. A client
/// with no row at all is ambiguous: it may be an operator's out-of-band
/// `hydra create client`, or it may have registered straight at Hydra's own
/// `/oauth2/register`, which is publicly routed in this deployment and equally
/// caller-controlled. Forseti can't tell those apart, so it doesn't guess.
/// Operators of out-of-band clients register the audience at
/// `/admin/resources` instead.
async fn read_client_audience(state: &AppState, client_id: &str) -> ClientAudience {
    let on_record = match state.oauth.get_client(client_id).await {
        Ok(c) => c.audience.unwrap_or_default(),
        Err(e) => {
            tracing::warn!(
                error = ?e,
                client_id,
                "consent: client lookup failed; falling back to the resource allow-list alone",
            );
            // Writing blind risks one duplicate entry; not writing breaks the
            // refresh grant for good.
            Vec::new()
        }
    };
    let operator_written = match oauth_client_metadata::get(&state.db, client_id).await {
        Ok(Some(row)) => row.source == oauth_client_metadata::source::ADMIN,
        Ok(None) => false,
        Err(e) => {
            tracing::error!(
                error = ?e,
                client_id,
                "consent: client metadata lookup failed; ignoring the client's registered audience",
            );
            false
        }
    };
    ClientAudience::split(on_record, operator_written)
}

/// Rebuild the original `/oauth2/auth` URL forcing `prompt=login` (merged into
/// any existing space-delimited `prompt`, deduped) so the restarted flow
/// re-authenticates, optionally adding `login_hint`. `None` if `request_url` is
/// empty or unparseable.
pub(super) fn with_prompt_login(request_url: &str, login_hint: Option<&str>) -> Option<String> {
    if request_url.is_empty() {
        return None;
    }
    let mut url = url::Url::parse(request_url).ok()?;

    let mut prompts: Vec<String> = Vec::new();
    let mut preserved: Vec<(String, String)> = Vec::new();
    for (k, v) in url.query_pairs() {
        match k.as_ref() {
            "prompt" => prompts.extend(v.split(' ').filter(|s| !s.is_empty()).map(str::to_string)),
            "login_hint" => {} // replaced below when a hint is supplied
            _ => preserved.push((k.into_owned(), v.into_owned())),
        }
    }
    // `none` can't sit beside `login` (OIDC Core 3.1.2.1).
    prompts.retain(|p| p != "none");
    if !prompts.iter().any(|p| p == "login") {
        prompts.push("login".to_string());
    }

    {
        let mut qp = url.query_pairs_mut();
        qp.clear();
        qp.extend_pairs(preserved);
        qp.append_pair("prompt", &prompts.join(" "));
        if let Some(hint) = login_hint.filter(|h| !h.is_empty()) {
            qp.append_pair("login_hint", hint);
        }
    }
    Some(url.into())
}

/// The original `/oauth2/auth` URL with `prompt=consent`, without `none` and `login`. `None` where
/// a restart can't work (a request object, no `client_id`) or already happened.
fn with_prompt_consent(request_url: &str) -> Option<String> {
    let mut url = url::Url::parse(request_url).ok()?;
    let mut prompts: Vec<String> = Vec::new();
    let mut preserved: Vec<(String, String)> = Vec::new();
    for (k, v) in url.query_pairs() {
        match k.as_ref() {
            "request" | "request_uri" => return None,
            "prompt" => prompts.extend(v.split_whitespace().map(str::to_string)),
            // The user has just signed in for this request, and 0 would ask for it again.
            "max_age" if v == "0" => {}
            _ => preserved.push((k.into_owned(), v.into_owned())),
        }
    }
    if !preserved.iter().any(|(k, _)| k == "client_id") || prompts.iter().any(|p| p == "consent") {
        return None;
    }
    prompts.retain(|p| p != "none" && p != "login");
    prompts.push("consent".to_string());
    url.query_pairs_mut()
        .clear()
        .extend_pairs(preserved)
        .append_pair("prompt", &prompts.join(" "));
    Some(url.into())
}

/// Scopes that apply to every audience: base and supported scopes,
/// `[oauth].scope_descriptions` keys and `[oauth.cimd].client_scope_extra`.
fn global_scopes(oauth: &crate::config::OAuthConfig) -> std::collections::HashSet<&str> {
    super::CIMD_BASE_SCOPES
        .iter()
        .chain(SUPPORTED_SCOPES.iter())
        .copied()
        .chain(oauth.scope_descriptions.keys().map(String::as_str))
        .chain(
            oauth
                .cimd
                .client_scope_extra
                .iter()
                .flat_map(|e| e.split_whitespace()),
        )
        .collect()
}

/// RFC 8707 §2.2 downscoping: a scope learned only from registry metadata
/// stays when a counted row in the granted audience lists it. Global scopes
/// and scopes in no registry list (a client's own) pass through.
fn downscope_registry(
    grant: Vec<String>,
    global: &std::collections::HashSet<&str>,
    reg: &crate::resource_registry::RegistryScopes,
    audience: &[String],
) -> Vec<String> {
    let rows: Vec<&crate::resource_registry::ScopeRow> = audience
        .iter()
        .filter_map(|a| crate::resource_registry::match_counted(&reg.counted, a))
        .collect();
    grant
        .into_iter()
        .filter(|s| {
            global.contains(s.as_str())
                || !reg.all_listed.contains(s)
                || rows.iter().any(|r| r.scopes.contains(s))
        })
        .collect()
}

/// [`downscope_registry`] against the live registry; reads it only when a
/// scope outside the global set is present. An unreadable registry keeps the
/// global scopes only.
async fn downscope_for_audience(
    state: &AppState,
    client_id: &str,
    grant: Vec<String>,
    audience: &[String],
) -> Vec<String> {
    let global = global_scopes(&state.cfg.oauth);
    if grant.iter().all(|s| global.contains(s.as_str())) {
        return grant;
    }
    match crate::resource_registry::load_registry_scopes(&state.db).await {
        Ok(reg) => downscope_registry(grant, &global, &reg, audience),
        Err(e) => {
            tracing::error!(
                error = ?e,
                client_id,
                "consent: resource registry read failed; granting global scopes only",
            );
            grant
                .into_iter()
                .filter(|s| global.contains(s.as_str()))
                .collect()
        }
    }
}

/// Tagged result of `finalize_consent`: the caller must know whether Hydra
/// accepted before emitting `OAUTH_CONSENT_GRANTED` or capturing provenance.
enum FinalizeOutcome {
    Granted {
        redirect: Response,
        /// The scopes Hydra was told to grant, after downscoping.
        scope: Vec<String>,
        claims: ClaimNames,
        groups_count: usize,
        groups_truncated: bool,
    },
    Rejected {
        redirect: Response,
    },
}

impl FinalizeOutcome {
    fn into_response(self) -> Response {
        match self {
            FinalizeOutcome::Granted { redirect, .. } => redirect,
            FinalizeOutcome::Rejected { redirect } => redirect,
        }
    }
}

/// The one org whose membership a client may see in `orgs`/`org`/`groups`, or
/// `None` for an operator-written (`source = admin`) client, which sees all of
/// them. Anything else, rowless included, is held to its own org (Default).
async fn claim_org_scope(state: &AppState, client_id: &str, needed: bool) -> Option<String> {
    if !needed {
        return None;
    }
    let default = || Some(crate::orgs::DEFAULT_ORG_ID.to_string());
    if client_id.is_empty() {
        return default();
    }
    match oauth_client_metadata::get(&state.db, client_id).await {
        Ok(Some(row)) if row.source == oauth_client_metadata::source::ADMIN => None,
        Ok(Some(row)) => Some(row.org_id),
        Ok(None) => default(),
        Err(e) => {
            tracing::warn!(error = ?e, client_id, "consent: client metadata lookup failed; scoping org claims to Default");
            default()
        }
    }
}

/// Resolve the active-org membership for the id_token claims. A pinned
/// `requested_org_id` (from the auth request's `organization_id`) wins: the
/// matching membership if the subject has one, else `None` (suppress the
/// `org`/`groups` claims rather than assert a different tenant). Without a
/// pin, `cookie_choice` (active-org cookie ∩ memberships, else first) is used.
fn resolve_claim_active_org(
    requested_org_id: Option<&str>,
    memberships: &[crate::orgs::Membership],
    cookie_choice: Option<&crate::orgs::Membership>,
) -> Option<crate::orgs::Membership> {
    match requested_org_id {
        Some(req_org) if !req_org.is_empty() => {
            memberships.iter().find(|m| m.org_id == req_org).cloned()
        }
        _ => cookie_choice.cloned(),
    }
}

/// Inputs to [`finalize_consent`].
struct ConsentGrant<'a> {
    challenge: &'a str,
    client_id: &'a str,
    subject: &'a str,
    grant_scope: Vec<String>,
    requested_audience: Vec<String>,
    /// The original `/oauth2/auth` URL, the carrier of RFC 8707 `resource=`.
    request_url: &'a str,
    path: GrantPath,
    headers: &'a axum::http::HeaderMap,
    /// The auth request's `organization_id`, if any; pins the `org`/`groups`
    /// claims to that org (see `resolve_claim_active_org`).
    requested_org_id: Option<&'a str>,
    consent_locale: LanguageIdentifier,
    /// Hydra's ids for this consent, recorded so revoking the session can
    /// revoke the grant.
    login_session_id: Option<&'a str>,
    consent_request_id: Option<&'a str>,
    /// The request's `claims` parameter, for the `value`/`values` of each granted name.
    claims: &'a ClaimsRequest,
    /// The names of `claims` granted beyond what `grant_scope` releases.
    granted_claims: ClaimNames,
}

/// Build the id_token claims from identity traits + granted scopes, then
/// accept the consent challenge. Shared by the auto-grant and Allow paths.
/// The audience policy lives here so no grant path can miss it.
async fn finalize_consent(state: &AppState, grant: ConsentGrant<'_>) -> FinalizeOutcome {
    let ConsentGrant {
        challenge,
        client_id,
        subject,
        grant_scope,
        requested_audience,
        request_url,
        path,
        headers,
        requested_org_id,
        consent_locale,
        login_session_id,
        consent_request_id,
        claims,
        granted_claims,
    } = grant;
    let client_audience =
        client_audience_if_requested(state, client_id, &requested_audience, request_url).await;
    let grant_audience = resolve_consent_audience(
        state,
        client_id,
        &requested_audience,
        request_url,
        &client_audience,
    )
    .await;
    let grant_scope = downscope_for_audience(state, client_id, grant_scope, &grant_audience).await;
    // Hydra refuses a refresh whose granted audience is not on the client.
    if !client_id.is_empty()
        && !grant_audience.is_empty()
        && let Err(e) = state
            .oauth
            .add_client_audiences(client_id, &client_audience.on_record, &grant_audience)
            .await
    {
        tracing::error!(
            error = ?e,
            client_id,
            "consent: could not register the granted audience on the client; the refresh grant will fail",
        );
    }
    // What the identity is read for; `release` narrows the result to `grant_scope` and the names.
    let read_scope = effective_scope(&grant_scope, &granted_claims);
    // Fan out identity + org memberships in parallel; the membership fetch
    // is skipped unless the grant scope consumes it.
    let needs_org_claims = read_scope
        .iter()
        .any(|s| s == "org" || s == "orgs" || s == "groups");
    let identity_fut = state.identity.admin_get_identity(subject);
    let scope_org = claim_org_scope(state, client_id, needs_org_claims).await;
    let (identity_res, memberships) = if needs_org_claims {
        // A scoped client filters the full set: capping first could drop the
        // one membership it is allowed to see.
        let limit = match scope_org {
            Some(_) => None,
            None => Some(crate::orgs::nav::ORGS_CLAIM_CAP as i64 + 1),
        };
        let memberships_fut = async {
            match limit {
                Some(n) => crate::orgs::list_memberships_limited(&state.db, subject, n).await,
                None => crate::orgs::list_memberships(&state.db, subject).await,
            }
        };
        let (id_res, mem_res) = tokio::join!(identity_fut, memberships_fut);
        (id_res, crate::orgs::memberships_or_empty(mem_res))
    } else {
        (identity_fut.await, Vec::new())
    };
    let memberships: Vec<_> = match scope_org {
        Some(org_id) => memberships
            .into_iter()
            .filter(|m| m.org_id == org_id)
            .collect(),
        None => memberships,
    };
    let orgs_truncated = memberships.len() > crate::orgs::nav::ORGS_CLAIM_CAP;
    let memberships = {
        let mut m = memberships;
        m.truncate(crate::orgs::nav::ORGS_CLAIM_CAP);
        m
    };
    if orgs_truncated {
        tracing::warn!(
            subject,
            kept = memberships.len(),
            "consent: orgs claim truncated to cap"
        );
    }
    let identity = match identity_res {
        Ok(id) => Some(id),
        Err(e) => {
            tracing::warn!(error = ?e, subject, "admin_get_identity failed; id_token will be minimal");
            None
        }
    };
    let cookie_choice = crate::orgs::cookie::read_active_org_cookie(
        headers,
        &state.cookie_secret,
        state.cfg.orgs.active_org_cookie_ttl_seconds,
    )
    .and_then(|id| memberships.iter().find(|m| m.org_id == id).cloned())
    .or_else(|| memberships.first().cloned());
    // The pin may be an id or a slug; resolve to a canonical id so the org/
    // groups claims match either form. No membership write here.
    let canonical_pin = match requested_org_id.filter(|s| !s.is_empty()) {
        Some(raw) => crate::orgs::db::org_by_ref(&state.db, raw)
            .await
            .ok()
            .flatten()
            .map(|o| o.id),
        None => None,
    };
    let active = resolve_claim_active_org(
        canonical_pin.as_deref(),
        &memberships,
        cookie_choice.as_ref(),
    );
    if let Some(req_org) = requested_org_id.filter(|s| !s.is_empty())
        && active.is_none()
    {
        tracing::info!(
            subject,
            organization_id = %req_org,
            "consent: requested organization_id is not a membership; suppressing org claim",
        );
    }

    // Pre-fetch the Forseti-owned profile only when a consuming scope is
    // granted; skips the DB hit otherwise. With the feature off, `profile`
    // still carries the handle, and nothing else from the row.
    let profiles_enabled = state.cfg.profiles.enabled;
    let profile_needed = read_scope
        .iter()
        .any(|s| s == "profile" || (profiles_enabled && s == "extended_profile"));
    let profile = if profile_needed {
        let p = crate::profiles::fetch(&state.db, subject)
            .await
            .unwrap_or_default();
        Some(if profiles_enabled { p } else { p.handle_only() })
    } else {
        None
    };

    // Team slugs for the `groups` claim, scoped to the active org. Only when
    // the scope is granted and an active org resolved. A failed lookup fails
    // the consent: RPs like Forgejo read `groups: []` as "remove from every
    // group", so an empty claim isn't a safe stand-in.
    let wants_groups = read_scope.iter().any(|s| s == "groups");
    let (group_slugs, groups_truncated) = match active.as_ref().filter(|_| wants_groups) {
        Some(m) => {
            match crate::orgs::teams::group_slugs_for_identity(&state.db, &m.org_id, subject).await
            {
                Ok(raw) => project_group_slugs(&raw, crate::orgs::teams::GROUPS_CLAIM_CAP),
                Err(e) => {
                    tracing::error!(error = ?e, subject, "consent: group_slugs fetch failed; rejecting");
                    return FinalizeOutcome::Rejected {
                        redirect: reject_to_client(
                            state,
                            challenge,
                            "temporarily_unavailable",
                            "Group memberships are unavailable.",
                            &consent_locale,
                        )
                        .await,
                    };
                }
            }
        }
        None => (Vec::new(), false),
    };
    if groups_truncated {
        tracing::warn!(
            subject,
            kept = group_slugs.len(),
            "consent: groups claim truncated to cap"
        );
    }

    let all_claims = build_id_token_claims(
        &state.cfg.oauth,
        identity.as_ref(),
        &read_scope,
        &memberships,
        active.as_ref(),
        profile.as_ref(),
        &group_slugs,
        groups_truncated,
        orgs_truncated,
        &consent_locale,
    );
    let (id_token_session, granted_claims) =
        released_for_grant(claims, all_claims, &grant_scope, granted_claims);

    let claim_keys = access_token_claim_keys(state, &grant_audience).await;
    let access_token_session = build_access_token_claims(identity.as_ref(), &claim_keys);
    let granted_names = granted_claims.names.clone();

    let accepted = state
        .oauth
        .accept_consent_request(
            challenge,
            grant_scope.clone(),
            grant_audience,
            path,
            id_token_session,
            access_token_session,
            granted_claims,
        )
        .await;
    match accepted {
        Ok(redirect) => {
            match (login_session_id, consent_request_id) {
                (Some(sid), Some(crid)) => {
                    if let Err(e) =
                        super::op_sessions::record_consent(&state.db, crid, sid, subject, client_id)
                            .await
                    {
                        tracing::warn!(error = %e, "consent grant record failed");
                    }
                }
                _ => tracing::warn!(
                    client_id,
                    "consent: no login session or consent request id; grant isn't revocable per session",
                ),
            }
            FinalizeOutcome::Granted {
                redirect: continue_nav::continue_to(&redirect.redirect_to, &consent_locale),
                scope: grant_scope,
                claims: granted_names,
                groups_count: group_slugs.len(),
                groups_truncated,
            }
        }
        Err(e) => {
            tracing::error!(error = ?e, "hydra accept_consent_request failed");
            FinalizeOutcome::Rejected {
                redirect: reject_to_client(
                    state,
                    challenge,
                    "server_error",
                    "The consent couldn't be recorded.",
                    &consent_locale,
                )
                .await,
            }
        }
    }
}

/// The ID token snapshot out of `all`, and the names with the `/userinfo` values the grant records.
fn released_for_grant(
    claims: &ClaimsRequest,
    all: serde_json::Value,
    grant_scope: &[String],
    names: ClaimNames,
) -> (serde_json::Value, GrantedClaims) {
    let (id_token, userinfo) = claims.release(all, grant_scope, &names);
    (id_token, GrantedClaims { names, userinfo })
}

/// Sort, de-dup, and cap team slugs for the `groups` claim. Returns the final
/// slug list and whether the input exceeded `cap` (drives `groups_truncated`).
fn project_group_slugs(raw: &[String], cap: usize) -> (Vec<String>, bool) {
    let mut slugs: Vec<String> = raw.to_vec();
    slugs.sort();
    slugs.dedup();
    let truncated = slugs.len() > cap;
    slugs.truncate(cap);
    (slugs, truncated)
}

pub(crate) use forseti_common::SUPPORTED_SCOPES;

/// Claim keys of the registry rows whose resource is a granted audience,
/// matched verbatim or canonically like [`resolve_granted_audience`].
fn claim_keys_for_audience(rows: &[(String, Vec<String>)], granted: &[String]) -> Vec<String> {
    let granted_canonical: Vec<String> = granted
        .iter()
        .filter_map(|g| crate::oauth::canonical_resource(g))
        .collect();
    let mut keys: Vec<String> = Vec::new();
    for (resource, claims) in rows {
        let matched = granted.iter().any(|g| g == resource)
            || crate::oauth::canonical_resource(resource)
                .is_some_and(|r| granted_canonical.contains(&r));
        if !matched {
            continue;
        }
        for claim in claims {
            if !keys.contains(claim) {
                keys.push(claim.clone());
            }
        }
    }
    keys
}

/// Registry claim keys for this consent's granted audiences. A failed read
/// issues the token without them: a missing claim only ever narrows access.
async fn access_token_claim_keys(state: &AppState, granted: &[String]) -> Vec<String> {
    if granted.is_empty() {
        return Vec::new();
    }
    match crate::resource_registry::list_enabled_claims(&state.db).await {
        Ok(rows) => claim_keys_for_audience(&rows, granted),
        Err(e) => {
            tracing::error!(error = ?e, "consent: resource registry claims read failed; issuing the token without them");
            Vec::new()
        }
    }
}

/// The given keys present in the identity's `metadata_admin`, which only
/// admins can write. Absent or null keys are left out.
fn build_access_token_claims(
    identity: Option<&Identity>,
    keys: &[String],
) -> serde_json::Map<String, serde_json::Value> {
    let Some(metadata) = identity
        .and_then(|i| i.metadata_admin.as_ref())
        .and_then(|m| m.as_object())
    else {
        return serde_json::Map::new();
    };
    keys.iter()
        .filter_map(|k| {
            metadata
                .get(k)
                .filter(|v| !v.is_null())
                .map(|v| (k.clone(), v.clone()))
        })
        .collect()
}

/// The claims each scope releases, for the ID token and `/userinfo` alike.
/// Configurable profile claims also require the `profile` scope.
pub(crate) const SCOPE_CLAIMS: &[(&str, &[&str])] = &[
    ("email", &["email", "email_verified"]),
    (
        "profile",
        &[
            "name",
            "given_name",
            "family_name",
            "picture",
            "website",
            "preferred_username",
            "updated_at",
            "locale",
        ],
    ),
    ("extended_profile", &["bio", "pronouns", "links"]),
    ("org", &["org"]),
    ("orgs", &["orgs", "orgs_truncated"]),
    ("groups", &["groups", "groups_truncated"]),
];

/// The entries of `claims` that a `scope` value releases per [`SCOPE_CLAIMS`].
pub(crate) fn claims_for_scope<'a>(
    mut claims: serde_json::Map<String, serde_json::Value>,
    scope: impl IntoIterator<Item = &'a str>,
) -> serde_json::Map<String, serde_json::Value> {
    let scope: std::collections::HashSet<&str> = scope.into_iter().collect();
    let released: std::collections::HashSet<&str> = SCOPE_CLAIMS
        .iter()
        .filter(|(s, _)| scope.contains(s))
        .flat_map(|(_, keys)| keys.iter().copied())
        .collect();
    claims.retain(|k, _| {
        released.contains(k.as_str())
            || (scope.contains("profile") && crate::config::is_profile_claim(k))
    });
    claims
}

fn released_claims(
    claims: serde_json::Map<String, serde_json::Value>,
    scopes: std::collections::HashSet<&str>,
) -> serde_json::Value {
    let emitted = claims.len();
    let claims = claims_for_scope(claims, scopes);
    debug_assert_eq!(
        claims.len(),
        emitted,
        "a claim is missing from SCOPE_CLAIMS"
    );
    serde_json::Value::Object(claims)
}

/// Fold identity traits into id_token claims, scoped by granted scope through
/// [`SCOPE_CLAIMS`]. `org` adds the active-org object; `orgs` adds the (capped)
/// membership list; `groups` adds the active-org team slugs.
#[allow(clippy::too_many_arguments)]
fn build_id_token_claims(
    oauth: &crate::config::OAuthConfig,
    identity: Option<&Identity>,
    grant_scope: &[String],
    memberships: &[crate::orgs::Membership],
    active_org: Option<&crate::orgs::Membership>,
    profile: Option<&crate::profiles::Profile>,
    group_slugs: &[String],
    groups_truncated: bool,
    orgs_truncated: bool,
    consent_locale: &LanguageIdentifier,
) -> serde_json::Value {
    let scopes: std::collections::HashSet<&str> = grant_scope.iter().map(String::as_str).collect();
    let mut claims = serde_json::Map::new();

    if scopes.contains("org")
        && let Some(m) = active_org
    {
        if let Ok(role) = m.role.parse::<crate::orgs::Role>() {
            claims.insert(
                "org".to_string(),
                serde_json::json!({
                    "id": m.org_id,
                    "slug": m.slug,
                    "role": role.as_str(),
                    "name": m.name,
                }),
            );
        } else {
            tracing::warn!(
                org_id = %m.org_id,
                role = %m.role,
                "consent: skipping `org` claim for membership with unknown role",
            );
        }
    }
    if scopes.contains("orgs") {
        let arr: Vec<serde_json::Value> = memberships
            .iter()
            .filter_map(|m| {
                let role = m
                    .role
                    .parse::<crate::orgs::Role>()
                    .map_err(|_| {
                        tracing::warn!(
                            org_id = %m.org_id,
                            role = %m.role,
                            "consent: skipping `orgs[]` entry for membership with unknown role",
                        );
                    })
                    .ok()?;
                Some(serde_json::json!({
                    "id": m.org_id,
                    "slug": m.slug,
                    "role": role.as_str(),
                    "name": m.name,
                }))
            })
            .collect();
        claims.insert("orgs".to_string(), serde_json::Value::Array(arr));
        if orgs_truncated {
            claims.insert("orgs_truncated".to_string(), serde_json::Value::Bool(true));
        }
    }

    if scopes.contains("groups") {
        claims.insert(
            "groups".to_string(),
            serde_json::Value::Array(
                group_slugs
                    .iter()
                    .cloned()
                    .map(serde_json::Value::String)
                    .collect(),
            ),
        );
        if groups_truncated {
            claims.insert(
                "groups_truncated".to_string(),
                serde_json::Value::Bool(true),
            );
        }
    }

    let Some(identity) = identity else {
        return released_claims(claims, scopes);
    };
    let traits = identity.traits.as_ref();

    if scopes.contains("email") {
        if let Some(email) = traits.and_then(|t| t.get("email")).and_then(|v| v.as_str()) {
            claims.insert(
                "email".to_string(),
                serde_json::Value::String(email.to_string()),
            );
        }
        if let Some(addrs) = identity.verifiable_addresses.as_ref() {
            // Verified if any verifiable address matching traits.email is
            // verified; falls back to `false` when unclear.
            let email = traits.and_then(|t| t.get("email")).and_then(|v| v.as_str());
            let verified = match email {
                Some(e) => addrs
                    .iter()
                    .any(|a| a.value.eq_ignore_ascii_case(e) && a.verified),
                None => addrs.iter().any(|a| a.verified),
            };
            claims.insert(
                "email_verified".to_string(),
                serde_json::Value::Bool(verified),
            );
        }
    }

    if scopes.contains("profile") {
        if let Some(name) = traits.and_then(|t| t.get("name")) {
            // Identity schema stores `name` as a string or `{first, last}`;
            // flatten both into a `name` claim.
            if let Some(s) = name.as_str() {
                if !s.is_empty() {
                    claims.insert("name".to_string(), serde_json::Value::String(s.to_string()));
                }
            } else if let Some(obj) = name.as_object() {
                let first = obj.get("first").and_then(|v| v.as_str()).unwrap_or("");
                let last = obj.get("last").and_then(|v| v.as_str()).unwrap_or("");
                let joined = format!("{first} {last}").trim().to_string();
                if !joined.is_empty() {
                    claims.insert("name".to_string(), serde_json::Value::String(joined));
                }
                if !first.is_empty() {
                    claims.insert(
                        "given_name".to_string(),
                        serde_json::Value::String(first.to_string()),
                    );
                }
                if !last.is_empty() {
                    claims.insert(
                        "family_name".to_string(),
                        serde_json::Value::String(last.to_string()),
                    );
                }
            }
        }
        if oauth.shares_portal_username()
            && let Some(username) = profile
                .and_then(|p| p.username.as_deref())
                .filter(|s| !s.is_empty())
        {
            claims.insert("preferred_username".into(), username.into());
        }
        if let Some(p) = profile {
            // An https URL on a public host only: RPs fetch it.
            if let Some(url) = p
                .avatar_url
                .as_deref()
                .and_then(|u| crate::web::safe_external_uri(u, false))
            {
                claims.insert("picture".to_string(), serde_json::Value::String(url));
            }
            if let Some(w) = p.website.as_deref().filter(|s| !s.is_empty()) {
                claims.insert(
                    "website".to_string(),
                    serde_json::Value::String(w.to_string()),
                );
            }
            // Drift signal for RPs that cached an earlier handle.
            if let Ok(t) = chrono::DateTime::parse_from_rfc3339(&p.updated_at) {
                claims.insert(
                    "updated_at".to_string(),
                    serde_json::Value::Number(t.timestamp().into()),
                );
            }
        }
        // locale claim (D2): preferred_language trait if supported, else the
        // negotiated consent locale. Emitted deliberately here; not forwarded
        // by the Kratos->Hydra mapper.
        let locale_val = traits
            .and_then(|t| t.get("preferred_language"))
            .and_then(|v| v.as_str())
            .and_then(crate::locale::from_query_or_cookie)
            .map(|l| l.to_string())
            .unwrap_or_else(|| consent_locale.to_string());
        claims.insert("locale".to_string(), serde_json::Value::String(locale_val));

        for (claim, path) in oauth.profile_claim_paths() {
            claims.remove(claim);
            if let Some(value) = mapped_profile_claim(claim, path, traits) {
                claims.insert(claim.to_owned(), value);
            }
        }
    }

    if scopes.contains("extended_profile")
        && let Some(p) = profile
    {
        if let Some(bio) = p.bio.as_deref().filter(|s| !s.is_empty()) {
            claims.insert(
                "bio".to_string(),
                serde_json::Value::String(bio.to_string()),
            );
        }
        if let Some(pronouns) = p.pronouns.as_deref().filter(|s| !s.is_empty()) {
            claims.insert(
                "pronouns".to_string(),
                serde_json::Value::String(pronouns.to_string()),
            );
        }
        if !p.links.is_empty() {
            let arr: Vec<serde_json::Value> = p
                .links
                .iter()
                .map(|l| serde_json::json!({"label": l.label, "url": l.url}))
                .collect();
            claims.insert("links".to_string(), serde_json::Value::Array(arr));
        }
    }

    released_claims(claims, scopes)
}

/// Resolve one explicitly mapped attribute. Traverse object keys only; never copy a whole trait object.
fn mapped_profile_claim(
    claim: &str,
    path: &str,
    traits: Option<&serde_json::Value>,
) -> Option<serde_json::Value> {
    let value = path
        .strip_prefix("traits.")?
        .split('.')
        .try_fold(traits?, |node, key| node.as_object()?.get(key))?;
    match claim {
        "updated_at" => value.as_i64().map(Into::into),
        "picture" | "website" | "profile" => {
            crate::web::safe_external_uri(value.as_str()?, false).map(Into::into)
        }
        _ => value
            .as_str()
            .filter(|s| !s.trim().is_empty())
            .map(Into::into),
    }
}

async fn reject_upstream_unavailable(
    state: &AppState,
    challenge: &str,
    locale: &LanguageIdentifier,
) -> Response {
    reject_to_client(
        state,
        challenge,
        "temporarily_unavailable",
        "Authentication service is temporarily unavailable.",
        locale,
    )
    .await
}

fn consent_step_up_redirect(challenge: &str) -> Response {
    let self_consent_url = format!(
        "/oauth/consent?consent_challenge={}",
        crate::web::urlencode(challenge),
    );
    Redirect::to(&crate::auth::aal2_step_up_url(&self_consent_url)).into_response()
}

#[cfg(all(test, feature = "oauth-ory"))]
mod audience_approval_tests;
#[cfg(all(test, feature = "oauth-ory"))]
mod handler_tests;
#[cfg(test)]
mod tests;
