//! Reusable axum extractors consolidating the per-handler "resolve session / check admin / read CSRF" boilerplate,
//! turning the auth gate into a typed argument instead of a `match whoami` ladder. Call sites are migrated incrementally.

mod assurance;
#[cfg(test)]
mod tests;

pub(crate) use assurance::{
    StrongFactorCheck, enforce_settings_session, session_owes_settings_aal2,
};

use axum::extract::{FromRef, FromRequestParts, State};
use axum::http::request::Parts;
use axum::response::{IntoResponse, Redirect, Response};

use crate::admin::{AdminCtx, require_admin, require_admin_with_scope};
use crate::backend::IdentityBackend;
use crate::backend::identity::{Session, WhoamiOutcome};
use crate::commercial::license::{Feature, FeatureStatus};
use crate::commercial::upsell::render_upsell;
use crate::cookies;
use crate::csrf;
use crate::state::AppState;

/// Resolve the caller's session and enforce `[auth].session_assurance_policy`,
/// redirecting to `/login` (no session) or `/login?aal=aal2` (insufficient AAL
/// or policy step-up required) with the current path as `return_to`.
/// Rejection is a fully-formed `Response`, so handlers use `?` against it.
pub(crate) struct RequireSession {
    pub(crate) session: Session,
    pub(crate) identity_id: String,
    pub(crate) email: String,
}

/// Resolve the caller's session for Forseti-owned `/settings/*` routes that do
/// not fetch a Kratos/Native settings flow: enforces [`RequireSession`] AND
/// genuine AAL2 whenever the identity has a second factor enrolled and
/// `[auth].session_assurance_policy` is active (so Passkey AAL1 sessions cannot
/// bypass `highest_available` on settings mutations).
pub(crate) struct RequireSettingsSession {
    pub(crate) session: Session,
    pub(crate) identity_id: String,
    pub(crate) email: String,
}

/// Resolve `whoami` preserving transport/upstream errors instead of degrading
/// them to `WhoamiOutcome::None`. Consults middleware-cached `CachedWhoami` and
/// `CachedWhoamiError` first, falling back to `state.identity.whoami` for
/// routes mounted outside `auto_join_default_org` (such as `/sso/confirm`).
pub(crate) async fn resolve_whoami(
    state: &AppState,
    headers: &axum::http::HeaderMap,
    extensions: &axum::http::Extensions,
) -> anyhow::Result<WhoamiOutcome> {
    if let Some(outcome) = cached_whoami(extensions) {
        return Ok(outcome);
    }
    if let Some(err) = extensions.get::<crate::orgs::middleware::CachedWhoamiError>() {
        return Err(anyhow::anyhow!("{}", err.0));
    }
    if !state.identity.has_session_cookie(headers) {
        return Ok(WhoamiOutcome::None);
    }
    let cookie = cookies::cookie_header(headers);
    state
        .identity
        .whoami((!cookie.is_empty()).then_some(cookie.as_str()))
        .await
}

/// Resolve the caller's session without applying `[auth].session_assurance_policy`.
///
/// Use ONLY on narrow escape-hatch routes that must remain reachable for a
/// password-only AAL1 session so users do not livelock (specifically
/// `/settings/2fa` before any AAL2 factor is enrolled, `/settings` flow
/// dispatch, and focused recovery password hand-off).
pub(crate) struct RequireRawSession {
    pub(crate) session: Session,
    pub(crate) identity_id: String,
    pub(crate) email: String,
}

/// Why [`resolve_session_from_parts`] couldn't hand back a usable session. Each variant carries the artefact
/// a caller typically wants (a redirect, or the raw error), but callers may synthesise their own response.
pub(crate) enum SessionFailure {
    /// No session; embeds the `/login?return_to=<path>` redirect.
    NoSession(Redirect),
    /// Session exists but AAL is below what whoami required; embeds the `aal=aal2` step-up redirect.
    InsufficientAal(Redirect),
    /// Transport/upstream error talking to Kratos.
    KratosError(anyhow::Error),
}

/// Project a [`WhoamiOutcome`] into the required-session shape, keeping the InsufficientAal / None mapping in one place.
fn required_session_from_outcome(
    outcome: WhoamiOutcome,
    path: &str,
) -> Result<Box<Session>, SessionFailure> {
    match outcome {
        WhoamiOutcome::Ok(s) => Ok(s),
        WhoamiOutcome::InsufficientAal => Err(SessionFailure::InsufficientAal(Redirect::to(
            &crate::auth::aal2_step_up_url(path),
        ))),
        WhoamiOutcome::None => {
            let url = format!("/login?return_to={}", crate::web::urlencode(path));
            Err(SessionFailure::NoSession(Redirect::to(&url)))
        }
    }
}

/// Single source of truth for the `match whoami` ladder, delegating to [`resolve_whoami`]
/// (which consults middleware-cached `CachedWhoami` / `CachedWhoamiError` and short-circuits
/// cookie-less requests); on a cache miss the fresh outcome is written back for later extractors.
pub(crate) async fn resolve_session_from_parts(
    state: &AppState,
    parts: &mut Parts,
    path: &str,
) -> Result<Box<Session>, SessionFailure> {
    let was_cached = cached_whoami(&parts.extensions).is_some();
    let outcome = resolve_whoami(state, &parts.headers, &parts.extensions)
        .await
        .map_err(SessionFailure::KratosError)?;
    if !was_cached {
        parts
            .extensions
            .insert(crate::orgs::middleware::CachedWhoami(std::sync::Arc::new(
                outcome.clone(),
            )));
    }
    required_session_from_outcome(outcome, path)
}

impl<S> FromRequestParts<S> for RequireRawSession
where
    AppState: FromRef<S>,
    S: Send + Sync,
{
    type Rejection = Response;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Self::Rejection> {
        let app_state = app_state(parts, state).await;
        let path = return_to_target(&parts.uri);
        let session = match resolve_session_from_parts(&app_state, parts, &path).await {
            Ok(s) => *s,
            Err(SessionFailure::InsufficientAal(r)) | Err(SessionFailure::NoSession(r)) => {
                return Err(r.into_response());
            }
            Err(SessionFailure::KratosError(e)) => {
                // Transport/5xx, not a real 401: redirecting to /login would sign the user out on a network
                // flap (and /login itself hits whoami, so we'd loop). Render an error page so the user can retry.
                tracing::error!(error = ?e, path, "RequireSession: whoami failed");
                // whoami failed, so no session; resolve locale from cookie/Accept-Language only.
                let locale = crate::page_chrome::resolve_locale(parts, &OptionalSession::None);
                return Err(auth_unavailable_boundary(&app_state, &locale, "/"));
            }
        };

        let (identity_id, email) = session.principal();

        Ok(RequireRawSession {
            session,
            identity_id,
            email,
        })
    }
}

impl<S> FromRequestParts<S> for RequireSession
where
    AppState: FromRef<S>,
    S: Send + Sync,
{
    type Rejection = Response;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Self::Rejection> {
        let app_state = app_state(parts, state).await;
        let path = return_to_target(&parts.uri);
        let raw = RequireRawSession::from_request_parts(parts, state).await?;
        if raw
            .session
            .requires_second_factor_step_up(app_state.cfg.auth.session_assurance_policy)
        {
            return Err(Redirect::to(&crate::auth::aal2_step_up_url(&path)).into_response());
        }
        Ok(RequireSession {
            session: raw.session,
            identity_id: raw.identity_id,
            email: raw.email,
        })
    }
}

impl<S> FromRequestParts<S> for RequireSettingsSession
where
    AppState: FromRef<S>,
    S: Send + Sync,
{
    type Rejection = Response;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Self::Rejection> {
        let app_state = app_state(parts, state).await;
        let path = return_to_target(&parts.uri);
        let raw = RequireRawSession::from_request_parts(parts, state).await?;
        let locale = crate::page_chrome::resolve_locale(parts, &OptionalSession::None);
        enforce_settings_session(&app_state, &raw.session, &raw.identity_id, &path, &locale)
            .await?;
        Ok(RequireSettingsSession {
            session: raw.session,
            identity_id: raw.identity_id,
            email: raw.email,
        })
    }
}

/// The `return_to` for a login or step-up redirect: path plus query, so `?flow=` (post-recovery settings
/// hand-off) and `?org=` (org-scoped admin) survive the round trip.
fn return_to_target(uri: &axum::http::Uri) -> String {
    uri.path_and_query()
        .map_or_else(|| uri.path(), |pq| pq.as_str())
        .to_string()
}

/// Pull the middleware-cached whoami out of request extensions; `None` means fall back to a direct whoami call.
fn cached_whoami(extensions: &axum::http::Extensions) -> Option<WhoamiOutcome> {
    extensions
        .get::<crate::orgs::middleware::CachedWhoami>()
        .map(|c| WhoamiOutcome::clone(&c.0))
}

/// Pull the [`AppState`] out of any state `S` that exposes it (infallible here, so the `.expect` is centralised).
pub(crate) async fn app_state<S>(parts: &mut Parts, state: &S) -> AppState
where
    AppState: FromRef<S>,
    S: Send + Sync,
{
    State::<AppState>::from_request_parts(parts, state)
        .await
        .expect("AppState extractor is infallible")
        .0
}

/// Four-state session probe for handlers that don't want [`RequireSession`]'s eager redirect, with identity
/// fields pre-extracted. Use it when "no session" is valid, or to distinguish it from "insufficient AAL"
/// and transient upstream `whoami` errors.
pub(crate) enum OptionalSession {
    /// No session cookie / Kratos returned no session.
    None,
    /// Upstream `whoami` (or its policy enrichment lookup) failed transiently.
    UpstreamError,
    /// Session cookie resolves but AAL is below what whoami required.
    InsufficientAal,
    /// Valid session, with the identity fields pre-extracted.
    Ok {
        session: Box<Session>,
        identity_id: String,
        email: String,
    },
}

impl OptionalSession {
    /// Borrow the session when [`OptionalSession::Ok`], else `None`.
    /// Convenience for the common "I only care about the Ok case" path.
    pub(crate) fn ok(&self) -> Option<&Session> {
        match self {
            OptionalSession::Ok { session, .. } => Some(session),
            _ => None,
        }
    }

    /// Identity id when [`OptionalSession::Ok`], `None` otherwise.
    pub(crate) fn identity_id(&self) -> Option<&str> {
        match self {
            OptionalSession::Ok { identity_id, .. } => Some(identity_id),
            _ => None,
        }
    }

    /// Email when [`OptionalSession::Ok`], `None` otherwise.
    pub(crate) fn email(&self) -> Option<&str> {
        match self {
            OptionalSession::Ok { email, .. } => Some(email),
            _ => None,
        }
    }

    /// The session identity's verifiable addresses, for
    /// [`crate::config::AdminConfig::is_admin_actor`].
    pub(crate) fn addresses(&self) -> Option<&[crate::backend::identity::VerifiableAddress]> {
        self.ok().and_then(Session::addresses)
    }

    /// True when the upstream `whoami` lookup failed transiently.
    pub(crate) fn is_upstream_error(&self) -> bool {
        matches!(self, OptionalSession::UpstreamError)
    }

    /// True when this session owes AAL2 step-up under `policy`: either because
    /// the identity backend already returned `InsufficientAal` or because the
    /// resolved session fails `policy` (e.g. password-only AAL1).
    pub(crate) fn requires_step_up(&self, policy: crate::config::SessionAssurancePolicy) -> bool {
        match self {
            OptionalSession::InsufficientAal => true,
            OptionalSession::Ok { session, .. } => session.requires_second_factor_step_up(policy),
            OptionalSession::None | OptionalSession::UpstreamError => false,
        }
    }

    /// Return an early response when this session cannot continue as anonymous
    /// or authenticated: renders [`auth_unavailable_boundary`] on
    /// [`OptionalSession::UpstreamError`] or redirects to AAL2 step-up when
    /// [`Self::requires_step_up`] holds.
    pub(crate) fn step_up_or_error(
        &self,
        state: &AppState,
        locale: &crate::locale::LanguageIdentifier,
        retry_href: &str,
        step_up_return_to: &str,
    ) -> Option<Response> {
        if self.is_upstream_error() {
            return Some(auth_unavailable_boundary(state, locale, retry_href));
        }
        if self.requires_step_up(state.cfg.auth.session_assurance_policy) {
            return Some(
                Redirect::to(&crate::auth::aal2_step_up_url(step_up_return_to)).into_response(),
            );
        }
        None
    }
}

/// Project a [`WhoamiOutcome`] into [`OptionalSession`], pre-extracting identity fields on `Ok`.
fn optional_session_from_outcome(outcome: WhoamiOutcome) -> OptionalSession {
    match outcome {
        WhoamiOutcome::Ok(session) => {
            let (identity_id, email) = session.principal();
            OptionalSession::Ok {
                session,
                identity_id,
                email,
            }
        }
        WhoamiOutcome::InsufficientAal => OptionalSession::InsufficientAal,
        WhoamiOutcome::None => OptionalSession::None,
    }
}

/// Render the standard auth-service-unavailable error boundary for handlers
/// that receive [`OptionalSession::UpstreamError`].
pub(crate) fn auth_unavailable_boundary(
    state: &AppState,
    locale: &crate::locale::LanguageIdentifier,
    retry_href: &str,
) -> Response {
    crate::render_error_boundary(
        state,
        locale,
        &crate::i18n::lookup(locale, "error-boundary-auth-unavailable-title"),
        &crate::i18n::lookup(locale, "error-boundary-auth-unavailable-body"),
        retry_href,
        crate::i18n::lookup(locale, "error-boundary-cta-try-again"),
    )
    .into_response()
}

/// Free-function form of [`OptionalSession`] for helpers not running inside an extractor; delegates
/// to [`resolve_whoami`] and surfaces upstream transport errors as [`OptionalSession::UpstreamError`].
pub(crate) async fn optional_session(
    state: &AppState,
    headers: &axum::http::HeaderMap,
    extensions: &axum::http::Extensions,
) -> OptionalSession {
    match resolve_whoami(state, headers, extensions).await {
        Ok(outcome) => optional_session_from_outcome(outcome),
        Err(e) => {
            tracing::warn!(error = ?e, "optional_session: whoami transport error");
            OptionalSession::UpstreamError
        }
    }
}

impl<S> FromRequestParts<S> for OptionalSession
where
    AppState: FromRef<S>,
    S: Send + Sync,
{
    type Rejection = std::convert::Infallible;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Self::Rejection> {
        let app_state = app_state(parts, state).await;
        Ok(optional_session(&app_state, &parts.headers, &parts.extensions).await)
    }
}

/// Admin gate equivalent of [`RequireSession`], chaining through [`crate::admin::require_admin`].
pub(crate) struct RequireAdmin {
    pub(crate) ctx: AdminCtx,
}

impl<S> FromRequestParts<S> for RequireAdmin
where
    AppState: FromRef<S>,
    S: Send + Sync,
{
    type Rejection = Response;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Self::Rejection> {
        let app_state = app_state(parts, state).await;
        let return_to = return_to_target(&parts.uri);
        let path = parts.uri.path().to_string();
        let ctx = require_admin(&app_state, parts, &return_to, &path).await?;
        Ok(RequireAdmin { ctx })
    }
}

/// Org-scoped admin gate wrapping [`crate::admin::require_admin_with_scope`]. Runs as an extractor (before
/// `Form` body extraction) so an in-body gate can't leak the form-field shape via the `Form` 422 to anon callers.
/// `?org=<slug>` empty/missing = Forseti-wide admin; present = owner role on that org.
pub(crate) struct RequireAdminScoped {
    pub(crate) ctx: AdminCtx,
    pub(crate) scope: crate::orgs::AdminScope,
}

impl<S> FromRequestParts<S> for RequireAdminScoped
where
    AppState: FromRef<S>,
    S: Send + Sync,
{
    type Rejection = Response;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Self::Rejection> {
        let app_state = app_state(parts, state).await;
        let return_to = return_to_target(&parts.uri);
        let path = parts.uri.path().to_string();
        let org_slug = parts.uri.query().and_then(|q| {
            url::form_urlencoded::parse(q.as_bytes())
                .find(|(k, _)| k == "org")
                .map(|(_, v)| v.into_owned())
        });
        let csrf_token = parts
            .extensions
            .get::<csrf::CsrfToken>()
            .map(|t| t.0.clone())
            .unwrap_or_default();
        let (ctx, scope) = require_admin_with_scope(
            &app_state,
            parts,
            &return_to,
            &path,
            org_slug.as_deref(),
            &csrf_token,
        )
        .await?;
        Ok(RequireAdminScoped { ctx, scope })
    }
}

/// License gate for the Organizations feature. Returns the [`FeatureStatus`]
/// on Allowed/GraceReadOnly so callers can vary on grace, and an upsell
/// `Response` on Locked.
#[allow(clippy::result_large_err)]
pub(crate) fn gate_orgs_feature_or_upsell(
    state: &AppState,
    csrf_token: &str,
    email: &str,
) -> Result<FeatureStatus, Response> {
    let status = state.license.feature(Feature::Orgs);
    if matches!(status, FeatureStatus::Locked) {
        // no request context here; upsell locale is inert
        return Err(render_upsell(
            state,
            csrf_token,
            email,
            Feature::Orgs,
            crate::locale::default_locale(),
        ));
    }
    Ok(status)
}

/// Expose the Forseti-issued CSRF token to handlers, read from request extensions (set by
/// [`crate::csrf::middleware`]) or the `forseti_csrf` cookie as fallback. Empty string when neither has a value.
pub(crate) struct Csrf(pub(crate) String);

impl<S> FromRequestParts<S> for Csrf
where
    S: Send + Sync,
{
    type Rejection = std::convert::Infallible;

    async fn from_request_parts(parts: &mut Parts, _state: &S) -> Result<Self, Self::Rejection> {
        if let Some(t) = parts.extensions.get::<csrf::CsrfToken>() {
            return Ok(Csrf(t.0.clone()));
        }
        let token = csrf::read_csrf_cookie(&parts.headers).unwrap_or_default();
        Ok(Csrf(token))
    }
}

pub(crate) fn forbid_response() -> Response {
    (axum::http::StatusCode::FORBIDDEN, "CSRF check failed").into_response()
}

/// Front every Forseti-owned POST: `Some(forbid_response())` on CSRF mismatch, `None` on pass.
pub(crate) fn verify_csrf_or_forbid(
    headers: &axum::http::HeaderMap,
    form_token: Option<&str>,
) -> Option<Response> {
    if !csrf::verify_csrf(headers, form_token.unwrap_or("")) {
        return Some(forbid_response());
    }
    None
}
