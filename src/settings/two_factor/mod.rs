//! `/settings/2fa` — enrol / unlink TOTP, recovery codes, and WebAuthn /
//! passkey credentials. The flow groups multiple Kratos credential methods
//! together so the renderer is bespoke (the shared profile/password renderer
//! doesn't fit).

use askama::Template;
use axum::extract::{Query, State};
use axum::http::HeaderMap;
use axum::response::{IntoResponse, Redirect, Response};

use crate::FlowQuery;
use crate::backend::identity::Session;
use crate::flow_view::{
    Flow, InputView, MessageView, ScriptView, translate_inputs, translate_messages,
};
use crate::page_chrome::PageChrome;
use crate::render::render;
use crate::state::AppState;

use super::{SettingsSection, fetch_settings_subpage};

#[derive(Template)]
#[template(path = "settings_2fa.html")]
pub(crate) struct Settings2faTemplate {
    pub(crate) chrome: PageChrome,
    pub(crate) form_action: String,
    pub(crate) form_method: String,
    pub(crate) flow_messages: Vec<MessageView>,
    pub(crate) hidden_defaults: Vec<InputView>,
    pub(crate) totp_nodes: Vec<InputView>,
    /// `data:image/png;base64,…` QR for TOTP enrolment (None when enrolled).
    pub(crate) totp_qr: Option<String>,
    pub(crate) totp_secret: Option<String>,
    pub(crate) totp_enrolled: bool,
    pub(crate) lookup_nodes: Vec<InputView>,
    /// Codes returned by the current settings flow after generation or reveal.
    pub(crate) lookup_codes: Vec<String>,
    pub(crate) lookup_enrolled: bool,
    /// Device factor enrolled but no recovery codes: the lone state where
    /// losing the device means permanent lockout. Drives the warning banner.
    pub(crate) needs_recovery_codes: bool,
    pub(crate) show_lookup_codes: bool,
    /// The native backend has no reveal, so shown codes can't be fetched again.
    pub(crate) lookup_codes_shown_once: bool,
    /// True when recovery codes are supported by the server but deferred until
    /// the user finishes enrolling a primary second factor (on the AAL1 escape
    /// hatch when the flow carried `lookup_secret` nodes, or on `identity-native`
    /// whenever `lookup_secret` is unavailable prior to TOTP/security-key enrolment).
    pub(crate) lookup_deferred: bool,
    /// Empty when the operator hasn't enabled webauthn in `kratos.yml`.
    pub(crate) webauthn_nodes: Vec<InputView>,
    pub(crate) webauthn_enabled: bool,
    /// True when passkeys or legacy passwordless WebAuthn keys exist on the
    /// flow but are hidden on the AAL1 enrolment escape hatch.
    pub(crate) webauthn_deferred: bool,
    /// Kratos-served `/.well-known/ory/webauthn.js` helper, rendered verbatim so
    /// it agrees with the running Kratos's flow wire format.
    pub(crate) webauthn_scripts: Vec<ScriptView>,
    pub(crate) referrer_banner: Option<crate::handoff::ReferrerBannerView>,
}

pub(crate) async fn settings_2fa(
    State(state): State<AppState>,
    Query(query): Query<FlowQuery>,
    headers: HeaderMap,
    sess: crate::extractors::RequireRawSession,
    csrf: crate::extractors::Csrf,
    banner: crate::handoff::ReferrerBanner,
    crate::page_chrome::ReqLocale(locale): crate::page_chrome::ReqLocale,
) -> Response {
    let needs_step_up = sess
        .session
        .requires_second_factor_step_up(state.cfg.auth.session_assurance_policy);
    let strong_factor = if needs_step_up {
        // Fail closed BEFORE minting any Kratos/Native settings flow: allow the
        // AAL1 escape hatch ONLY when the identity has neither a Passkey nor
        // any AAL2 factor enrolled yet. Accounts with a Passkey enrolled must
        // sign in with their Passkey rather than opening /settings/2fa from a
        // password-only session.
        let check =
            crate::extractors::StrongFactorCheck::resolve(&state, &sess.session, &sess.identity_id)
                .await;
        if check.is_enrolled() {
            return Redirect::to(&crate::auth::aal2_step_up_url("/settings/2fa")).into_response();
        }
        Some(check)
    } else {
        None
    };

    match fetch_settings_subpage(
        &state,
        &headers,
        &query,
        SettingsSection::TwoFactor,
        &sess.session,
        &locale,
    )
    .await
    {
        Ok((session, flow)) => {
            if let Some(ref check) = strong_factor
                && check
                    .blocks_step_up_enrolment(&state, &flow, &session, &sess.identity_id)
                    .await
            {
                return Redirect::to(&crate::auth::aal2_step_up_url("/settings/2fa"))
                    .into_response();
            }
            let memberships = crate::orgs::memberships_or_empty(
                crate::orgs::list_memberships(&state.db, &sess.identity_id).await,
            );
            render_2fa(
                &state,
                &memberships,
                &headers,
                &csrf.0,
                &session,
                &flow,
                banner.0,
                locale,
                needs_step_up,
            )
        }
        Err(resp) => resp,
    }
}

#[allow(clippy::too_many_arguments)]
fn render_2fa(
    state: &AppState,
    memberships: &[crate::orgs::Membership],
    headers: &HeaderMap,
    csrf_token: &str,
    session: &Session,
    flow: &Flow,
    referrer_banner: Option<crate::handoff::ReferrerBannerView>,
    locale: crate::locale::LanguageIdentifier,
    is_aal1_enrolment: bool,
) -> Response {
    let group = |name: &str| -> Vec<InputView> { flow.inputs(name).cloned().collect() };
    let mut hidden_defaults = flow.default_hidden();
    let mut totp_nodes = group("totp");
    let mut lookup_nodes = group("lookup_secret");
    let mut webauthn_nodes = group("webauthn");
    let lookup_deferred = (is_aal1_enrolment && !lookup_nodes.is_empty())
        || (cfg!(feature = "identity-native") && lookup_nodes.is_empty());
    let had_passkey = flow.inputs("passkey").next().is_some();
    let had_webauthn_remove = webauthn_nodes.iter().any(|n| n.name == "webauthn_remove");
    translate_inputs(&mut hidden_defaults, &locale);
    translate_inputs(&mut totp_nodes, &locale);
    translate_inputs(&mut lookup_nodes, &locale);
    translate_inputs(&mut webauthn_nodes, &locale);
    if is_aal1_enrolment {
        // In the password-only AAL1 enrolment escape hatch, never expose
        // destructive remove actions for legacy passwordless WebAuthn keys or
        // any lookup_secret controls (disable/regenerate/reveal/confirm).
        webauthn_nodes.retain(|n| n.name != "webauthn_remove");
        lookup_nodes.clear();
    } else {
        let mut passkey_nodes = group("passkey");
        translate_inputs(&mut passkey_nodes, &locale);
        webauthn_nodes.extend(passkey_nodes);
    }

    // Promote the non-destructive CTA in each section (Verify / Generate / Add
    // key); unlink/disable/regenerate stay secondary.
    promote_primary(&mut totp_nodes, &["totp_code"]);
    promote_primary(
        &mut lookup_nodes,
        &["lookup_secret_confirm", "lookup_secret_regenerate"],
    );
    promote_primary(&mut webauthn_nodes, &["webauthn_register_trigger"]);

    let PageFlags {
        totp_enrolled,
        mut lookup_enrolled,
        mut show_lookup_codes,
        mut needs_recovery_codes,
    } = page_flags(flow);
    let mut lookup_codes = flow.lookup_codes.clone();
    if is_aal1_enrolment {
        // Unfiltered flow nodes for legacy passwordless WebAuthn keys or
        // all-spent lookup_secret rows must not drive enrolled badges or dead
        // `#recovery-codes` warnings while on the AAL1 enrolment escape hatch.
        lookup_enrolled = false;
        show_lookup_codes = false;
        needs_recovery_codes = false;
        lookup_codes.clear();
    }
    let webauthn_enabled = !webauthn_nodes.is_empty();
    let webauthn_deferred = is_aal1_enrolment && (had_passkey || had_webauthn_remove);
    let webauthn_scripts = flow.webauthn_scripts();

    let mut msgs = flow.messages.clone();
    translate_messages(&mut msgs, &locale);
    render(&Settings2faTemplate {
        chrome: PageChrome::from_parts_themed(
            state,
            memberships,
            headers,
            session.email(),
            session.addresses(),
            csrf_token.to_string(),
            locale,
        ),
        form_action: flow.form_action.clone(),
        form_method: flow.form_method.clone(),
        flow_messages: msgs,
        hidden_defaults,
        totp_nodes,
        totp_qr: flow.totp_qr.clone(),
        totp_secret: flow.totp_secret.clone(),
        totp_enrolled,
        lookup_nodes,
        lookup_codes,
        lookup_enrolled,
        needs_recovery_codes,
        show_lookup_codes,
        lookup_codes_shown_once: cfg!(feature = "identity-native"),
        lookup_deferred,
        webauthn_nodes,
        webauthn_enabled,
        webauthn_deferred,
        webauthn_scripts,
        referrer_banner,
    })
}

/// What the 2FA page shows, read off the flow's nodes.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct PageFlags {
    pub(crate) totp_enrolled: bool,
    pub(crate) lookup_enrolled: bool,
    pub(crate) show_lookup_codes: bool,
    pub(crate) needs_recovery_codes: bool,
}

pub(crate) fn page_flags(flow: &Flow) -> PageFlags {
    let totp_enrolled = flow.has_node("totp", "totp_unlink");
    let lookup_enrolled = flow.has_node("lookup_secret", "lookup_secret_disable");
    // Kratos offers the reveal button before disclosure, not alongside the codes.
    let show_lookup_codes = !flow.lookup_codes.is_empty();
    // Enrolment (vs merely-enabled) is signalled by the per-credential remove
    // node Kratos emits for each registered authenticator.
    #[cfg(feature = "identity-ory")]
    let webauthn_enrolled =
        flow.has_node("webauthn", "webauthn_remove") || flow.has_node("passkey", "passkey_remove");
    // A native passkey is a way to sign in, not a second factor.
    #[cfg(feature = "identity-native")]
    let webauthn_enrolled = flow.has_node("webauthn", "webauthn_remove");
    PageFlags {
        totp_enrolled,
        lookup_enrolled,
        show_lookup_codes,
        needs_recovery_codes: (totp_enrolled || webauthn_enrolled) && !lookup_enrolled,
    }
}

/// Mark the input named in `primary_names` as the form's primary CTA, falling
/// back to the first non-destructive button.
///
/// `"button"` is included because Kratos's WebAuthn / passkey trigger nodes are
/// `type="button"` (clicks fire JS, not a submit); excluding them leaves those
/// forms with no primary-styled action.
fn promote_primary(nodes: &mut [InputView], primary_names: &[&str]) {
    let is_button = |n: &InputView| n.input_type == "submit" || n.input_type == "button";
    let mut found = false;
    for node in nodes.iter_mut() {
        if is_button(node) && primary_names.contains(&node.name.as_str()) {
            node.is_primary = true;
            found = true;
        }
    }
    if !found {
        // Never promote a destructive action (e.g. a `webauthn_remove` button
        // Kratos emits before the add trigger).
        let is_destructive = |n: &InputView| n.name.ends_with("_remove");
        if let Some(first) = nodes
            .iter_mut()
            .find(|n| is_button(n) && !is_destructive(n))
        {
            first.is_primary = true;
        }
    }
}

#[cfg(test)]
mod tests;
