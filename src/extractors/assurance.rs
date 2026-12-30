//! Session-assurance and strong-factor lookup helpers for Forseti-owned
//! `/settings/*` and credential-linking gates.

use axum::response::{IntoResponse, Redirect, Response};

use crate::backend::IdentityBackend;
use crate::backend::identity::{
    Identity, Session, has_only_passwordless_webauthn, has_only_spent_lookup_secret,
};
use crate::flow_view::Flow;
use crate::state::AppState;

use super::auth_unavailable_boundary;

/// Enforce both `[auth].session_assurance_policy` step-up and genuine AAL2
/// (when a second factor is enrolled) for Forseti-owned `/settings/*` routes
/// that do not fetch a Kratos/Native settings flow.
pub(crate) async fn enforce_settings_session(
    state: &AppState,
    session: &Session,
    identity_id: &str,
    return_to: &str,
    locale: &crate::locale::LanguageIdentifier,
) -> Result<(), Response> {
    match session_owes_settings_aal2(state, session, identity_id).await {
        Ok(true) => Err(Redirect::to(&crate::auth::aal2_step_up_url(return_to)).into_response()),
        Ok(false) => Ok(()),
        Err(e) => {
            tracing::error!(
                error = ?e,
                path = return_to,
                "enforce_settings_session: second-factor lookup failed"
            );
            Err(auth_unavailable_boundary(state, locale, "/settings"))
        }
    }
}

/// Result of checking whether an identity already has a strong factor enrolled
/// (TOTP, WebAuthn security key, unused recovery lookup codes, or Passkey).
///
/// Retains any freshly fetched full [`Identity`] privately so `/settings/2fa`
/// can run its post-fetch flow guard without leaking raw tuples or making a
/// second Admin API round-trip when credentials were already loaded.
pub(crate) struct StrongFactorCheck {
    enrolled: bool,
    prefetched: Option<Identity>,
}

impl StrongFactorCheck {
    /// Resolve strong-factor enrolment for `session`. Uses the pre-populated
    /// [`Identity::has_enrolled_strong_factor`] flag when present (Native
    /// `whoami` or enriched Kratos `whoami`), and otherwise falls back to
    /// `admin_get_identity_full`, failing closed (`enrolled = true`) on empty
    /// IDs or lookup errors so AAL1 escape hatches never open when enrolment
    /// state is unknown.
    pub(crate) async fn resolve(state: &AppState, session: &Session, identity_id: &str) -> Self {
        if let Some(enrolled) = session
            .identity
            .as_ref()
            .and_then(|i| i.has_enrolled_strong_factor)
        {
            return Self {
                enrolled,
                prefetched: None,
            };
        }
        if identity_id.is_empty() {
            return Self {
                enrolled: true,
                prefetched: None,
            };
        }
        match state.identity.admin_get_identity_full(identity_id).await {
            Ok(full) => Self {
                enrolled: full.has_enrolled_strong_factor(),
                prefetched: Some(full),
            },
            Err(e) => {
                tracing::warn!(
                    error = ?e,
                    identity_id,
                    "StrongFactorCheck::resolve: admin_get_identity_full failed; failing closed"
                );
                Self {
                    enrolled: true,
                    prefetched: None,
                }
            }
        }
    }

    /// True when the identity already has any strong factor enrolled.
    pub(crate) fn is_enrolled(&self) -> bool {
        self.enrolled
    }

    /// Secondary post-fetch guard for the AAL1 `/settings/2fa` enrolment escape
    /// hatch. Blocks unconditionally on `totp_unlink` or `passkey_remove`.
    /// Allows `webauthn_remove` only when the identity's `webauthn` credential
    /// holds exclusively legacy passwordless keys (`is_passwordless: true`),
    /// and allows `lookup_secret_disable` only when the identity's
    /// `lookup_secret` codes are all spent (their destructive buttons are
    /// stripped in `render_2fa` on AAL1).
    pub(crate) async fn blocks_step_up_enrolment(
        &self,
        state: &AppState,
        flow: &Flow,
        session: &Session,
        identity_id: &str,
    ) -> bool {
        if flow.has_node("totp", "totp_unlink") || flow.has_node("passkey", "passkey_remove") {
            return true;
        }
        let has_webauthn_remove = flow.has_node("webauthn", "webauthn_remove");
        let has_lookup_disable = flow.has_node("lookup_secret", "lookup_secret_disable");
        if !has_webauthn_remove && !has_lookup_disable {
            return false;
        }
        let allowed_for = |id: &Identity| {
            if id.has_enrolled_strong_factor() {
                return false;
            }
            let webauthn_ok = !has_webauthn_remove
                || id
                    .credentials
                    .as_ref()
                    .and_then(|c| c.get("webauthn"))
                    .is_some_and(has_only_passwordless_webauthn);
            let lookup_ok = !has_lookup_disable
                || id
                    .credentials
                    .as_ref()
                    .and_then(|c| c.get("lookup_secret"))
                    .is_some_and(has_only_spent_lookup_secret);
            webauthn_ok && lookup_ok
        };
        if let Some(id) = self.prefetched.as_ref()
            && id.credentials.is_some()
        {
            return !allowed_for(id);
        }
        if let Some(id) = session.identity.as_ref()
            && id.credentials.is_some()
        {
            return !allowed_for(id);
        }
        if identity_id.is_empty() {
            return true;
        }
        match state.identity.admin_get_identity_full(identity_id).await {
            Ok(full) => !allowed_for(&full),
            Err(e) => {
                tracing::warn!(
                    error = ?e,
                    identity_id,
                    "StrongFactorCheck::blocks_step_up_enrolment: admin_get_identity_full failed; failing closed"
                );
                true
            }
        }
    }
}

/// True when `[auth].session_assurance_policy` is active and `session` owes
/// AAL2 step-up for a Forseti-owned `/settings/*` or credential-linking route:
/// either because the policy itself requires step-up (e.g. password-only AAL1)
/// or because `session` is below AAL2 and the identity has a genuine AAL2
/// second factor enrolled (e.g. Passkey AAL1 on a 2FA-enrolled account).
pub(crate) async fn session_owes_settings_aal2(
    state: &AppState,
    session: &Session,
    identity_id: &str,
) -> anyhow::Result<bool> {
    if state.cfg.auth.session_assurance_policy == crate::config::SessionAssurancePolicy::Default
        || session.satisfies_aal2()
    {
        return Ok(false);
    }
    if session.requires_second_factor_step_up(state.cfg.auth.session_assurance_policy) {
        return Ok(true);
    }
    if let Some(has_2fa) = session.identity.as_ref().and_then(|i| i.has_second_factor) {
        return Ok(has_2fa);
    }
    if identity_id.is_empty() {
        return Ok(true);
    }
    let full = state.identity.admin_get_identity_full(identity_id).await?;
    Ok(full.has_second_factor == Some(true))
}
