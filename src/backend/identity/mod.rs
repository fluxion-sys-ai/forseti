//! Identity and session types.

mod assurance;

pub(crate) use assurance::credential_enrolled;
pub(crate) use assurance::has_only_passwordless_webauthn;
pub(crate) use assurance::has_only_spent_lookup_secret;
#[cfg(feature = "identity-ory")]
pub(crate) use assurance::has_webauthn_security_key;

use std::collections::HashMap;

use serde::Serialize;
use serde_json::Value;

use crate::flow_view::Flow;

/// Authenticator assurance level; serialises as `aal0` .. `aal3`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize)]
pub enum Aal {
    #[serde(rename = "aal0")]
    #[cfg_attr(all(feature = "identity-native", not(test)), expect(dead_code))]
    Aal0,
    #[serde(rename = "aal1")]
    Aal1,
    #[serde(rename = "aal2")]
    Aal2,
    #[serde(rename = "aal3")]
    #[cfg_attr(all(feature = "identity-native", not(test)), expect(dead_code))]
    Aal3,
}

impl Aal {
    pub fn as_str(self) -> &'static str {
        match self {
            Aal::Aal0 => "aal0",
            Aal::Aal1 => "aal1",
            Aal::Aal2 => "aal2",
            Aal::Aal3 => "aal3",
        }
    }
}

impl std::fmt::Display for Aal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Identity state; serialises as `active` / `inactive`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub enum IdentityState {
    #[serde(rename = "active")]
    Active,
    #[serde(rename = "inactive")]
    Inactive,
}

/// One completed authentication step of a session. Field order and
/// `skip_serializing_if` are part of the account export format.
#[derive(Clone, Debug, Default, PartialEq, Serialize)]
pub struct AuthMethod {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub aal: Option<Aal>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub completed_at: Option<String>,
    /// Wire name of the method (`password`, `oidc`, `totp`, ...).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub method: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub organization: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub provider: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub upstream_acr: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub upstream_amr: Option<Vec<String>>,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct SessionDevice {
    pub ip_address: Option<String>,
    pub user_agent: Option<String>,
    pub location: Option<String>,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct Session {
    pub id: String,
    pub active: Option<bool>,
    pub issued_at: Option<String>,
    pub authenticated_at: Option<String>,
    pub expires_at: Option<String>,
    pub authenticator_assurance_level: Option<Aal>,
    pub authentication_methods: Option<Vec<AuthMethod>>,
    pub devices: Option<Vec<SessionDevice>>,
    pub identity: Option<Box<Identity>>,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct VerifiableAddress {
    pub id: Option<String>,
    pub value: String,
    /// `email` or `sms`.
    pub via: String,
    pub status: String,
    pub verified: bool,
    pub verified_at: Option<String>,
    pub created_at: Option<String>,
    pub updated_at: Option<String>,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct RecoveryAddress {
    pub id: Option<String>,
    pub value: String,
    pub via: String,
    pub created_at: Option<String>,
    pub updated_at: Option<String>,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct Credential {
    pub identifiers: Option<Vec<String>>,
    pub config: Option<Value>,
    pub created_at: Option<String>,
    pub updated_at: Option<String>,
    pub version: Option<i64>,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct IdentitySchemaDoc {
    pub id: String,
    pub schema: Value,
}

/// Resolve local `#/...` JSON Pointer `$ref`s within `root`, bounding chain depth
/// and refusing `$id` sub-resource jumps so nested resources never resolve fragments
/// against the outer schema document.
pub(crate) fn resolve_local_ref<'a>(root: &'a Value, mut node: &'a Value) -> Option<&'a Value> {
    let mut refs = 0;
    if !std::ptr::eq(node, root) && node.get("$id").is_some() {
        return None;
    }
    while let Some(reference) = node.get("$ref") {
        refs += 1;
        if refs > 32 {
            return None;
        }
        let pointer = reference
            .as_str()
            .and_then(|s| s.strip_prefix('#'))
            .filter(|p| p.starts_with('/') && !p.contains('%'))?;
        // A pointer may jump into a nested resource without visiting its ancestors
        // in the walk. Never resolve subsequent fragments against the outer root.
        let mut prefix = pointer;
        while let Some((parent, _)) = prefix.rsplit_once('/') {
            if root.pointer(prefix).is_some_and(|n| n.get("$id").is_some()) {
                return None;
            }
            prefix = parent;
        }
        node = root.pointer(pointer)?;
    }
    Some(node)
}

/// True when a JSON Schema node uses composition, conditional, or pattern-matching
/// keywords whose full property set cannot be determined from `properties` alone.
pub(crate) fn schema_has_composition_keywords(node: &Value) -> bool {
    [
        "oneOf",
        "anyOf",
        "allOf",
        "if",
        "patternProperties",
        "$dynamicRef",
        "$recursiveRef",
        "dependencies",
        "dependentSchemas",
    ]
    .iter()
    .any(|k| node.get(k).is_some())
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct Identity {
    pub id: String,
    pub schema_id: String,
    pub traits: Option<Value>,
    pub state: Option<IdentityState>,
    pub state_changed_at: Option<String>,
    pub created_at: Option<String>,
    pub updated_at: Option<String>,
    pub external_id: Option<String>,
    pub organization_id: Option<String>,
    pub metadata_public: Option<Value>,
    pub metadata_admin: Option<Value>,
    pub verifiable_addresses: Option<Vec<VerifiableAddress>>,
    pub recovery_addresses: Option<Vec<RecoveryAddress>>,
    /// Keyed by credential type (`password`, `oidc`, ...).
    pub credentials: Option<HashMap<String, Credential>>,
    /// Whether upstream links are the identity's only way in, as the backend counts them.
    /// `None` when the backend leaves that to the credential configs.
    pub sole_sign_in_is_oidc: Option<bool>,
    /// Whether the identity has TOTP or a security key, as the backend counts them. `None` when
    /// it was read without its credentials.
    pub has_second_factor: Option<bool>,
    /// Whether the identity has any strong factor enrolled (TOTP, WebAuthn security key,
    /// recovery lookup codes, or Passkey), as the backend counts them. `None` when it was read
    /// without its credentials.
    pub has_enrolled_strong_factor: Option<bool>,
    /// Whether the identity has a password, as the backend judges it. `None` when it was read
    /// without its credentials.
    pub has_password: Option<bool>,
    /// Whether the identity has ever held a verified email address, as the backend records it
    /// (Native's `first_verified_at.is_some()`). `None` when the backend does not expose a
    /// dedicated column; callers should use [`Identity::was_ever_verified`].
    pub ever_verified: Option<bool>,
}

/// `metadata_admin` boolean marker stamped when an established Kratos identity is unverified by
/// an admin so `unverified-prune` and `/claim-email` never treat it as a never-verified squatter.
pub(crate) const METADATA_ADMIN_EVER_VERIFIED: &str = "forseti_ever_verified";

/// `metadata_admin` boolean marker stamped when an admin creates an unverified Native identity so
/// `/verification` and `/claim-email` never treat it as an unauthenticated self-registration.
pub(crate) const METADATA_ADMIN_PROVISIONED: &str = "forseti_admin_provisioned";

/// What an admin second-factor reset deleted, per kind.
#[derive(Debug, Default, PartialEq)]
pub struct SecondFactorsReset {
    pub totp: usize,
    pub lookup_secret: usize,
    pub security_keys: usize,
}

impl SecondFactorsReset {
    pub fn is_empty(&self) -> bool {
        *self == Self::default()
    }
}

/// An admin password removal that deleted the password.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct PasswordRemoved {
    /// Whether every session of the identity ended with it.
    pub sessions_revoked: bool,
}

/// One-shot admin-minted recovery code and the link that redeems it.
#[derive(Clone, Debug, PartialEq)]
pub struct RecoveryCode {
    pub recovery_code: String,
    pub recovery_link: String,
}

/// The method and device a server-established browser session is recorded with.
// Kratos records the method and device of its recovery-link session itself.
#[cfg_attr(feature = "identity-ory", expect(dead_code))]
#[derive(Clone, Copy, Debug)]
pub struct SessionOrigin<'a> {
    pub method: &'a str,
    pub ip: Option<std::net::IpAddr>,
    pub user_agent: Option<&'a str>,
}

/// Where to send the browser and the cookies that carry it in signed in.
#[derive(Clone, Debug, PartialEq)]
pub struct BrowserSession {
    pub location: String,
    pub set_cookies: Vec<String>,
}

/// The request a flow hook's `ctx` describes.
#[cfg_attr(feature = "identity-ory", expect(dead_code))]
#[derive(Clone, Copy, Debug)]
pub struct HookRequest<'a> {
    pub method: &'a axum::http::Method,
    pub uri: &'a axum::http::Uri,
    pub headers: &'a axum::http::HeaderMap,
}

/// A sign-in Forseti completes outside the backend's own flows (SAML), at one hook point.
#[cfg_attr(feature = "identity-ory", expect(dead_code))]
#[derive(Clone, Copy, Debug)]
pub struct FlowHooks<'a> {
    /// `ctx.flow.id`: the id of the sign-in's own round trip.
    pub flow_id: &'a str,
    pub method: &'a str,
    pub request: HookRequest<'a>,
    pub point: HookPoint<'a>,
}

#[cfg_attr(feature = "identity-ory", expect(dead_code))]
#[derive(Clone, Copy, Debug)]
pub enum HookPoint<'a> {
    /// Before a just-in-time identity is stored: the `registration` hooks that can interrupt.
    Create {
        email: &'a str,
        first: &'a str,
        last: &'a str,
    },
    /// Sign-in: the other blocking hooks, the session, then the async hooks.
    SignIn {
        identity_id: &'a str,
        created: bool,
        origin: SessionOrigin<'a>,
        return_to: &'a str,
    },
}

/// How [`crate::backend::IdentityBackend::run_flow_hooks`] ended.
#[derive(Clone, Debug, PartialEq)]
pub enum FlowHooksOutcome {
    /// No hook stopped the sign-in; at [`HookPoint::SignIn`] the caller issues the session.
    Passed,
    /// The hooks passed and the backend issued the session.
    #[cfg_attr(feature = "identity-ory", expect(dead_code))]
    SignedIn(BrowserSession),
    #[cfg_attr(feature = "identity-ory", expect(dead_code))]
    Refused(HookRefusal),
}

/// Why a flow hook stopped a flow, for the error page that says so.
#[derive(Clone, Debug, PartialEq)]
pub enum HookRefusal {
    /// A hook interrupted; its message texts, shown as sent.
    #[cfg_attr(feature = "identity-ory", expect(dead_code))]
    Interrupted(Vec<String>),
    /// A blocking hook failed.
    #[cfg_attr(feature = "identity-ory", expect(dead_code))]
    Failed(SelfServiceError),
}

/// Courier message status the admin status page counts.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CourierStatus {
    Queued,
    Abandoned,
}

/// A self-service error the `/error?id=` page explains.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct SelfServiceError {
    pub id: Option<String>,
    /// The backend's own localized error text.
    pub message: Option<String>,
    pub reason: Option<String>,
}

/// Optional parameters for starting a browser self-service flow.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FlowInit<'a> {
    /// Where the browser lands after the flow; ignored when empty.
    pub return_to: Option<&'a str>,
    /// Requested authenticator assurance level (login step-up); ignored when empty.
    pub aal: Option<&'a str>,
    /// Force re-authentication of an existing session.
    pub refresh: bool,
}

/// Kind of Kratos self-service flow. Used by the generic fetch/init helpers to
/// build the right URL path segment (`login`, `registration`, …).
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum FlowKind {
    Login,
    Registration,
    Recovery,
    Verification,
    Settings,
}

impl FlowKind {
    /// URL path segment of this flow kind.
    pub(crate) fn path_segment(self) -> &'static str {
        match self {
            FlowKind::Login => "login",
            FlowKind::Registration => "registration",
            FlowKind::Recovery => "recovery",
            FlowKind::Verification => "verification",
            FlowKind::Settings => "settings",
        }
    }
}

/// Build the browser redirect URL that starts a new browser flow under `base`; the backend creates the flow,
/// sets its continuity cookie, and 303s back to Forseti with `?flow=<id>`. `return_to` lands the user back on
/// the original page; optional `aal` step-up and `refresh` are forwarded.
pub(crate) fn browser_init_url(base: &str, kind: FlowKind, init: FlowInit<'_>) -> String {
    let base = base.trim_end_matches('/');
    let segment = kind.path_segment();
    let mut params: Vec<(&str, String)> = Vec::new();
    if let Some(rt) = init.return_to
        && !rt.is_empty()
    {
        params.push(("return_to", rt.to_string()));
    }
    if let Some(a) = init.aal
        && !a.is_empty()
    {
        params.push(("aal", a.to_string()));
    }
    if init.refresh {
        params.push(("refresh", "true".to_string()));
    }
    if params.is_empty() {
        return format!("{base}/self-service/{segment}/browser");
    }
    let qs: Vec<String> = params
        .iter()
        .map(|(k, v)| format!("{}={}", k, crate::web::urlencode(v)))
        .collect();
    format!("{base}/self-service/{segment}/browser?{}", qs.join("&"))
}

/// Why a privileged-session error was raised on a settings flow, parsed from Kratos's `error.id`.
/// Both resolve to a `/login` redirect with different params (`aal=aal2` vs `refresh=true`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PrivilegedReason {
    /// `session_refresh_required`: session older than `privileged_session_max_age`.
    #[cfg_attr(all(feature = "identity-native", not(test)), expect(dead_code))]
    SessionRefresh,
    /// `session_aal2_required`: settings group needs AAL2 but the session is AAL1.
    Aal2Required,
}

/// Outcome of fetching a Kratos self-service flow, surfacing 404/410 (missing/expired) and the settings-flow
/// 403 as plain variants. The flow is projected from raw JSON by `flow_json::project`.
pub enum FlowFetch {
    Ok(Box<Flow>),
    /// Unknown or expired flow ID; restart the flow. `return_to` is the expired flow's, unchecked.
    Gone {
        return_to: Option<String>,
    },
    /// Settings-flow 403; the variant says whether to redirect with `refresh=true` or `aal=aal2`.
    PrivilegedRequired(PrivilegedReason),
}

/// Classified result of resolving a self-service flow from the request's
/// `?flow=` id. Lets the four self-service handlers (login, registration,
/// recovery, verification) and the settings sub-page gate share the
/// fetch + 404/410/403 mapping while each keeps its own redirects: callers
/// build the (CSRF-attaching, param-carrying, settings-specific) responses
/// themselves, which differ enough that folding them in here would change
/// behaviour (e.g. login attaches a CSRF cookie on `Init` but not `Reinit`).
pub enum FlowOutcome {
    /// No flow id present: start a fresh browser flow.
    Init,
    /// Flow fetched; render it.
    Ready(Box<Flow>),
    /// Flow unknown/expired (404/410): re-init the browser flow, see [`FlowFetch::Gone`].
    Reinit { return_to: Option<String> },
    /// Settings-flow 403: privileged step-up required (see [`PrivilegedReason`]).
    Privileged(PrivilegedReason),
    /// Transport/upstream failure: render an error boundary.
    Error(anyhow::Error),
}

/// Outcome of resolving the current session. Keeps "no session" and "session below required AAL" distinct
/// so callers route the step-up case to `/login?aal=aal2`; collapsing both livelocks AAL2-enrolled users.
#[derive(Clone, Debug)]
pub enum WhoamiOutcome {
    /// No session at all; send to /login.
    None,
    /// Session exists but doesn't satisfy the required AAL; send to `/login?aal=aal2&return_to=...`.
    InsufficientAal,
    /// Valid session satisfying the whoami AAL requirement.
    Ok(Box<Session>),
}

/// True iff `email` matches a `verified` entry of `addrs` (ASCII
/// case-insensitive). `None`/empty addresses are never verified.
pub(crate) fn address_is_verified(addrs: Option<&[VerifiableAddress]>, email: &str) -> bool {
    if email.is_empty() {
        return false;
    }
    addrs.is_some_and(|addrs| {
        addrs
            .iter()
            .any(|a| a.value.eq_ignore_ascii_case(email) && a.verified)
    })
}

/// True when `metadata` is an object carrying a non-null `key`.
pub(crate) fn metadata_has_key(metadata: Option<&Value>, key: &str) -> bool {
    metadata
        .and_then(|m| m.get(key))
        .is_some_and(|v| !v.is_null())
}

/// The identity backend explicitly rejected an administrative deletion.
/// Transport failures and server errors may have completed the deletion and
/// must not use this marker.
#[derive(Debug)]
pub(crate) struct AdminDeleteRejected(pub String);

impl std::fmt::Display for AdminDeleteRejected {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for AdminDeleteRejected {}

impl Identity {
    /// The identity's verifiable addresses, for [`address_is_verified`].
    pub(crate) fn addresses(&self) -> Option<&[VerifiableAddress]> {
        self.verifiable_addresses.as_deref()
    }

    /// True when `metadata_admin` carries a non-null `key`, the same rule consent
    /// applies when copying claims.
    pub(crate) fn metadata_admin_has_key(&self, key: &str) -> bool {
        metadata_has_key(self.metadata_admin.as_ref(), key)
    }

    /// True when the identity is known to have been verified at least once (currently verified,
    /// Native's `first_verified_at`, a historical `verified_at` timestamp, or the Kratos
    /// `metadata_admin.forseti_ever_verified` marker).
    pub(crate) fn was_ever_verified(&self) -> bool {
        if self.ever_verified == Some(true) {
            return true;
        }
        if self
            .verifiable_addresses
            .iter()
            .flatten()
            .any(|a| a.verified || a.verified_at.is_some())
        {
            return true;
        }
        self.metadata_admin
            .as_ref()
            .and_then(|m| m.get(METADATA_ADMIN_EVER_VERIFIED))
            .and_then(Value::as_bool)
            .unwrap_or(false)
    }

    /// True when the identity carries the admin-provisioned marker in `metadata_admin`.
    pub(crate) fn is_admin_provisioned(&self) -> bool {
        self.metadata_admin
            .as_ref()
            .and_then(|m| m.get(METADATA_ADMIN_PROVISIONED))
            .and_then(Value::as_bool)
            .unwrap_or(false)
    }
}

impl Session {
    /// The display email from the identity traits; empty when the trait or
    /// identity is missing.
    pub(crate) fn email(&self) -> String {
        self.identity
            .as_ref()
            .and_then(|id| id.traits.as_ref())
            .and_then(|t| t.get("email"))
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string()
    }

    /// The (identity_id, email) pair; both default to empty strings.
    pub(crate) fn principal(&self) -> (String, String) {
        let identity_id = self
            .identity
            .as_ref()
            .map(|id| id.id.clone())
            .unwrap_or_default();
        (identity_id, self.email())
    }

    /// Identity created within the last hour: a sign-up that is still in its
    /// first visit, greeted rather than welcomed "back" and offered a handle.
    pub(crate) fn is_new_account(&self, now: chrono::DateTime<chrono::Utc>) -> bool {
        self.identity
            .as_ref()
            .and_then(|i| i.created_at.as_deref())
            .and_then(|t| chrono::DateTime::parse_from_rfc3339(t).ok())
            .is_some_and(|created| now.signed_duration_since(created) < chrono::Duration::hours(1))
    }

    /// True when the identity has at least one verifiable address still
    /// pending verification; drives the dashboard verify banner.
    pub(crate) fn needs_verification(&self) -> bool {
        self.identity
            .as_ref()
            .and_then(|id| id.verifiable_addresses.as_ref())
            .is_some_and(|addrs| addrs.iter().any(|a| !a.verified))
    }

    /// The session identity's verifiable addresses, for [`address_is_verified`].
    pub(crate) fn addresses(&self) -> Option<&[VerifiableAddress]> {
        self.identity.as_ref().and_then(|i| i.addresses())
    }

    /// `true` iff the AAL is `aal2`; a missing AAL is treated as AAL1 (fails closed).
    pub(crate) fn satisfies_aal2(&self) -> bool {
        matches!(self.authenticator_assurance_level, Some(Aal::Aal2))
    }

    /// The AAL as a string, defaulting to `"aal1"` when omitted (fails closed). Use when comparing
    /// against a requested `aal`; prefer [`Session::satisfies_aal2`] for a plain check.
    pub(crate) fn aal_string(&self) -> String {
        self.authenticator_assurance_level
            .map_or_else(|| "aal1".to_string(), |aal| aal.to_string())
    }
}

/// Input for creating an identity from the admin surface.
#[derive(Clone)]
pub struct AdminCreateIdentity {
    pub schema_id: String,
    pub email: String,
    pub email_verified: bool,
    pub first_name: Option<String>,
    pub last_name: Option<String>,
    pub preferred_language: Option<String>,
    /// Merged traits JSON object used by Kratos; Native uses the structured fields above.
    pub traits: Value,
    /// Optional plaintext initial password. Never logged or echoed.
    pub password: Option<String>,
}

impl std::fmt::Debug for AdminCreateIdentity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AdminCreateIdentity")
            .field("schema_id", &self.schema_id)
            .field("email", &self.email)
            .field("email_verified", &self.email_verified)
            .field("first_name", &self.first_name)
            .field("last_name", &self.last_name)
            .field("preferred_language", &self.preferred_language)
            .field("traits", &self.traits)
            .field("password", &self.password.as_ref().map(|_| "[redacted]"))
            .finish()
    }
}

/// Input for updating an identity from the admin surface.
#[derive(Clone)]
pub struct AdminUpdateIdentity {
    pub schema_id: Option<String>,
    pub email: String,
    pub email_verified: bool,
    pub first_name: Option<String>,
    pub last_name: Option<String>,
    pub preferred_language: Option<String>,
    /// Merged traits JSON object used by Kratos; Native uses the structured fields above.
    pub traits: Value,
    /// Optional new plaintext password; `None` leaves the current password unchanged.
    pub new_password: Option<String>,
}

impl std::fmt::Debug for AdminUpdateIdentity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AdminUpdateIdentity")
            .field("schema_id", &self.schema_id)
            .field("email", &self.email)
            .field("email_verified", &self.email_verified)
            .field("first_name", &self.first_name)
            .field("last_name", &self.last_name)
            .field("preferred_language", &self.preferred_language)
            .field("traits", &self.traits)
            .field(
                "new_password",
                &self.new_password.as_ref().map(|_| "[redacted]"),
            )
            .finish()
    }
}

/// Result of an admin identity update.
#[derive(Clone, Debug)]
pub struct AdminUpdateOutcome {
    pub identity: Identity,
    /// Whether browser sessions were revoked (relevant when `new_password` was set).
    pub sessions_revoked: bool,
    /// True when the profile/password write succeeded on Kratos but a follow-up
    /// verification-status patch failed after the write had already committed.
    pub verification_update_failed: bool,
}

/// Structured validation failures emitted by admin identity create/update flows so the UI
/// can render them in the operator's locale.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AdminValidationError {
    #[cfg_attr(not(feature = "identity-native"), allow(dead_code))]
    InvalidEmail,
    #[cfg_attr(not(feature = "identity-native"), allow(dead_code))]
    NameTooLong {
        max: usize,
    },
    #[cfg_attr(not(feature = "identity-native"), allow(dead_code))]
    UnsupportedLanguage(String),
    PasswordTooShort {
        min_length: usize,
        actual_length: usize,
    },
    PasswordTooLong {
        max_length: usize,
    },
    PasswordTooSimilar,
    PasswordBreached,
}

impl std::fmt::Display for AdminValidationError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidEmail => f.write_str("Enter a valid email address."),
            Self::NameTooLong { max } => write!(f, "Name must be at most {max} characters."),
            Self::UnsupportedLanguage(lang) => write!(f, "Unsupported language: {lang}"),
            Self::PasswordTooShort {
                min_length,
                actual_length,
            } => write!(
                f,
                "The password must be at least {min_length} characters long, but got {actual_length}."
            ),
            Self::PasswordTooLong { max_length } => write!(
                f,
                "The password can not be used because it is longer than {max_length} characters."
            ),
            Self::PasswordTooSimilar => {
                f.write_str("The password can not be used because it is too similar to the identifier.")
            }
            Self::PasswordBreached => f.write_str(
                "The password can not be used because it has been found in data breaches and must no longer be used.",
            ),
        }
    }
}

/// Typed failure for admin identity create/update calls.
#[derive(Debug)]
pub enum AdminIdentityError {
    EmailTaken,
    Validation(AdminValidationError),
    #[cfg_attr(not(feature = "identity-ory"), allow(dead_code))]
    InvalidInput(String),
    NotFound,
    Backend(anyhow::Error),
}

impl std::fmt::Display for AdminIdentityError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            AdminIdentityError::EmailTaken => f.write_str("email address already in use"),
            AdminIdentityError::Validation(err) => std::fmt::Display::fmt(err, f),
            AdminIdentityError::InvalidInput(msg) => f.write_str(msg),
            AdminIdentityError::NotFound => f.write_str("identity not found"),
            AdminIdentityError::Backend(e) => write!(f, "{e:#}"),
        }
    }
}

impl std::error::Error for AdminIdentityError {}

#[cfg(test)]
mod tests {
    use super::*;

    fn session_created(at: &str) -> Session {
        let identity = Identity {
            id: "id".into(),
            schema_id: "default".into(),
            created_at: Some(at.into()),
            ..Default::default()
        };
        Session {
            id: "sid".into(),
            identity: Some(Box::new(identity)),
            ..Default::default()
        }
    }

    #[test]
    fn greets_an_account_created_in_the_last_hour() {
        let now = chrono::DateTime::parse_from_rfc3339("2026-09-29T12:00:00Z")
            .unwrap()
            .with_timezone(&chrono::Utc);
        assert!(session_created("2026-09-29T11:30:00Z").is_new_account(now));
        assert!(!session_created("2026-09-29T10:00:00Z").is_new_account(now));
    }

    #[test]
    fn resolve_local_ref_bounds_cycles_and_refuses_subresource_id_jumps() {
        let valid = serde_json::json!({
            "$id": "https://example.org/root",
            "definitions": {
                "a": { "$ref": "#/definitions/b" },
                "b": { "type": "string" }
            },
            "properties": { "x": { "$ref": "#/definitions/a" } }
        });
        assert_eq!(
            resolve_local_ref(&valid, &valid["properties"]["x"]),
            Some(&serde_json::json!({ "type": "string" }))
        );

        let cyclic = serde_json::json!({
            "definitions": {
                "a": { "$ref": "#/definitions/b" },
                "b": { "$ref": "#/definitions/a" }
            }
        });
        assert_eq!(
            resolve_local_ref(&cyclic, &cyclic["definitions"]["a"]),
            None
        );

        let nested_id = serde_json::json!({
            "$id": "https://example.org/outer",
            "definitions": {
                "inner": { "$id": "inner", "target": { "type": "string" } }
            },
            "properties": { "x": { "$ref": "#/definitions/inner/target" } }
        });
        assert_eq!(
            resolve_local_ref(&nested_id, &nested_id["properties"]["x"]),
            None
        );

        let external_or_encoded = serde_json::json!({
            "properties": {
                "ext": { "$ref": "https://example.org/other.json#/a" },
                "enc": { "$ref": "#/definitions/foo%20bar" }
            }
        });
        assert_eq!(
            resolve_local_ref(
                &external_or_encoded,
                &external_or_encoded["properties"]["ext"]
            ),
            None
        );
        assert_eq!(
            resolve_local_ref(
                &external_or_encoded,
                &external_or_encoded["properties"]["enc"]
            ),
            None
        );
    }

    #[test]
    fn schema_has_composition_keywords_detects_composed_nodes() {
        assert!(!schema_has_composition_keywords(
            &serde_json::json!({ "type": "object", "properties": {} })
        ));
        for kw in [
            "oneOf",
            "anyOf",
            "allOf",
            "if",
            "patternProperties",
            "$dynamicRef",
            "$recursiveRef",
            "dependencies",
            "dependentSchemas",
        ] {
            let mut obj = serde_json::Map::new();
            obj.insert(kw.to_string(), serde_json::json!([]));
            assert!(
                schema_has_composition_keywords(&Value::Object(obj)),
                "expected {kw} to be detected"
            );
        }
    }
}
