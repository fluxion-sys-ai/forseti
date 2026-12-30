//! Kratos public and admin API calls over plain HTTP.
//!
//! Bodies are the private structs in `kratos_wire`. Paths, methods and query
//! names follow the Ory API spec (`/sessions/...` and `/self-service/...` on
//! the public endpoint, `/admin/...` on the admin one). Failures of the
//! spec'd calls read `kratos <operation> failed: error in <reqwest|serde|response>: ...`.

use std::collections::HashMap;

use anyhow::Context as _;
use reqwest::Method;
use reqwest::header::COOKIE;

use super::kratos_wire as wire;
use super::*;

use crate::backend::identity::credential_enrolled;
use crate::backend::identity::{
    AdminCreateIdentity, AdminIdentityError, AdminUpdateIdentity, AdminUpdateOutcome,
    CourierStatus, Credential, FlowFetch, FlowKind, Identity, IdentityState, PasswordRemoved,
    PrivilegedReason, RecoveryCode, SecondFactorsReset, SelfServiceError, Session, WhoamiOutcome,
};
use crate::flow_view::Flow;
use crate::web::urlencode;

fn sessions(batch: Vec<wire::Session>) -> Vec<Session> {
    batch.into_iter().map(Session::from).collect()
}

fn identities(batch: Vec<wire::Identity>) -> Vec<Identity> {
    batch.into_iter().map(Identity::from).collect()
}

fn identity_path(id: &str) -> String {
    format!("/admin/identities/{}", urlencode(id))
}

fn with_cookie(req: reqwest::RequestBuilder, cookie: Option<&str>) -> reqwest::RequestBuilder {
    match cookie {
        Some(c) => req.header(COOKIE, c),
        None => req,
    }
}

/// Resolve the current session via `/sessions/whoami` with the user's
/// forwarded `Cookie` header. See [`WhoamiOutcome`] for the three
/// outcomes (Kratos 401 is `None`, 403 is `InsufficientAal`); `Err` is
/// reserved for transport / unexpected upstream failures.
pub async fn whoami(clients: &KratosClients, cookie: Option<&str>) -> Result<WhoamiOutcome> {
    let req = clients
        .kratos_public
        .request(Method::GET, "/sessions/whoami");
    match send_json::<wire::Session>(with_cookie(req, cookie)).await {
        Ok(session) => Ok(WhoamiOutcome::Ok(Box::new(session.into()))),
        Err(CallError::Status(s, _)) if s == StatusCode::UNAUTHORIZED => Ok(WhoamiOutcome::None),
        Err(CallError::Status(s, _)) if s == StatusCode::FORBIDDEN => {
            // 403 = session exists, AAL too low; the per-route gate already knows the required AAL, so no body parse needed.
            Ok(WhoamiOutcome::InsufficientAal)
        }
        Err(e) => Err(anyhow::anyhow!("kratos whoami failed: {e}")),
    }
}

/// Fetch a self-service flow by ID, forwarding the user's cookies (continuity-cookie validation). 404/410 map
/// to [`FlowFetch::Gone`], which only a 410 gives a `return_to`; a settings 403 maps to
/// [`FlowFetch::PrivilegedRequired`].
///
/// Fetched as raw JSON and projected by [`crate::flow_json::project`]: Kratos's `ui.nodes` attributes are
/// a union keyed by `node_type`, which the projection reads without a typed model.
pub async fn get_flow(
    clients: &KratosClients,
    kind: FlowKind,
    flow_id: &str,
    cookie: &str,
) -> Result<FlowFetch> {
    let url = format!(
        "{}/self-service/{}/flows",
        clients.kratos_public.base.trim_end_matches('/'),
        kind.path_segment(),
    );
    let mut req = clients
        .kratos_public
        .http
        .get(&url)
        .query(&[("id", flow_id)]);
    if !cookie.is_empty() {
        req = req.header(COOKIE, cookie);
    }
    let resp = req
        .send()
        .await
        .map_err(|e| anyhow::anyhow!("kratos get_flow transport error: {e}"))?;

    let status = resp.status();
    if status == StatusCode::NOT_FOUND {
        return Ok(FlowFetch::Gone { return_to: None });
    }
    if status == StatusCode::GONE {
        let body: serde_json::Value = resp.json().await.unwrap_or(serde_json::Value::Null);
        let return_to = body
            .pointer("/error/details/return_to")
            .and_then(|v| v.as_str())
            .filter(|rt| !rt.is_empty())
            .map(str::to_string);
        return Ok(FlowFetch::Gone { return_to });
    }
    if status == StatusCode::FORBIDDEN {
        // On settings flows, parse `error.id` into a typed reason; other flows collapse to Gone (like a stale flow).
        let body: serde_json::Value = resp.json().await.unwrap_or(serde_json::Value::Null);
        if matches!(kind, FlowKind::Settings) {
            let reason_id = body
                .pointer("/error/id")
                .and_then(|v| v.as_str())
                .unwrap_or("");
            let reason = if reason_id == "session_aal2_required" {
                PrivilegedReason::Aal2Required
            } else {
                // Refresh is the safe catch-all for "session no longer sufficient".
                PrivilegedReason::SessionRefresh
            };
            return Ok(FlowFetch::PrivilegedRequired(reason));
        }
        return Ok(FlowFetch::Gone { return_to: None });
    }
    if !status.is_success() {
        let body = resp.text().await.unwrap_or_default();
        return Err(anyhow::anyhow!(
            "kratos get_flow ({}) returned {status}: {body}",
            kind.path_segment()
        ));
    }

    let value: serde_json::Value = resp
        .json()
        .await
        .map_err(|e| anyhow::anyhow!("kratos get_flow body decode failed: {e}"))?;
    Ok(FlowFetch::Ok(Box::new(crate::flow_json::project(&value))))
}

/// Kratos path whose API flow carries the `oidc` provider nodes; probed
/// without cookies, so it never touches a browser session.
const OIDC_PROVIDER_PROBE_PATH: &str = "/self-service/login/api";

/// Upstream provider ids Kratos offers, read off a fresh API login flow
/// (Kratos has no endpoint that lists them). Each call creates one flow.
pub async fn probe_oidc_provider_ids(clients: &KratosClients) -> Result<Vec<String>> {
    let url = format!(
        "{}{OIDC_PROVIDER_PROBE_PATH}",
        clients.kratos_public.base.trim_end_matches('/'),
    );
    let resp = clients
        .kratos_public
        .http
        .get(&url)
        .send()
        .await
        .map_err(|e| anyhow::anyhow!("kratos provider probe transport error: {e}"))?;
    let status = resp.status();
    if !status.is_success() {
        return Err(anyhow::anyhow!("kratos provider probe returned {status}"));
    }
    let flow: serde_json::Value = resp
        .json()
        .await
        .map_err(|e| anyhow::anyhow!("kratos provider probe body decode failed: {e}"))?;
    Ok(crate::flow_json::project(&flow).oidc_provider_ids())
}

/// Submit `method=code&email=…` to a verification flow's form action, so the
/// browser lands straight on code entry. `Err` on a missing action or CSRF
/// token, transport failure, or any non-2xx, so callers can fall through to
/// rendering the form unchanged.
pub async fn verify_known_email(
    clients: &KratosClients,
    flow: &Flow,
    email: &str,
    cookie: &str,
) -> Result<()> {
    if flow.form_action.is_empty() {
        return Err(anyhow::anyhow!("verification flow missing ui.action"));
    }
    let csrf = flow
        .csrf_token
        .as_deref()
        .ok_or_else(|| anyhow::anyhow!("verification flow missing csrf_token node"))?;
    let body = serde_json::json!({
        "method": "code",
        "email": email,
        "csrf_token": csrf,
    });
    submit_flow(clients, &flow.form_action, &body, cookie).await
}

/// POST a self-service flow submission to its `ui.action`, forwarding the
/// user's cookie. `Err` on transport failure or any non-2xx.
async fn submit_flow(
    clients: &KratosClients,
    action: &str,
    body: &serde_json::Value,
    cookie: &str,
) -> Result<()> {
    let resp = clients
        .kratos_public
        .http
        .post(action)
        .header(reqwest::header::ACCEPT, "application/json")
        .header(COOKIE, cookie)
        .json(body)
        .send()
        .await
        .map_err(|e| anyhow::anyhow!("kratos submit_flow transport error: {e}"))?;
    let status = resp.status();
    if !status.is_success() {
        let body = resp.text().await.unwrap_or_default();
        return Err(anyhow::anyhow!(
            "kratos submit_flow returned {status}: {body}"
        ));
    }
    Ok(())
}

/// Fetch a Kratos self-service error (the `/error?id=...` landing) as raw JSON.
pub async fn get_self_service_error(
    clients: &KratosClients,
    error_id: &str,
) -> Result<Option<SelfServiceError>> {
    let url = format!(
        "{}/self-service/errors",
        clients.kratos_public.base.trim_end_matches('/'),
    );
    let resp = clients
        .kratos_public
        .http
        .get(&url)
        .query(&[("id", error_id)])
        .send()
        .await
        .map_err(|e| anyhow::anyhow!("kratos get_self_service_error transport error: {e}"))?;
    let status = resp.status();
    if status == StatusCode::NOT_FOUND || status == StatusCode::GONE {
        return Ok(None);
    }
    if !status.is_success() {
        let body = resp.text().await.unwrap_or_default();
        return Err(anyhow::anyhow!(
            "kratos get_self_service_error returned {status}: {body}"
        ));
    }
    let value: serde_json::Value = resp
        .json()
        .await
        .map_err(|e| anyhow::anyhow!("kratos get_self_service_error decode failed: {e}"))?;
    Ok(Some(self_service_error(&value)))
}

/// Older Kratos versions put the error at the top level, newer ones wrap it
/// under `error.{id,message,reason,...}`. Handle both.
fn self_service_error(body: &serde_json::Value) -> SelfServiceError {
    let inner = body.get("error").unwrap_or(body);
    let str_at = |key: &str| inner.get(key).and_then(|v| v.as_str()).map(str::to_string);
    SelfServiceError {
        id: str_at("id"),
        message: str_at("message"),
        reason: str_at("reason"),
    }
}

/// `GET /admin/identities/{id}`, asking for the given credential types.
async fn fetch_identity(
    clients: &KratosClients,
    id: &str,
    include_credential: &[&str],
) -> Result<wire::Identity, CallError> {
    send_json(identity_request(clients, id, include_credential)).await
}

fn identity_request(
    clients: &KratosClients,
    id: &str,
    include_credential: &[&str],
) -> reqwest::RequestBuilder {
    let query: Vec<(&str, &str)> = include_credential
        .iter()
        .map(|c| ("include_credential", *c))
        .collect();
    clients
        .kratos_admin_identity
        .request(Method::GET, &identity_path(id))
        .query(&query)
}

/// [`fetch_identity`], `None` when Kratos says there is none. Callers delete rows on `None`, so a
/// 404 without Kratos's error body, such as a proxy's, is an error.
async fn find_identity(
    clients: &KratosClients,
    id: &str,
    include_credential: &[&str],
) -> Result<Option<wire::Identity>, CallError> {
    let req = identity_request(clients, id, include_credential);
    let resp = req.send().await.map_err(CallError::Transport)?;
    if resp.status() == StatusCode::OK {
        return json_body(resp).await.map(Some);
    }
    if resp.status() != StatusCode::NOT_FOUND {
        let status = resp.status();
        let body = resp.text().await.map_err(CallError::Transport)?;
        return Err(CallError::Status(
            status,
            truncate_chars(&body, STATUS_BODY_MAX_CHARS),
        ));
    }
    let body = resp.text().await.map_err(CallError::Transport)?;
    let from_kratos = serde_json::from_str::<serde_json::Value>(&body)
        .is_ok_and(|v| v["error"]["code"].as_u64() == Some(404));
    if from_kratos {
        return Ok(None);
    }
    Err(CallError::Status(
        StatusCode::NOT_FOUND,
        truncate_chars(&body, STATUS_BODY_MAX_CHARS),
    ))
}

/// Admin lookup by identity ID.
pub async fn admin_get_identity(clients: &KratosClients, id: &str) -> Result<Identity> {
    read_identity(clients, id).await.map(Identity::from)
}

/// The identity as Kratos sent it, for read-modify-write helpers, so nothing is flattened on the way back.
async fn read_identity(clients: &KratosClients, id: &str) -> Result<wire::Identity> {
    fetch_identity(clients, id, &[])
        .await
        .map_err(|e| anyhow::anyhow!("kratos admin get_identity failed: {e}"))
}

/// Like [`admin_get_identity`] but maps Kratos's own 404 to `Ok(None)` instead
/// of an error, so a failed lookup can't be mistaken for "identity gone".
pub async fn admin_get_identity_optional(
    clients: &KratosClients,
    id: &str,
) -> Result<Option<Identity>> {
    find_identity(clients, id, &[])
        .await
        .map(|found| found.map(Identity::from))
        .map_err(|e| anyhow::anyhow!("kratos admin get_identity failed: {e}"))
}

/// Build the public-API logout-initiation URL. Hitting this with the
/// user's cookies returns a `LogoutFlow` whose `logout_url` includes the
/// `logout_token`. Following that URL destroys the session and 303s the
/// browser to `selfservice.flows.logout.after.default_browser_return_url`
/// (i.e. `/login`).
pub fn logout_browser_url(public_url: &str) -> String {
    format!(
        "{}/self-service/logout/browser",
        public_url.trim_end_matches('/')
    )
}

/// List the current identity's active sessions, as seen by Kratos. Uses
/// the public API with the user's forwarded cookie so Kratos resolves
/// the caller from their session (no admin credentials required).
pub async fn list_my_sessions(
    clients: &KratosClients,
    cookie: Option<&str>,
) -> Result<Vec<Session>> {
    let req = clients.kratos_public.request(Method::GET, "/sessions");
    send_json(with_cookie(req, cookie))
        .await
        .map(sessions)
        .map_err(|e| anyhow::anyhow!("kratos list_my_sessions failed: {e}"))
}

/// Revoke a single session by ID. Kratos refuses to delete the *current*
/// session via this endpoint (it returns 400), so callers treat the current session row as non-revokable in the UI.
pub async fn revoke_session(clients: &KratosClients, id: &str, cookie: Option<&str>) -> Result<()> {
    let req = clients
        .kratos_public
        .request(Method::DELETE, &format!("/sessions/{}", urlencode(id)));
    send(with_cookie(req, cookie))
        .await
        .map(|_| ())
        .map_err(|e| anyhow::anyhow!("kratos disable_my_session failed: {e}"))
}

/// Revoke every session except the one currently making the request.
/// Kratos enforces "except current" itself. Returns the deletion count
/// from Kratos (kept loosely-typed as it's just an informational return).
pub async fn revoke_other_sessions(clients: &KratosClients, cookie: Option<&str>) -> Result<u64> {
    let req = clients.kratos_public.request(Method::DELETE, "/sessions");
    let count: wire::DeleteMySessionsCount = send_json(with_cookie(req, cookie))
        .await
        .map_err(|e| anyhow::anyhow!("kratos disable_my_other_sessions failed: {e}"))?;
    Ok(count.count.unwrap_or(0).max(0) as u64)
}

fn identity_sessions_path(identity_id: &str) -> String {
    format!("{}/sessions", identity_path(identity_id))
}

/// Admin-API lookup of an identity's session history. Used by the
/// dashboard's "Recent Activity" sidebar as a stand-in for a real audit
/// log (Kratos doesn't expose a queryable event stream in this version).
pub async fn list_identity_sessions(
    clients: &KratosClients,
    identity_id: &str,
) -> Result<Vec<Session>> {
    let req = clients
        .kratos_admin
        .request(Method::GET, &identity_sessions_path(identity_id));
    send_json(req)
        .await
        .map(sessions)
        .map_err(|e| anyhow::anyhow!("kratos admin list_identity_sessions failed: {e}"))
}

const SESSION_LIST_PAGE_SIZE: i64 = 250;
const SESSION_LIST_MAX_PAGES: usize = 50;

/// Every session of an identity, following `Link: rel="next"` until
/// exhausted, like [`super::HydraBackend::list_consent_sessions_by_subject`].
pub async fn list_identity_sessions_all(
    clients: &KratosClients,
    identity_id: &str,
) -> Result<Vec<Session>> {
    walk_identity_sessions(clients, identity_id, false).await
}

/// Admin-revoke every active session of the identity except `keep`, over every page of the
/// listing. A session already gone counts as done. Every revoke is tried; returns how many
/// were revoked, or an error naming how many failed.
pub async fn admin_revoke_identity_sessions_except(
    clients: &KratosClients,
    identity_id: &str,
    keep: &str,
) -> Result<u64> {
    let mut revoked = 0;
    let mut failed = 0;
    for session in walk_identity_sessions(clients, identity_id, true).await? {
        if session.id == keep {
            continue;
        }
        let req = clients
            .kratos_admin
            .request(Method::DELETE, &session_path(&session.id));
        match send(req).await {
            Ok(_) => revoked += 1,
            Err(e) if e.is_not_found() => {}
            Err(e) => {
                tracing::warn!(error = %e, session_id = %session.id, "kratos admin disable_session failed");
                failed += 1;
            }
        }
    }
    if failed > 0 {
        anyhow::bail!("kratos admin disable_session failed for {failed} sessions");
    }
    Ok(revoked)
}

/// `DELETE /admin/identities/{id}/sessions`. Kratos answers 404 when there was no session.
pub async fn admin_revoke_identity_sessions(
    clients: &KratosClients,
    identity_id: &str,
) -> Result<()> {
    let req = clients
        .kratos_admin
        .request(Method::DELETE, &identity_sessions_path(identity_id));
    match send(req).await {
        Ok(_) => Ok(()),
        Err(e) if e.is_not_found() => Ok(()),
        Err(e) => Err(anyhow::anyhow!(
            "kratos admin delete_identity_sessions failed: {e}"
        )),
    }
}

async fn walk_identity_sessions(
    clients: &KratosClients,
    identity_id: &str,
    active_only: bool,
) -> Result<Vec<Session>> {
    let ep = &clients.kratos_admin;
    let base = format!(
        "{}{}",
        ep.base.trim_end_matches('/'),
        identity_sessions_path(identity_id)
    );
    let mut out: Vec<Session> = Vec::new();
    let mut page_token: Option<String> = None;
    for _ in 0..SESSION_LIST_MAX_PAGES {
        let mut req = ep
            .http
            .get(&base)
            .query(&[("page_size", SESSION_LIST_PAGE_SIZE.to_string())]);
        if active_only {
            req = req.query(&[("active", "true")]);
        }
        if let Some(tok) = page_token.as_deref() {
            req = req.query(&[("page_token", tok)]);
        }
        let resp = req
            .send()
            .await
            .map_err(|e| anyhow::anyhow!("kratos list_identity_sessions transport: {e}"))?;
        if !resp.status().is_success() {
            let status = resp.status();
            let body = resp.text().await.unwrap_or_default();
            return Err(anyhow::anyhow!(
                "kratos list_identity_sessions returned {status}: {body}"
            ));
        }
        let next = super::next_link(resp.url(), resp.headers());
        let batch: Vec<wire::Session> = resp
            .json()
            .await
            .map_err(|e| anyhow::anyhow!("kratos list_identity_sessions decode: {e}"))?;
        let batch_empty = batch.is_empty();
        out.extend(sessions(batch));
        match next {
            Some(tok) if !batch_empty => page_token = Some(tok),
            _ => return Ok(out),
        }
    }
    Err(anyhow::anyhow!(
        "kratos session listing exceeded {SESSION_LIST_MAX_PAGES} pages"
    ))
}

/// The ids of the identity's active, unexpired sessions. Kratos applies the
/// expiry in its `active` filter.
pub async fn active_session_ids(
    clients: &KratosClients,
    identity_id: &str,
) -> Result<std::collections::HashSet<String>> {
    let req = clients
        .kratos_admin
        .request(Method::GET, &identity_sessions_path(identity_id))
        .query(&[("page_size", "1000"), ("active", "true")]);
    let active: Vec<wire::Session> = send_json(req)
        .await
        .map_err(|e| anyhow::anyhow!("kratos admin list_identity_sessions failed: {e}"))?;
    Ok(active.into_iter().map(|s| s.id).collect())
}

/// Whether `kratos_session_id` is one of the identity's active sessions.
pub async fn is_session_active(
    clients: &KratosClients,
    identity_id: &str,
    kratos_session_id: &str,
) -> Result<bool> {
    Ok(active_session_ids(clients, identity_id)
        .await?
        .contains(kratos_session_id))
}

fn session_path(id: &str) -> String {
    format!("/admin/sessions/{}", urlencode(id))
}

/// Admin lookup of one session with its identity expanded.
pub async fn admin_get_session(clients: &KratosClients, id: &str) -> Result<Session> {
    let req = clients
        .kratos_admin
        .request(Method::GET, &session_path(id))
        .query(&[("expand", "identity")]);
    send_json::<wire::Session>(req)
        .await
        .map(Session::from)
        .map_err(|e| anyhow::anyhow!("kratos admin get_session failed: {e}"))
}

// --- Admin surface ---------------------------------------------------

/// Paginated identity list via the Kratos admin API. `page_token` comes from the previous page's `Link` header.
pub async fn list_identities(
    clients: &KratosClients,
    page_size: i64,
    page_token: Option<&str>,
    credentials_identifier: Option<&str>,
) -> Result<Vec<Identity>> {
    let mut req = clients
        .kratos_admin
        .request(Method::GET, "/admin/identities")
        .query(&[("page_size", page_size.to_string())]);
    if let Some(tok) = page_token {
        req = req.query(&[("page_token", tok)]);
    }
    if let Some(identifier) = credentials_identifier {
        req = req.query(&[("credentials_identifier", identifier)]);
    }
    send_json(req)
        .await
        .map(identities)
        .map_err(|e| anyhow::anyhow!("kratos admin list_identities failed: {e}"))
}

/// Bulk admin-API lookup. Uses the upstream `ids` query parameter so N
/// identities resolve in one round-trip rather than N. Returns identities
/// in whatever order Kratos chose; callers that need a specific order
/// should sort after the fact.
pub async fn admin_list_identities_by_ids(
    clients: &KratosClients,
    ids: Vec<String>,
) -> Result<Vec<Identity>> {
    if ids.is_empty() {
        return Ok(Vec::new());
    }
    let mut query: Vec<(&str, &str)> = Vec::with_capacity(ids.len() + 1);
    let per_page = ids.len().to_string();
    query.push(("per_page", &per_page));
    query.extend(ids.iter().map(|id| ("ids", id.as_str())));
    let req = clients
        .kratos_admin
        .request(Method::GET, "/admin/identities")
        .query(&query);
    send_json(req)
        .await
        .map(identities)
        .map_err(|e| anyhow::anyhow!("kratos admin list_identities by ids failed: {e}"))
}

const FULL_CREDENTIAL_TYPES: &[&str] = &[
    "password",
    "totp",
    "webauthn",
    "lookup_secret",
    "oidc",
    "passkey",
];

/// The second-factor credential types `creds` holds, in reset order. A `webauthn` credential
/// counts only with a key that is not passwordless; Kratos seeds an empty one on password
/// identities. When `totp` or `lookup_secret` carries an explicit `config` (as in
/// `FULL_CREDENTIAL_TYPES` fetches), empty placeholders (e.g. `recovery_codes: []` or `{}`)
/// are excluded so they never trigger AAL2 lockouts; when `config` is absent (as in
/// `admin_reset_second_factors`, which fetches only `webauthn` configs), key presence counts.
fn second_factor_types(creds: Option<&HashMap<String, Credential>>) -> Vec<&'static str> {
    let Some(creds) = creds else {
        return Vec::new();
    };
    ["totp", "lookup_secret", "webauthn"]
        .into_iter()
        .filter(|kind| {
            creds.get(*kind).is_some_and(|c| match *kind {
                "webauthn" => crate::backend::identity::has_webauthn_security_key(c),
                _ => c
                    .config
                    .as_ref()
                    .is_none_or(|_| credential_enrolled(kind, c)),
            })
        })
        .collect()
}

/// Whether `creds` holds a password. Kratos keeps an empty `password` credential on an identity
/// without one, so this needs the `password` config.
fn password_enrolled(creds: Option<&HashMap<String, Credential>>) -> bool {
    creds
        .and_then(|c| c.get("password"))
        .is_some_and(|c| credential_enrolled("password", c))
}

/// The identity of a credential-including fetch, with [`Identity::has_second_factor`] and
/// [`Identity::has_password`] set.
fn full_identity(wire: wire::Identity) -> Identity {
    let mut identity = Identity::from(wire);
    identity.has_second_factor =
        Some(!second_factor_types(identity.credentials.as_ref()).is_empty());
    identity.has_enrolled_strong_factor = Some(identity.has_enrolled_strong_factor());
    identity.has_password = Some(password_enrolled(identity.credentials.as_ref()));
    identity
}

/// Like [`admin_get_identity`] but asks Kratos to include the identity's
/// credentials in the response (passwords stay hashed/redacted; this surfaces which methods are configured, not the secrets).
pub async fn admin_get_identity_full(clients: &KratosClients, id: &str) -> Result<Identity> {
    fetch_identity(clients, id, FULL_CREDENTIAL_TYPES)
        .await
        .map(full_identity)
        .map_err(|e| anyhow::anyhow!("kratos admin get_identity_full failed: {e}"))
}

/// [`admin_get_identity_full`] with a typed 404 mapped to `Ok(None)`.
pub async fn admin_get_identity_full_optional(
    clients: &KratosClients,
    id: &str,
) -> Result<Option<Identity>> {
    find_identity(clients, id, FULL_CREDENTIAL_TYPES)
        .await
        .map(|found| found.map(full_identity))
        .map_err(|e| anyhow::anyhow!("kratos admin get_identity_full failed: {e}"))
}

/// `PUT /admin/identities/{id}`: Kratos replaces the identity with `body`.
async fn update_identity(
    clients: &KratosClients,
    id: &str,
    body: &wire::UpdateIdentityBody,
) -> Result<Identity, CallError> {
    let req = clients
        .kratos_admin
        .request(Method::PUT, &identity_path(id))
        .json(body);
    send_json::<wire::Identity>(req).await.map(Identity::from)
}

/// The update body that writes `current` back with new `state` and `traits`.
fn update_body(
    current: wire::Identity,
    state: IdentityState,
    traits: serde_json::Value,
) -> wire::UpdateIdentityBody {
    wire::UpdateIdentityBody {
        external_id: current.external_id,
        metadata_admin: current.metadata_admin,
        metadata_public: current.metadata_public,
        schema_id: current.schema_id,
        state,
        traits,
        credentials: None,
    }
}

/// Extract a human-readable reason from a Kratos JSON error body (`{"error": {"reason" | "message"}}`).
fn kratos_error_reason(body: &str) -> String {
    if let Ok(v) = serde_json::from_str::<serde_json::Value>(body) {
        for ptr in ["/error/reason", "/error/message"] {
            if let Some(s) = v.pointer(ptr).and_then(|s| s.as_str()) {
                let trimmed = s.trim();
                if !trimmed.is_empty() {
                    return truncate_chars(trimmed, 300);
                }
            }
        }
    }
    let trimmed = body.trim();
    if trimmed.is_empty() {
        "Kratos rejected the identity input.".to_string()
    } else {
        truncate_chars(trimmed, 300)
    }
}

enum IdentityWriteOutcome {
    /// HTTP 2xx with a decoded identity body.
    Ok(Box<wire::Identity>),
    /// HTTP 2xx accepted by Kratos, but reading or decoding the response body failed.
    AcceptedDecodeError(anyhow::Error),
    /// Transport failure before acceptance or non-2xx HTTP status.
    Err(AdminIdentityError),
}

/// Send an admin identity create/update request, distinguishing HTTP 2xx write
/// acceptance with a body/decode failure from pre-write or non-2xx errors.
async fn send_identity_write_outcome(
    req: reqwest::RequestBuilder,
    op: &'static str,
) -> IdentityWriteOutcome {
    let resp = match req.send().await {
        Ok(r) => r,
        Err(e) => {
            return IdentityWriteOutcome::Err(AdminIdentityError::Backend(anyhow::anyhow!(
                "{op} transport error: {e}"
            )));
        }
    };
    let status = resp.status();
    if status.is_success() {
        let body = match resp.text().await {
            Ok(b) => b,
            Err(e) => {
                return IdentityWriteOutcome::AcceptedDecodeError(anyhow::anyhow!(
                    "{op} body read error: {e}"
                ));
            }
        };
        return match serde_json::from_str::<wire::Identity>(&body) {
            Ok(identity) => IdentityWriteOutcome::Ok(Box::new(identity)),
            Err(e) => {
                IdentityWriteOutcome::AcceptedDecodeError(anyhow::anyhow!("{op} decode error: {e}"))
            }
        };
    }
    let body = match resp.text().await {
        Ok(b) => b,
        Err(e) => {
            return IdentityWriteOutcome::Err(AdminIdentityError::Backend(anyhow::anyhow!(
                "{op} failed: status code {status} (body read error: {e})"
            )));
        }
    };
    let err = match status {
        StatusCode::CONFLICT => AdminIdentityError::EmailTaken,
        StatusCode::NOT_FOUND => AdminIdentityError::NotFound,
        StatusCode::BAD_REQUEST | StatusCode::UNPROCESSABLE_ENTITY => {
            AdminIdentityError::InvalidInput(kratos_error_reason(&body))
        }
        _ => AdminIdentityError::Backend(anyhow::anyhow!(
            "{op} failed: status code {status}: {}",
            truncate_chars(&body, STATUS_BODY_MAX_CHARS)
        )),
    };
    IdentityWriteOutcome::Err(err)
}

async fn send_identity_write(
    req: reqwest::RequestBuilder,
    op: &'static str,
) -> std::result::Result<wire::Identity, AdminIdentityError> {
    match send_identity_write_outcome(req, op).await {
        IdentityWriteOutcome::Ok(identity) => Ok(*identity),
        IdentityWriteOutcome::AcceptedDecodeError(e) => Err(AdminIdentityError::Backend(e)),
        IdentityWriteOutcome::Err(e) => Err(e),
    }
}

fn password_credentials(password: Option<&str>) -> Option<wire::NewIdentityCredentials> {
    password.map(|p| wire::NewIdentityCredentials {
        password: wire::NewPasswordCredential {
            config: wire::NewPasswordCredentialConfig {
                password: p.to_string(),
            },
        },
    })
}

/// Admin UI identity creation with optional password, explicit verification status,
/// schema selection, and custom traits.
pub async fn admin_create_identity(
    clients: &KratosClients,
    input: &AdminCreateIdentity,
) -> std::result::Result<Identity, AdminIdentityError> {
    let metadata_admin = if input.email_verified {
        Some(serde_json::json!({
            crate::backend::identity::METADATA_ADMIN_EVER_VERIFIED: true
        }))
    } else {
        Some(serde_json::json!({
            crate::backend::identity::METADATA_ADMIN_PROVISIONED: true
        }))
    };
    let body = wire::CreateIdentityBody {
        schema_id: &input.schema_id,
        metadata_admin,
        traits: input.traits.clone(),
        verifiable_addresses: Some(vec![wire::NewAddress {
            status: if input.email_verified {
                "completed"
            } else {
                "pending"
            },
            value: &input.email,
            verified: input.email_verified,
            via: "email",
        }]),
        credentials: password_credentials(input.password.as_deref()),
    };
    let req = clients
        .kratos_admin
        .request(Method::POST, "/admin/identities")
        .json(&body);
    send_identity_write(req, "kratos admin create_identity")
        .await
        .map(Identity::from)
}

/// Stamp a boolean key into a Kratos `metadata_admin` wire value, preserving all other keys
/// and creating the object when `metadata_admin` is absent or `null`.
fn stamp_metadata_admin_bool(
    current: Option<Option<serde_json::Value>>,
    key: &str,
    value: bool,
) -> Option<Option<serde_json::Value>> {
    match current {
        Some(Some(serde_json::Value::Object(mut map))) => {
            map.insert(key.to_string(), serde_json::Value::Bool(value));
            Some(Some(serde_json::Value::Object(map)))
        }
        None | Some(None) => {
            let mut map = serde_json::Map::new();
            map.insert(key.to_string(), serde_json::Value::Bool(value));
            Some(Some(serde_json::Value::Object(map)))
        }
        other => other,
    }
}

/// Admin UI identity update: round-trips metadata, state, and schema; updates traits and
/// optional password (revoking sessions immediately after PUT); stamps
/// `metadata_admin.forseti_ever_verified` whenever the identity was previously verified;
/// and patches `verifiable_addresses` when the resulting email verification flag differs
/// from the requested state.
pub async fn admin_update_identity(
    clients: &KratosClients,
    id: &str,
    input: &AdminUpdateIdentity,
) -> std::result::Result<AdminUpdateOutcome, AdminIdentityError> {
    let current = match fetch_identity(clients, id, &[]).await {
        Ok(i) => i,
        Err(e) if e.is_not_found() => return Err(AdminIdentityError::NotFound),
        Err(e) => {
            return Err(AdminIdentityError::Backend(anyhow::anyhow!(
                "kratos admin get_identity failed: {e}"
            )));
        }
    };
    let setting_password = input.new_password.is_some();
    let already_ever_verified = current
        .metadata_admin
        .as_ref()
        .and_then(|v| v.as_ref())
        .and_then(|v| v.get(crate::backend::identity::METADATA_ADMIN_EVER_VERIFIED))
        .and_then(serde_json::Value::as_bool)
        .unwrap_or(false);
    let was_verified = already_ever_verified
        || current
            .verifiable_addresses
            .iter()
            .flatten()
            .any(|a| a.verified || a.verified_at.is_some());
    let state = current
        .state
        .map_or(IdentityState::Active, IdentityState::from);
    let schema_id = input
        .schema_id
        .clone()
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| current.schema_id.clone());
    let fallback_identity = Identity {
        id: current.id.clone(),
        schema_id: schema_id.clone(),
        traits: Some(input.traits.clone()),
        state: Some(state),
        verifiable_addresses: current.verifiable_addresses.as_ref().map(|addrs| {
            addrs
                .iter()
                .map(|a| crate::backend::identity::VerifiableAddress {
                    id: a.id.clone(),
                    value: a.value.clone(),
                    via: match a.via {
                        wire::ViaEnum::Email => "email".to_string(),
                        wire::ViaEnum::Sms => "sms".to_string(),
                    },
                    status: a.status.clone(),
                    verified: a.verified,
                    verified_at: a.verified_at.clone(),
                    created_at: a.created_at.clone(),
                    updated_at: a.updated_at.clone(),
                })
                .collect()
        }),
        ..Default::default()
    };
    let mut body = update_body(current, state, input.traits.clone());
    if was_verified {
        body.metadata_admin = stamp_metadata_admin_bool(
            body.metadata_admin,
            crate::backend::identity::METADATA_ADMIN_EVER_VERIFIED,
            true,
        );
    }
    body.schema_id = schema_id;
    body.credentials = password_credentials(input.new_password.as_deref());
    let req = clients
        .kratos_admin
        .request(Method::PUT, &identity_path(id))
        .json(&body);
    let mut updated_opt =
        match send_identity_write_outcome(req, "kratos admin update_identity").await {
            IdentityWriteOutcome::Ok(identity) => Some(*identity),
            IdentityWriteOutcome::AcceptedDecodeError(e) => {
                tracing::error!(
                    error = %e,
                    id,
                    "kratos admin update_identity accepted write, but response decode failed"
                );
                None
            }
            IdentityWriteOutcome::Err(e) => return Err(e),
        };

    // Revoke sessions immediately after PUT when a password was set so a response
    // decode error or verification PATCH failure cannot skip post-write revocation.
    let sessions_revoked = if setting_password {
        match admin_revoke_identity_sessions(clients, id).await {
            Ok(()) => true,
            Err(e) => {
                tracing::error!(
                    error = %e,
                    id,
                    "password updated, but sessions were not revoked again"
                );
                false
            }
        }
    } else {
        true
    };

    if updated_opt.is_none() {
        match fetch_identity(clients, id, &[]).await {
            Ok(recovered) => updated_opt = Some(recovered),
            Err(e) => {
                tracing::error!(
                    error = %e,
                    id,
                    "kratos admin update_identity recovery fetch failed after accepted PUT"
                );
                let target_email = input.email.to_lowercase();
                let current_verified = fallback_identity
                    .verifiable_addresses
                    .as_deref()
                    .unwrap_or_default()
                    .iter()
                    .find(|a| a.via == "email" && a.value.to_lowercase() == target_email)
                    .is_some_and(|a| a.verified);
                return Ok(AdminUpdateOutcome {
                    identity: fallback_identity,
                    sessions_revoked,
                    verification_update_failed: current_verified != input.email_verified,
                });
            }
        }
    }

    let mut updated = updated_opt.expect("recovered or decoded identity");
    let target_email = input.email.to_lowercase();
    let matching_addr = updated
        .verifiable_addresses
        .as_deref()
        .unwrap_or_default()
        .iter()
        .enumerate()
        .find(|(_, a)| a.via == wire::ViaEnum::Email && a.value.to_lowercase() == target_email);

    let mut verification_update_failed = false;
    match matching_addr {
        Some((idx, addr)) if addr.verified != input.email_verified => {
            let status = if input.email_verified {
                "completed"
            } else {
                "pending"
            };
            let mut patch = vec![
                wire::JsonPatchOp {
                    op: "replace",
                    path: format!("/verifiable_addresses/{idx}/verified"),
                    value: Some(serde_json::Value::Bool(input.email_verified)),
                },
                wire::JsonPatchOp {
                    op: "replace",
                    path: format!("/verifiable_addresses/{idx}/status"),
                    value: Some(serde_json::Value::String(status.to_string())),
                },
            ];
            if input.email_verified && !was_verified {
                match &updated.metadata_admin {
                    None | Some(None) => patch.push(wire::JsonPatchOp {
                        op: "add",
                        path: "/metadata_admin".to_string(),
                        value: Some(serde_json::json!({
                            crate::backend::identity::METADATA_ADMIN_EVER_VERIFIED: true
                        })),
                    }),
                    Some(Some(serde_json::Value::Object(_))) => patch.push(wire::JsonPatchOp {
                        op: "add",
                        path: format!(
                            "/metadata_admin/{}",
                            crate::backend::identity::METADATA_ADMIN_EVER_VERIFIED
                        ),
                        value: Some(serde_json::Value::Bool(true)),
                    }),
                    _ => {}
                }
            }
            let patch_req = clients
                .kratos_admin
                .request(Method::PATCH, &identity_path(id))
                .json(&patch);
            match send_identity_write(patch_req, "kratos admin patch_identity (verification)").await
            {
                Ok(patched) => updated = patched,
                Err(e) => {
                    tracing::error!(
                        error = ?e,
                        id,
                        "identity write committed, but verification status patch failed"
                    );
                    verification_update_failed = true;
                }
            }
        }
        None if input.email_verified => {
            tracing::warn!(
                id,
                "kratos admin update_identity: no matching verifiable email address on identity to mark verified"
            );
            verification_update_failed = true;
        }
        _ => {}
    }

    Ok(AdminUpdateOutcome {
        identity: updated.into(),
        sessions_revoked,
        verification_update_failed,
    })
}

/// Set the `preferred_language` trait on an identity without clobbering other
/// fields. Round-trips schema_id + full traits (mirroring
/// [`admin_update_identity_state`]) and keeps the current state, `Active`
/// only when Kratos reports none.
pub async fn admin_set_identity_language(
    clients: &KratosClients,
    id: &str,
    lang: &str,
) -> Result<Identity> {
    let mut current = read_identity(clients, id).await?;
    let mut traits = match current.traits.take().unwrap_or(serde_json::Value::Null) {
        serde_json::Value::Null => serde_json::Value::Object(serde_json::Map::new()),
        t => t,
    };
    if let serde_json::Value::Object(ref mut map) = traits {
        map.insert("preferred_language".to_string(), serde_json::json!(lang));
    }
    let state = current
        .state
        .map_or(IdentityState::Active, IdentityState::from);
    let body = update_body(current, state, traits);
    update_identity(clients, id, &body)
        .await
        .map_err(|e| anyhow::anyhow!("kratos admin set_identity_language failed: {e}"))
}

/// Set an identity's state (`active` / `inactive`). Update goes through
/// `update_identity` since Kratos has no dedicated state-toggle endpoint;
/// we round-trip the existing schema_id + traits to avoid clobbering
/// other fields.
pub async fn admin_update_identity_state(
    clients: &KratosClients,
    id: &str,
    state: IdentityState,
) -> Result<Identity> {
    let mut current = read_identity(clients, id).await?;
    let traits = current.traits.take().unwrap_or(serde_json::Value::Null);
    let body = update_body(current, state, traits);
    update_identity(clients, id, &body)
        .await
        .map_err(|e| anyhow::anyhow!("kratos admin update_identity (state) failed: {e}"))
}

/// JSON Patch (RFC 6902) that sets (`Some`) or removes (`None`) one key of
/// `metadata_admin` and leaves every other key alone. `current` is the
/// identity's `metadata_admin` as last read; removing an absent key yields no
/// ops.
fn metadata_admin_patch(
    current: Option<&serde_json::Value>,
    key: &str,
    value: Option<&str>,
) -> std::result::Result<Vec<wire::JsonPatchOp>, &'static str> {
    let object = match current {
        None | Some(serde_json::Value::Null) => None,
        Some(serde_json::Value::Object(map)) => Some(map),
        Some(_) => return Err("metadata_admin is not an object"),
    };
    let key_path = format!(
        "/metadata_admin/{}",
        key.replace('~', "~0").replace('/', "~1")
    );
    let op = match (object, value) {
        (None, Some(v)) => wire::JsonPatchOp {
            op: "add",
            path: "/metadata_admin".to_string(),
            value: Some(serde_json::json!({ key: v })),
        },
        (Some(_), Some(v)) => wire::JsonPatchOp {
            op: "add",
            path: key_path,
            value: Some(serde_json::Value::String(v.to_string())),
        },
        (Some(map), None) if map.contains_key(key) => wire::JsonPatchOp {
            op: "remove",
            path: key_path,
            value: None,
        },
        (_, None) => return Ok(Vec::new()),
    };
    Ok(vec![op])
}

async fn patch_metadata_admin_key(
    clients: &KratosClients,
    id: &str,
    key: &str,
    value: Option<&str>,
) -> Result<bool> {
    let identity = read_identity(clients, id).await?;
    let current = identity.metadata_admin.as_ref().and_then(|m| m.as_ref());
    let was_set = crate::backend::identity::metadata_has_key(current, key);
    let patch = metadata_admin_patch(current, key, value).map_err(anyhow::Error::msg)?;
    if !patch.is_empty() {
        let req = clients
            .kratos_admin
            .request(Method::PATCH, &identity_path(id))
            .json(&patch);
        send_json::<wire::Identity>(req).await.map_err(|e| {
            anyhow::anyhow!("kratos admin patch_identity (metadata_admin) failed: {e}")
        })?;
    }
    Ok(was_set)
}

/// Write `metadata_admin.<key>`, creating the object when it is null.
pub async fn admin_set_metadata_admin_key(
    clients: &KratosClients,
    id: &str,
    key: &str,
    value: &str,
) -> Result<()> {
    patch_metadata_admin_key(clients, id, key, Some(value))
        .await
        .map(|_| ())
}

/// Drop `metadata_admin.<key>`; returns whether it held a non-null value.
pub async fn admin_remove_metadata_admin_key(
    clients: &KratosClients,
    id: &str,
    key: &str,
) -> Result<bool> {
    patch_metadata_admin_key(clients, id, key, None).await
}

/// Permanently delete an identity. Cascades to sessions and verifiable
/// addresses on the Kratos side.
pub async fn admin_delete_identity(clients: &KratosClients, id: &str) -> Result<()> {
    let req = clients
        .kratos_admin_identity
        .request(Method::DELETE, &identity_path(id));
    let response = send(req).await.map_err(|e| -> anyhow::Error {
        let rejected = matches!(&e, CallError::Status(status, _) if matches!(*status,
            StatusCode::BAD_REQUEST | StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN | StatusCode::METHOD_NOT_ALLOWED));
        let message = format!("kratos admin delete_identity failed: {e}");
        if rejected {
            crate::backend::identity::AdminDeleteRejected(message).into()
        } else {
            anyhow::anyhow!(message)
        }
    })?;
    anyhow::ensure!(
        response.status() == StatusCode::NO_CONTENT,
        "kratos admin delete_identity did not confirm deletion: {}",
        response.status()
    );
    Ok(())
}

/// Revoke all of the identity's sessions, delete its `totp`, `lookup_secret` and `webauthn`
/// credentials, then revoke the sessions again when one went. Nothing is called past the fetch
/// without a second factor. Kratos keeps passkeys and passwordless `webauthn` keys. Kratos
/// returns no counts, so each removed type counts 1.
pub async fn admin_reset_second_factors(
    clients: &KratosClients,
    id: &str,
) -> Result<SecondFactorsReset> {
    let identity = fetch_identity(clients, id, &["webauthn"])
        .await
        .map(Identity::from)
        .map_err(|e| anyhow::anyhow!("kratos admin get_identity failed: {e}"))?;
    let present = second_factor_types(identity.credentials.as_ref());
    if present.is_empty() {
        return Ok(SecondFactorsReset::default());
    }
    // Revoking first keeps a retry possible: a failure here leaves every credential in place.
    admin_revoke_identity_sessions(clients, id).await?;
    let mut reset = SecondFactorsReset::default();
    let mut removed: Vec<&str> = Vec::new();
    for kind in present {
        let req = clients.kratos_admin.request(
            Method::DELETE,
            &format!("{}/credentials/{kind}", identity_path(id)),
        );
        match send(req).await {
            Ok(_) => {}
            Err(e) if e.is_not_found() => continue,
            Err(e) => anyhow::bail!(
                "kratos admin delete_identity_credentials ({kind}) failed after removing [{}]: {e}",
                removed.join(", ")
            ),
        }
        removed.push(kind);
        match kind {
            "totp" => reset.totp = 1,
            "lookup_secret" => reset.lookup_secret = 1,
            _ => reset.security_keys = 1,
        }
    }
    if !reset.is_empty() {
        admin_revoke_identity_sessions(clients, id)
            .await
            .with_context(|| format!("removed [{}]", removed.join(", ")))?;
    }
    Ok(reset)
}

/// Kratos's reason for a 400 on the delete; `send` drops the body, so it is matched on the status.
const LAST_FIRST_FACTOR: &str = "You cannot remove the last first factor credential.";

async fn has_password(clients: &KratosClients, id: &str) -> Result<bool> {
    let identity = fetch_identity(clients, id, &["password"])
        .await
        .map(Identity::from)
        .map_err(|e| anyhow::anyhow!("kratos admin get_identity failed: {e}"))?;
    Ok(password_enrolled(identity.credentials.as_ref()))
}

/// Revoke all of the identity's sessions, delete its `password` credential, then revoke the
/// sessions again. Nothing is called past the fetch without a password. Kratos refuses the last
/// first factor after the first revoke, which leaves the identity signed out. After any other
/// failed delete the identity is read again, and without a password the removal carries on. A
/// failed second revoke is logged and reported, because the password is gone by then.
pub async fn admin_remove_password(
    clients: &KratosClients,
    id: &str,
) -> Result<Option<PasswordRemoved>> {
    if !has_password(clients, id).await? {
        return Ok(None);
    }
    admin_revoke_identity_sessions(clients, id).await?;
    let req = clients.kratos_admin.request(
        Method::DELETE,
        &format!("{}/credentials/password", identity_path(id)),
    );
    match send(req).await {
        Ok(_) => {}
        Err(e) if e.is_not_found() => return Ok(None),
        Err(CallError::Status(StatusCode::BAD_REQUEST, _)) => anyhow::bail!(
            "kratos admin delete_identity_credentials (password) refused: {LAST_FIRST_FACTOR}"
        ),
        Err(e) => {
            if !matches!(has_password(clients, id).await, Ok(false)) {
                anyhow::bail!("kratos admin delete_identity_credentials (password) failed: {e}");
            }
            tracing::warn!(error = %e, id, "password delete failed, but the password is gone; continuing");
        }
    }
    let revoked = admin_revoke_identity_sessions(clients, id).await;
    if let Err(e) = &revoked {
        tracing::error!(error = %e, id, "password removed, but the sessions were not revoked again");
    }
    Ok(Some(PasswordRemoved {
        sessions_revoked: revoked.is_ok(),
    }))
}

/// List the ids of every identity schema registered with Kratos. The admin
/// configuration page surfaces these so operators can see which schemas
/// drive registration / profile shape.
pub async fn list_identity_schemas(clients: &KratosClients) -> Result<Vec<String>> {
    Ok(schema_documents(&clients.kratos_admin)
        .await?
        .into_iter()
        .map(|s| s.id)
        .collect())
}

/// List every identity schema registered with Kratos together with its JSON Schema
/// document so admin create/edit forms can match the schema's declared traits.
pub async fn list_identity_schema_documents(
    clients: &KratosClients,
) -> Result<Vec<crate::backend::identity::IdentitySchemaDoc>> {
    Ok(schema_documents(&clients.kratos_admin)
        .await?
        .into_iter()
        .map(|s| crate::backend::identity::IdentitySchemaDoc {
            id: s.id,
            schema: s.schema,
        })
        .collect())
}

/// Extract the pagination cursor, never the destination, from an Ory Link header.
/// Kratos can return relative links and includes both legacy and token cursors.
fn next_page_query(headers: &reqwest::header::HeaderMap) -> Result<Option<(&'static str, String)>> {
    for value in headers.get_all("link") {
        for part in value.to_str()?.split(',') {
            let Some((target, params)) = part.trim().split_once(';') else {
                continue;
            };
            if !params.split(';').any(|p| {
                p.trim().split_once('=').is_some_and(|(name, v)| {
                    name.trim().eq_ignore_ascii_case("rel")
                        && v.trim()
                            .trim_matches('"')
                            .split_ascii_whitespace()
                            .any(|r| r.eq_ignore_ascii_case("next"))
                })
            }) {
                continue;
            }
            let query = target
                .trim()
                .strip_prefix('<')
                .and_then(|s| s.strip_suffix('>'))
                .and_then(|s| s.split('#').next())
                .and_then(|s| s.split_once('?'))
                .map(|(_, q)| q)
                .ok_or_else(|| anyhow::anyhow!("invalid Ory next-page link"))?;
            for key in ["page_token", "page"] {
                if let Some((_, v)) = url::form_urlencoded::parse(query.as_bytes())
                    .find(|(k, v)| k == key && !v.is_empty())
                {
                    return Ok(Some((key, v.into_owned())));
                }
            }
            anyhow::bail!("Ory next-page link has no cursor");
        }
    }
    Ok(None)
}

pub(super) async fn schema_documents(
    endpoint: &Endpoint,
) -> Result<Vec<wire::IdentitySchemaContainer>> {
    let mut schemas = Vec::new();
    let mut cursor = None;
    let mut seen = std::collections::HashSet::new();
    for _ in 0..1000 {
        let mut request = endpoint.request(Method::GET, "/schemas");
        if let Some(ref pair) = cursor {
            request = request.query(std::slice::from_ref(pair));
        }
        let response = send(request)
            .await
            .map_err(|e| anyhow::anyhow!("kratos list_identity_schemas failed: {e}"))?;
        cursor = next_page_query(response.headers())?;
        schemas.extend(
            json_body::<Vec<wire::IdentitySchemaContainer>>(response)
                .await
                .map_err(|e| anyhow::anyhow!("kratos list_identity_schemas failed: {e}"))?,
        );
        let Some(ref next) = cursor else {
            return Ok(schemas);
        };
        anyhow::ensure!(
            seen.insert(next.clone()),
            "Kratos schema pagination repeated a cursor"
        );
    }
    anyhow::bail!("Kratos schema listing exceeded 1000 pages")
}

/// Generate a one-shot recovery code for an identity. Returns the plaintext
/// code + a recovery link; admin UI shows both once and the operator hands
/// the code to the user out-of-band.
pub async fn admin_create_recovery_code(
    clients: &KratosClients,
    identity_id: &str,
) -> Result<RecoveryCode> {
    let req = clients
        .kratos_admin
        .request(Method::POST, "/admin/recovery/code")
        .json(&wire::RecoveryCodeBody { identity_id });
    send_json::<wire::RecoveryCodeForIdentity>(req)
        .await
        .map(RecoveryCode::from)
        .map_err(|e| anyhow::anyhow!("kratos admin create_recovery_code failed: {e}"))
}

/// Mint a one-shot magic recovery link: a Kratos public URL a browser GET redeems into a privileged session.
/// The only OSS path from "server-side authenticated" (e.g. a validated SAML assertion) to a real browser session.
pub async fn admin_create_recovery_link(
    clients: &KratosClients,
    identity_id: &str,
    expires_in: &str,
    return_to: Option<&str>,
) -> Result<String> {
    let mut req = clients
        .kratos_admin
        .request(Method::POST, "/admin/recovery/link");
    if let Some(rt) = return_to {
        req = req.query(&[("return_to", rt)]);
    }
    let req = req.json(&wire::RecoveryLinkBody {
        expires_in,
        identity_id,
    });
    let link: wire::RecoveryLinkForIdentity = send_json(req)
        .await
        .map_err(|e| anyhow::anyhow!("kratos admin create_recovery_link failed: {e}"))?;
    Ok(link.recovery_link)
}

/// `POST /admin/identities`.
pub(super) async fn create_identity(
    clients: &KratosClients,
    body: &wire::CreateIdentityBody<'_>,
) -> Result<wire::Identity, CallError> {
    let req = clients
        .kratos_admin
        .request(Method::POST, "/admin/identities")
        .json(body);
    send_json(req).await
}

/// JIT-provision an identity with a pre-verified email (SAML SSO: the
/// corporate IdP asserted the address, so re-verification is pointless).
/// Returns `Ok(None)` on 409 (the email already belongs to another identity) so the SSO callback can render a block page instead of a 500.
pub async fn admin_create_identity_verified(
    clients: &KratosClients,
    schema_id: &str,
    email: &str,
    first: &str,
    last: &str,
) -> Result<Option<Identity>> {
    let body = wire::CreateIdentityBody {
        schema_id,
        metadata_admin: None,
        traits: serde_json::json!({
            "email": email,
            "name": { "first": first, "last": last },
        }),
        verifiable_addresses: Some(vec![wire::NewAddress {
            status: "completed",
            value: email,
            verified: true,
            via: "email",
        }]),
        credentials: None,
    };
    match create_identity(clients, &body).await {
        Ok(identity) => Ok(Some(identity.into())),
        Err(CallError::Status(s, _)) if s == StatusCode::CONFLICT => Ok(None),
        Err(e) => Err(anyhow::anyhow!("kratos admin create_identity failed: {e}")),
    }
}

/// Find an identity whose verifiable addresses include `email`, with that address's verified flag. Uses the
/// `credentials_identifier` filter; SAML-created identities are found via Forseti's `saml_links` table instead.
pub async fn admin_find_identity_by_email(
    clients: &KratosClients,
    email: &str,
) -> Result<Option<(Identity, bool)>> {
    let matches = list_identities(clients, 10, None, Some(email)).await?;
    for identity in matches {
        let verified = identity
            .verifiable_addresses
            .as_deref()
            .unwrap_or_default()
            .iter()
            .find(|a| a.via == "email" && a.value.eq_ignore_ascii_case(email))
            .map(|a| a.verified);
        if let Some(verified) = verified {
            return Ok(Some((identity, verified)));
        }
    }
    Ok(None)
}

/// List every session across all identities (admin view). Passes `expand=identity` so each row carries its
/// owner (otherwise `session.identity = None` and the admin UI can't show who owns each session).
/// The next token comes from the `Link: rel="next"` header.
pub async fn admin_list_all_sessions(
    clients: &KratosClients,
    page_size: i64,
    page_token: Option<&str>,
    active: Option<bool>,
) -> Result<(Vec<Session>, Option<String>)> {
    let mut req = clients
        .kratos_admin
        .request(Method::GET, "/admin/sessions")
        .query(&[("page_size", page_size.to_string())]);
    if let Some(tok) = page_token {
        req = req.query(&[("page_token", tok)]);
    }
    if let Some(active) = active {
        req = req.query(&[("active", active.to_string())]);
    }
    let req = req.query(&[("expand", "identity"), ("expand", "devices")]);
    async {
        let resp = send(req).await?;
        let next = next_link(resp.url(), resp.headers());
        let page = sessions(json_body(resp).await?);
        // An empty page ends the walk even if a `next` link came with it.
        let next = next.filter(|_| !page.is_empty());
        Ok((page, next))
    }
    .await
    .map_err(|e: CallError| anyhow::anyhow!("kratos admin list_sessions failed: {e}"))
}

/// Revoke a single session by ID via the admin API. Unlike the public
/// `disable_my_session`, this can revoke anyone's session, including the
/// admin's own, so callers should warn before that happens.
pub async fn admin_revoke_session(clients: &KratosClients, id: &str) -> Result<()> {
    let req = clients
        .kratos_admin
        .request(Method::DELETE, &session_path(id));
    send(req)
        .await
        .map(|_| ())
        .map_err(|e| anyhow::anyhow!("kratos admin disable_session failed: {e}"))
}

/// Number of courier messages in `status`, counted over the first page only,
/// so the result is capped at `page_size`. Admin status page only.
pub async fn courier_backlog(
    clients: &KratosClients,
    status: CourierStatus,
    page_size: i64,
) -> Result<u64> {
    let status = match status {
        CourierStatus::Queued => "queued",
        CourierStatus::Abandoned => "abandoned",
    };
    let req = clients
        .kratos_admin
        .request(Method::GET, "/admin/courier/messages")
        .query(&[("page_size", page_size.to_string())])
        .query(&[("status", status)]);
    send_json::<Vec<wire::Message>>(req)
        .await
        .map(|msgs| msgs.len() as u64)
        .map_err(|e| anyhow::anyhow!("kratos admin list_courier_messages failed: {e}"))
}

/// Hit Kratos's `/health/alive` probe (admin URL) and treat any 2xx as healthy. Admin status page only.
pub async fn health_alive(clients: &KratosClients) -> Result<()> {
    clients.kratos_admin.probe_health("/health/alive").await
}

/// Hit Kratos's `/health/ready` probe. Stricter than alive: also checks downstream dependencies (DB).
pub async fn health_ready(clients: &KratosClients) -> Result<()> {
    clients.kratos_admin.probe_health("/health/ready").await
}

/// Fetch the Kratos build version. Surfaced on the admin status page so
/// operators can sanity-check which release they're talking to.
pub async fn version(clients: &KratosClients) -> Result<String> {
    let req = clients.kratos_admin.request(Method::GET, "/version");
    let v: wire::GetVersion200Response = send_json(req)
        .await
        .map_err(|e| anyhow::anyhow!("kratos get_version failed: {e}"))?;
    Ok(v.version)
}

/// Best-effort Kratos session teardown: fetch the logout URL for the cookie's
/// session and hit it server-side. No-op when the cookie is empty. Callers that
/// need a guarantee the session is gone must re-check `whoami` afterwards.
pub async fn tear_down_session(clients: &KratosClients, cookie: &str) {
    if cookie.is_empty() {
        return;
    }
    if let Ok(Some(url)) = fetch_logout_url(clients, cookie).await {
        let _ = hit_logout_url(clients, &url, Some(cookie)).await;
    }
}

/// Fire the single-use `logout_url` server-side to destroy the session, for callers routing the browser
/// elsewhere than the post-logout redirect. Transport errors bubble; non-2xx are fire-and-forget.
pub async fn hit_logout_url(
    clients: &KratosClients,
    url: &str,
    cookie: Option<&str>,
) -> Result<()> {
    with_cookie(clients.kratos_public.http.get(url), cookie)
        .send()
        .await
        .map(|_| ())
        .map_err(|e| anyhow::anyhow!("kratos logout failed: {e}"))
}

/// Fetch the Kratos logout flow's `logout_url` (already containing the
/// single-use `logout_token`). Caller is expected to redirect the browser
/// to that URL; Kratos clears the session cookie and bounces to `/login`. `Ok(None)` if no session cookie is present.
pub async fn fetch_logout_url(clients: &KratosClients, cookie: &str) -> Result<Option<String>> {
    if cookie.is_empty() {
        return Ok(None);
    }
    let url = logout_browser_url(&clients.kratos_public.base);
    let resp = clients
        .kratos_public
        .http
        .get(&url)
        .header(COOKIE, cookie)
        .header(reqwest::header::ACCEPT, "application/json")
        .send()
        .await
        .map_err(|e| anyhow::anyhow!("kratos fetch_logout_url transport error: {e}"))?;
    let status = resp.status();
    if status == StatusCode::UNAUTHORIZED || status == StatusCode::FORBIDDEN {
        return Ok(None);
    }
    if !status.is_success() {
        let body = resp.text().await.unwrap_or_default();
        return Err(anyhow::anyhow!(
            "kratos fetch_logout_url returned {status}: {body}"
        ));
    }
    let body: serde_json::Value = resp
        .json()
        .await
        .map_err(|e| anyhow::anyhow!("kratos fetch_logout_url decode failed: {e}"))?;
    Ok(body
        .get("logout_url")
        .and_then(|v| v.as_str())
        .map(str::to_string))
}

#[cfg(test)]
mod tests;
