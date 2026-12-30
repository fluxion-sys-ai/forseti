//! Kratos implementation of [`IdentityBackend`], delegating to the free functions.

use std::collections::HashSet;
use std::sync::Arc;

use axum::http::HeaderMap;
use axum_extra::extract::cookie::{Cookie, SameSite};

use super::{KratosClients, Result, kratos};
use crate::backend::IdentityBackend;
use crate::backend::identity::{
    BrowserSession, CourierStatus, FlowFetch, FlowInit, FlowKind, Identity, IdentityState,
    PasswordRemoved, RecoveryCode, SecondFactorsReset, SelfServiceError, Session, SessionOrigin,
    WhoamiOutcome, browser_init_url,
};
use crate::config::AppConfig;
use crate::flow_view::Flow;

const SESSION_COOKIE: &str = "ory_kratos_session";
/// Set by `session.cookie.name` in the Kratos config on https deployments.
const SESSION_COOKIE_HOST: &str = "__Host-ory_kratos_session";

pub struct KratosBackend {
    pub(super) clients: Arc<KratosClients>,
    /// `[self].url` is https: Forseti's own cookies are `Secure`.
    pub(super) https: bool,
    pub(super) password_min_length: usize,
    pub(super) breach_check: Option<crate::password_policy::BreachCheck>,
    pub(super) session_assurance_policy: crate::config::SessionAssurancePolicy,
}

impl KratosBackend {
    pub(crate) fn from_config(cfg: &AppConfig) -> Arc<KratosBackend> {
        let password_min_length = cfg.identity.password_min_length.clamp(
            crate::password_policy::MIN_LENGTH_FLOOR,
            crate::password_policy::MAX_LENGTH,
        );
        let breach_check = cfg
            .identity
            .password_breach_check
            .then(crate::password_policy::BreachCheck::new);
        Arc::new(KratosBackend {
            clients: KratosClients::from_config(cfg),
            https: cfg.self_.is_https(),
            password_min_length,
            breach_check,
            session_assurance_policy: cfg.auth.session_assurance_policy,
        })
    }

    /// Admin-revokes every active session of the identity except `keep`; returns how many.
    pub(crate) async fn admin_revoke_identity_sessions_except(
        &self,
        identity_id: &str,
        keep: &str,
    ) -> Result<u64> {
        kratos::admin_revoke_identity_sessions_except(&self.clients, identity_id, keep).await
    }
}

/// Create an identity with an unverified `email` through the admin API; returns its id.
#[cfg(test)]
pub(crate) async fn create_unverified_test_identity(
    identity: &KratosBackend,
    email: &str,
) -> Result<String> {
    let body = super::kratos_wire::CreateIdentityBody {
        schema_id: "default",
        metadata_admin: None,
        traits: serde_json::json!({ "email": email, "name": { "first": "Prune", "last": "Test" } }),
        verifiable_addresses: None,
        credentials: None,
    };
    let created = kratos::create_identity(&identity.clients, &body)
        .await
        .map_err(|e| anyhow::anyhow!("kratos admin create_identity failed: {e}"))?;
    Ok(created.id)
}

impl IdentityBackend for KratosBackend {
    async fn whoami(&self, cookie: Option<&str>) -> Result<WhoamiOutcome> {
        let mut outcome = kratos::whoami(&self.clients, cookie).await?;
        // Mirror Native's `highest_available` gate when a non-default policy is
        // active (where operators lower Kratos's `session.whoami.required_aal`
        // to `aal1` so Passkey AAL1 sessions can reach Forseti): any non-passkey
        // AAL1 session (password, recovery, email code, OIDC, SAML) on an
        // account with an enrolled AAL2 factor still returns `InsufficientAal`.
        if self.session_assurance_policy != crate::config::SessionAssurancePolicy::Default
            && let WhoamiOutcome::Ok(ref mut session) = outcome
            && !session.satisfies_aal2()
            && session.latest_auth_method() != Some("passkey")
        {
            let identity_id = session
                .identity
                .as_ref()
                .map(|i| i.id.as_str())
                .unwrap_or_default();
            if identity_id.is_empty() {
                return Ok(WhoamiOutcome::InsufficientAal);
            }
            let full = kratos::admin_get_identity_full(&self.clients, identity_id).await?;
            if full.has_second_factor == Some(true) {
                return Ok(WhoamiOutcome::InsufficientAal);
            }
            session.identity = Some(Box::new(full));
        }
        Ok(outcome)
    }

    fn has_session_cookie(&self, headers: &HeaderMap) -> bool {
        [SESSION_COOKIE, SESSION_COOKIE_HOST]
            .into_iter()
            .any(|name| crate::cookies::read_cookie(headers, name).is_some())
    }

    // Attributes match what Kratos emits in the single-host topology; a no-op when Kratos is on another origin.
    fn clear_session_cookie(&self, secure: bool) -> Vec<String> {
        let names: &[&str] = if secure {
            &[SESSION_COOKIE, SESSION_COOKIE_HOST]
        } else {
            &[SESSION_COOKIE]
        };
        names
            .iter()
            .map(|&name| {
                let mut s = Cookie::build((name, ""))
                    .path("/")
                    .same_site(SameSite::Lax)
                    .http_only(true)
                    .secure(secure)
                    .build()
                    .to_string();
                s.push_str("; Expires=Thu, 01 Jan 1970 00:00:00 GMT");
                s
            })
            .collect()
    }

    async fn tear_down_session(&self, cookie: &str) {
        kratos::tear_down_session(&self.clients, cookie).await;
    }

    async fn fetch_logout_url(&self, cookie: &str) -> Result<Option<String>> {
        kratos::fetch_logout_url(&self.clients, cookie).await
    }

    fn flow_init_url(&self, kind: FlowKind, init: FlowInit<'_>) -> String {
        browser_init_url(&self.clients.kratos_public.base, kind, init)
    }

    async fn get_flow(&self, kind: FlowKind, flow_id: &str, cookie: &str) -> Result<FlowFetch> {
        kratos::get_flow(&self.clients, kind, flow_id, cookie).await
    }

    async fn verify_known_email(&self, flow: &Flow, email: &str, cookie: &str) -> Result<()> {
        kratos::verify_known_email(&self.clients, flow, email, cookie).await
    }

    async fn get_self_service_error(&self, error_id: &str) -> Result<Option<SelfServiceError>> {
        kratos::get_self_service_error(&self.clients, error_id).await
    }

    async fn probe_oidc_provider_ids(&self) -> Result<Vec<String>> {
        kratos::probe_oidc_provider_ids(&self.clients).await
    }

    async fn list_my_sessions(&self, cookie: Option<&str>) -> Result<Vec<Session>> {
        kratos::list_my_sessions(&self.clients, cookie).await
    }

    async fn revoke_session(&self, id: &str, cookie: Option<&str>) -> Result<()> {
        kratos::revoke_session(&self.clients, id, cookie).await
    }

    async fn revoke_other_sessions(&self, cookie: Option<&str>) -> Result<u64> {
        kratos::revoke_other_sessions(&self.clients, cookie).await
    }

    async fn list_identity_sessions(&self, identity_id: &str) -> Result<Vec<Session>> {
        kratos::list_identity_sessions(&self.clients, identity_id).await
    }

    async fn list_identity_sessions_all(&self, identity_id: &str) -> Result<Vec<Session>> {
        kratos::list_identity_sessions_all(&self.clients, identity_id).await
    }

    async fn active_session_ids(&self, identity_id: &str) -> Result<HashSet<String>> {
        kratos::active_session_ids(&self.clients, identity_id).await
    }

    async fn is_session_active(&self, identity_id: &str, kratos_session_id: &str) -> Result<bool> {
        kratos::is_session_active(&self.clients, identity_id, kratos_session_id).await
    }

    async fn admin_get_session(&self, id: &str) -> Result<Session> {
        kratos::admin_get_session(&self.clients, id).await
    }

    async fn admin_list_all_sessions(
        &self,
        page_size: i64,
        page_token: Option<&str>,
        active: Option<bool>,
    ) -> Result<(Vec<Session>, Option<String>)> {
        kratos::admin_list_all_sessions(&self.clients, page_size, page_token, active).await
    }

    async fn admin_revoke_session(&self, id: &str) -> Result<()> {
        kratos::admin_revoke_session(&self.clients, id).await
    }

    async fn admin_revoke_identity_sessions(&self, id: &str) -> Result<()> {
        kratos::admin_revoke_identity_sessions(&self.clients, id).await
    }

    async fn admin_get_identity(&self, id: &str) -> Result<Identity> {
        kratos::admin_get_identity(&self.clients, id).await
    }

    async fn admin_get_identity_optional(&self, id: &str) -> Result<Option<Identity>> {
        kratos::admin_get_identity_optional(&self.clients, id).await
    }

    async fn admin_get_identity_full(&self, id: &str) -> Result<Identity> {
        kratos::admin_get_identity_full(&self.clients, id).await
    }

    async fn admin_get_identity_full_optional(&self, id: &str) -> Result<Option<Identity>> {
        kratos::admin_get_identity_full_optional(&self.clients, id).await
    }

    async fn list_identities(
        &self,
        page_size: i64,
        page_token: Option<&str>,
        credentials_identifier: Option<&str>,
    ) -> Result<Vec<Identity>> {
        kratos::list_identities(&self.clients, page_size, page_token, credentials_identifier).await
    }

    async fn admin_list_identities_by_ids(&self, ids: Vec<String>) -> Result<Vec<Identity>> {
        kratos::admin_list_identities_by_ids(&self.clients, ids).await
    }

    async fn admin_find_identity_by_email(&self, email: &str) -> Result<Option<(Identity, bool)>> {
        kratos::admin_find_identity_by_email(&self.clients, email).await
    }

    async fn admin_create_identity_verified(
        &self,
        schema_id: &str,
        email: &str,
        first: &str,
        last: &str,
    ) -> Result<Option<Identity>> {
        kratos::admin_create_identity_verified(&self.clients, schema_id, email, first, last).await
    }

    async fn admin_create_identity(
        &self,
        input: &crate::backend::identity::AdminCreateIdentity,
    ) -> std::result::Result<Identity, crate::backend::identity::AdminIdentityError> {
        if let Some(pw) = input.password.as_deref() {
            crate::password_policy::check_admin_password(
                pw,
                &input.email,
                self.password_min_length,
                self.breach_check.as_ref(),
            )
            .await?;
        }
        kratos::admin_create_identity(&self.clients, input).await
    }

    async fn admin_update_identity(
        &self,
        id: &str,
        input: &crate::backend::identity::AdminUpdateIdentity,
    ) -> std::result::Result<
        crate::backend::identity::AdminUpdateOutcome,
        crate::backend::identity::AdminIdentityError,
    > {
        if let Some(pw) = input.new_password.as_deref() {
            crate::password_policy::check_admin_password(
                pw,
                &input.email,
                self.password_min_length,
                self.breach_check.as_ref(),
            )
            .await?;
        }
        kratos::admin_update_identity(&self.clients, id, input).await
    }

    async fn admin_set_identity_language(&self, id: &str, lang: &str) -> Result<Identity> {
        kratos::admin_set_identity_language(&self.clients, id, lang).await
    }

    async fn admin_update_identity_state(
        &self,
        id: &str,
        state: IdentityState,
    ) -> Result<Identity> {
        kratos::admin_update_identity_state(&self.clients, id, state).await
    }

    async fn admin_set_metadata_admin_key(&self, id: &str, key: &str, value: &str) -> Result<()> {
        kratos::admin_set_metadata_admin_key(&self.clients, id, key, value).await
    }

    async fn admin_remove_metadata_admin_key(&self, id: &str, key: &str) -> Result<bool> {
        kratos::admin_remove_metadata_admin_key(&self.clients, id, key).await
    }

    async fn admin_delete_identity(&self, id: &str) -> Result<()> {
        kratos::admin_delete_identity(&self.clients, id).await
    }

    async fn admin_reset_second_factors(&self, id: &str) -> Result<SecondFactorsReset> {
        kratos::admin_reset_second_factors(&self.clients, id).await
    }

    async fn admin_remove_password(&self, id: &str) -> Result<Option<PasswordRemoved>> {
        kratos::admin_remove_password(&self.clients, id).await
    }

    async fn admin_create_recovery_code(&self, identity_id: &str) -> Result<RecoveryCode> {
        kratos::admin_create_recovery_code(&self.clients, identity_id).await
    }

    // OSS Kratos has no admin session API, so the browser redeems a recovery link instead. The
    // link is a bearer credential that lands in the URL bar and history; one minute is the
    // shortest Kratos honours exactly, and it is consumed on the next hop.
    async fn establish_browser_session(
        &self,
        identity_id: &str,
        return_to: &str,
        _origin: SessionOrigin<'_>,
    ) -> Result<BrowserSession> {
        let location =
            kratos::admin_create_recovery_link(&self.clients, identity_id, "1m", Some(return_to))
                .await?;
        let secure = if self.https { "; Secure" } else { "" };
        Ok(BrowserSession {
            location,
            // Redemption lands on the settings-password page; this lets that handler bounce home.
            set_cookies: vec![format!(
                "forseti_sso_arrival=1; Path=/settings; Max-Age=60; HttpOnly; SameSite=Lax{secure}"
            )],
        })
    }

    async fn list_identity_schemas(&self) -> Result<Vec<String>> {
        kratos::list_identity_schemas(&self.clients).await
    }

    async fn list_identity_schema_documents(
        &self,
    ) -> Result<Vec<crate::backend::identity::IdentitySchemaDoc>> {
        kratos::list_identity_schema_documents(&self.clients).await
    }

    async fn courier_backlog(&self, status: CourierStatus, page_size: i64) -> Result<u64> {
        kratos::courier_backlog(&self.clients, status, page_size).await
    }

    async fn health_alive(&self) -> Result<()> {
        kratos::health_alive(&self.clients).await
    }

    async fn health_ready(&self) -> Result<()> {
        kratos::health_ready(&self.clients).await
    }

    async fn version(&self) -> Result<String> {
        kratos::version(&self.clients).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::header::COOKIE;

    const KRATOS: &str = "http://kratos:4433/";

    fn kratos() -> Arc<KratosBackend> {
        crate::ory::test_kratos_backend(KRATOS, "http://kratos:4434")
    }

    #[test]
    fn flow_init_url_per_kind() {
        let backend = kratos();
        for (kind, segment) in [
            (FlowKind::Login, "login"),
            (FlowKind::Registration, "registration"),
            (FlowKind::Recovery, "recovery"),
            (FlowKind::Verification, "verification"),
            (FlowKind::Settings, "settings"),
        ] {
            let base = format!("http://kratos:4433/self-service/{segment}/browser");
            for return_to in [None, Some("")] {
                let init = FlowInit {
                    return_to,
                    ..FlowInit::default()
                };
                assert_eq!(
                    backend.flow_init_url(kind, init),
                    base,
                    "{kind:?} {return_to:?}"
                );
            }
            let init = FlowInit {
                return_to: Some("https://app.example/settings?a=b c&x=ü"),
                ..FlowInit::default()
            };
            assert_eq!(
                backend.flow_init_url(kind, init),
                format!(
                    "{base}?return_to=https%3A%2F%2Fapp.example%2Fsettings%3Fa%3Db+c%26x%3D%C3%BC"
                ),
                "{kind:?}"
            );
        }
    }

    #[test]
    fn flow_init_url_aal_and_refresh() {
        let backend = kratos();
        let base = "http://kratos:4433/self-service/login/browser";
        let cases = [
            (None, None, false, String::new()),
            (Some(""), Some(""), false, String::new()),
            (None, Some("aal2"), false, "?aal=aal2".to_string()),
            (None, None, true, "?refresh=true".to_string()),
            (
                Some("/join/confirm?token=a+b/c"),
                Some("aal2"),
                true,
                "?return_to=%2Fjoin%2Fconfirm%3Ftoken%3Da%2Bb%2Fc&aal=aal2&refresh=true"
                    .to_string(),
            ),
            (
                Some("/settings"),
                Some(""),
                true,
                "?return_to=%2Fsettings&refresh=true".to_string(),
            ),
        ];
        for (return_to, aal, refresh, query) in cases {
            let init = FlowInit {
                return_to,
                aal,
                refresh,
            };
            assert_eq!(
                backend.flow_init_url(FlowKind::Login, init),
                format!("{base}{query}"),
                "{return_to:?} {aal:?} {refresh:?}"
            );
        }
    }

    #[test]
    fn has_session_cookie_matches_read_cookie() {
        let backend = kratos();
        let cases: [&[&str]; 10] = [
            &[],
            &["ory_kratos_session=abc"],
            &["a=1; ory_kratos_session=abc; b=2"],
            &["a=1", "ory_kratos_session=abc"],
            &["ory_kratos_session_x=abc; ory_session=1"],
            &["ory_kratos_session="],
            &["__Host-ory_kratos_session=abc"],
            &["a=1", "__Host-ory_kratos_session=abc; b=2"],
            &["__Host-ory_kratos_session="],
            &["__Secure-ory_kratos_session=abc; host-ory_kratos_session=1"],
        ];
        for lines in cases {
            let mut headers = HeaderMap::new();
            for line in lines {
                headers.append(COOKIE, line.parse().unwrap());
            }
            assert_eq!(
                backend.has_session_cookie(&headers),
                crate::cookies::read_cookie(&headers, "ory_kratos_session").is_some()
                    || crate::cookies::read_cookie(&headers, "__Host-ory_kratos_session").is_some(),
                "{lines:?}"
            );
        }
        let mut headers = HeaderMap::new();
        headers.append(COOKIE, "__Host-ory_kratos_session=abc".parse().unwrap());
        assert!(backend.has_session_cookie(&headers));
    }

    #[tokio::test]
    async fn a_browser_session_is_a_one_minute_recovery_link_with_the_arrival_breadcrumb() {
        use std::sync::{Arc, Mutex};

        use axum::extract::{RawQuery, State};
        use axum::routing::post;

        type Seen = Arc<Mutex<Vec<(Option<String>, serde_json::Value)>>>;
        let seen: Seen = Arc::default();
        let app = axum::Router::new()
            .route(
                "/admin/recovery/link",
                post(
                    |State(seen): State<Seen>,
                     RawQuery(query): RawQuery,
                     axum::Json(body): axum::Json<serde_json::Value>| async move {
                        seen.lock().unwrap().push((query, body));
                        axum::Json(serde_json::json!({
                            "recovery_link": "http://kratos:4433/self-service/recovery?token=t"
                        }))
                    },
                ),
            )
            .with_state(seen.clone());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let admin = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });

        for https in [false, true] {
            let backend = KratosBackend {
                https,
                ..Arc::into_inner(crate::ory::test_kratos_backend(KRATOS, &admin)).unwrap()
            };
            let origin = SessionOrigin {
                method: "saml",
                ip: None,
                user_agent: None,
            };
            let session = backend
                .establish_browser_session("id-1", "/", origin)
                .await
                .unwrap();
            let secure = if https { "; Secure" } else { "" };
            assert_eq!(
                session,
                BrowserSession {
                    location: "http://kratos:4433/self-service/recovery?token=t".to_string(),
                    set_cookies: vec![format!(
                        "forseti_sso_arrival=1; Path=/settings; Max-Age=60; HttpOnly; SameSite=Lax{secure}"
                    )],
                }
            );
        }
        let seen = seen.lock().unwrap();
        let (query, body) = &seen[0];
        assert_eq!(query.as_deref(), Some("return_to=%2F"));
        assert_eq!(body["identity_id"], "id-1");
        assert_eq!(body["expires_in"], "1m");
    }

    #[tokio::test]
    async fn setting_the_language_keeps_an_inactive_identity_inactive() {
        use std::sync::{Arc, Mutex};

        use axum::extract::State;
        use axum::routing::get;

        const INACTIVE: &str = r#"{"id":"id-1","schema_id":"default","schema_url":"","state":"inactive","traits":{"email":"a@example.test"}}"#;
        type Seen = Arc<Mutex<Vec<serde_json::Value>>>;
        let seen: Seen = Arc::default();
        let app =
            axum::Router::new()
                .route(
                    "/admin/identities/id-1",
                    get(|| async { ([("content-type", "application/json")], INACTIVE) }).put(
                        |State(seen): State<Seen>,
                         axum::Json(body): axum::Json<serde_json::Value>| async move {
                            seen.lock().unwrap().push(body);
                            ([("content-type", "application/json")], INACTIVE)
                        },
                    ),
                )
                .with_state(seen.clone());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let admin = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });

        let backend = crate::ory::test_kratos_backend(KRATOS, &admin);
        backend
            .admin_set_identity_language("id-1", "de")
            .await
            .unwrap();
        let seen = seen.lock().unwrap();
        assert_eq!(seen.len(), 1);
        assert_eq!(seen[0]["state"], "inactive");
        assert_eq!(seen[0]["traits"]["preferred_language"], "de");
    }

    #[test]
    fn clear_session_cookie_attributes() {
        let backend = kratos();
        assert_eq!(
            backend.clear_session_cookie(true),
            [
                "ory_kratos_session=; HttpOnly; SameSite=Lax; Secure; Path=/; \
                 Expires=Thu, 01 Jan 1970 00:00:00 GMT",
                "__Host-ory_kratos_session=; HttpOnly; SameSite=Lax; Secure; Path=/; \
                 Expires=Thu, 01 Jan 1970 00:00:00 GMT",
            ]
        );
        assert_eq!(
            backend.clear_session_cookie(false),
            ["ory_kratos_session=; HttpOnly; SameSite=Lax; Path=/; \
              Expires=Thu, 01 Jan 1970 00:00:00 GMT"]
        );
    }

    #[tokio::test]
    async fn admin_password_writes_enforce_policy_and_breach_check_before_calling_kratos() {
        use crate::backend::identity::{
            AdminCreateIdentity, AdminIdentityError, AdminUpdateIdentity, AdminValidationError,
        };
        use crate::password_policy::BreachCheck;

        // SHA-1("CorrectHorseBatteryStaple!99") prefix/suffix computed dynamically via stub.
        let breached_pw = "CorrectHorseBatteryStaple!99";
        let sha1 = hex::encode_upper(aws_lc_rs::digest::digest(
            &aws_lc_rs::digest::SHA1_FOR_LEGACY_USE_ONLY,
            breached_pw.as_bytes(),
        ));
        let suffix = sha1[5..].to_string();
        let hibp_app = axum::Router::new().route(
            "/range/{prefix}",
            axum::routing::get(move || {
                let line = format!("{suffix}:42\r\n");
                async move { line }
            }),
        );
        let hibp_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let hibp_base = format!("http://{}", hibp_listener.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(hibp_listener, hibp_app).await.unwrap() });

        // Point Kratos at an unreachable port so any HTTP call would fail as Backend, not Validation.
        let mut backend = Arc::into_inner(crate::ory::test_kratos_backend(
            "http://127.0.0.1:9",
            "http://127.0.0.1:9",
        ))
        .unwrap();
        backend.breach_check = Some(BreachCheck::at(hibp_base));

        let create_with = |password: &str| AdminCreateIdentity {
            schema_id: "default".into(),
            email: "alice@example.com".into(),
            email_verified: true,
            first_name: None,
            last_name: None,
            preferred_language: None,
            traits: serde_json::json!({ "email": "alice@example.com" }),
            password: Some(password.into()),
        };

        assert!(matches!(
            backend.admin_create_identity(&create_with("short")).await,
            Err(AdminIdentityError::Validation(
                AdminValidationError::PasswordTooShort {
                    min_length: 15,
                    actual_length: 5,
                }
            ))
        ));
        assert!(matches!(
            backend
                .admin_create_identity(&create_with("alice@example.com1"))
                .await,
            Err(AdminIdentityError::Validation(
                AdminValidationError::PasswordTooSimilar
            ))
        ));
        assert!(matches!(
            backend
                .admin_create_identity(&create_with(breached_pw))
                .await,
            Err(AdminIdentityError::Validation(
                AdminValidationError::PasswordBreached
            ))
        ));

        let update_with = |password: &str| AdminUpdateIdentity {
            schema_id: None,
            email: "alice@example.com".into(),
            email_verified: true,
            first_name: None,
            last_name: None,
            preferred_language: None,
            traits: serde_json::json!({ "email": "alice@example.com" }),
            new_password: Some(password.into()),
        };
        assert!(matches!(
            backend
                .admin_update_identity("id-1", &update_with("too-short"))
                .await,
            Err(AdminIdentityError::Validation(
                AdminValidationError::PasswordTooShort { .. }
            ))
        ));
        assert!(matches!(
            backend
                .admin_update_identity("id-1", &update_with(breached_pw))
                .await,
            Err(AdminIdentityError::Validation(
                AdminValidationError::PasswordBreached
            ))
        ));
    }

    #[tokio::test]
    async fn whoami_enforces_highest_available_for_non_passkey_when_policy_active() {
        use axum::http::StatusCode;
        use axum::response::IntoResponse;

        use crate::config::SessionAssurancePolicy;

        async fn stub_backend(
            policy: SessionAssurancePolicy,
            aal: &'static str,
            method: &'static str,
            has_totp: bool,
            admin_error: bool,
        ) -> Arc<KratosBackend> {
            let app = axum::Router::new().fallback(move |req: axum::extract::Request| async move {
                let path = req.uri().path();
                if path == "/sessions/whoami" {
                    return axum::Json(serde_json::json!({
                        "id": "s1",
                        "active": true,
                        "authenticator_assurance_level": aal,
                        "authentication_methods": [{ "method": method, "aal": aal }],
                        "identity": {
                            "id": "u1",
                            "schema_id": "default",
                            "schema_url": "",
                            "traits": { "email": "u1@example.com" }
                        }
                    }))
                    .into_response();
                }
                if admin_error {
                    return StatusCode::INTERNAL_SERVER_ERROR.into_response();
                }
                let creds = if has_totp {
                    serde_json::json!({
                        "totp": { "config": { "totp_url": "otpauth://..." } },
                        "passkey": { "config": { "credentials": [{ "id": "pk-1" }] } }
                    })
                } else {
                    serde_json::json!({
                        "password": { "config": { "hashed_password": "$argon2" } }
                    })
                };
                axum::Json(serde_json::json!({
                    "id": "u1",
                    "schema_id": "default",
                    "schema_url": "",
                    "traits": { "email": "u1@example.com" },
                    "credentials": creds,
                }))
                .into_response()
            });
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let base = format!("http://{}", listener.local_addr().unwrap());
            tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
            let mut cfg = AppConfig::test_fixture();
            cfg.kratos.public_url = base.clone();
            cfg.kratos.admin_url = base;
            cfg.auth.session_assurance_policy = policy;
            KratosBackend::from_config(&cfg)
        }

        // Passkey AAL1 with TOTP enrolled -> Ok(aal1) (never spoofed as aal2) and skips admin call.
        let pk = stub_backend(
            SessionAssurancePolicy::PasswordRequiresSecondFactor,
            "aal1",
            "passkey",
            true,
            true,
        )
        .await;
        let WhoamiOutcome::Ok(sess) = pk.whoami(Some("ory_kratos_session=tok")).await.unwrap()
        else {
            panic!("expected passkey AAL1 to pass");
        };
        assert!(!sess.satisfies_aal2());
        assert_eq!(sess.aal_string(), "aal1");

        // Default policy and genuine AAL2 sessions skip admin_get_identity_full (succeed even when admin returns 500).
        let default_pol = stub_backend(
            SessionAssurancePolicy::Default,
            "aal1",
            "password",
            true,
            true,
        )
        .await;
        assert!(matches!(
            default_pol
                .whoami(Some("ory_kratos_session=tok"))
                .await
                .unwrap(),
            WhoamiOutcome::Ok(_)
        ));
        let aal2 = stub_backend(
            SessionAssurancePolicy::PasswordRequiresSecondFactor,
            "aal2",
            "totp",
            true,
            true,
        )
        .await;
        assert!(matches!(
            aal2.whoami(Some("ory_kratos_session=tok")).await.unwrap(),
            WhoamiOutcome::Ok(_)
        ));

        // Recovery and OIDC AAL1 with TOTP enrolled -> InsufficientAal (mirrors Native highest_available).
        for m in ["code_recovery", "link_recovery", "oidc", "password"] {
            let b = stub_backend(
                SessionAssurancePolicy::PasswordRequiresSecondFactor,
                "aal1",
                m,
                true,
                false,
            )
            .await;
            assert!(
                matches!(
                    b.whoami(Some("ory_kratos_session=tok")).await.unwrap(),
                    WhoamiOutcome::InsufficientAal
                ),
                "expected InsufficientAal for {m} when TOTP is enrolled"
            );
        }

        // OIDC AAL1 without TOTP enrolled -> Ok(aal1) with populated identity metadata.
        let oidc_no_2fa = stub_backend(
            SessionAssurancePolicy::PasswordRequiresSecondFactor,
            "aal1",
            "oidc",
            false,
            false,
        )
        .await;
        let WhoamiOutcome::Ok(oidc_sess) = oidc_no_2fa
            .whoami(Some("ory_kratos_session=tok"))
            .await
            .unwrap()
        else {
            panic!("expected oidc AAL1 without 2FA to pass");
        };
        assert_eq!(
            oidc_sess
                .identity
                .as_ref()
                .and_then(|i| i.has_second_factor),
            Some(false)
        );

        // Admin lookup failure fails closed (propagates Err rather than allowing through).
        let broken = stub_backend(
            SessionAssurancePolicy::PasswordRequiresSecondFactor,
            "aal1",
            "code_recovery",
            true,
            true,
        )
        .await;
        assert!(broken.whoami(Some("ory_kratos_session=tok")).await.is_err());
    }
}
