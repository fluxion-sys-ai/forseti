use std::collections::HashSet;

use anyhow::Result;
use axum::http::HeaderMap;

use super::flows::Found;
use super::{NativeBackend, errors, mail, session, store};
use crate::backend::IdentityBackend;
use crate::backend::identity::{
    Aal, BrowserSession, CourierStatus, FlowFetch, FlowHooks, FlowHooksOutcome, FlowInit, FlowKind,
    Identity, IdentityState, PasswordRemoved, PrivilegedReason, RecoveryCode, SecondFactorsReset,
    SelfServiceError, Session, SessionOrigin, WhoamiOutcome, browser_init_url,
};
use crate::flow_view::Flow;

fn not_found(id: &str) -> anyhow::Error {
    anyhow::anyhow!("identity {id} not found")
}

fn normalize_opt(value: Option<&str>) -> Option<&str> {
    value.map(str::trim).filter(|s| !s.is_empty())
}

fn validate_native_admin_fields(
    email: &str,
    first: Option<&str>,
    last: Option<&str>,
    preferred_language: Option<&str>,
) -> std::result::Result<(), crate::backend::identity::AdminIdentityError> {
    use crate::backend::identity::{AdminIdentityError, AdminValidationError};
    store::ensure_mailable(email)
        .map_err(|_| AdminIdentityError::Validation(AdminValidationError::InvalidEmail))?;
    let max = store::NAME_MAX_CHARS;
    if first.is_some_and(|s| s.chars().count() > max)
        || last.is_some_and(|s| s.chars().count() > max)
    {
        return Err(AdminIdentityError::Validation(
            AdminValidationError::NameTooLong { max },
        ));
    }
    if let Some(lang) = preferred_language
        && !lang.is_empty()
        && !crate::locale::SUPPORTED.contains(&lang)
    {
        return Err(AdminIdentityError::Validation(
            AdminValidationError::UnsupportedLanguage(lang.to_string()),
        ));
    }
    Ok(())
}

impl NativeBackend {
    async fn hash_admin_password(
        &self,
        raw: &str,
        email: &str,
    ) -> std::result::Result<String, crate::backend::identity::AdminIdentityError> {
        use crate::backend::identity::AdminIdentityError;
        crate::password_policy::check_admin_password(
            raw,
            email,
            self.settings.password_min_length,
            self.breach_check.as_ref(),
        )
        .await?;
        let hashed_password =
            crate::identity_native::password::hash(&self.hash_permits, raw.to_string())
                .await
                .map_err(|e| {
                    AdminIdentityError::Backend(anyhow::anyhow!("password hashing failed: {e}"))
                })?;
        serde_json::to_string(&crate::identity_native::password::PasswordConfig { hashed_password })
            .map_err(|e| AdminIdentityError::Backend(e.into()))
    }
}

fn no_session() -> anyhow::Error {
    anyhow::anyhow!("no live session cookie")
}

impl NativeBackend {
    /// Sets [`Identity::sole_sign_in_is_oidc`]: linked, no password, no passkey, and at most one
    /// link to a configured provider. Links to providers removed from config are no way in.
    fn with_sign_in_fact(&self, mut identity: Identity) -> Identity {
        let links = crate::settings::linked_providers::linked_provider_ids(&identity);
        let other_way_in = identity
            .credentials
            .as_ref()
            .is_some_and(|c| c.contains_key("password") || c.contains_key("passkey"));
        let usable = self.upstream.ids().filter(|p| links.contains(*p)).count();
        identity.sole_sign_in_is_oidc = Some(!links.is_empty() && !other_way_in && usable <= 1);
        identity
    }
}

impl IdentityBackend for NativeBackend {
    async fn whoami(&self, cookie: Option<&str>) -> Result<WhoamiOutcome> {
        match cookie.and_then(|c| self.session_token(c)) {
            Some(token) => session::whoami(&self.db, &token, self.session_assurance_policy).await,
            None => Ok(WhoamiOutcome::None),
        }
    }

    fn has_session_cookie(&self, headers: &HeaderMap) -> bool {
        crate::cookies::read_cookie(headers, session::cookie_name(self.https)).is_some()
    }

    fn clear_session_cookie(&self, secure: bool) -> Vec<String> {
        vec![session::clear_cookie(secure)]
    }

    async fn tear_down_session(&self, cookie: &str) {
        let Some(token) = self.session_token(cookie) else {
            return;
        };
        if let Err(e) = session::revoke_by_token(&self.db, &token).await {
            tracing::warn!(error = ?e, "native session teardown failed");
        }
    }

    async fn fetch_logout_url(&self, cookie: &str) -> Result<Option<String>> {
        Ok(self
            .current_session(Some(cookie))
            .await?
            .map(|s| self.logout_url(&s.id)))
    }

    // Flows are served by Forseti itself, so the init URL is relative.
    fn flow_init_url(&self, kind: FlowKind, init: FlowInit<'_>) -> String {
        browser_init_url("", kind, init)
    }

    async fn get_flow(&self, kind: FlowKind, flow_id: &str, cookie: &str) -> Result<FlowFetch> {
        Ok(match self.browser_flow(kind, flow_id, cookie).await? {
            Found::Ready(mut rec) => {
                let doc = self.flow_document(&mut rec, cookie).await?;
                FlowFetch::Ok(Box::new(crate::flow_json::project(&doc)))
            }
            Found::Gone { return_to } => FlowFetch::Gone { return_to },
            Found::Aal2Required => FlowFetch::PrivilegedRequired(PrivilegedReason::Aal2Required),
        })
    }

    fn registration_enabled(&self) -> bool {
        self.settings.registration_enabled
    }

    async fn verify_known_email(&self, flow: &Flow, email: &str, _cookie: &str) -> Result<()> {
        self.request_verification_for_known(&flow.id, email).await
    }

    async fn get_self_service_error(&self, error_id: &str) -> Result<Option<SelfServiceError>> {
        Ok(errors::lookup(error_id))
    }

    async fn probe_oidc_provider_ids(&self) -> Result<Vec<String>> {
        Ok(self.upstream.ids().map(str::to_string).collect())
    }

    async fn list_my_sessions(&self, cookie: Option<&str>) -> Result<Vec<Session>> {
        let current = self.current_session(cookie).await?.ok_or_else(no_session)?;
        session::live_for_identity(&self.db, &current.identity_id, Some(&current.id)).await
    }

    async fn revoke_session(&self, id: &str, cookie: Option<&str>) -> Result<()> {
        let current = self.current_session(cookie).await?.ok_or_else(no_session)?;
        if current.id == id {
            anyhow::bail!("the current session cannot be revoked here; sign out instead");
        }
        if !session::revoke(&self.db, id, Some(&current.identity_id)).await? {
            anyhow::bail!("session {id} is not one of the caller's sessions");
        }
        Ok(())
    }

    async fn revoke_other_sessions(&self, cookie: Option<&str>) -> Result<u64> {
        let current = self.current_session(cookie).await?.ok_or_else(no_session)?;
        session::revoke_all(&self.db, &current.identity_id, Some(&current.id)).await
    }

    async fn list_identity_sessions(&self, identity_id: &str) -> Result<Vec<Session>> {
        session::list_page_for_identity(&self.db, identity_id).await
    }

    async fn list_identity_sessions_all(&self, identity_id: &str) -> Result<Vec<Session>> {
        session::list_for_identity(&self.db, identity_id, None).await
    }

    async fn active_session_ids(&self, identity_id: &str) -> Result<HashSet<String>> {
        Ok(session::live_for_identity(&self.db, identity_id, None)
            .await?
            .into_iter()
            .map(|s| s.id)
            .collect())
    }

    async fn is_session_active(&self, identity_id: &str, kratos_session_id: &str) -> Result<bool> {
        session::is_live_for(&self.db, identity_id, kratos_session_id).await
    }

    async fn admin_get_session(&self, id: &str) -> Result<Session> {
        session::get(&self.db, id)
            .await?
            .ok_or_else(|| anyhow::anyhow!("session {id} not found"))
    }

    async fn admin_list_all_sessions(
        &self,
        page_size: i64,
        page_token: Option<&str>,
        active: Option<bool>,
    ) -> Result<(Vec<Session>, Option<String>)> {
        session::list_all(&self.db, page_size, page_token, active).await
    }

    async fn admin_revoke_session(&self, id: &str) -> Result<()> {
        if session::revoke(&self.db, id, None).await? {
            Ok(())
        } else {
            Err(anyhow::anyhow!("session {id} not found"))
        }
    }

    async fn admin_revoke_identity_sessions(&self, id: &str) -> Result<()> {
        session::revoke_all(&self.db, id, None).await.map(|_| ())
    }

    async fn admin_get_identity(&self, id: &str) -> Result<Identity> {
        self.admin_get_identity_optional(id)
            .await?
            .ok_or_else(|| not_found(id))
    }

    async fn admin_get_identity_optional(&self, id: &str) -> Result<Option<Identity>> {
        Ok(store::get(&self.db, id)
            .await?
            .map(|i| self.with_sign_in_fact(i)))
    }

    // Credential configs hold secrets and are never handed out, so "full" is the same view.
    async fn admin_get_identity_full(&self, id: &str) -> Result<Identity> {
        self.admin_get_identity(id).await
    }

    async fn admin_get_identity_full_optional(&self, id: &str) -> Result<Option<Identity>> {
        self.admin_get_identity_optional(id).await
    }

    async fn list_identities(
        &self,
        page_size: i64,
        page_token: Option<&str>,
        credentials_identifier: Option<&str>,
    ) -> Result<Vec<Identity>> {
        let found = store::list(&self.db, page_size, page_token, credentials_identifier).await?;
        Ok(found
            .into_iter()
            .map(|i| self.with_sign_in_fact(i))
            .collect())
    }

    async fn admin_list_identities_by_ids(&self, ids: Vec<String>) -> Result<Vec<Identity>> {
        let found = store::list_by_ids(&self.db, ids).await?;
        Ok(found
            .into_iter()
            .map(|i| self.with_sign_in_fact(i))
            .collect())
    }

    async fn admin_find_identity_by_email(&self, email: &str) -> Result<Option<(Identity, bool)>> {
        Ok(store::find_by_email(&self.db, email)
            .await?
            .map(|(i, verified)| (self.with_sign_in_fact(i), verified)))
    }

    async fn admin_create_identity_verified(
        &self,
        _schema_id: &str,
        email: &str,
        first: &str,
        last: &str,
    ) -> Result<Option<Identity>> {
        let max = store::NAME_MAX_CHARS;
        if first.chars().count() > max || last.chars().count() > max {
            anyhow::bail!("name longer than {max} characters");
        }
        Ok(
            store::create(&self.db, email, Some(first), Some(last), true)
                .await?
                .map(|i| self.with_sign_in_fact(i)),
        )
    }

    async fn admin_create_identity(
        &self,
        input: &crate::backend::identity::AdminCreateIdentity,
    ) -> std::result::Result<Identity, crate::backend::identity::AdminIdentityError> {
        use crate::backend::identity::AdminIdentityError;
        let email = input.email.trim();
        let first_name = normalize_opt(input.first_name.as_deref());
        let last_name = normalize_opt(input.last_name.as_deref());
        let preferred_language = normalize_opt(input.preferred_language.as_deref());
        validate_native_admin_fields(email, first_name, last_name, preferred_language)?;
        let password_config = match input.password.as_deref() {
            Some(pw) => Some(self.hash_admin_password(pw, email).await?),
            None => None,
        };
        let created = store::admin_create(
            &self.db,
            store::AdminWrite {
                email,
                first_name,
                last_name,
                preferred_language,
                verified: input.email_verified,
                password_config: password_config.as_deref(),
            },
        )
        .await
        .map_err(AdminIdentityError::Backend)?;
        match created {
            Some(i) => Ok(self.with_sign_in_fact(i)),
            None => Err(AdminIdentityError::EmailTaken),
        }
    }

    async fn admin_update_identity(
        &self,
        id: &str,
        input: &crate::backend::identity::AdminUpdateIdentity,
    ) -> std::result::Result<
        crate::backend::identity::AdminUpdateOutcome,
        crate::backend::identity::AdminIdentityError,
    > {
        use crate::backend::identity::{AdminIdentityError, AdminUpdateOutcome};
        let email = input.email.trim();
        let first_name = normalize_opt(input.first_name.as_deref());
        let last_name = normalize_opt(input.last_name.as_deref());
        let preferred_language = normalize_opt(input.preferred_language.as_deref());
        validate_native_admin_fields(email, first_name, last_name, preferred_language)?;
        let password_config = match input.new_password.as_deref() {
            Some(pw) => Some(self.hash_admin_password(pw, email).await?),
            None => None,
        };
        let (row, creds) = match store::admin_update(
            &self.db,
            id,
            store::AdminWrite {
                email,
                first_name,
                last_name,
                preferred_language,
                verified: input.email_verified,
                password_config: password_config.as_deref(),
            },
        )
        .await
        .map_err(AdminIdentityError::Backend)?
        {
            store::AdminUpdateResult::Updated { row, creds } => (row, creds),
            store::AdminUpdateResult::EmailTaken => return Err(AdminIdentityError::EmailTaken),
            store::AdminUpdateResult::NotFound => return Err(AdminIdentityError::NotFound),
        };
        if password_config.is_some() {
            self.queue_notice(&row, super::mail::Notice::PasswordChanged, None)
                .await;
        }
        let identity = store::to_identity(*row, creds)
            .map(|i| self.with_sign_in_fact(i))
            .map_err(AdminIdentityError::Backend)?;
        Ok(AdminUpdateOutcome {
            identity,
            sessions_revoked: true,
            verification_update_failed: false,
        })
    }

    async fn admin_set_identity_language(&self, id: &str, lang: &str) -> Result<Identity> {
        if !store::set_language(&self.db, id, lang).await? {
            return Err(not_found(id));
        }
        self.admin_get_identity(id).await
    }

    async fn admin_update_identity_state(
        &self,
        id: &str,
        state: IdentityState,
    ) -> Result<Identity> {
        store::set_state(&self.db, id, state).await?;
        self.admin_get_identity(id).await
    }

    async fn admin_set_metadata_admin_key(&self, id: &str, key: &str, value: &str) -> Result<()> {
        store::patch_metadata_admin(&self.db, id, key, Some(value))
            .await?
            .ok_or_else(|| not_found(id))
            .map(|_| ())
    }

    async fn admin_remove_metadata_admin_key(&self, id: &str, key: &str) -> Result<bool> {
        store::patch_metadata_admin(&self.db, id, key, None)
            .await?
            .ok_or_else(|| not_found(id))
    }

    async fn admin_delete_identity(&self, id: &str) -> Result<()> {
        if store::delete(&self.db, id).await? {
            Ok(())
        } else {
            Err(not_found(id))
        }
    }

    /// Also revokes the identity's sessions below AAL2. The identity's address gets a notice when
    /// anything went.
    async fn admin_reset_second_factors(&self, id: &str) -> Result<SecondFactorsReset> {
        let row = store::row_by_id(&self.db, id).await?;
        let reset = store::keys::reset_second_factors(&self.db, id).await?;
        if let Some(row) = row
            && !reset.is_empty()
        {
            self.queue_notice(&row, mail::Notice::SecondFactorRemoved, None)
                .await;
        }
        Ok(reset)
    }

    /// The identity's address gets a notice when the password went.
    async fn admin_remove_password(&self, id: &str) -> Result<Option<PasswordRemoved>> {
        if !store::remove_password(&self.db, id).await? {
            return Ok(None);
        }
        match store::row_by_id(&self.db, id).await {
            Ok(Some(row)) => {
                self.queue_notice(&row, mail::Notice::PasswordChanged, None)
                    .await;
            }
            Ok(None) => {}
            Err(e) => {
                tracing::error!(error = %e, id, "password removed, but its notice was not queued");
            }
        }
        Ok(Some(PasswordRemoved {
            sessions_revoked: true,
        }))
    }

    async fn admin_create_recovery_code(&self, identity_id: &str) -> Result<RecoveryCode> {
        self.admin_recovery_code(identity_id).await
    }

    // AAL1 like a password sign-in: whoami still asks an identity with TOTP for its second factor.
    // A never-verified identity gets none, as on the provider path.
    async fn establish_browser_session(
        &self,
        identity_id: &str,
        return_to: &str,
        origin: SessionOrigin<'_>,
    ) -> Result<BrowserSession> {
        if !store::row_by_id(&self.db, identity_id)
            .await?
            .is_some_and(|row| store::is_active(&row) && row.first_verified_at.is_some())
        {
            anyhow::bail!("identity {identity_id} is missing, inactive or never verified");
        }
        let device = session::Device {
            ip: origin.ip,
            user_agent: origin.user_agent,
        };
        let issued = self
            .issue_session(identity_id, origin.method, None, Aal::Aal1, device)
            .await?;
        Ok(BrowserSession {
            location: return_to.to_string(),
            set_cookies: vec![self.session_set_cookie(&issued.token)],
        })
    }

    /// `true` for a session that is no longer live.
    async fn vouched_by_saml_only(&self, session_id: &str) -> Result<bool> {
        let live = session::find_live(&self.db, session_id).await?;
        Ok(live.is_none_or(|s| session::saml_only(&s)))
    }

    async fn list_identity_schemas(&self) -> Result<Vec<String>> {
        Ok(vec!["default".to_string()])
    }

    async fn run_flow_hooks(&self, hooks: FlowHooks<'_>) -> Result<FlowHooksOutcome> {
        self.run_external_hooks(hooks).await
    }

    // Capped at `page_size` like Kratos's first-page count.
    async fn courier_backlog(&self, status: CourierStatus, page_size: i64) -> Result<u64> {
        let state = match status {
            CourierStatus::Queued => mail::state::QUEUED,
            CourierStatus::Abandoned => mail::state::ABANDONED,
        };
        self.count_mail(state, page_size).await
    }

    async fn health_alive(&self) -> Result<()> {
        Ok(())
    }

    async fn health_ready(&self) -> Result<()> {
        self.db.ping().await
    }

    async fn version(&self) -> Result<String> {
        Ok(format!("native {}", crate::web::FORSETI_VERSION))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn answers_the_methods_without_storage() {
        let backend = NativeBackend::for_test(&crate::db::test_pool().await);
        backend.health_alive().await.expect("alive");
        backend.health_ready().await.expect("ready");
        assert!(backend.version().await.unwrap().starts_with("native "));
        assert_eq!(backend.list_identity_schemas().await.unwrap(), ["default"]);
        assert!(backend.probe_oidc_provider_ids().await.unwrap().is_empty());
        assert_eq!(
            backend.flow_init_url(
                FlowKind::Login,
                FlowInit {
                    aal: Some("aal2"),
                    ..Default::default()
                }
            ),
            "/self-service/login/browser?aal=aal2"
        );
    }

    const ORIGIN: SessionOrigin<'static> = SessionOrigin {
        method: "saml",
        ip: Some(std::net::IpAddr::V4(std::net::Ipv4Addr::new(192, 0, 2, 9))),
        user_agent: Some("Mozilla/5.0 sso"),
    };

    fn cookie_header(set_cookie: &str) -> String {
        set_cookie.split(';').next().unwrap().to_string()
    }

    #[tokio::test]
    async fn the_dashboard_badges_read_the_second_factor_fact() {
        use super::store::keys::{KeyKind, plant};
        use crate::dashboard::second_factor_badges;
        let db = crate::db::test_pool().await;
        let backend = NativeBackend::for_test(&db);
        let id = store::create(&db, "badge@x.test", None, None, true)
            .await
            .unwrap()
            .unwrap()
            .id;
        let badges =
            async || second_factor_badges(&backend.admin_get_identity_full(&id).await.unwrap());
        plant(&db, &id, KeyKind::Passkey).await;
        assert_eq!(
            badges().await,
            (false, false),
            "a passkey is no second factor"
        );
        plant(&db, &id, KeyKind::Webauthn).await;
        assert_eq!(badges().await, (true, true));
        assert!(
            store::insert_credential(&db, &id, "lookup_secret", "{}")
                .await
                .unwrap()
        );
        assert_eq!(badges().await, (true, false));
    }

    #[tokio::test]
    async fn an_established_browser_session_is_an_aal1_session_cookie_for_return_to() {
        let db = crate::db::test_pool().await;
        let backend = NativeBackend::for_test(&db);
        let id = store::create(&db, "sso@x.test", None, None, true)
            .await
            .unwrap()
            .unwrap()
            .id;
        let established = backend
            .establish_browser_session(&id, "/", ORIGIN)
            .await
            .unwrap();
        assert_eq!(established.location, "/");
        let [set_cookie] = established.set_cookies.as_slice() else {
            panic!("one cookie expected: {:?}", established.set_cookies);
        };
        let token = cookie_header(set_cookie)
            .strip_prefix("forseti_session=")
            .unwrap()
            .to_string();
        assert_eq!(set_cookie, &backend.session_set_cookie(&token));
        let WhoamiOutcome::Ok(s) = backend
            .whoami(Some(&cookie_header(set_cookie)))
            .await
            .unwrap()
        else {
            panic!("the cookie carries a session");
        };
        assert_eq!(s.authenticator_assurance_level, Some(Aal::Aal1));
        let [method] = s.authentication_methods.as_deref().unwrap() else {
            panic!("one method expected");
        };
        assert_eq!(method.method.as_deref(), Some("saml"));
        assert_eq!(method.provider, None);
        let device = &s.devices.as_deref().unwrap()[0];
        assert_eq!(device.ip_address.as_deref(), Some("192.0.2.9"));
        assert_eq!(device.user_agent.as_deref(), Some("Mozilla/5.0 sso"));

        super::super::test_support::plant_totp(&backend, &id).await;
        assert!(matches!(
            backend
                .whoami(Some(&cookie_header(set_cookie)))
                .await
                .unwrap(),
            WhoamiOutcome::InsufficientAal
        ));
    }

    #[tokio::test]
    async fn no_browser_session_for_a_missing_inactive_or_never_verified_identity() {
        let db = crate::db::test_pool().await;
        let backend = NativeBackend::for_test(&db);
        let missing = "00000000-0000-4000-8000-000000000000";
        assert!(
            backend
                .establish_browser_session(missing, "/", ORIGIN)
                .await
                .is_err()
        );
        let id = store::create(&db, "off@x.test", None, None, true)
            .await
            .unwrap()
            .unwrap()
            .id;
        store::set_state(&db, &id, IdentityState::Inactive)
            .await
            .unwrap();
        assert!(
            backend
                .establish_browser_session(&id, "/", ORIGIN)
                .await
                .is_err()
        );
        let never_verified = store::create(&db, "new@x.test", None, None, false)
            .await
            .unwrap()
            .unwrap()
            .id;
        assert!(
            backend
                .establish_browser_session(&never_verified, "/", ORIGIN)
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn missing_identity_is_none_for_optional_lookups_and_err_elsewhere() {
        let backend = NativeBackend::for_test(&crate::db::test_pool().await);
        let id = "00000000-0000-4000-8000-000000000000";
        assert!(
            backend
                .admin_get_identity_optional(id)
                .await
                .unwrap()
                .is_none()
        );
        assert!(
            backend
                .admin_get_identity_full_optional(id)
                .await
                .unwrap()
                .is_none()
        );
        assert!(
            backend
                .admin_find_identity_by_email("x@x.test")
                .await
                .unwrap()
                .is_none()
        );
        assert!(backend.admin_get_identity(id).await.is_err());
        assert!(backend.admin_get_identity_full(id).await.is_err());
        assert!(backend.admin_set_identity_language(id, "de").await.is_err());
        assert!(
            backend
                .admin_update_identity_state(id, IdentityState::Inactive)
                .await
                .is_err()
        );
        assert!(
            backend
                .admin_set_metadata_admin_key(id, "k", "v")
                .await
                .is_err()
        );
        assert!(
            backend
                .admin_remove_metadata_admin_key(id, "k")
                .await
                .is_err()
        );
        assert!(backend.admin_delete_identity(id).await.is_err());
    }

    #[tokio::test]
    async fn find_by_email_reports_the_verified_flag() {
        let db = crate::db::test_pool().await;
        let backend = NativeBackend::for_test(&db);
        let verified = store::create(&db, "V@x.test", None, None, true)
            .await
            .unwrap()
            .unwrap();
        store::create(&db, "u@x.test", None, None, false)
            .await
            .unwrap()
            .unwrap();
        let (found, is_verified) = backend
            .admin_find_identity_by_email("v@X.test")
            .await
            .unwrap()
            .unwrap();
        assert_eq!((found.id, is_verified), (verified.id, true));
        let (_, is_verified) = backend
            .admin_find_identity_by_email("u@x.test")
            .await
            .unwrap()
            .unwrap();
        assert!(!is_verified);
    }

    #[tokio::test]
    async fn find_by_email_reports_a_non_ascii_address_verified_in_any_case() {
        let db = crate::db::test_pool().await;
        let backend = NativeBackend::for_test(&db);
        let created = store::create(&db, "Ärger@Ü.test", None, None, true)
            .await
            .unwrap()
            .unwrap();
        let (found, is_verified) = backend
            .admin_find_identity_by_email("ärger@ü.test")
            .await
            .unwrap()
            .unwrap();
        assert_eq!((found.id, is_verified), (created.id, true));
    }

    #[tokio::test]
    async fn state_change_returns_the_updated_identity() {
        let db = crate::db::test_pool().await;
        let backend = NativeBackend::for_test(&db);
        let created = store::create(&db, "s@x.test", None, None, true)
            .await
            .unwrap()
            .unwrap();
        let disabled = backend
            .admin_update_identity_state(&created.id, IdentityState::Inactive)
            .await
            .unwrap();
        assert_eq!(disabled.state, Some(IdentityState::Inactive));
        let lang = backend
            .admin_set_identity_language(&created.id, "th")
            .await
            .unwrap();
        assert_eq!(lang.state, Some(IdentityState::Inactive));
        assert_eq!(lang.traits.unwrap()["preferred_language"], "th");
    }

    #[tokio::test]
    async fn admin_create_identity_works_with_closed_registration_and_validates_inputs() {
        use crate::backend::identity::{AdminCreateIdentity, AdminIdentityError};

        let db = crate::db::test_pool().await;
        let mut cfg = crate::config::AppConfig::test_fixture();
        cfg.identity.registration_enabled = false;
        cfg.identity.password_breach_check = false;
        let backend = NativeBackend::new(&cfg, &db, &crate::secrets::Secrets::single(&[0x42; 32]));

        // Passwordless verified create works even when self-registration is closed.
        let created = backend
            .admin_create_identity(&AdminCreateIdentity {
                schema_id: "default".into(),
                email: "ops-user@example.test".into(),
                email_verified: true,
                first_name: Some("Ada".into()),
                last_name: Some("Lovelace".into()),
                preferred_language: Some("zh".into()),
                traits: serde_json::json!({}),
                password: None,
            })
            .await
            .unwrap();
        assert_eq!(created.has_password, Some(false));
        assert!(created.verifiable_addresses.as_ref().unwrap()[0].verified);
        assert_eq!(created.traits.as_ref().unwrap()["preferred_language"], "zh");

        // Duplicate email (case-insensitive) -> EmailTaken.
        let dup = backend
            .admin_create_identity(&AdminCreateIdentity {
                schema_id: "default".into(),
                email: "OPS-USER@example.test".into(),
                email_verified: true,
                first_name: None,
                last_name: None,
                preferred_language: None,
                traits: serde_json::json!({}),
                password: None,
            })
            .await;
        assert!(matches!(dup, Err(AdminIdentityError::EmailTaken)));

        // Too-short password -> structured Validation error.
        let weak = backend
            .admin_create_identity(&AdminCreateIdentity {
                schema_id: "default".into(),
                email: "weak@example.test".into(),
                email_verified: false,
                first_name: None,
                last_name: None,
                preferred_language: None,
                traits: serde_json::json!({}),
                password: Some("short".into()),
            })
            .await;
        assert!(matches!(
            weak,
            Err(AdminIdentityError::Validation(
                crate::backend::identity::AdminValidationError::PasswordTooShort { .. }
            ))
        ));

        // Valid password + unverified email creates password credential.
        let with_pw = backend
            .admin_create_identity(&AdminCreateIdentity {
                schema_id: "default".into(),
                email: "pw-user@example.test".into(),
                email_verified: false,
                first_name: None,
                last_name: None,
                preferred_language: None,
                traits: serde_json::json!({}),
                password: Some("CorrectHorseBatteryStaple!99".into()),
            })
            .await
            .unwrap();
        assert_eq!(with_pw.has_password, Some(true));
        assert!(!with_pw.verifiable_addresses.as_ref().unwrap()[0].verified);
    }

    #[tokio::test]
    async fn admin_update_identity_edits_fields_toggles_verification_and_resets_password() {
        use crate::backend::identity::{
            AdminCreateIdentity, AdminIdentityError, AdminUpdateIdentity,
        };

        let db = crate::db::test_pool().await;
        let mut cfg = crate::config::AppConfig::test_fixture();
        cfg.identity.password_breach_check = false;
        let backend = NativeBackend::new(&cfg, &db, &crate::secrets::Secrets::single(&[0x42; 32]));

        let created = backend
            .admin_create_identity(&AdminCreateIdentity {
                schema_id: "default".into(),
                email: "edit-me@example.test".into(),
                email_verified: false,
                first_name: Some("Old".into()),
                last_name: Some("Name".into()),
                preferred_language: Some("en".into()),
                traits: serde_json::json!({}),
                password: None,
            })
            .await
            .unwrap();

        let other = backend
            .admin_create_identity(&AdminCreateIdentity {
                schema_id: "default".into(),
                email: "taken@example.test".into(),
                email_verified: true,
                first_name: None,
                last_name: None,
                preferred_language: None,
                traits: serde_json::json!({}),
                password: None,
            })
            .await
            .unwrap();
        assert_ne!(created.id, other.id);

        // Colliding email returns EmailTaken.
        let collision = backend
            .admin_update_identity(
                &created.id,
                &AdminUpdateIdentity {
                    schema_id: None,
                    email: "TAKEN@example.test".into(),
                    email_verified: true,
                    first_name: None,
                    last_name: None,
                    preferred_language: None,
                    traits: serde_json::json!({}),
                    new_password: None,
                },
            )
            .await;
        assert!(matches!(collision, Err(AdminIdentityError::EmailTaken)));

        // Seed a recovery code plus a pending self-service verification flow and flow-bound code
        // before changing the email and verify the email change deletes all of them.
        let _old_email_code = backend
            .admin_create_recovery_code(&created.id)
            .await
            .unwrap();
        let verify_flow_id = uuid::Uuid::new_v4().to_string();
        let verify_code_id = uuid::Uuid::new_v4().to_string();
        async {
            let id = created.id.clone();
            let fid = verify_flow_id.clone();
            let cid = verify_code_id.clone();
            let now = crate::db::now_rfc3339();
            Ok::<_, anyhow::Error>(crate::db_interact!(&db, |c| {
                use crate::schema::{identity_codes, identity_flows};
                use diesel::prelude::*;
                diesel::insert_into(identity_flows::table)
                    .values((
                        identity_flows::id.eq(&fid),
                        identity_flows::kind
                            .eq(crate::backend::identity::FlowKind::Verification.path_segment()),
                        identity_flows::state.eq("sent_email"),
                        identity_flows::identity_id.eq(Some(&id)),
                        identity_flows::refresh.eq(0),
                        identity_flows::request_url.eq("http://localhost:3000/verification"),
                        identity_flows::context.eq("{}"),
                        identity_flows::version.eq(0),
                        identity_flows::issued_at.eq(&now),
                        identity_flows::expires_at.eq("2099-01-01T00:00:00Z"),
                    ))
                    .execute(c)?;
                diesel::insert_into(identity_codes::table)
                    .values((
                        identity_codes::id.eq(&cid),
                        identity_codes::flow_id.eq(&fid),
                        identity_codes::purpose.eq("verification"),
                        identity_codes::identity_id.eq(Option::<&str>::None),
                        identity_codes::address.eq("unverified@example.test"),
                        identity_codes::code_mac.eq("mac"),
                        identity_codes::attempts.eq(0),
                        identity_codes::expires_at.eq("2099-01-01T00:00:00Z"),
                        identity_codes::created_at.eq(&now),
                    ))
                    .execute(c)
            })?)
        }
        .await
        .unwrap();

        // Flip verified false -> true, update email/name/lang without setting password.
        let out = backend
            .admin_update_identity(
                &created.id,
                &AdminUpdateIdentity {
                    schema_id: None,
                    email: "renamed@example.test".into(),
                    email_verified: true,
                    first_name: Some("New".into()),
                    last_name: Some("Person".into()),
                    preferred_language: Some("de".into()),
                    traits: serde_json::json!({}),
                    new_password: None,
                },
            )
            .await
            .unwrap();
        assert_eq!(
            out.identity.traits.as_ref().unwrap()["email"],
            "renamed@example.test"
        );
        assert!(out.identity.verifiable_addresses.as_ref().unwrap()[0].verified);
        assert_eq!(out.identity.has_password, Some(false));
        assert_eq!(
            out.identity.traits.as_ref().unwrap()["preferred_language"],
            "de"
        );
        let (codes_after_rename, flow_codes_after_rename, verify_flows_after_rename): (
            i64,
            i64,
            i64,
        ) = async {
            let id = created.id.clone();
            let fid = verify_flow_id.clone();
            Ok::<_, anyhow::Error>(crate::db_interact!(&db, |c| {
                use crate::schema::{identity_codes, identity_flows};
                use diesel::prelude::*;
                let id_codes = identity_codes::table
                    .filter(identity_codes::identity_id.eq(&id))
                    .count()
                    .get_result(c)?;
                let fl_codes = identity_codes::table
                    .filter(identity_codes::flow_id.eq(&fid))
                    .count()
                    .get_result(c)?;
                let flows = identity_flows::table
                    .filter(identity_flows::id.eq(&fid))
                    .count()
                    .get_result(c)?;
                Ok::<_, diesel::result::Error>((id_codes, fl_codes, flows))
            })?)
        }
        .await
        .unwrap();
        assert_eq!(
            codes_after_rename, 0,
            "changing email should retire identity-bound codes"
        );
        assert_eq!(
            flow_codes_after_rename, 0,
            "changing email should delete verification flow-bound codes"
        );
        assert_eq!(
            verify_flows_after_rename, 0,
            "changing email should delete pending verification flows"
        );

        // Establish a live session and an active recovery code, record a password failure,
        // then reset password and verify session revocation, failure-counter reset,
        // sign-in code retirement, and notice queueing.
        let sess = backend
            .establish_browser_session(&created.id, "/", ORIGIN)
            .await
            .unwrap();
        let active_before = backend.active_session_ids(&created.id).await.unwrap();
        assert_eq!(active_before.len(), 1);
        assert!(!sess.set_cookies.is_empty());

        let _recovery = backend
            .admin_create_recovery_code(&created.id)
            .await
            .unwrap();
        let now = crate::db::now_rfc3339();
        async {
            let id = created.id.clone();
            let now = now.clone();
            Ok::<_, anyhow::Error>(crate::db_interact!(&db, |c| {
                use crate::schema::identity_auth_failures;
                use diesel::prelude::*;
                diesel::insert_into(identity_auth_failures::table)
                    .values((
                        identity_auth_failures::identity_id.eq(&id),
                        identity_auth_failures::authenticator.eq("password"),
                        identity_auth_failures::failures.eq(12),
                        identity_auth_failures::updated_at.eq(&now),
                    ))
                    .execute(c)
            })?)
        }
        .await
        .unwrap();

        let reset = backend
            .admin_update_identity(
                &created.id,
                &AdminUpdateIdentity {
                    schema_id: None,
                    email: "renamed@example.test".into(),
                    email_verified: true,
                    first_name: Some("New".into()),
                    last_name: Some("Person".into()),
                    preferred_language: Some("de".into()),
                    traits: serde_json::json!({}),
                    new_password: Some("BrandNewSecretPassword!88".into()),
                },
            )
            .await
            .unwrap();
        assert!(reset.sessions_revoked);
        assert_eq!(reset.identity.has_password, Some(true));
        let active_after = backend.active_session_ids(&created.id).await.unwrap();
        assert!(active_after.is_empty());

        let (fail_rows, remaining_codes, outbox_rows): (i64, i64, i64) = async {
            let id = created.id.clone();
            Ok::<_, anyhow::Error>(crate::db_interact!(&db, |c| {
                use crate::schema::{identity_auth_failures, identity_codes, identity_mail_outbox};
                use diesel::prelude::*;
                let fails = identity_auth_failures::table
                    .filter(identity_auth_failures::identity_id.eq(&id))
                    .filter(identity_auth_failures::authenticator.eq("password"))
                    .count()
                    .get_result(c)?;
                let codes = identity_codes::table
                    .filter(identity_codes::identity_id.eq(&id))
                    .count()
                    .get_result(c)?;
                let mail = identity_mail_outbox::table
                    .filter(identity_mail_outbox::recipient.eq("renamed@example.test"))
                    .count()
                    .get_result(c)?;
                Ok::<_, diesel::result::Error>((fails, codes, mail))
            })?)
        }
        .await
        .unwrap();
        assert_eq!(fail_rows, 0, "password failure counter should be cleared");
        assert_eq!(remaining_codes, 0, "recovery/login codes should be retired");
        assert_eq!(outbox_rows, 1, "password-changed notice should be queued");

        // Verify stored password hash authenticates with the newly set password and rejects wrong ones.
        let (phc1, ver1) = stored_password_hash(&db, &created.id).await;
        assert_eq!(ver1, 0);
        assert!(
            crate::identity_native::password::verify(
                &backend.hash_permits,
                "BrandNewSecretPassword!88".into(),
                Some(phc1.clone()),
            )
            .await
            .unwrap()
        );
        assert!(
            !crate::identity_native::password::verify(
                &backend.hash_permits,
                "WrongSecretPassword!00".into(),
                Some(phc1),
            )
            .await
            .unwrap()
        );

        // Reset password a second time when a password credential already exists to exercise the
        // UPDATE identity_credentials branch (`updated_cred > 0`) and version bump.
        let rotated = backend
            .admin_update_identity(
                &created.id,
                &AdminUpdateIdentity {
                    schema_id: None,
                    email: "renamed@example.test".into(),
                    email_verified: true,
                    first_name: Some("New".into()),
                    last_name: Some("Person".into()),
                    preferred_language: Some("de".into()),
                    traits: serde_json::json!({}),
                    new_password: Some("SecondRotatedPassword!99".into()),
                },
            )
            .await
            .unwrap();
        assert!(rotated.sessions_revoked);
        assert_eq!(rotated.identity.has_password, Some(true));
        let (phc2, ver2) = stored_password_hash(&db, &created.id).await;
        assert_eq!(ver2, 1, "updating an existing password should bump version");
        assert!(
            crate::identity_native::password::verify(
                &backend.hash_permits,
                "SecondRotatedPassword!99".into(),
                Some(phc2.clone()),
            )
            .await
            .unwrap()
        );
        assert!(
            !crate::identity_native::password::verify(
                &backend.hash_permits,
                "BrandNewSecretPassword!88".into(),
                Some(phc2.clone()),
            )
            .await
            .unwrap()
        );

        // Blank-password profile edit on a password-bearing account must preserve the existing
        // password credential and keep live browser sessions alive.
        let _live_sess = backend
            .establish_browser_session(&created.id, "/", ORIGIN)
            .await
            .unwrap();
        let active_before_blank = backend.active_session_ids(&created.id).await.unwrap();
        assert_eq!(active_before_blank.len(), 1);
        let profile_only = backend
            .admin_update_identity(
                &created.id,
                &AdminUpdateIdentity {
                    schema_id: None,
                    email: "renamed@example.test".into(),
                    email_verified: true,
                    first_name: Some("UpdatedName".into()),
                    last_name: Some("Person".into()),
                    preferred_language: Some("de".into()),
                    traits: serde_json::json!({}),
                    new_password: None,
                },
            )
            .await
            .unwrap();
        assert_eq!(profile_only.identity.has_password, Some(true));
        assert_eq!(
            backend.active_session_ids(&created.id).await.unwrap(),
            active_before_blank,
            "blank-password edit must not revoke live sessions"
        );
        let (phc_after_blank, ver_after_blank) = stored_password_hash(&db, &created.id).await;
        assert_eq!(ver_after_blank, ver2);
        assert!(
            crate::identity_native::password::verify(
                &backend.hash_permits,
                "SecondRotatedPassword!99".into(),
                Some(phc_after_blank),
            )
            .await
            .unwrap()
        );

        // Missing identity -> NotFound.
        let missing = backend
            .admin_update_identity(
                "00000000-0000-4000-8000-000000000000",
                &AdminUpdateIdentity {
                    schema_id: None,
                    email: "nobody@example.test".into(),
                    email_verified: false,
                    first_name: None,
                    last_name: None,
                    preferred_language: None,
                    traits: serde_json::json!({}),
                    new_password: None,
                },
            )
            .await;
        assert!(matches!(missing, Err(AdminIdentityError::NotFound)));
    }

    #[tokio::test]
    async fn unverified_admin_created_identity_verifies_in_place_without_wiping_credentials() {
        use crate::backend::identity::AdminCreateIdentity;

        let db = crate::db::test_pool().await;
        let mut cfg = crate::config::AppConfig::test_fixture();
        cfg.identity.password_breach_check = false;
        let backend = NativeBackend::new(&cfg, &db, &crate::secrets::Secrets::single(&[0x42; 32]));

        let created = backend
            .admin_create_identity(&AdminCreateIdentity {
                schema_id: "default".into(),
                email: "onboard@example.test".into(),
                email_verified: false,
                first_name: Some("Grace".into()),
                last_name: Some("Hopper".into()),
                preferred_language: Some("fr".into()),
                traits: serde_json::json!({}),
                password: Some("InitialOnboardPassword!77".into()),
            })
            .await
            .unwrap();
        assert_eq!(created.has_password, Some(true));
        assert!(!created.verifiable_addresses.as_ref().unwrap()[0].verified);
        assert_eq!(created.ever_verified, Some(false));
        assert!(created.is_admin_provisioned());

        // Unauthenticated `/verification` or `/recovery` enters `verify_recovered`.
        let (verified_row, reset) =
            store::verify_recovered(&db, &created.id, "onboard@example.test", false)
                .await
                .unwrap()
                .expect("identity verified in place");
        assert!(reset.is_none(), "admin-created account must not be wiped");
        assert_eq!(verified_row.id, created.id);
        assert_eq!(verified_row.first_name.as_deref(), Some("Grace"));
        assert_eq!(verified_row.last_name.as_deref(), Some("Hopper"));
        assert_eq!(verified_row.preferred_language.as_deref(), Some("fr"));
        assert!(verified_row.email_verified_at.is_some());
        assert!(verified_row.first_verified_at.is_some());

        // Initial admin-provisioned password credential survived verification and still verifies.
        let (phc, _) = stored_password_hash(&db, &created.id).await;
        assert!(
            crate::identity_native::password::verify(
                &backend.hash_permits,
                "InitialOnboardPassword!77".into(),
                Some(phc),
            )
            .await
            .unwrap()
        );

        // Editing a never-verified self-registered account while keeping email_verified = false
        // must NOT retroactively stamp admin_provisioned, so pre-hijacking defenses (verify_recovered
        // reset, /claim-email, and unverified-prune) stay intact.
        let self_reg = store::create(
            &db,
            "selfreg-unv@example.test",
            Some("Self"),
            Some("Reg"),
            false,
        )
        .await
        .unwrap()
        .expect("free email");
        let edited = backend
            .admin_update_identity(
                &self_reg.id,
                &crate::backend::identity::AdminUpdateIdentity {
                    schema_id: None,
                    email: "selfreg-unv@example.test".into(),
                    email_verified: false,
                    first_name: Some("Self".into()),
                    last_name: Some("Edited".into()),
                    preferred_language: None,
                    traits: serde_json::json!({}),
                    new_password: None,
                },
            )
            .await
            .unwrap();
        assert!(!edited.identity.is_admin_provisioned());
        let (verified_self, self_reset) =
            store::verify_recovered(&db, &self_reg.id, "selfreg-unv@example.test", false)
                .await
                .unwrap()
                .expect("verified via reset");
        assert!(
            self_reset.is_some(),
            "never-verified self-registered account must still reset on verify_recovered"
        );
        assert_ne!(verified_self.id, self_reg.id);
    }

    async fn stored_password_hash(db: &crate::db::DbPool, id: &str) -> (String, i32) {
        let id = id.to_string();
        let raw: (String, i32) = async {
            Ok::<_, anyhow::Error>(crate::db_interact!(db, |c| {
                use crate::schema::identity_credentials;
                use diesel::prelude::*;
                identity_credentials::table
                    .filter(identity_credentials::identity_id.eq(&id))
                    .filter(identity_credentials::kind.eq("password"))
                    .select((identity_credentials::config, identity_credentials::version))
                    .first(c)
            })?)
        }
        .await
        .unwrap();
        let cfg: crate::identity_native::password::PasswordConfig =
            serde_json::from_str(&raw.0).unwrap();
        (cfg.hashed_password, raw.1)
    }
}
