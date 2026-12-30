use std::sync::{Arc, Mutex};

use axum::extract::State;
use axum::http::{HeaderMap, Uri, header};
use axum::response::{IntoResponse, Response};

use super::{OAuthConsentForm, oauth_consent_submit};
use crate::audit::AuditCtx;
use crate::csrf::CsrfForm;
use crate::extractors::OptionalSession;
use crate::page_chrome::ReqLocale;
use crate::state::AppState;

const AUTH: &str = "https://hydra.example.com/oauth2/auth?client_id=c&response_type=code";
const CONSENT: &str = "GET /admin/oauth2/auth/requests/consent";

/// State whose Hydra admin serves one consent request for `alice`, and whose Kratos admin
/// knows every id as `<id>@kratos.test`; both record every call.
async fn state(client_id: &str, request_url: &str) -> (AppState, Arc<Mutex<Vec<String>>>) {
    let calls = Arc::new(Mutex::new(Vec::new()));
    let consent = serde_json::json!({
        "subject": "alice",
        "request_url": request_url,
        "client": { "client_id": client_id },
        "redirect_to": "https://app.example/cb",
    });
    let seen = calls.clone();
    let app = axum::Router::new().fallback(move |req: axum::extract::Request| {
        let seen = seen.clone();
        let consent = consent.clone();
        async move {
            let path = req.uri().path();
            seen.lock()
                .unwrap()
                .push(format!("{} {path}", req.method()));
            let body = match path.strip_prefix("/admin/identities/") {
                Some(id) => serde_json::json!({
                    "id": id,
                    "schema_id": "default",
                    "schema_url": "",
                    "traits": { "email": format!("{id}@kratos.test") },
                }),
                None => consent,
            };
            axum::Json(body).into_response()
        }
    });
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let mut cfg = crate::config::AppConfig::test_fixture();
    #[cfg(feature = "identity-ory")]
    {
        cfg.kratos.public_url.clone_from(&base);
        cfg.kratos.admin_url.clone_from(&base);
    }
    cfg.hydra.admin_url = base;
    let db = crate::db::test_pool().await;
    let identity =
        crate::backend::build_identity(&cfg, &db, &crate::secrets::Secrets::single(&[0x42; 32]));
    (AppState::for_test(cfg, db, identity, &[0x42; 32]), calls)
}

fn alice() -> OptionalSession {
    OptionalSession::Ok {
        session: Box::default(),
        identity_id: "alice".to_string(),
        email: "alice@example.com".to_string(),
    }
}

async fn submit(state: &AppState, decision: &str) -> Response {
    oauth_consent_submit(
        State(state.clone()),
        Uri::from_static("/oauth/consent"),
        HeaderMap::new(),
        alice(),
        AuditCtx::default(),
        ReqLocale(crate::locale::default_locale()),
        CsrfForm(OAuthConsentForm {
            consent_challenge: "ch".to_string(),
            decision: decision.to_string(),
            grant_scope: Vec::new(),
            grant_claim_scope: Vec::new(),
            remember: None,
            remember_account: None,
        }),
    )
    .await
}

fn location(resp: &Response) -> &str {
    resp.headers()[header::LOCATION].to_str().unwrap()
}

#[tokio::test]
async fn a_device_consent_refuses_the_account_switch_and_keeps_its_challenge() {
    let device = "https://hydra.example.com/oauth2/device/verify?device_challenge=x";
    for (client_id, request_url) in [("c", device), ("forseti-linux-pam", AUTH)] {
        let (state, calls) = state(client_id, request_url).await;
        let resp = submit(&state, "switch_account").await;
        assert_eq!(location(&resp), "/error", "{client_id}");
        assert_eq!(*calls.lock().unwrap(), [CONSENT], "{client_id}");
    }

    let (state, _) = state("c", AUTH).await;
    let resp = submit(&state, "switch_account").await;
    let to = location(&resp);
    assert!(
        to.starts_with("https://hydra.example.com/oauth2/auth?") && to.contains("prompt=login"),
        "{to}"
    );
}

#[tokio::test]
async fn consent_submit_enforces_session_assurance_policy_on_accept_but_allows_deny() {
    use crate::backend::identity::{Aal, AuthMethod, Session};
    use crate::config::SessionAssurancePolicy;

    let make_session = |method: &str, aal: Aal| OptionalSession::Ok {
        session: Box::new(Session {
            id: "sid-1".into(),
            active: Some(true),
            authenticator_assurance_level: Some(aal),
            authentication_methods: Some(vec![AuthMethod {
                method: Some(method.into()),
                aal: Some(aal),
                ..AuthMethod::default()
            }]),
            ..Default::default()
        }),
        identity_id: "alice".to_string(),
        email: "alice@example.com".to_string(),
    };

    let (mut st, calls) = state("c", AUTH).await;
    let mut cfg = (*st.cfg).clone();
    cfg.auth.session_assurance_policy = SessionAssurancePolicy::PasswordRequiresSecondFactor;
    st.cfg = Arc::new(cfg);

    // Password-only AAL1 cannot accept consent -> redirected to AAL2 step-up.
    let resp = oauth_consent_submit(
        State(st.clone()),
        Uri::from_static("/oauth/consent"),
        HeaderMap::new(),
        make_session("password", Aal::Aal1),
        AuditCtx::default(),
        ReqLocale(crate::locale::default_locale()),
        CsrfForm(OAuthConsentForm {
            consent_challenge: "ch".to_string(),
            decision: "accept".to_string(),
            grant_scope: Vec::new(),
            grant_claim_scope: Vec::new(),
            remember: None,
            remember_account: None,
        }),
    )
    .await;
    assert_eq!(
        location(&resp),
        "/login?aal=aal2&return_to=%2Foauth%2Fconsent%3Fconsent_challenge%3Dch"
    );
    assert_eq!(*calls.lock().unwrap(), [CONSENT]);

    // Password-only AAL1 can still deny consent.
    let resp = oauth_consent_submit(
        State(st.clone()),
        Uri::from_static("/oauth/consent"),
        HeaderMap::new(),
        make_session("password", Aal::Aal1),
        AuditCtx::default(),
        ReqLocale(crate::locale::default_locale()),
        CsrfForm(OAuthConsentForm {
            consent_challenge: "ch".to_string(),
            decision: "deny".to_string(),
            grant_scope: Vec::new(),
            grant_claim_scope: Vec::new(),
            remember: None,
            remember_account: None,
        }),
    )
    .await;
    assert_ne!(resp.status(), axum::http::StatusCode::SEE_OTHER);
    assert!(
        calls.lock().unwrap().iter().any(|c| c.contains("/reject")),
        "{:?}",
        *calls.lock().unwrap()
    );

    // UpstreamError on consent submit rejects with `temporarily_unavailable` instead of `/error`.
    let reject_bodies: Arc<Mutex<Vec<serde_json::Value>>> = Arc::new(Mutex::new(Vec::new()));
    let reject_bodies_cl = reject_bodies.clone();
    let hydra_err_app = axum::Router::new().fallback(move |req: axum::extract::Request| {
        let reject_bodies = reject_bodies_cl.clone();
        async move {
            let path = req.uri().path().to_string();
            let raw = axum::body::to_bytes(req.into_body(), 64 * 1024)
                .await
                .unwrap();
            if path.ends_with("/reject") {
                let parsed: serde_json::Value = serde_json::from_slice(&raw).unwrap_or_default();
                reject_bodies.lock().unwrap().push(parsed);
            }
            axum::Json(serde_json::json!({
                "subject": "alice",
                "request_url": AUTH,
                "client": { "client_id": "c" },
                "redirect_to": "https://app.example/cb",
            }))
            .into_response()
        }
    });
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let hydra_err_base = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, hydra_err_app).await.unwrap() });
    let mut err_cfg = crate::config::AppConfig::test_fixture();
    err_cfg.hydra.admin_url = hydra_err_base;
    err_cfg.auth.session_assurance_policy = SessionAssurancePolicy::PasswordRequiresSecondFactor;
    let err_db = crate::db::test_pool().await;
    let err_identity = crate::backend::build_identity(
        &err_cfg,
        &err_db,
        &crate::secrets::Secrets::single(&[0x42; 32]),
    );
    let err_st = AppState::for_test(err_cfg, err_db, err_identity, &[0x42; 32]);
    let resp = oauth_consent_submit(
        State(err_st),
        Uri::from_static("/oauth/consent"),
        HeaderMap::new(),
        OptionalSession::UpstreamError,
        AuditCtx::default(),
        ReqLocale(crate::locale::default_locale()),
        CsrfForm(OAuthConsentForm {
            consent_challenge: "ch".to_string(),
            decision: "accept".to_string(),
            grant_scope: Vec::new(),
            grant_claim_scope: Vec::new(),
            remember: None,
            remember_account: None,
        }),
    )
    .await;
    assert_ne!(resp.status(), axum::http::StatusCode::SEE_OTHER);
    let captured = reject_bodies.lock().unwrap();
    assert_eq!(captured.len(), 1, "{captured:?}");
    assert_eq!(
        captured[0]["error"],
        serde_json::json!("temporarily_unavailable"),
        "{captured:?}"
    );
}

#[tokio::test]
async fn consent_get_enforces_session_assurance_policy_for_auto_grant_and_prompt_none() {
    use axum::extract::Query;

    use super::{OAuthConsentQuery, oauth_consent};
    use crate::backend::identity::{Aal, AuthMethod, Session};
    use crate::config::SessionAssurancePolicy;

    let make_session = |method: &str, aal: Aal| OptionalSession::Ok {
        session: Box::new(Session {
            id: "sid-1".into(),
            active: Some(true),
            authenticator_assurance_level: Some(aal),
            authentication_methods: Some(vec![AuthMethod {
                method: Some(method.into()),
                aal: Some(aal),
                ..AuthMethod::default()
            }]),
            ..Default::default()
        }),
        identity_id: "alice".to_string(),
        email: "alice@example.com".to_string(),
    };

    async fn consent_state(
        policy: SessionAssurancePolicy,
        skip: bool,
        prompt: &[&str],
    ) -> (AppState, Arc<Mutex<Vec<(String, serde_json::Value)>>>) {
        let calls: Arc<Mutex<Vec<(String, serde_json::Value)>>> = Arc::new(Mutex::new(Vec::new()));
        let consent = serde_json::json!({
            "challenge": "ch1",
            "subject": "alice",
            "skip": skip,
            "request_url": AUTH,
            "requested_scope": ["openid"],
            "client": { "client_id": "c", "skip_consent": skip },
            "oidc_context": { "prompt": prompt },
            "redirect_to": "https://app.example/cb",
        });
        let seen = calls.clone();
        let app = axum::Router::new().fallback(move |req: axum::extract::Request| {
            let seen = seen.clone();
            let consent = consent.clone();
            async move {
                let req_path = req.uri().path().to_string();
                let method_path = format!("{} {req_path}", req.method());
                let bytes = axum::body::to_bytes(req.into_body(), 1024 * 1024)
                    .await
                    .unwrap();
                let body: serde_json::Value =
                    serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null);
                seen.lock().unwrap().push((method_path, body));
                if req_path.contains("/admin/identities/") {
                    return axum::Json(serde_json::json!({
                        "id": "alice",
                        "schema_id": "default",
                        "schema_url": "",
                        "traits": { "email": "alice@example.com" },
                    }))
                    .into_response();
                }
                axum::Json(consent).into_response()
            }
        });
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let mut cfg = crate::config::AppConfig::test_fixture();
        #[cfg(feature = "identity-ory")]
        {
            cfg.kratos.public_url.clone_from(&base);
            cfg.kratos.admin_url.clone_from(&base);
        }
        cfg.hydra.admin_url = base;
        cfg.auth.session_assurance_policy = policy;
        let db = crate::db::test_pool().await;
        crate::oauth_client_metadata::insert_form_created(
            &db,
            "c",
            "op@example.com",
            crate::orgs::DEFAULT_ORG_ID,
            None,
            crate::oauth_client_metadata::source::ADMIN,
            chrono::Utc::now(),
        )
        .await
        .unwrap();
        let identity = crate::backend::build_identity(
            &cfg,
            &db,
            &crate::secrets::Secrets::single(&[0x42; 32]),
        );
        (AppState::for_test(cfg, db, identity, &[0x42; 32]), calls)
    }

    // 1. skip=true auto-grant with password-only AAL1 -> 303 AAL2 step-up, no /accept.
    let (st, calls) = consent_state(
        SessionAssurancePolicy::PasswordRequiresSecondFactor,
        true,
        &[],
    )
    .await;
    let resp = oauth_consent(
        State(st),
        Query(OAuthConsentQuery {
            consent_challenge: "ch1".into(),
        }),
        Uri::from_static("/oauth/consent?consent_challenge=ch1"),
        HeaderMap::new(),
        crate::extractors::Csrf("csrf".into()),
        make_session("password", Aal::Aal1),
        AuditCtx::default(),
    )
    .await;
    assert_eq!(resp.status(), axum::http::StatusCode::SEE_OTHER);
    assert_eq!(
        location(&resp),
        "/login?aal=aal2&return_to=%2Foauth%2Fconsent%3Fconsent_challenge%3Dch1"
    );
    let seen = calls.lock().unwrap().clone();
    assert!(seen.iter().all(|(p, _)| !p.contains("/accept")), "{seen:?}");

    // 2. prompt=none with password-only AAL1 -> /reject with error == "login_required".
    let (st, calls) = consent_state(
        SessionAssurancePolicy::PasswordRequiresSecondFactor,
        false,
        &["none"],
    )
    .await;
    let _resp = oauth_consent(
        State(st),
        Query(OAuthConsentQuery {
            consent_challenge: "ch1".into(),
        }),
        Uri::from_static("/oauth/consent?consent_challenge=ch1"),
        HeaderMap::new(),
        crate::extractors::Csrf("csrf".into()),
        make_session("password", Aal::Aal1),
        AuditCtx::default(),
    )
    .await;
    let seen = calls.lock().unwrap().clone();
    let reject_call = seen
        .iter()
        .find(|(p, _)| p.contains("/reject"))
        .expect("expected consent reject call");
    assert_eq!(reject_call.1["error"], "login_required");

    // 3. PasskeyOrAal2 blocks OIDC AAL1 too while Passkey AAL1 passes.
    let (st, calls) = consent_state(SessionAssurancePolicy::PasskeyOrAal2, true, &[]).await;
    let resp = oauth_consent(
        State(st.clone()),
        Query(OAuthConsentQuery {
            consent_challenge: "ch1".into(),
        }),
        Uri::from_static("/oauth/consent?consent_challenge=ch1"),
        HeaderMap::new(),
        crate::extractors::Csrf("csrf".into()),
        make_session("oidc", Aal::Aal1),
        AuditCtx::default(),
    )
    .await;
    assert_eq!(resp.status(), axum::http::StatusCode::SEE_OTHER);
    assert_eq!(
        location(&resp),
        "/login?aal=aal2&return_to=%2Foauth%2Fconsent%3Fconsent_challenge%3Dch1"
    );
    assert!(
        calls
            .lock()
            .unwrap()
            .iter()
            .all(|(p, _)| !p.contains("/accept"))
    );

    let resp = oauth_consent(
        State(st.clone()),
        Query(OAuthConsentQuery {
            consent_challenge: "ch1".into(),
        }),
        Uri::from_static("/oauth/consent?consent_challenge=ch1"),
        HeaderMap::new(),
        crate::extractors::Csrf("csrf".into()),
        make_session("passkey", Aal::Aal1),
        AuditCtx::default(),
    )
    .await;
    assert_eq!(resp.status(), axum::http::StatusCode::OK);
    let body_bytes = axum::body::to_bytes(resp.into_body(), 1024 * 1024)
        .await
        .unwrap();
    let body = String::from_utf8_lossy(&body_bytes);
    assert!(body.contains("https://app.example/cb"), "{body}");
    let seen = calls.lock().unwrap().clone();
    assert!(
        seen.iter().any(|(p, _)| p.contains("/accept")),
        "Passkey AAL1 auto-grant should accept consent directly: {seen:?}"
    );

    // 4. UpstreamError on GET /oauth/consent rejects with `temporarily_unavailable`.
    calls.lock().unwrap().clear();
    let _resp = oauth_consent(
        State(st),
        Query(OAuthConsentQuery {
            consent_challenge: "ch1".into(),
        }),
        Uri::from_static("/oauth/consent?consent_challenge=ch1"),
        HeaderMap::new(),
        crate::extractors::Csrf("csrf".into()),
        OptionalSession::UpstreamError,
        AuditCtx::default(),
    )
    .await;
    let seen = calls.lock().unwrap().clone();
    let reject_call = seen
        .iter()
        .find(|(p, _)| p.contains("/reject"))
        .expect("expected temporarily_unavailable reject call");
    assert_eq!(reject_call.1["error"], "temporarily_unavailable");
}

#[cfg(feature = "identity-ory")]
mod kratos_reads {
    use axum::extract::Query;

    use super::super::{OAuthConsentQuery, oauth_consent};
    use super::*;
    use crate::audit::{AuditFilter, action};
    use crate::extractors::Csrf;

    #[tokio::test]
    async fn the_page_reads_only_the_other_accounts_from_kratos() {
        let (state, calls) = state("c", AUTH).await;
        let cookie = crate::accounts::cookie::set_known_accounts_cookie(
            &state.cookie_secret,
            state.cfg.accounts.known_accounts_cookie_ttl_seconds,
            &["alice".to_string(), "bob".to_string()],
            false,
        );
        let mut headers = HeaderMap::new();
        headers.insert(header::COOKIE, cookie.parse().unwrap());
        let resp = oauth_consent(
            State(state),
            Query(OAuthConsentQuery {
                consent_challenge: "ch".to_string(),
            }),
            Uri::from_static("/oauth/consent"),
            headers,
            Csrf("t".to_string()),
            alice(),
            AuditCtx::default(),
        )
        .await;
        let body = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap();
        let body = String::from_utf8(body.to_vec()).unwrap();
        assert_eq!(
            *calls.lock().unwrap(),
            [CONSENT, "GET /admin/identities/bob"]
        );
        assert!(body.contains("<bdi>alice@example.com</bdi>"), "{body}");
        assert_eq!(body.matches(r#"name="identity_id""#).count(), 1, "{body}");
        assert!(body.contains("bob@kratos.test"), "{body}");
    }

    #[tokio::test]
    async fn a_decision_is_audited_with_the_sessions_email() {
        const GRANT_READ: &[&str] = &["GET /admin/identities/alice"];
        for (decision, action, reads) in [
            ("accept", action::OAUTH_CONSENT_GRANTED, GRANT_READ),
            ("deny", action::OAUTH_CONSENT_DENIED, &[]),
            ("switch_account", action::OAUTH_ACCOUNT_SWITCH, &[]),
        ] {
            let (state, calls) = state("c", AUTH).await;
            submit(&state, decision).await;
            let mut calls = calls.lock().unwrap().clone();
            calls.retain(|c| c.contains("/admin/identities/"));
            assert_eq!(calls, reads, "{decision}");
            let filter = AuditFilter {
                action_exact: Some(action.to_string()),
                limit: 10,
                ..Default::default()
            };
            let (rows, _) = crate::audit::query(&state.db, filter).await.unwrap();
            assert_eq!(rows.len(), 1, "{decision}");
            let actor = (rows[0].actor_id.as_deref(), rows[0].actor_email.as_deref());
            assert_eq!(
                actor,
                (Some("alice"), Some("alice@example.com")),
                "{decision}"
            );
        }
    }
}
