use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use tower::ServiceExt as _;

use crate::backend::identity::WhoamiOutcome;
use crate::config::AppConfig;
use crate::orgs::middleware::CachedWhoami;
use crate::state::AppState;

async fn location(uri: &str, outcome: WhoamiOutcome) -> String {
    let cfg = AppConfig::test_fixture();
    let db = crate::db::test_pool().await;
    let identity =
        crate::backend::build_identity(&cfg, &db, &crate::secrets::Secrets::single(&[0x42; 32]));
    let router =
        crate::admin::router().with_state(AppState::for_test(cfg, db, identity, &[0x42; 32]));
    let mut req = Request::get(uri).body(Body::empty()).unwrap();
    req.extensions_mut()
        .insert(CachedWhoami(std::sync::Arc::new(outcome)));
    let resp = router.oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::SEE_OTHER, "{uri}");
    resp.headers()[header::LOCATION]
        .to_str()
        .unwrap()
        .to_string()
}

#[tokio::test]
async fn scoped_admin_login_redirect_keeps_the_org_query() {
    assert_eq!(
        location("/admin/clients?org=acme", WhoamiOutcome::None).await,
        "/login?return_to=%2Fadmin%2Fclients%3Forg%3Dacme"
    );
}

#[tokio::test]
async fn scoped_admin_step_up_redirect_keeps_the_org_query() {
    assert_eq!(
        location("/admin/clients?org=acme", WhoamiOutcome::InsufficientAal).await,
        "/login?aal=aal2&return_to=%2Fadmin%2Fclients%3Forg%3Dacme"
    );
}

fn session_with_method(aal: crate::backend::identity::Aal, method: &str) -> WhoamiOutcome {
    use crate::backend::identity::{AuthMethod, Credential, Identity, Session};
    let mut credentials = std::collections::HashMap::new();
    credentials.insert("password".into(), Credential::default());
    credentials.insert("passkey".into(), Credential::default());
    WhoamiOutcome::Ok(Box::new(Session {
        id: "sid-1".into(),
        active: Some(true),
        authenticator_assurance_level: Some(aal),
        authentication_methods: Some(vec![AuthMethod {
            method: Some(method.into()),
            aal: Some(aal),
            ..AuthMethod::default()
        }]),
        identity: Some(Box::new(Identity {
            id: "ident-1".into(),
            schema_id: "default".into(),
            traits: Some(serde_json::json!({ "email": "admin@example.com" })),
            credentials: Some(credentials),
            ..Default::default()
        })),
        ..Default::default()
    }))
}

#[tokio::test]
async fn require_session_enforces_policy_while_admin_still_requires_real_aal2() {
    use crate::backend::identity::Aal;
    use crate::config::SessionAssurancePolicy;
    use crate::extractors::{RequireRawSession, RequireSession};
    use axum::Router;
    use axum::routing::get;

    let mut cfg = AppConfig::test_fixture();
    cfg.auth.session_assurance_policy = SessionAssurancePolicy::PasswordRequiresSecondFactor;
    cfg.admin.allowed_emails = vec!["admin@example.com".into()];
    let db = crate::db::test_pool().await;
    let identity =
        crate::backend::build_identity(&cfg, &db, &crate::secrets::Secrets::single(&[0x42; 32]));
    let state = AppState::for_test(cfg, db, identity, &[0x42; 32]);

    let app = Router::new()
        .route("/portal", get(|_: RequireSession| async { StatusCode::OK }))
        .route("/raw", get(|_: RequireRawSession| async { StatusCode::OK }))
        .merge(crate::admin::router())
        .with_state(state);

    let send = |uri: &str, outcome: WhoamiOutcome| {
        let app = app.clone();
        let mut req = Request::get(uri).body(Body::empty()).unwrap();
        req.extensions_mut()
            .insert(CachedWhoami(std::sync::Arc::new(outcome)));
        async move { app.oneshot(req).await.unwrap() }
    };

    // Passkey AAL1 passes normal portal...
    let resp = send("/portal", session_with_method(Aal::Aal1, "passkey")).await;
    assert_eq!(resp.status(), StatusCode::OK);

    // ...but is NEVER spoofed as AAL2 on /admin/*.
    let resp = send("/admin/clients", session_with_method(Aal::Aal1, "passkey")).await;
    assert_eq!(resp.status(), StatusCode::SEE_OTHER);
    assert_eq!(
        resp.headers()[header::LOCATION],
        "/login?aal=aal2&return_to=%2Fadmin%2Fclients"
    );

    // Password-only AAL1 (even with passkey credential enrolled) must step up on /portal...
    let resp = send("/portal", session_with_method(Aal::Aal1, "password")).await;
    assert_eq!(resp.status(), StatusCode::SEE_OTHER);
    assert_eq!(
        resp.headers()[header::LOCATION],
        "/login?aal=aal2&return_to=%2Fportal"
    );

    // ...while RequireRawSession remains usable for narrow escape hatches.
    let resp = send("/raw", session_with_method(Aal::Aal1, "password")).await;
    assert_eq!(resp.status(), StatusCode::OK);

    // Password + 2FA (AAL2) passes /portal directly.
    let resp = send("/portal", session_with_method(Aal::Aal2, "totp")).await;
    assert_eq!(resp.status(), StatusCode::OK);

    // Under PasskeyOrAal2, OIDC AAL1 is also redirected while Passkey AAL1 still passes.
    let mut strict_cfg = AppConfig::test_fixture();
    strict_cfg.auth.session_assurance_policy = SessionAssurancePolicy::PasskeyOrAal2;
    let strict_db = crate::db::test_pool().await;
    let strict_identity = crate::backend::build_identity(
        &strict_cfg,
        &strict_db,
        &crate::secrets::Secrets::single(&[0x42; 32]),
    );
    let strict_app = Router::new()
        .route("/portal", get(|_: RequireSession| async { StatusCode::OK }))
        .with_state(AppState::for_test(
            strict_cfg,
            strict_db,
            strict_identity,
            &[0x42; 32],
        ));
    let mut req = Request::get("/portal").body(Body::empty()).unwrap();
    req.extensions_mut()
        .insert(CachedWhoami(std::sync::Arc::new(session_with_method(
            Aal::Aal1,
            "oidc",
        ))));
    let resp = strict_app.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::SEE_OTHER);
    assert_eq!(
        resp.headers()[header::LOCATION],
        "/login?aal=aal2&return_to=%2Fportal"
    );
    let mut req = Request::get("/portal").body(Body::empty()).unwrap();
    req.extensions_mut()
        .insert(CachedWhoami(std::sync::Arc::new(session_with_method(
            Aal::Aal1,
            "passkey",
        ))));
    let resp = strict_app.oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
}

#[tokio::test]
async fn admin_login_redirect_keeps_the_query() {
    assert_eq!(
        location("/admin/status?org=acme", WhoamiOutcome::None).await,
        "/login?return_to=%2Fadmin%2Fstatus%3Forg%3Dacme"
    );
}

#[tokio::test]
async fn require_settings_session_enforces_real_aal2_for_passkey_when_2fa_enrolled() {
    use crate::backend::identity::{Aal, AuthMethod, Identity, Session};
    use crate::config::SessionAssurancePolicy;
    use crate::extractors::{RequireSession, RequireSettingsSession};
    use axum::Router;
    use axum::routing::get;

    let mut cfg = AppConfig::test_fixture();
    cfg.auth.session_assurance_policy = SessionAssurancePolicy::PasswordRequiresSecondFactor;
    let db = crate::db::test_pool().await;
    let identity =
        crate::backend::build_identity(&cfg, &db, &crate::secrets::Secrets::single(&[0x42; 32]));
    let state = AppState::for_test(cfg, db, identity, &[0x42; 32]);
    let app = Router::new()
        .route("/portal", get(|_: RequireSession| async { StatusCode::OK }))
        .route(
            "/settings/profile/username",
            get(|_: RequireSettingsSession| async { StatusCode::OK }),
        )
        .with_state(state);

    let mk = |aal: Aal, method: &str, has_2fa: bool| {
        WhoamiOutcome::Ok(Box::new(Session {
            id: "s1".into(),
            active: Some(true),
            authenticator_assurance_level: Some(aal),
            authentication_methods: Some(vec![AuthMethod {
                method: Some(method.into()),
                aal: Some(aal),
                ..AuthMethod::default()
            }]),
            identity: Some(Box::new(Identity {
                id: "u1".into(),
                schema_id: "default".into(),
                traits: Some(serde_json::json!({ "email": "u1@example.com" })),
                has_second_factor: Some(has_2fa),
                ..Default::default()
            })),
            ..Default::default()
        }))
    };

    let send = |uri: &str, outcome: WhoamiOutcome| {
        let app = app.clone();
        let mut req = Request::get(uri).body(Body::empty()).unwrap();
        req.extensions_mut()
            .insert(CachedWhoami(std::sync::Arc::new(outcome)));
        async move { app.oneshot(req).await.unwrap() }
    };

    // Passkey AAL1 with TOTP enrolled passes /portal, but MUST step up on /settings/*.
    assert_eq!(
        send("/portal", mk(Aal::Aal1, "passkey", true))
            .await
            .status(),
        StatusCode::OK
    );
    let resp = send("/settings/profile/username", mk(Aal::Aal1, "passkey", true)).await;
    assert_eq!(resp.status(), StatusCode::SEE_OTHER);
    assert_eq!(
        resp.headers()[header::LOCATION],
        "/login?aal=aal2&return_to=%2Fsettings%2Fprofile%2Fusername"
    );

    // Passkey AAL1 WITHOUT TOTP/WebAuthn passes /settings/* directly.
    assert_eq!(
        send(
            "/settings/profile/username",
            mk(Aal::Aal1, "passkey", false),
        )
        .await
        .status(),
        StatusCode::OK
    );

    // Genuine AAL2 passes /settings/* even with TOTP enrolled.
    assert_eq!(
        send("/settings/profile/username", mk(Aal::Aal2, "totp", true))
            .await
            .status(),
        StatusCode::OK
    );
}

#[cfg(feature = "identity-ory")]
#[tokio::test]
async fn require_settings_session_falls_back_to_admin_lookup_and_fails_closed() {
    use crate::backend::identity::{Aal, AuthMethod, Identity, Session};
    use crate::config::SessionAssurancePolicy;
    use crate::extractors::RequireSettingsSession;
    use axum::Router;
    use axum::response::IntoResponse;
    use axum::routing::get;
    use serde_json::json;

    async fn run(admin_status: StatusCode, creds: serde_json::Value) -> axum::response::Response {
        let kratos = Router::new().fallback(move |_req: axum::extract::Request| {
            let creds = creds.clone();
            async move {
                if admin_status != StatusCode::OK {
                    return admin_status.into_response();
                }
                axum::Json(json!({
                    "id": "u1",
                    "schema_id": "default",
                    "schema_url": "",
                    "traits": { "email": "u1@example.com" },
                    "credentials": creds,
                }))
                .into_response()
            }
        });
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(listener, kratos).await.unwrap() });

        let mut cfg = AppConfig::test_fixture();
        cfg.kratos.public_url = base.clone();
        cfg.kratos.admin_url = base;
        cfg.auth.session_assurance_policy = SessionAssurancePolicy::PasswordRequiresSecondFactor;
        let db = crate::db::test_pool().await;
        let identity = crate::backend::build_identity(
            &cfg,
            &db,
            &crate::secrets::Secrets::single(&[0x42; 32]),
        );
        let app = Router::new()
            .route(
                "/settings/profile/username",
                get(|_: RequireSettingsSession| async { (StatusCode::OK, "SETTINGS_OK") }),
            )
            .with_state(AppState::for_test(cfg, db, identity, &[0x42; 32]));

        // Mimic Kratos whoami where `has_second_factor` is `None`.
        let outcome = WhoamiOutcome::Ok(Box::new(Session {
            id: "s1".into(),
            active: Some(true),
            authenticator_assurance_level: Some(Aal::Aal1),
            authentication_methods: Some(vec![AuthMethod {
                method: Some("passkey".into()),
                aal: Some(Aal::Aal1),
                ..AuthMethod::default()
            }]),
            identity: Some(Box::new(Identity {
                id: "u1".into(),
                schema_id: "default".into(),
                traits: Some(json!({ "email": "u1@example.com" })),
                has_second_factor: None,
                ..Default::default()
            })),
            ..Default::default()
        }));
        let mut req = Request::get("/settings/profile/username")
            .body(Body::empty())
            .unwrap();
        req.extensions_mut()
            .insert(CachedWhoami(std::sync::Arc::new(outcome)));
        app.oneshot(req).await.unwrap()
    }

    // 1. Admin reports TOTP enrolled -> 303 /login?aal=aal2.
    let resp = run(
        StatusCode::OK,
        json!({ "totp": { "config": { "totp_url": "otpauth://..." } } }),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::SEE_OTHER);
    assert_eq!(
        resp.headers()[header::LOCATION],
        "/login?aal=aal2&return_to=%2Fsettings%2Fprofile%2Fusername"
    );

    // 2. Admin reports passkey-only (no 2FA) -> 200 OK from the protected handler.
    let resp = run(
        StatusCode::OK,
        json!({ "passkey": { "config": { "credentials": [{ "id": "pk-1" }] } } }),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    let ok_body = axum::body::to_bytes(resp.into_body(), 1024 * 1024)
        .await
        .unwrap();
    assert_eq!(ok_body.as_ref(), b"SETTINGS_OK");

    // 3. Admin returns HTTP 500 -> fails closed with error boundary (handler never runs).
    let resp = run(StatusCode::INTERNAL_SERVER_ERROR, json!({})).await;
    let err_bytes = axum::body::to_bytes(resp.into_body(), 1024 * 1024)
        .await
        .unwrap();
    let err_body = String::from_utf8_lossy(&err_bytes);
    assert!(!err_body.contains("SETTINGS_OK"), "{err_body}");
    assert!(err_body.contains(r#"href="/settings""#), "{err_body}");

    // 4. `resolve_whoami` propagates `CachedWhoamiError` directly as `Err` without calling Kratos.
    let cfg = AppConfig::test_fixture();
    let db = crate::db::test_pool().await;
    let identity =
        crate::backend::build_identity(&cfg, &db, &crate::secrets::Secrets::single(&[0x42; 32]));
    let st = AppState::for_test(cfg, db, identity, &[0x42; 32]);
    let mut ext = axum::http::Extensions::new();
    ext.insert(crate::orgs::middleware::CachedWhoamiError(
        std::sync::Arc::new("kratos admin 503".into()),
    ));
    let err = super::resolve_whoami(&st, &axum::http::HeaderMap::new(), &ext)
        .await
        .expect_err("CachedWhoamiError must surface as Err");
    assert!(err.to_string().contains("kratos admin 503"), "{err}");
}
