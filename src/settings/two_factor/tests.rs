use serde_json::json;

use super::page_flags;
use crate::flow_json::project;

fn remove_node(group: &str, name: &str) -> serde_json::Value {
    json!({
        "type": "input",
        "group": group,
        "attributes": { "name": name, "type": "submit", "value": "row" },
        "messages": [],
    })
}

fn needs_recovery_codes(nodes: &[serde_json::Value]) -> bool {
    page_flags(&project(&json!({ "ui": { "nodes": nodes } }))).needs_recovery_codes
}

#[test]
fn a_security_key_without_lookup_codes_needs_recovery_codes() {
    assert!(needs_recovery_codes(&[remove_node(
        "webauthn",
        "webauthn_remove"
    )]));
    assert!(!needs_recovery_codes(&[]));
}

#[test]
fn a_passkey_counts_as_a_second_factor_only_on_kratos() {
    let passkey = [remove_node("passkey", "passkey_remove")];
    assert_eq!(
        needs_recovery_codes(&passkey),
        cfg!(feature = "identity-ory")
    );
}

#[cfg(feature = "identity-ory")]
#[tokio::test]
async fn settings_2fa_escape_hatch_blocks_passkey_and_aal2_accounts_and_strips_passkey_nodes() {
    use std::sync::{Arc, Mutex};

    use axum::body::Body;
    use axum::http::{Request, StatusCode, header};
    use axum::response::IntoResponse;
    use tower::ServiceExt as _;

    use crate::backend::identity::{Aal, AuthMethod, Identity, Session, WhoamiOutcome};
    use crate::config::{AppConfig, SessionAssurancePolicy};
    use crate::orgs::middleware::CachedWhoami;
    use crate::state::AppState;

    async fn run(
        admin_status: StatusCode,
        identity_creds: serde_json::Value,
        flow_nodes: serde_json::Value,
        method: &str,
    ) -> (StatusCode, Option<String>, String, Vec<String>) {
        let calls: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
        let calls_clone = calls.clone();
        let kratos = axum::Router::new().fallback(move |req: axum::extract::Request| {
            let calls = calls_clone.clone();
            let identity_creds = identity_creds.clone();
            let flow_nodes = flow_nodes.clone();
            async move {
                let path = req.uri().path().to_string();
                calls.lock().unwrap().push(path.clone());
                if path.starts_with("/admin/identities/") {
                    if admin_status != StatusCode::OK {
                        return admin_status.into_response();
                    }
                    return axum::Json(json!({
                        "id": "u1",
                        "schema_id": "default",
                        "schema_url": "",
                        "traits": { "email": "u1@example.com" },
                        "credentials": identity_creds,
                    }))
                    .into_response();
                }
                axum::Json(json!({
                    "id": "f1",
                    "state": "show_form",
                    "request_url": "https://id.example.com/self-service/settings/browser?return_to=https%3A%2F%2Fid.example.com%2Fsettings%2F2fa",
                    "ui": {
                        "action": "https://kratos.test/self-service/settings?flow=f1",
                        "method": "POST",
                        "nodes": flow_nodes,
                    }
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
        let app = axum::Router::new()
            .route("/settings/2fa", axum::routing::get(super::settings_2fa))
            .with_state(AppState::for_test(cfg, db, identity, &[0x42; 32]));

        let session = Session {
            id: "s1".into(),
            active: Some(true),
            authenticator_assurance_level: Some(Aal::Aal1),
            authentication_methods: Some(vec![AuthMethod {
                method: Some(method.into()),
                aal: Some(Aal::Aal1),
                ..AuthMethod::default()
            }]),
            identity: Some(Box::new(Identity {
                id: "u1".into(),
                schema_id: "default".into(),
                traits: Some(json!({ "email": "u1@example.com" })),
                ..Default::default()
            })),
            ..Default::default()
        };
        let mut req = Request::get("/settings/2fa?flow=f1")
            .header(header::COOKIE, "ory_kratos_session=tok")
            .body(Body::empty())
            .unwrap();
        req.extensions_mut()
            .insert(CachedWhoami(Arc::new(WhoamiOutcome::Ok(Box::new(session)))));
        let resp = app.oneshot(req).await.unwrap();
        let status = resp.status();
        let loc = resp
            .headers()
            .get(header::LOCATION)
            .and_then(|v| v.to_str().ok())
            .map(str::to_string);
        let bytes = axum::body::to_bytes(resp.into_body(), 1024 * 1024)
            .await
            .unwrap();
        let body = String::from_utf8_lossy(&bytes).into_owned();
        let seen = calls.lock().unwrap().clone();
        (status, loc, body, seen)
    }

    let enroll_nodes = json!([
        {
            "type": "input",
            "group": "totp",
            "attributes": { "name": "totp_code", "type": "text" },
            "messages": []
        },
        {
            "type": "input",
            "group": "passkey",
            "attributes": { "name": "passkey_settings_register", "type": "button", "value": "add-pk" },
            "messages": []
        }
    ]);

    // 1. Password-only account with NO strong factors -> 200 OK, passkey nodes stripped,
    //    and deferred-setup notice shown for passkeys (never misleadingly saying admin disabled them),
    //    while genuinely absent lookup_secret still shows the server-not-offered notice.
    let (status, _, body, _) = run(
        StatusCode::OK,
        json!({ "password": { "config": { "hashed_password": "$argon2" } } }),
        enroll_nodes.clone(),
        "password",
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(body.contains("totp_code"));
    assert!(!body.contains("passkey_settings_register"));
    assert!(
        body.contains("Set up an authenticator app or security key first to manage passkeys."),
        "{body}"
    );
    assert!(
        !body.contains("Passkey support is not enabled by your administrator."),
        "{body}"
    );
    assert!(
        body.contains("Recovery codes are not currently offered by your server."),
        "{body}"
    );

    // 1b. Combined security-key + passkey flow on AAL1 keeps the security-key form and shows
    //     the deferred-passkey notice; security-key-only flow omits the deferred-passkey notice.
    let key_node = json!({
        "type": "input", "group": "webauthn",
        "attributes": { "name": "webauthn_register_trigger", "type": "button", "value": "k" },
        "messages": []
    });
    let (_, _, combined, _) = run(
        StatusCode::OK,
        json!({ "password": { "config": { "hashed_password": "$argon2" } } }),
        json!([key_node, enroll_nodes[1]]),
        "password",
    )
    .await;
    assert!(combined.contains("webauthn_register_trigger"), "{combined}");
    assert!(
        !combined.contains("passkey_settings_register"),
        "{combined}"
    );
    assert!(
        combined.contains("Set up an authenticator app or security key first to manage passkeys."),
        "{combined}"
    );
    let (_, _, key_only, _) = run(
        StatusCode::OK,
        json!({ "password": { "config": { "hashed_password": "$argon2" } } }),
        json!([key_node]),
        "password",
    )
    .await;
    assert!(key_only.contains("webauthn_register_trigger"), "{key_only}");
    assert!(
        !key_only.contains("Set up an authenticator app or security key first to manage passkeys."),
        "{key_only}"
    );

    // 2. Password-only session on Passkey-enrolled account -> 303 step-up BEFORE fetching flow!
    let (status, loc, _, seen) = run(
        StatusCode::OK,
        json!({
            "password": { "config": { "hashed_password": "$argon2" } },
            "passkey": { "config": { "credentials": [{ "id": "pk-1" }] } }
        }),
        enroll_nodes.clone(),
        "password",
    )
    .await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    assert_eq!(
        loc.as_deref(),
        Some("/login?aal=aal2&return_to=%2Fsettings%2F2fa")
    );
    assert!(
        seen.iter().all(|p| !p.contains("/self-service/settings")),
        "{seen:?}"
    );

    // 3. Password-only session on TOTP-enrolled account -> 303 step-up BEFORE fetching flow!
    let (status, loc, _, seen) = run(
        StatusCode::OK,
        json!({ "totp": { "config": { "totp_url": "otpauth://..." } } }),
        enroll_nodes.clone(),
        "password",
    )
    .await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    assert_eq!(
        loc.as_deref(),
        Some("/login?aal=aal2&return_to=%2Fsettings%2F2fa")
    );
    assert!(
        seen.iter().all(|p| !p.contains("/self-service/settings")),
        "{seen:?}"
    );

    // 4. Admin lookup HTTP 500 -> fails closed to 303 step-up BEFORE fetching flow!
    let (status, loc, _, seen) = run(
        StatusCode::INTERNAL_SERVER_ERROR,
        json!({}),
        enroll_nodes.clone(),
        "password",
    )
    .await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    assert_eq!(
        loc.as_deref(),
        Some("/login?aal=aal2&return_to=%2Fsettings%2F2fa")
    );
    assert!(
        seen.iter().all(|p| !p.contains("/self-service/settings")),
        "{seen:?}"
    );

    // 5. Empty admin credentials paired with a `passkey_remove` flow node -> secondary guard blocks!
    let remove_nodes = json!([
        {
            "type": "input",
            "group": "passkey",
            "attributes": { "name": "passkey_remove", "type": "submit", "value": "pk-1" },
            "messages": []
        }
    ]);
    let (status, loc, _, _) = run(
        StatusCode::OK,
        json!({ "password": { "config": { "hashed_password": "$argon2" } } }),
        remove_nodes,
        "password",
    )
    .await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    assert_eq!(
        loc.as_deref(),
        Some("/login?aal=aal2&return_to=%2Fsettings%2F2fa")
    );

    // 6. Passkey AAL1 session on Passkey-enrolled account -> 200 OK with passkey nodes shown.
    let (status, _, body, _) = run(
        StatusCode::OK,
        json!({ "passkey": { "config": { "credentials": [{ "id": "pk-1" }] } } }),
        enroll_nodes.clone(),
        "passkey",
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(body.contains("passkey_settings_register"));
    assert!(
        body.contains("Recovery codes are not currently offered by your server."),
        "{body}"
    );
    assert!(
        !body.contains("Set up an authenticator app or security key first, then you can generate recovery codes."),
        "{body}"
    );

    // 7. Legacy passwordless WebAuthn (`is_passwordless: true`) + `webauthn_remove` node ->
    //    200 OK (no livelock!), with `webauthn_remove` stripped while `totp_code` stays usable.
    let webauthn_remove_nodes = json!([
        {
            "type": "input",
            "group": "totp",
            "attributes": { "name": "totp_code", "type": "text" },
            "messages": []
        },
        {
            "type": "input",
            "group": "webauthn",
            "attributes": { "name": "webauthn_remove", "type": "submit", "value": "wk-1" },
            "messages": []
        }
    ]);
    let (status, _, body, _) = run(
        StatusCode::OK,
        json!({
            "password": { "config": { "hashed_password": "$argon2" } },
            "webauthn": { "config": { "credentials": [{ "id": "wk-1", "is_passwordless": true }] } }
        }),
        webauthn_remove_nodes.clone(),
        "password",
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(body.contains("totp_code"), "{body}");
    assert!(!body.contains("webauthn_remove"), "{body}");
    assert!(!body.contains("#recovery-codes"), "{body}");
    assert!(
        body.contains("Set up an authenticator app or security key first to manage passkeys."),
        "{body}"
    );
    assert!(
        !body.contains("Passkey support is not enabled by your administrator."),
        "{body}"
    );

    // 8. Non-passwordless WebAuthn security key (`is_passwordless: false`) -> 303 step-up!
    let (status, loc, _, _) = run(
        StatusCode::OK,
        json!({
            "password": { "config": { "hashed_password": "$argon2" } },
            "webauthn": { "config": { "credentials": [{ "id": "wk-2", "is_passwordless": false }] } }
        }),
        webauthn_remove_nodes.clone(),
        "password",
    )
    .await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    assert_eq!(
        loc.as_deref(),
        Some("/login?aal=aal2&return_to=%2Fsettings%2F2fa")
    );

    // 9. Empty admin credentials + `webauthn_remove` node -> secondary guard fails closed to 303!
    let (status, loc, _, _) = run(
        StatusCode::OK,
        json!({ "password": { "config": { "hashed_password": "$argon2" } } }),
        webauthn_remove_nodes.clone(),
        "password",
    )
    .await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    assert_eq!(
        loc.as_deref(),
        Some("/login?aal=aal2&return_to=%2Fsettings%2F2fa")
    );

    // 10. Session-populated `has_enrolled_strong_factor: Some(false)` with legacy passwordless
    //     WebAuthn in `session.identity.credentials` skips `/admin/identities/` completely,
    //     renders 200 OK, and strips `webauthn_remove` + passkey nodes.
    let calls_fast: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let calls_fast_cl = calls_fast.clone();
    let fast_nodes = webauthn_remove_nodes.clone();
    let kratos_fast = axum::Router::new().fallback(move |req: Request<Body>| {
        let calls = calls_fast_cl.clone();
        let nodes = fast_nodes.clone();
        async move {
            calls.lock().unwrap().push(req.uri().path().to_string());
            axum::Json(json!({
                "id": "f1",
                "state": "show_form",
                "request_url": "https://id.example.com/self-service/settings/browser?return_to=https%3A%2F%2Fid.example.com%2Fsettings%2F2fa",
                "ui": {
                    "action": "https://kratos.test/self-service/settings?flow=f1",
                    "method": "POST",
                    "nodes": nodes,
                }
            }))
            .into_response()
        }
    });
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, kratos_fast).await.unwrap() });
    let mut cfg = AppConfig::test_fixture();
    cfg.kratos.public_url = base.clone();
    cfg.kratos.admin_url = base;
    cfg.auth.session_assurance_policy = SessionAssurancePolicy::PasswordRequiresSecondFactor;
    let db = crate::db::test_pool().await;
    let identity =
        crate::backend::build_identity(&cfg, &db, &crate::secrets::Secrets::single(&[0x42; 32]));
    let app = axum::Router::new()
        .route("/settings/2fa", axum::routing::get(super::settings_2fa))
        .with_state(AppState::for_test(cfg, db, identity, &[0x42; 32]));
    let mut creds = std::collections::HashMap::new();
    creds.insert(
        "webauthn".into(),
        crate::backend::identity::Credential {
            config: Some(json!({
                "credentials": [{ "id": "wk-1", "is_passwordless": true }]
            })),
            ..Default::default()
        },
    );
    let fast_sess = Session {
        id: "s1".into(),
        active: Some(true),
        authenticator_assurance_level: Some(Aal::Aal1),
        authentication_methods: Some(vec![AuthMethod {
            method: Some("password".into()),
            aal: Some(Aal::Aal1),
            ..AuthMethod::default()
        }]),
        identity: Some(Box::new(Identity {
            id: "u1".into(),
            schema_id: "default".into(),
            traits: Some(json!({ "email": "u1@example.com" })),
            has_enrolled_strong_factor: Some(false),
            credentials: Some(creds),
            ..Default::default()
        })),
        ..Default::default()
    };
    let mut req = Request::get("/settings/2fa?flow=f1")
        .header(header::COOKIE, "ory_kratos_session=tok")
        .body(Body::empty())
        .unwrap();
    req.extensions_mut()
        .insert(CachedWhoami(Arc::new(WhoamiOutcome::Ok(Box::new(
            fast_sess,
        )))));
    let resp = app.oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let bytes = axum::body::to_bytes(resp.into_body(), 1024 * 1024)
        .await
        .unwrap();
    let body = String::from_utf8_lossy(&bytes);
    assert!(body.contains("totp_code"), "{body}");
    assert!(!body.contains("webauthn_remove"), "{body}");
    let seen = calls_fast.lock().unwrap().clone();
    assert!(
        seen.iter().all(|p| !p.contains("/admin/identities/")),
        "session-populated fast path must skip Admin API: {seen:?}"
    );

    // 11. `totp_unlink` and `lookup_secret_disable` flow nodes block the AAL1 escape hatch
    //     even when Admin reports no strong factor enrolled.
    for (group, name) in [
        ("totp", "totp_unlink"),
        ("lookup_secret", "lookup_secret_disable"),
    ] {
        let (status, loc, _, _) = run(
            StatusCode::OK,
            json!({ "password": { "config": { "hashed_password": "$argon2" } } }),
            json!([remove_node(group, name)]),
            "password",
        )
        .await;
        assert_eq!(status, StatusCode::SEE_OTHER, "{group}/{name}");
        assert_eq!(
            loc.as_deref(),
            Some("/login?aal=aal2&return_to=%2Fsettings%2F2fa"),
            "{group}/{name}"
        );
    }

    // 11b. All-spent `lookup_secret` codes + `lookup_secret_disable`/`regenerate`/`reveal` nodes ->
    //      200 OK (no livelock!), with all lookup controls and enrolled/warning badges suppressed on AAL1.
    let spent_lookup_nodes = json!([
        {
            "type": "input",
            "group": "totp",
            "attributes": { "name": "totp_code", "type": "text" },
            "messages": []
        },
        remove_node("lookup_secret", "lookup_secret_disable"),
        remove_node("lookup_secret", "lookup_secret_regenerate"),
        remove_node("lookup_secret", "lookup_secret_reveal"),
    ]);
    let (status, _, body, _) = run(
        StatusCode::OK,
        json!({
            "password": { "config": { "hashed_password": "$argon2" } },
            "lookup_secret": {
                "config": {
                    "recovery_codes": [
                        { "code": "used-1", "used_at": "2026-01-01T00:00:00Z" }
                    ]
                }
            }
        }),
        spent_lookup_nodes,
        "password",
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(body.contains("totp_code"), "{body}");
    assert!(!body.contains("lookup_secret_disable"), "{body}");
    assert!(!body.contains("lookup_secret_regenerate"), "{body}");
    assert!(!body.contains("lookup_secret_reveal"), "{body}");
    assert!(!body.contains("#recovery-codes"), "{body}");
    assert!(
        body.contains("Set up an authenticator app or security key first, then you can generate recovery codes."),
        "{body}"
    );
    assert!(
        !body.contains("Recovery codes are not currently offered by your server."),
        "{body}"
    );
    assert!(
        body.contains("Passkey support is not enabled by your administrator."),
        "{body}"
    );
    assert!(
        !body.contains("Set up an authenticator app or security key first to manage passkeys."),
        "{body}"
    );

    // 12. Fallback `admin_get_identity_full` inside `StrongFactorCheck::blocks_step_up_enrolment`
    //     when `session.identity` carries `has_enrolled_strong_factor: Some(false)` with
    //     `credentials: None`: allows legacy passwordless WebAuthn, blocks a security key,
    //     and fails closed on Admin HTTP 500.
    for (admin_status, is_passwordless, expected_status) in [
        (StatusCode::OK, true, StatusCode::OK),
        (StatusCode::OK, false, StatusCode::SEE_OTHER),
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            true,
            StatusCode::SEE_OTHER,
        ),
    ] {
        let webauthn_nodes = webauthn_remove_nodes.clone();
        let kratos_fb = axum::Router::new().fallback(move |req: Request<Body>| {
            let webauthn_nodes = webauthn_nodes.clone();
            async move {
                if req.uri().path().starts_with("/admin/identities/") {
                    if admin_status != StatusCode::OK {
                        return admin_status.into_response();
                    }
                    return axum::Json(json!({
                        "id": "u1",
                        "schema_id": "default",
                        "schema_url": "",
                        "traits": { "email": "u1@example.com" },
                        "credentials": {
                            "password": { "config": { "hashed_password": "$argon2" } },
                            "webauthn": { "config": { "credentials": [{ "id": "wk-1", "is_passwordless": is_passwordless }] } }
                        }
                    }))
                    .into_response();
                }
                axum::Json(json!({
                    "id": "f1",
                    "state": "show_form",
                    "request_url": "https://id.example.com/self-service/settings/browser?return_to=https%3A%2F%2Fid.example.com%2Fsettings%2F2fa",
                    "ui": {
                        "action": "https://kratos.test/self-service/settings?flow=f1",
                        "method": "POST",
                        "nodes": webauthn_nodes,
                        "messages": [{ "id": 4000010, "type": "error", "text": "Account not active yet." }]
                    }
                }))
                .into_response()
            }
        });
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(listener, kratos_fb).await.unwrap() });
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
        let app = axum::Router::new()
            .route("/settings/2fa", axum::routing::get(super::settings_2fa))
            .with_state(AppState::for_test(cfg, db, identity, &[0x42; 32]));
        let fb_sess = Session {
            id: "s1".into(),
            active: Some(true),
            authenticator_assurance_level: Some(Aal::Aal1),
            authentication_methods: Some(vec![AuthMethod {
                method: Some("password".into()),
                aal: Some(Aal::Aal1),
                ..AuthMethod::default()
            }]),
            identity: Some(Box::new(Identity {
                id: "u1".into(),
                schema_id: "default".into(),
                traits: Some(json!({ "email": "u1@example.com" })),
                has_enrolled_strong_factor: Some(false),
                credentials: None,
                ..Default::default()
            })),
            ..Default::default()
        };
        let mut req = Request::get("/settings/2fa?flow=f1")
            .header(header::COOKIE, "ory_kratos_session=tok")
            .body(Body::empty())
            .unwrap();
        req.extensions_mut()
            .insert(CachedWhoami(Arc::new(WhoamiOutcome::Ok(Box::new(fb_sess)))));
        let resp = app.oneshot(req).await.unwrap();
        assert_eq!(
            resp.status(),
            expected_status,
            "is_passwordless={is_passwordless}"
        );
        if expected_status == StatusCode::OK {
            let bytes = axum::body::to_bytes(resp.into_body(), 1024 * 1024)
                .await
                .unwrap();
            let body = String::from_utf8_lossy(&bytes);
            assert!(body.contains(r#"href="/verification""#), "{body}");
            assert!(!body.contains("webauthn_remove"), "{body}");
        }
    }
}

#[tokio::test]
async fn settings_2fa_uses_session_populated_strong_factor_fast_path() {
    use axum::body::Body;
    use axum::http::{Request, StatusCode, header};
    use std::sync::Arc;
    use tower::ServiceExt;

    use crate::backend::identity::{Aal, AuthMethod, Identity, Session, WhoamiOutcome};
    use crate::config::{AppConfig, SessionAssurancePolicy};
    use crate::orgs::middleware::CachedWhoami;
    use crate::state::AppState;

    let mut cfg = AppConfig::test_fixture();
    cfg.auth.session_assurance_policy = SessionAssurancePolicy::PasswordRequiresSecondFactor;
    let db = crate::db::test_pool().await;
    let secret = [0x42u8; 32];
    let identity =
        crate::backend::build_identity(&cfg, &db, &crate::secrets::Secrets::single(&secret));
    let app = axum::Router::new()
        .route("/settings/2fa", axum::routing::get(super::settings_2fa))
        .with_state(AppState::for_test(cfg, db, identity, &secret));

    // `has_enrolled_strong_factor: Some(true)` redirects immediately before any flow fetch
    // on BOTH `identity-ory` and `identity-native` builds.
    let session = Session {
        id: "s1".into(),
        active: Some(true),
        authenticator_assurance_level: Some(Aal::Aal1),
        authentication_methods: Some(vec![AuthMethod {
            method: Some("password".into()),
            aal: Some(Aal::Aal1),
            ..AuthMethod::default()
        }]),
        identity: Some(Box::new(Identity {
            id: "u1".into(),
            schema_id: "default".into(),
            traits: Some(json!({ "email": "u1@example.com" })),
            has_enrolled_strong_factor: Some(true),
            ..Default::default()
        })),
        ..Default::default()
    };
    let mut req = Request::get("/settings/2fa?flow=f1")
        .body(Body::empty())
        .unwrap();
    req.extensions_mut()
        .insert(CachedWhoami(Arc::new(WhoamiOutcome::Ok(Box::new(session)))));
    let resp = app.oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::SEE_OTHER);
    assert_eq!(
        resp.headers()
            .get(header::LOCATION)
            .and_then(|v| v.to_str().ok()),
        Some("/login?aal=aal2&return_to=%2Fsettings%2F2fa")
    );
}
