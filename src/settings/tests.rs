use super::*;
use crate::config::BrandConfig;
use askama::Template;

fn flow_returning_to(path: &str) -> Flow {
    let return_to =
        url::form_urlencoded::byte_serialize(format!("http://localhost:3000{path}").as_bytes())
            .collect::<String>();
    crate::flow_json::project(&serde_json::json!({
        "request_url": format!(
            "http://localhost:4433/self-service/settings/browser?return_to={return_to}"
        )
    }))
}

/// Every probe-only section must route its flow back to itself, or the
/// privileged gate lands the user on an unrelated page.
#[test]
fn probe_sections_route_back_to_themselves() {
    for section in [
        SettingsSection::Account,
        SettingsSection::OfflineAccess,
        SettingsSection::Export,
    ] {
        assert!(section.is_probe_only());
        let routed = settings_section_from_flow(&flow_returning_to(section.path()));
        assert_eq!(routed.as_slug(), section.as_slug());
    }
}

fn session_signed_in_at(rfc3339: &str) -> Session {
    let mut s = Session {
        id: "sess-1".to_string(),
        ..Default::default()
    };
    s.authenticated_at = Some(rfc3339.to_string());
    s
}

const WINDOW: chrono::Duration = chrono::Duration::minutes(15);

fn at(rfc3339: &str) -> chrono::DateTime<chrono::Utc> {
    chrono::DateTime::parse_from_rfc3339(rfc3339)
        .unwrap()
        .with_timezone(&chrono::Utc)
}

#[test]
fn sign_in_inside_the_window_is_recent() {
    let s = session_signed_in_at("2026-01-01T10:00:00Z");
    assert!(recently_authenticated(
        &s,
        at("2026-01-01T10:14:59Z"),
        WINDOW
    ));
}

#[test]
fn sign_in_outside_the_window_is_not_recent() {
    let s = session_signed_in_at("2026-01-01T10:00:00Z");
    assert!(!recently_authenticated(
        &s,
        at("2026-01-01T10:15:01Z"),
        WINDOW
    ));
}

#[test]
fn session_without_a_timestamp_is_not_recent() {
    let s = Session {
        id: "sess-1".to_string(),
        ..Default::default()
    };
    assert!(!recently_authenticated(
        &s,
        at("2026-01-01T10:00:00Z"),
        WINDOW
    ));
}

#[test]
#[ignore]
fn render_settings_hub_demo() {
    let brand = BrandConfig {
        name: "Forseti".to_string(),
        support_email: None,
        logo_url: None,
        consent_intro: String::new(),
        theme_preset: None,
        brand_primary: None,
        brand_on_primary: None,
        brand_secondary: None,
        operator_trust_anchor: None,
    };

    for locale_str in ["en", "de"] {
        let locale: crate::locale::LanguageIdentifier = locale_str.parse().unwrap();
        let chrome = PageChrome::from_brand_with_admin(
            brand.clone(),
            "maria@example.de".to_string(),
            "csrf-demo".to_string(),
            true,
            locale,
        );
        let tmpl = SettingsHubTemplate {
            chrome,
            referrer_banner: None,
        };
        let html = tmpl.render().unwrap();
        std::fs::write(format!("demo_settings_{locale_str}.html"), html).unwrap();
    }
}

#[cfg(feature = "identity-ory")]
#[tokio::test]
async fn settings_hub_enforces_policy_and_preserves_narrow_flow_dispatch() {
    use std::sync::Arc;

    use axum::body::Body;
    use axum::http::{Request, StatusCode, header};
    use axum::response::IntoResponse;
    use serde_json::json;
    use tower::ServiceExt as _;

    use crate::backend::identity::{Aal, AuthMethod, Identity, WhoamiOutcome};
    use crate::config::{AppConfig, SessionAssurancePolicy};
    use crate::orgs::middleware::CachedWhoami;

    async fn run(
        policy: SessionAssurancePolicy,
        method: &str,
        uri: &str,
        flow_return_to: &str,
    ) -> (StatusCode, Option<String>) {
        let req_url = format!(
            "https://id.example.com/self-service/settings/browser?return_to={}",
            crate::web::urlencode(flow_return_to)
        );
        let kratos = axum::Router::new().fallback(move || {
            let req_url = req_url.clone();
            async move {
                axum::Json(json!({
                    "id": "f1",
                    "state": "show_form",
                    "request_url": req_url,
                    "ui": { "action": "https://kratos.test/s", "method": "POST", "nodes": [] }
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
        cfg.auth.session_assurance_policy = policy;
        let db = crate::db::test_pool().await;
        let identity = crate::backend::build_identity(
            &cfg,
            &db,
            &crate::secrets::Secrets::single(&[0x42; 32]),
        );
        let app = axum::Router::new()
            .route("/settings", axum::routing::get(super::settings_hub))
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
        let mut req = Request::get(uri)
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
        (status, loc)
    }

    // Flowless /settings redirects password-only AAL1 to step-up.
    assert_eq!(
        run(
            SessionAssurancePolicy::PasswordRequiresSecondFactor,
            "password",
            "/settings",
            ""
        )
        .await,
        (
            StatusCode::SEE_OTHER,
            Some("/login?aal=aal2&return_to=%2Fsettings".to_string())
        )
    );
    // ?flow= targeting /settings/profile bounces to step-up.
    assert_eq!(
        run(
            SessionAssurancePolicy::PasswordRequiresSecondFactor,
            "password",
            "/settings?flow=f1",
            "https://id.example.com/settings/profile"
        )
        .await,
        (
            StatusCode::SEE_OTHER,
            Some("/login?aal=aal2&return_to=%2Fsettings%2Fprofile%3Fflow%3Df1".to_string())
        )
    );
    // ?flow= targeting /settings/2fa forwards to /settings/2fa?flow=f1 (where settings_2fa checks enrolled factors).
    assert_eq!(
        run(
            SessionAssurancePolicy::PasswordRequiresSecondFactor,
            "password",
            "/settings?flow=f1",
            "https://id.example.com/settings/2fa"
        )
        .await,
        (
            StatusCode::SEE_OTHER,
            Some("/settings/2fa?flow=f1".to_string())
        )
    );
    // ?flow= targeting /settings/password bounces password AAL1, but forwards code_recovery AAL1 under PasskeyOrAal2.
    assert_eq!(
        run(
            SessionAssurancePolicy::PasswordRequiresSecondFactor,
            "password",
            "/settings?flow=f1",
            "https://id.example.com/settings/password"
        )
        .await,
        (
            StatusCode::SEE_OTHER,
            Some("/login?aal=aal2&return_to=%2Fsettings%2Fpassword%3Fflow%3Df1".to_string())
        )
    );
    assert_eq!(
        run(
            SessionAssurancePolicy::PasskeyOrAal2,
            "code_recovery",
            "/settings?flow=f1",
            "https://id.example.com/settings/password"
        )
        .await,
        (
            StatusCode::SEE_OTHER,
            Some("/settings/password?flow=f1".to_string())
        )
    );

    // Flowless /settings enforces genuine AAL2 for Passkey AAL1 when a second factor is enrolled.
    let mut cfg = AppConfig::test_fixture();
    cfg.auth.session_assurance_policy = SessionAssurancePolicy::PasswordRequiresSecondFactor;
    let db = crate::db::test_pool().await;
    let identity =
        crate::backend::build_identity(&cfg, &db, &crate::secrets::Secrets::single(&[0x42; 32]));
    let app = axum::Router::new()
        .route("/settings", axum::routing::get(super::settings_hub))
        .with_state(AppState::for_test(cfg, db, identity, &[0x42; 32]));
    let mk_pk = |has_2fa: bool| {
        WhoamiOutcome::Ok(Box::new(Session {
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
                has_second_factor: Some(has_2fa),
                ..Default::default()
            })),
            ..Default::default()
        }))
    };
    let mut req_2fa = Request::get("/settings").body(Body::empty()).unwrap();
    req_2fa
        .extensions_mut()
        .insert(CachedWhoami(Arc::new(mk_pk(true))));
    let resp = app.clone().oneshot(req_2fa).await.unwrap();
    assert_eq!(resp.status(), StatusCode::SEE_OTHER);
    assert_eq!(
        resp.headers()[header::LOCATION],
        "/login?aal=aal2&return_to=%2Fsettings"
    );
    let mut req_no_2fa = Request::get("/settings").body(Body::empty()).unwrap();
    req_no_2fa
        .extensions_mut()
        .insert(CachedWhoami(Arc::new(mk_pk(false))));
    let resp = app.oneshot(req_no_2fa).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
}

#[cfg(feature = "identity-ory")]
#[tokio::test]
async fn fetch_settings_subpage_redirects_passkey_aal1_on_2fa_account_to_aal2() {
    use std::sync::Arc;

    use axum::body::Body;
    use axum::http::{Request, StatusCode, header};
    use axum::response::IntoResponse;
    use serde_json::json;
    use tower::ServiceExt as _;

    use crate::backend::identity::{Aal, AuthMethod, Identity, Session, WhoamiOutcome};
    use crate::config::{AppConfig, SessionAssurancePolicy};
    use crate::orgs::middleware::CachedWhoami;
    use crate::state::AppState;

    let kratos = axum::Router::new().fallback(|| async {
        (
            StatusCode::FORBIDDEN,
            axum::Json(json!({
                "error": {
                    "id": "session_aal2_required",
                    "code": 403,
                    "status": "Forbidden",
                    "reason": "AAL2 required"
                }
            })),
        )
            .into_response()
    });
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, kratos).await.unwrap() });

    let mut cfg = AppConfig::test_fixture();
    cfg.kratos.public_url = base.clone();
    cfg.kratos.admin_url = base;
    cfg.auth.session_assurance_policy = SessionAssurancePolicy::PasswordRequiresSecondFactor;
    let db = crate::db::test_pool().await;
    let identity =
        crate::backend::build_identity(&cfg, &db, &crate::secrets::Secrets::single(&[0x42; 32]));
    let app = super::router(&cfg).with_state(AppState::for_test(cfg, db, identity, &[0x42; 32]));

    let pk_with_2fa = WhoamiOutcome::Ok(Box::new(Session {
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
            has_second_factor: Some(true),
            ..Default::default()
        })),
        ..Default::default()
    }));

    for (uri, expected_return_to) in [
        (
            "/settings/profile?flow=f1",
            "http%3A%2F%2Flocalhost%3A3000%2Fsettings%2Fprofile",
        ),
        (
            "/settings/account/delete?flow=f1",
            "http%3A%2F%2Flocalhost%3A3000%2Fsettings%2Faccount%2Fdelete",
        ),
    ] {
        let mut req = Request::get(uri)
            .header(header::COOKIE, "ory_kratos_session=tok")
            .body(Body::empty())
            .unwrap();
        req.extensions_mut()
            .insert(CachedWhoami(Arc::new(pk_with_2fa.clone())));
        let resp = app.clone().oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::SEE_OTHER, "{uri}");
        assert_eq!(
            resp.headers()[header::LOCATION],
            format!("/login?aal=aal2&return_to={expected_return_to}"),
            "{uri}"
        );
    }
}
