//! Kratos login flow handler.

use askama::Template;
use axum::extract::{Query, State};
use axum::http::HeaderMap;
use axum::response::{IntoResponse, Redirect, Response};

use crate::backend::IdentityBackend;
use crate::backend::identity::FlowInit;
use crate::backend::identity::FlowKind;
use crate::backend::identity::FlowOutcome;
use crate::cookies;
#[cfg(feature = "identity-ory")]
use crate::csrf;
use crate::extractors::OptionalSession;
use crate::flow_view::*;
use crate::page_chrome::{Chrome, PageChrome};
use crate::render::render;
use crate::state::AppState;
use crate::{FlowQuery, render_error_boundary, safe_return_to};

#[derive(Template)]
#[template(path = "login.html")]
struct LoginTemplate {
    chrome: PageChrome,
    form: FlowFormView,
    /// WebAuthn / passkey helper scripts; without the `<script>` tag the
    /// trigger buttons' `window.oryWebAuthnLogin` etc. are undefined.
    webauthn_scripts: Vec<ScriptView>,
    /// AAL2 requested but no second factor enrolled: Kratos returns the
    /// challenge message with no input nodes, so the template shows a CTA to
    /// `/settings/2fa` instead of a blank form (or Passkey re-auth when the
    /// account already has a strong factor such as a Passkey enrolled).
    aal2_unavailable: bool,
    /// True when `aal2_unavailable` fired on an account that already has a
    /// strong factor (e.g. Passkey) enrolled under `session_assurance_policy`,
    /// so `/settings/2fa` would bounce back; offer Passkey re-authentication
    /// and sign-out instead of linking to `/settings/2fa`.
    passkey_relogin_required: bool,
    /// `/login?refresh=true&return_to=...` link for Passkey re-authentication.
    passkey_refresh_href: String,
    /// `/verification?return_to=...` link when `aal2_unavailable` fired on an
    /// unverified password session that must verify its email before enrolling
    /// a second factor on `/settings/2fa`.
    verify_email_href: String,
    /// The OAuth client this sign-in continues to, when the card may name it.
    continue_to_app: Option<String>,
    /// Re-authentication or step-up for a signed-in user: there's no
    /// account to create, so the page doesn't offer it.
    reauth: bool,
    /// AAL2 step-up: the `code` group renders after TOTP and backup codes, so
    /// Enter in their inputs doesn't press the submit that mails a code.
    step_up: bool,
    registration_open: bool,
}

pub(crate) async fn login(
    State(state): State<AppState>,
    Query(query): Query<FlowQuery>,
    headers: HeaderMap,
    session: OptionalSession,
    Chrome(chrome): Chrome,
) -> Response {
    let chrome = crate::theming::theme_chrome_for_org_id(
        &state.db,
        &state.cfg.brand,
        chrome,
        query.organization_id.as_deref(),
    )
    .await;
    if session.is_upstream_error() {
        return crate::extractors::auth_unavailable_boundary(&state, &chrome.locale, "/login");
    }
    let cookie = cookies::cookie_header(&headers);
    let requested_aal = query.aal.as_deref().filter(|s| !s.is_empty());
    let refresh = matches!(query.refresh, Some(true));

    // Already signed in: bounce to `return_to` unless a step-up (`aal`
    // mismatch) or privileged re-auth (`refresh=true`) is in progress. Without
    // these carve-outs the user loops between /oauth/login and /login, or
    // livelocks at `privileged_session_max_age`. Both fall through to the
    // Kratos init redirect with the params preserved.
    if let Some(session) = session.ok() {
        let session_aal = session.aal_string();
        let aal_mismatch = requested_aal.map(|a| a != session_aal).unwrap_or(false);
        // A flow ID present means Kratos baked `refresh=true` into the flow's
        // server-side context (not the URL), so always render it.
        if !refresh && !aal_mismatch && query.flow.is_none() {
            let target = safe_return_to(&state.cfg, query.return_to.as_deref().unwrap_or("/"));
            if session.requires_second_factor_step_up(state.cfg.auth.session_assurance_policy) {
                return Redirect::to(&crate::auth::aal2_step_up_url(target)).into_response();
            }
            return Redirect::to(target).into_response();
        }
    }

    // Sanitize before forwarding to Kratos; don't lean on its
    // `allowed_return_urls` alone.
    let safe_return = query
        .return_to
        .as_deref()
        .map(|rt| safe_return_to(&state.cfg, rt));

    let flow_id = query.flow.as_deref();
    let init_url = |return_to: Option<&str>| {
        state.identity.flow_init_url(
            FlowKind::Login,
            FlowInit {
                return_to,
                aal: requested_aal,
                refresh: query.refresh.unwrap_or_default(),
            },
        )
    };

    let secure = state.cfg.self_.is_https();
    let query_hint = query
        .login_hint
        .as_deref()
        .and_then(crate::auth::email_login_hint);
    match state
        .identity
        .resolve_flow(FlowKind::Login, flow_id, &cookie)
        .await
    {
        FlowOutcome::Init => {
            #[cfg(feature = "identity-ory")]
            let mut resp = csrf::attach_csrf(
                Redirect::to(&init_url(safe_return)).into_response(),
                Some(csrf::delete_csrf_cookie(secure)),
            );
            // Native flows are bound to this browser's CSRF token; a new one would orphan them.
            #[cfg(feature = "identity-native")]
            let mut resp = Redirect::to(&init_url(safe_return)).into_response();
            // Kratos's init hop drops our query; the hint rides a cookie.
            if let Some(hint) = query_hint {
                crate::web::append_set_cookie(
                    &mut resp,
                    Some(crate::auth::hint_cookie(
                        LOGIN_HINT_COOKIE,
                        "/login",
                        Some(hint),
                        secure,
                    )),
                );
            }
            crate::web::append_set_cookie(
                &mut resp,
                crate::auth::idp_hint::init_cookie(&query, &headers, "/login", secure),
            );
            resp
        }
        FlowOutcome::Ready(flow) => {
            let app = crate::auth::continuing_app_name(
                &state,
                query.return_to.as_deref().or(flow.return_to.as_deref()),
            )
            .await;
            let cookie_hint = cookies::read_cookie(&headers, LOGIN_HINT_COOKIE);
            let hint = query_hint.map(str::to_string).or_else(|| {
                cookie_hint
                    .as_deref()
                    .and_then(crate::auth::decode_hint_cookie)
            });
            let idp =
                crate::auth::idp_hint::Requested::from_request(&headers, query.idp_hint.as_deref());
            // A signed-in user is never sent upstream, whatever flow they hold.
            let handoff = session
                .ok()
                .is_none()
                .then(|| crate::auth::idp_hint::matching_provider(&flow, idp.hint.as_deref()))
                .flatten();
            let mut resp = match handoff {
                Some(provider) => crate::auth::idp_hint::render_handoff(chrome, &flow, &provider),
                None => {
                    render_login(
                        &state,
                        &session,
                        chrome,
                        &flow,
                        query.return_to.as_deref(),
                        app,
                        hint.as_deref(),
                    )
                    .await
                }
            };
            idp.clear_cookie(&mut resp, "/login", secure);
            if cookie_hint.is_some() {
                crate::web::append_set_cookie(
                    &mut resp,
                    Some(crate::auth::hint_cookie(
                        LOGIN_HINT_COOKIE,
                        "/login",
                        None,
                        secure,
                    )),
                );
            }
            crate::app::allow_form_action_to(
                &mut resp,
                &crate::oidc_providers::flow_auth_origins(&flow, &state.cfg.identity),
            );
            resp
        }
        FlowOutcome::Reinit { return_to } => {
            let return_to =
                crate::auth::restart_return_to(&state.cfg, safe_return, return_to.as_deref());
            Redirect::to(&init_url(return_to)).into_response()
        }
        FlowOutcome::Privileged(_) => Redirect::to(&init_url(safe_return)).into_response(),
        FlowOutcome::Error(e) => {
            tracing::error!(error = ?e, ?flow_id, "failed to fetch Kratos login flow");
            render_error_boundary(
                &state,
                &chrome.locale,
                &crate::i18n::lookup(&chrome.locale, "error-boundary-signin-title"),
                &crate::i18n::lookup(&chrome.locale, "error-boundary-auth-unavailable-body"),
                "/login",
                crate::i18n::lookup(&chrome.locale, "error-boundary-cta-try-again"),
            )
            .into_response()
        }
    }
}

/// One-shot cookie carrying an OIDC `login_hint` across Kratos's init hop.
pub(crate) const LOGIN_HINT_COOKIE: &str = "forseti_login_hint";

async fn render_login(
    state: &AppState,
    session: &OptionalSession,
    chrome: PageChrome,
    flow: &Flow,
    return_to: Option<&str>,
    continue_to_app: Option<String>,
    login_hint: Option<&str>,
) -> Response {
    let mut form = FlowFormView::from_flow(flow, FlowKind::Login, return_to, &chrome.locale);
    // Prefill, never overwrite: a value Kratos echoes back (a failed attempt)
    // is what the user typed.
    if let Some(hint) = login_hint {
        for group in [
            &mut form.groups.default,
            &mut form.groups.password,
            &mut form.groups.other,
        ] {
            for node in group.iter_mut() {
                if node.name == "identifier" && node.value.is_empty() {
                    node.value = hint.to_string();
                }
            }
        }
    }
    let webauthn_scripts = flow.webauthn_scripts();

    // AAL2 requested but no second factor available: Kratos emits the
    // challenge message with no actionable input, so surface a CTA to enrol
    // 2FA instead of a blank form (or re-authenticate with Passkey when a
    // strong factor is already enrolled, avoiding a `/settings/2fa` loop).
    let requested_aal2 = flow.requested_aal.as_deref() == Some("aal2");
    let any_actionable_method = !form.groups.oidc.is_empty()
        || !form.groups.code.is_empty()
        || !form.groups.password.is_empty()
        || form
            .groups
            .other
            .iter()
            .any(|n| n.input_type != "hidden" && n.name != "method");
    let aal2_unavailable = requested_aal2 && !any_actionable_method;
    let passkey_relogin_required = if aal2_unavailable
        && let Some(sess) = session.ok()
        && sess.requires_second_factor_step_up(state.cfg.auth.session_assurance_policy)
    {
        let identity_id = session.identity_id().unwrap_or_default();
        crate::extractors::StrongFactorCheck::resolve(state, sess, identity_id)
            .await
            .is_enrolled()
    } else {
        false
    };
    let passkey_refresh_href = if passkey_relogin_required {
        let refresh_target = safe_return_to(
            &state.cfg,
            return_to.or(flow.return_to.as_deref()).unwrap_or("/"),
        );
        format!(
            "/login?refresh=true&return_to={}",
            crate::web::urlencode(refresh_target)
        )
    } else {
        String::new()
    };
    let verify_email_href = if aal2_unavailable
        && !passkey_relogin_required
        && session.ok().is_some_and(|s| s.needs_verification())
    {
        let target = safe_return_to(
            &state.cfg,
            return_to.or(flow.return_to.as_deref()).unwrap_or("/"),
        );
        format!("/verification?return_to={}", crate::web::urlencode(target))
    } else {
        String::new()
    };
    let reauth = requested_aal2 || flow.refresh;

    render(&LoginTemplate {
        chrome,
        form,
        webauthn_scripts,
        aal2_unavailable,
        passkey_relogin_required,
        passkey_refresh_href,
        verify_email_href,
        continue_to_app,
        reauth,
        step_up: requested_aal2,
        registration_open: state.identity.registration_enabled(),
    })
}

#[cfg(test)]
mod tests {
    use crate::config::BrandConfig;
    use crate::db::DbPool;
    use crate::page_chrome::PageChrome;
    use crate::theming::theme_chrome_for_org_id;
    use diesel_migrations::{EmbeddedMigrations, MigrationHarness, embed_migrations};

    const TEST_MIGRATIONS: EmbeddedMigrations = embed_migrations!("migrations/sqlite");

    /// Single-connection `:memory:` pool, mirroring `orgs::db`'s test helper.
    async fn test_pool() -> DbPool {
        use deadpool_diesel::sqlite::{Manager, Pool, Runtime};
        let manager = Manager::new(":memory:", Runtime::Tokio1);
        let pool = Pool::builder(manager)
            .max_size(1)
            .build()
            .expect("build test sqlite pool");
        let conn = pool.get().await.expect("get test conn");
        conn.interact(|c: &mut diesel::sqlite::SqliteConnection| {
            c.run_pending_migrations(TEST_MIGRATIONS).map(|_| ())
        })
        .await
        .expect("interact panic")
        .expect("run test migrations");
        DbPool::Sqlite(pool)
    }

    fn brand() -> BrandConfig {
        BrandConfig {
            name: String::new(),
            support_email: None,
            logo_url: None,
            consent_intro: String::new(),
            theme_preset: None,
            brand_primary: None,
            brand_on_primary: None,
            brand_secondary: None,
            operator_trust_anchor: None,
        }
    }

    fn chrome() -> PageChrome {
        PageChrome::from_brand_with_admin(
            brand(),
            String::new(),
            String::new(),
            false,
            "en".parse().unwrap(),
        )
    }

    #[tokio::test]
    async fn absent_org_id_leaves_global_theme() {
        let db = test_pool().await;
        let default_css = chrome().theme_css_root;
        let themed = theme_chrome_for_org_id(&db, &brand(), chrome(), None).await;
        assert_eq!(themed.theme_css_root, default_css);
    }

    #[tokio::test]
    async fn unknown_org_id_leaves_global_theme() {
        let db = test_pool().await;
        let default_css = chrome().theme_css_root;
        let themed = theme_chrome_for_org_id(&db, &brand(), chrome(), Some("nope")).await;
        assert_eq!(themed.theme_css_root, default_css);
    }

    #[tokio::test]
    async fn disabled_org_leaves_global_theme() {
        let db = test_pool().await;
        crate::orgs::db::create_org(&db, "o1", "acme", "Acme", None)
            .await
            .expect("create_org");
        crate::orgs::db::update_theme(&db, "o1", Some("midnight"), Some("#123456"), None, None, 0)
            .await
            .expect("update_theme");
        let default_css = chrome().theme_css_root;
        let themed = theme_chrome_for_org_id(&db, &brand(), chrome(), Some("o1")).await;
        assert_eq!(themed.theme_css_root, default_css);
    }

    #[tokio::test]
    async fn enabled_org_applies_public_branding() {
        let db = test_pool().await;
        crate::orgs::db::create_org(&db, "o1", "acme", "Acme", None)
            .await
            .expect("create_org");
        crate::orgs::db::update_theme(&db, "o1", Some("midnight"), Some("#123456"), None, None, 1)
            .await
            .expect("update_theme");

        let themed = theme_chrome_for_org_id(&db, &brand(), chrome(), Some("o1")).await;
        assert!(themed.theme_css_root.contains("#123456"));
    }

    fn render_with_message(id: u64) -> String {
        render_page(id, true)
    }

    fn render_page(id: u64, registration_open: bool) -> String {
        use crate::flow_view::{FlowFormView, GroupedNodes, MessageView};
        use askama::Template;
        super::LoginTemplate {
            chrome: chrome(),
            form: FlowFormView {
                form_action: "/self-service/login?flow=f".into(),
                form_method: "POST".into(),
                flow_messages: vec![MessageView {
                    text: "message".into(),
                    severity: "error",
                    id,
                    context: serde_json::Value::Null,
                }],
                groups: GroupedNodes::default(),
                has_visible_default: false,
                return_to_qs: "?return_to=%2Fapps".into(),
            },
            webauthn_scripts: Vec::new(),
            aal2_unavailable: false,
            passkey_relogin_required: false,
            passkey_refresh_href: String::new(),
            verify_email_href: String::new(),
            continue_to_app: None,
            reauth: false,
            step_up: false,
            registration_open,
        }
        .render()
        .expect("login template renders")
    }

    #[test]
    fn the_verify_link_appears_only_for_an_unverified_address() {
        let link = r#"href="/verification?return_to=%2Fapps""#;
        assert!(render_with_message(4_000_010).contains(link));
        assert!(!render_with_message(4_000_006).contains(link));
    }

    #[test]
    fn the_create_account_link_follows_registration() {
        let link = r#"href="/registration?return_to=%2Fapps""#;
        let open = render_page(0, true);
        assert!(open.contains(link));
        assert!(open.contains("Create account"));
        let closed = render_page(0, false);
        assert!(!closed.contains(link));
        assert!(!closed.contains("Create account"));
        assert!(!closed.contains("have an account?"));
    }

    #[tokio::test]
    async fn login_redirects_password_aal1_to_step_up_and_shows_passkey_cta_without_2fa_loop() {
        use std::sync::Arc;

        use askama::Template as _;
        use axum::body::Body;
        use axum::http::{Request, StatusCode, header};
        use tower::ServiceExt as _;

        use super::LoginTemplate;
        use crate::backend::identity::{Aal, AuthMethod, Identity, Session, WhoamiOutcome};
        use crate::config::{AppConfig, SessionAssurancePolicy};
        use crate::flow_view::{FlowFormView, GroupedNodes};
        use crate::orgs::middleware::CachedWhoami;
        use crate::state::AppState;

        let make_session = |method: &str| {
            WhoamiOutcome::Ok(Box::new(Session {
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
                    traits: Some(serde_json::json!({ "email": "u1@example.com" })),
                    ..Default::default()
                })),
                ..Default::default()
            }))
        };

        let mut cfg = AppConfig::test_fixture();
        cfg.auth.session_assurance_policy = SessionAssurancePolicy::PasswordRequiresSecondFactor;
        let db = crate::db::test_pool().await;
        let identity = crate::backend::build_identity(
            &cfg,
            &db,
            &crate::secrets::Secrets::single(&[0x42; 32]),
        );
        let app = axum::Router::new()
            .route("/login", axum::routing::get(super::login))
            .with_state(AppState::for_test(cfg, db, identity, &[0x42; 32]));

        // Password-only AAL1 hitting /login?return_to=/app redirects to AAL2 step-up.
        let mut req = Request::get("/login?return_to=%2Fapp")
            .body(Body::empty())
            .unwrap();
        req.extensions_mut()
            .insert(CachedWhoami(Arc::new(make_session("password"))));
        let resp = app.clone().oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::SEE_OTHER);
        assert_eq!(
            resp.headers()[header::LOCATION],
            "/login?aal=aal2&return_to=%2Fapp"
        );

        // Passkey AAL1 hitting /login?return_to=/app bounces directly to /app.
        let mut req = Request::get("/login?return_to=%2Fapp")
            .body(Body::empty())
            .unwrap();
        req.extensions_mut()
            .insert(CachedWhoami(Arc::new(make_session("passkey"))));
        let resp = app.clone().oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::SEE_OTHER);
        assert_eq!(resp.headers()[header::LOCATION], "/app");

        // /login?aal=aal2 does NOT bounce back to itself in a loop.
        let mut req = Request::get("/login?aal=aal2&return_to=%2Fapp")
            .body(Body::empty())
            .unwrap();
        req.extensions_mut()
            .insert(CachedWhoami(Arc::new(make_session("password"))));
        let resp = app.oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::SEE_OTHER);
        let loc = resp.headers()[header::LOCATION].to_str().unwrap();
        assert!(
            loc.contains("/self-service/login/browser") && loc.contains("aal=aal2"),
            "{loc}"
        );

        // Rendering aal2_unavailable with passkey_relogin_required hides /settings/2fa and offers /login?refresh=true.
        let html = LoginTemplate {
            chrome: crate::page_chrome::PageChrome::from_brand_with_admin(
                crate::config::AppConfig::test_fixture().brand,
                String::new(),
                "csrf".into(),
                false,
                crate::locale::default_locale(),
            ),
            form: FlowFormView {
                form_action: "/self-service/login?flow=f".into(),
                form_method: "POST".into(),
                flow_messages: Vec::new(),
                groups: GroupedNodes::default(),
                has_visible_default: false,
                return_to_qs: String::new(),
            },
            webauthn_scripts: Vec::new(),
            aal2_unavailable: true,
            passkey_relogin_required: true,
            passkey_refresh_href: "/login?refresh=true&return_to=%2Fapp".into(),
            verify_email_href: String::new(),
            continue_to_app: None,
            reauth: true,
            step_up: true,
            registration_open: true,
        }
        .render()
        .unwrap();
        assert!(!html.contains(r#"href="/settings/2fa""#), "{html}");
        assert!(
            html.contains(r#"href="/login?refresh=true&#38;return_to=%2Fapp""#),
            "{html}"
        );
    }

    #[cfg(feature = "identity-ory")]
    #[tokio::test]
    async fn login_aal2_unavailable_handler_chooses_passkey_cta_or_2fa_setup_and_fails_closed() {
        use crate::backend::identity::{Aal, AuthMethod, Identity, Session, WhoamiOutcome};
        use crate::config::{AppConfig, SessionAssurancePolicy};
        use crate::orgs::middleware::CachedWhoami;
        use crate::state::AppState;
        use axum::body::Body;
        use axum::http::{Request, StatusCode, header};
        use axum::response::IntoResponse;
        use serde_json::json;
        use std::sync::Arc;
        use tower::ServiceExt;

        async fn run_with_session(
            admin_status: StatusCode,
            creds: serde_json::Value,
            method: &str,
            verified: bool,
        ) -> String {
            let kratos = axum::Router::new().fallback(move |req: axum::extract::Request| {
                let creds = creds.clone();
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
                            "credentials": creds,
                        }))
                        .into_response();
                    }
                    // AAL2 flow with no actionable inputs (`aal2_unavailable = true`).
                    axum::Json(json!({
                        "id": "f1",
                        "type": "browser",
                        "requested_aal": "aal2",
                        "refresh": false,
                        "request_url": "https://id.example.com/self-service/login/browser?aal=aal2&return_to=%2Fapp",
                        "return_to": "/app",
                        "ui": {
                            "action": "https://id.example.com/self-service/login?flow=f1",
                            "method": "POST",
                            "nodes": [
                                {
                                    "type": "input",
                                    "group": "default",
                                    "attributes": { "name": "csrf_token", "type": "hidden", "value": "tok" },
                                    "messages": []
                                }
                            ]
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
            cfg.auth.session_assurance_policy =
                SessionAssurancePolicy::PasswordRequiresSecondFactor;
            let db = crate::db::test_pool().await;
            let identity = crate::backend::build_identity(
                &cfg,
                &db,
                &crate::secrets::Secrets::single(&[0x42; 32]),
            );
            let app = axum::Router::new()
                .route("/login", axum::routing::get(super::login))
                .with_state(AppState::for_test(cfg, db, identity, &[0x42; 32]));

            let session = WhoamiOutcome::Ok(Box::new(Session {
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
                    verifiable_addresses: Some(vec![crate::backend::identity::VerifiableAddress {
                        value: "u1@example.com".into(),
                        via: "email".into(),
                        verified,
                        ..Default::default()
                    }]),
                    ..Default::default()
                })),
                ..Default::default()
            }));
            let mut req = Request::get("/login?flow=f1&return_to=%2Fapp")
                .header(header::COOKIE, "ory_kratos_session=tok")
                .body(Body::empty())
                .unwrap();
            req.extensions_mut().insert(CachedWhoami(Arc::new(session)));
            let resp = app.oneshot(req).await.unwrap();
            assert_eq!(resp.status(), StatusCode::OK);
            let bytes = axum::body::to_bytes(resp.into_body(), 1024 * 1024)
                .await
                .unwrap();
            String::from_utf8_lossy(&bytes).into_owned()
        }
        let run = |admin_status: StatusCode, creds: serde_json::Value| {
            run_with_session(admin_status, creds, "password", true)
        };

        // 1. Passkey enrolled -> Passkey re-auth CTA, never linking to /settings/2fa.
        let with_pk = run(
            StatusCode::OK,
            json!({
                "password": { "config": { "hashed_password": "$argon2" } },
                "passkey": { "config": { "credentials": [{ "id": "pk-1" }] } }
            }),
        )
        .await;
        assert!(!with_pk.contains(r#"href="/settings/2fa""#), "{with_pk}");
        assert!(
            with_pk.contains(r#"href="/login?refresh=true&#38;return_to=%2Fapp""#),
            "{with_pk}"
        );

        // 2. No strong factor enrolled -> /settings/2fa enrolment CTA.
        let no_strong = run(
            StatusCode::OK,
            json!({ "password": { "config": { "hashed_password": "$argon2" } } }),
        )
        .await;
        assert!(no_strong.contains(r#"href="/settings/2fa""#), "{no_strong}");
        assert!(!no_strong.contains("refresh=true"), "{no_strong}");

        // 3. Admin lookup returns HTTP 500 -> fails closed to Passkey CTA without /settings/2fa loop.
        let failed = run(StatusCode::INTERNAL_SERVER_ERROR, json!({})).await;
        assert!(!failed.contains(r#"href="/settings/2fa""#), "{failed}");
        assert!(
            failed.contains(r#"href="/login?refresh=true&#38;return_to=%2Fapp""#),
            "{failed}"
        );

        // 4. CachedWhoamiError renders error boundary instead of redirecting to Kratos login init.
        let mut cfg = AppConfig::test_fixture();
        cfg.auth.session_assurance_policy = SessionAssurancePolicy::PasswordRequiresSecondFactor;
        let db = crate::db::test_pool().await;
        let identity = crate::backend::build_identity(
            &cfg,
            &db,
            &crate::secrets::Secrets::single(&[0x42; 32]),
        );
        let app = axum::Router::new()
            .route("/login", axum::routing::get(super::login))
            .with_state(AppState::for_test(cfg, db, identity, &[0x42; 32]));
        let mut req = Request::get("/login").body(Body::empty()).unwrap();
        req.extensions_mut()
            .insert(crate::orgs::middleware::CachedWhoamiError(Arc::new(
                "kratos admin 500".into(),
            )));
        let resp = app.oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        assert!(resp.headers().get(header::LOCATION).is_none());
        let err_bytes = axum::body::to_bytes(resp.into_body(), 1024 * 1024)
            .await
            .unwrap();
        let err_html = String::from_utf8_lossy(&err_bytes);
        assert!(err_html.contains(r#"href="/login""#), "{err_html}");

        // 5. Unverified password-only session on aal2_unavailable surfaces `/verification` CTA ahead of `/settings/2fa`.
        let unverified = run_with_session(
            StatusCode::OK,
            json!({ "password": { "config": { "hashed_password": "$argon2" } } }),
            "password",
            false,
        )
        .await;
        assert!(
            unverified.contains(r#"href="/verification?return_to=%2Fapp""#),
            "{unverified}"
        );

        // 6. Passkey AAL1 session reaching aal2_unavailable (e.g. from /admin/* or acr_values=aal2)
        //    keeps passkey_relogin_required=false and renders the /settings/2fa enrolment CTA.
        let pk_aal2 = run_with_session(
            StatusCode::OK,
            json!({ "passkey": { "config": { "credentials": [{ "id": "pk-1" }] } } }),
            "passkey",
            true,
        )
        .await;
        assert!(pk_aal2.contains(r#"href="/settings/2fa""#), "{pk_aal2}");
        assert!(!pk_aal2.contains("refresh=true"), "{pk_aal2}");
    }
}
