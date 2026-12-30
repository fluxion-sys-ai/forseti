use super::*;
use axum::http::header::COOKIE;

fn link() -> LinkState {
    LinkState {
        state: "st".to_string(),
        identity_id: "id-1".to_string(),
        row_id: 7,
        value: "u:42:0b6f7d3c-1a2b-4c3d-8e9f-0a1b2c3d4e5f".to_string(),
    }
}

fn request_with(set_cookie: &str) -> HeaderMap {
    let pair = set_cookie.split(';').next().expect("name=value");
    let mut h = HeaderMap::new();
    h.insert(COOKIE, pair.parse().expect("header value"));
    h
}

#[test]
fn link_cookie_round_trips() {
    let set = encode_link(
        &crate::secrets::Secrets::single(b"secret"),
        true,
        &link(),
        1_000,
    );
    assert!(set.starts_with("forseti_claim_link="), "{set}");
    assert!(set.contains("Path=/settings/resource-claims"), "{set}");
    assert!(set.contains("SameSite=Lax"), "{set}");
    assert!(set.contains("HttpOnly") && set.contains("Secure"), "{set}");
    let h = request_with(&set);
    assert_eq!(
        decode_link(&crate::secrets::Secrets::single(b"secret"), true, &h, 1_599),
        Some(link())
    );
}

#[test]
fn link_cookie_rejects_expiry_and_another_key() {
    let h = request_with(&encode_link(
        &crate::secrets::Secrets::single(b"secret"),
        false,
        &link(),
        1_000,
    ));
    assert_eq!(
        decode_link(
            &crate::secrets::Secrets::single(b"secret"),
            false,
            &h,
            1_601
        ),
        None
    );
    assert_eq!(
        decode_link(&crate::secrets::Secrets::single(b"other"), false, &h, 1_001),
        None
    );
}

#[test]
fn redirect_uri_is_fixed_under_the_page() {
    assert_eq!(
        redirect_uri("https://id.example.com/"),
        "https://id.example.com/settings/resource-claims/callback"
    );
}

const SECRET: &[u8] = &[0x42; 32];
const EMAIL: &str = "ann@example.test";

async fn state() -> AppState {
    let mut cfg = crate::config::AppConfig::test_fixture();
    cfg.oauth.cimd.allow_private_targets = true;
    let db = crate::db::test_pool().await;
    let identity =
        crate::backend::build_identity(&cfg, &db, &crate::secrets::Secrets::single(SECRET));
    AppState::for_test(cfg, db, identity, SECRET)
}

fn session(identity_id: &str, verified: bool) -> crate::backend::identity::Session {
    use crate::backend::identity::{Identity, Session, VerifiableAddress};
    Session {
        id: format!("sess-{identity_id}"),
        active: Some(true),
        authenticated_at: Some(crate::db::now_rfc3339()),
        identity: Some(Box::new(Identity {
            id: identity_id.to_string(),
            traits: Some(serde_json::json!({ "email": EMAIL })),
            verifiable_addresses: Some(vec![VerifiableAddress {
                value: EMAIL.to_string(),
                via: "email".to_string(),
                status: if verified { "completed" } else { "pending" }.to_string(),
                verified,
                ..Default::default()
            }]),
            ..Default::default()
        })),
        ..Default::default()
    }
}

fn en() -> LanguageIdentifier {
    "en".parse().expect("locale")
}

/// The flash `resp` stages for the list page.
fn flash_of(state: &AppState, resp: &Response) -> String {
    let set = resp
        .headers()
        .get_all(axum::http::header::SET_COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .find(|c| c.starts_with("forseti_flash="))
        .expect("flash cookie");
    state.take_flash(&request_with(set), PAGE).0
}

async fn failure_reason(state: &AppState, identity_id: &str) -> Option<String> {
    let (rows, _) = audit::query(
        &state.db,
        audit::AuditFilter {
            target_id: Some(identity_id.to_string()),
            action_exact: Some(action::RESOURCE_CLAIM_LINK_FAILED.to_string()),
            limit: 10,
            ..Default::default()
        },
    )
    .await
    .expect("audit query");
    let row = rows.first()?;
    let meta: serde_json::Value = serde_json::from_str(&row.metadata).expect("metadata");
    meta["reason"].as_str().map(str::to_string)
}

async fn start(state: &AppState, identity_id: &str, verified: bool) -> Response {
    start_with(state, identity_id, session(identity_id, verified)).await
}

async fn start_with(
    state: &AppState,
    identity_id: &str,
    session: crate::backend::identity::Session,
) -> Response {
    settings_resource_claims_start(
        State(state.clone()),
        Path(i64::MAX),
        RequireSettingsSession {
            session,
            identity_id: identity_id.to_string(),
            email: EMAIL.to_string(),
        },
        AuditCtx::default(),
        crate::page_chrome::ReqLocale(en()),
        CsrfForm(StartForm {
            value: String::new(),
        }),
    )
    .await
}

#[tokio::test]
async fn start_refuses_an_unverified_address() {
    let state = state().await;
    let resp = start(&state, "id-unverified", false).await;
    assert_eq!(resp.headers()[axum::http::header::LOCATION], PAGE);
    assert_eq!(
        flash_of(&state, &resp),
        crate::i18n::lookup(&en(), "kratos-4000010")
    );
    assert_eq!(
        failure_reason(&state, "id-unverified").await.as_deref(),
        Some("address_unverified")
    );

    start(&state, "id-verified", true).await;
    assert_eq!(
        failure_reason(&state, "id-verified").await.as_deref(),
        Some("not_available")
    );
}

#[tokio::test]
async fn start_needs_a_recent_sign_in() {
    let state = state().await;
    let mut stale = session("id-stale", true);
    let window = state.cfg.identity.privileged_window();
    stale.authenticated_at = Some(crate::db::rfc3339(
        chrono::Utc::now() - window - chrono::Duration::minutes(1),
    ));
    let resp = start_with(&state, "id-stale", stale).await;
    let page = format!("{}{PAGE}", state.cfg.self_.url.trim_end_matches('/'));
    assert_eq!(
        resp.headers()[axum::http::header::LOCATION],
        format!(
            "/login?refresh=true&return_to={}",
            crate::web::urlencode(&page)
        )
    );
    assert_eq!(failure_reason(&state, "id-stale").await, None);
}

/// An issuer that serves only discovery, with `iss_supported` as its RFC 9207 member.
async fn issuer(iss_supported: bool) -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let doc = serde_json::json!({
        "issuer": base,
        "authorization_endpoint": format!("{base}/authorize"),
        "token_endpoint": format!("{base}/token"),
        "jwks_uri": format!("{base}/jwks"),
        "authorization_response_iss_parameter_supported": iss_supported,
    });
    let app = axum::Router::new().route(
        "/.well-known/openid-configuration",
        axum::routing::get(move || async move { axum::Json(doc) }),
    );
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    base
}

#[tokio::test]
async fn callback_needs_iss_from_an_issuer_that_advertises_it() {
    for (iss_supported, sent, want) in [
        (true, None, "issuer_missing"),
        (true, Some("https://other.example"), "issuer_mismatch"),
        (true, Some(""), "issuer_mismatch"),
        (false, None, "exchange_failed"),
    ] {
        let state = state().await;
        let issuer = issuer(iss_supported).await;
        resource_registry::insert(
            &state.db,
            resource_registry::NewResource {
                resource: "https://mcp.example/mcp".to_string(),
                display_name: "MCP".to_string(),
                org_id: crate::orgs::DEFAULT_ORG_ID.to_string(),
                created_by: EMAIL.to_string(),
            },
        )
        .await
        .unwrap();
        let id = resource_registry::list_all(&state.db).await.unwrap()[0].id;
        resource_registry::set_claims_and_self_service(
            &state.db,
            id,
            &["who".to_string()],
            Some(&SelfService {
                claim: "who".to_string(),
                issuer,
                client_id: "forseti".to_string(),
                template: "{sub}".to_string(),
                id_token_signed_response_alg: String::new(),
            }),
        )
        .await
        .unwrap();
        finish_link(
            &state,
            OptionalSession::Ok {
                session: Box::new(session("id-1", true)),
                identity_id: "id-1".to_string(),
                email: EMAIL.to_string(),
            },
            &AuditCtx::default(),
            &en(),
            Some(LinkState {
                row_id: id,
                value: String::new(),
                ..link()
            }),
            CallbackQuery {
                state: Some("st".to_string()),
                code: Some("code".to_string()),
                iss: sent.map(str::to_string),
                ..CallbackQuery::default()
            },
        )
        .await;
        assert_eq!(
            failure_reason(&state, "id-1").await.as_deref(),
            Some(want),
            "{iss_supported} {sent:?}"
        );
    }
}

#[tokio::test]
async fn callback_refuses_an_unverified_address() {
    let state = state().await;
    let resp = finish_link(
        &state,
        OptionalSession::Ok {
            session: Box::new(session("id-1", false)),
            identity_id: "id-1".to_string(),
            email: EMAIL.to_string(),
        },
        &AuditCtx::default(),
        &en(),
        Some(link()),
        CallbackQuery {
            state: Some("st".to_string()),
            code: Some("code".to_string()),
            ..CallbackQuery::default()
        },
    )
    .await;
    assert_eq!(resp.headers()[axum::http::header::LOCATION], PAGE);
    assert_eq!(
        flash_of(&state, &resp),
        crate::i18n::lookup(&en(), "kratos-4000010")
    );
    assert_eq!(
        failure_reason(&state, "id-1").await.as_deref(),
        Some("address_unverified")
    );
}

#[tokio::test]
async fn callback_refuses_session_owing_step_up_or_settings_aal2() {
    use crate::backend::identity::{Aal, AuthMethod};
    use crate::config::SessionAssurancePolicy;

    let mut st = state().await;
    let mut cfg = (*st.cfg).clone();
    cfg.auth.session_assurance_policy = SessionAssurancePolicy::PasswordRequiresSecondFactor;
    st.cfg = std::sync::Arc::new(cfg);

    // 1. Password-only AAL1 session fails with insufficient_aal.
    let mut pw_sess = session("id-pw", true);
    pw_sess.authenticator_assurance_level = Some(Aal::Aal1);
    pw_sess.authentication_methods = Some(vec![AuthMethod {
        method: Some("password".into()),
        aal: Some(Aal::Aal1),
        ..AuthMethod::default()
    }]);
    let resp = finish_link(
        &st,
        OptionalSession::Ok {
            session: Box::new(pw_sess),
            identity_id: "id-pw".to_string(),
            email: EMAIL.to_string(),
        },
        &AuditCtx::default(),
        &en(),
        Some(link()),
        CallbackQuery {
            state: Some("st".to_string()),
            code: Some("code".to_string()),
            ..CallbackQuery::default()
        },
    )
    .await;
    assert_eq!(resp.headers()[axum::http::header::LOCATION], PAGE);
    assert_eq!(
        failure_reason(&st, "id-pw").await.as_deref(),
        Some("insufficient_aal")
    );

    // 2. Passkey AAL1 on an identity with enrolled 2FA also fails settings callback with insufficient_aal.
    let mut pk_sess = session("id-pk-2fa", true);
    pk_sess.authenticator_assurance_level = Some(Aal::Aal1);
    pk_sess.authentication_methods = Some(vec![AuthMethod {
        method: Some("passkey".into()),
        aal: Some(Aal::Aal1),
        ..AuthMethod::default()
    }]);
    pk_sess.identity.as_mut().unwrap().has_second_factor = Some(true);
    let resp = finish_link(
        &st,
        OptionalSession::Ok {
            session: Box::new(pk_sess),
            identity_id: "id-pk-2fa".to_string(),
            email: EMAIL.to_string(),
        },
        &AuditCtx::default(),
        &en(),
        Some(link()),
        CallbackQuery {
            state: Some("st".to_string()),
            code: Some("code".to_string()),
            ..CallbackQuery::default()
        },
    )
    .await;
    assert_eq!(resp.headers()[axum::http::header::LOCATION], PAGE);
    assert_eq!(
        failure_reason(&st, "id-pk-2fa").await.as_deref(),
        Some("insufficient_aal")
    );

    // 2b. OptionalSession::UpstreamError audits `upstream_unavailable` (not `no_session`).
    let mut err_link = link();
    err_link.identity_id = "id-upstream-err".to_string();
    let resp = finish_link(
        &st,
        OptionalSession::UpstreamError,
        &AuditCtx::default(),
        &en(),
        Some(err_link),
        CallbackQuery {
            state: Some("st".to_string()),
            code: Some("code".to_string()),
            ..CallbackQuery::default()
        },
    )
    .await;
    assert_eq!(resp.headers()[axum::http::header::LOCATION], PAGE);
    assert_eq!(
        failure_reason(&st, "id-upstream-err").await.as_deref(),
        Some("upstream_unavailable")
    );

    // 3. Passkey AAL1 when `has_second_factor` is unset and Admin lookup fails -> audited as
    //    `upstream_unavailable` rather than misclassified as `insufficient_aal`.
    #[cfg(feature = "identity-ory")]
    {
        let broken_admin = axum::Router::new()
            .fallback(|| async { axum::http::StatusCode::INTERNAL_SERVER_ERROR });
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(listener, broken_admin).await.unwrap() });
        let mut cfg = (*st.cfg).clone();
        cfg.kratos.public_url = base.clone();
        cfg.kratos.admin_url = base;
        let db = crate::db::test_pool().await;
        let secret = [0x42u8; 32];
        let identity =
            crate::backend::build_identity(&cfg, &db, &crate::secrets::Secrets::single(&secret));
        let st_err = AppState::for_test(cfg, db, identity, &secret);
        let mut pk_err_sess = session("id-pk-err", true);
        pk_err_sess.authenticator_assurance_level = Some(Aal::Aal1);
        pk_err_sess.authentication_methods = Some(vec![AuthMethod {
            method: Some("passkey".into()),
            aal: Some(Aal::Aal1),
            ..AuthMethod::default()
        }]);
        pk_err_sess.identity.as_mut().unwrap().has_second_factor = None;
        let resp = finish_link(
            &st_err,
            OptionalSession::Ok {
                session: Box::new(pk_err_sess),
                identity_id: "id-pk-err".to_string(),
                email: EMAIL.to_string(),
            },
            &AuditCtx::default(),
            &en(),
            Some(link()),
            CallbackQuery {
                state: Some("st".to_string()),
                code: Some("code".to_string()),
                ..CallbackQuery::default()
            },
        )
        .await;
        assert_eq!(resp.headers()[axum::http::header::LOCATION], PAGE);
        assert_eq!(
            failure_reason(&st_err, "id-pk-err").await.as_deref(),
            Some("upstream_unavailable")
        );
    }
}
