//! `/settings/password` — change the account's password. Also serves the
//! focused recovery hand-off variant when Kratos's
//! `recovery.after.password` hook issues a fresh settings flow.

use askama::Template;
use axum::extract::{Query, State};
use axum::http::HeaderMap;
use axum::response::{IntoResponse, Redirect, Response};

use crate::FlowQuery;
use crate::flow_view::{GroupedNodes, MessageView};
use crate::page_chrome::PageChrome;
use crate::state::AppState;

use super::{
    InlineRenderSection, SettingsSection, fetch_settings_subpage, render_settings_subpage,
};

#[derive(Template)]
#[template(path = "settings_password.html")]
pub(crate) struct SettingsPasswordTemplate {
    pub(crate) chrome: PageChrome,
    pub(crate) form_action: String,
    pub(crate) form_method: String,
    pub(crate) flow_messages: Vec<MessageView>,
    pub(crate) groups: GroupedNodes,
    pub(crate) referrer_banner: Option<crate::handoff::ReferrerBannerView>,
}

/// Focused-mode template for the `recovery.after.password` hand-off: strips
/// chrome so the user can only finish the password change or sign out.
#[derive(Template)]
#[template(path = "settings_password_handoff.html")]
pub(crate) struct SettingsPasswordHandoffTemplate {
    pub(crate) chrome: PageChrome,
    pub(crate) form_action: String,
    pub(crate) form_method: String,
    pub(crate) flow_messages: Vec<MessageView>,
    pub(crate) groups: GroupedNodes,
    /// RFC3339 deadline for the privileged session. The page's JS counts
    /// down to this. `None` when we couldn't parse `flow.issued_at` — the
    /// page falls back to a static "15 minutes" hint.
    pub(crate) privileged_deadline: Option<String>,
}

pub(crate) async fn settings_password(
    State(state): State<AppState>,
    Query(query): Query<FlowQuery>,
    headers: HeaderMap,
    sess: crate::extractors::RequireRawSession,
    csrf: crate::extractors::Csrf,
    banner: crate::handoff::ReferrerBanner,
    crate::page_chrome::ReqLocale(locale): crate::page_chrome::ReqLocale,
) -> Response {
    // SSO arrivals get dumped here by the recovery redemption; the
    // breadcrumb marks them for a bounce to the dashboard instead.
    if crate::cookies::read_cookie(&headers, "forseti_sso_arrival").is_some() {
        let secure = if state.cfg.self_.is_https() {
            "; Secure"
        } else {
            ""
        };
        let mut resp = Redirect::to("/").into_response();
        crate::web::append_set_cookie(
            &mut resp,
            Some(format!(
                "forseti_sso_arrival=; Path=/settings; Max-Age=0; HttpOnly; SameSite=Lax{secure}"
            )),
        );
        return resp;
    }
    let needs_step_up = sess
        .session
        .requires_second_factor_step_up(state.cfg.auth.session_assurance_policy);
    if needs_step_up && (query.flow.is_none() || !sess.session.is_recovery_session()) {
        return Redirect::to(&crate::auth::aal2_step_up_url("/settings/password")).into_response();
    }
    let (session, flow) = match fetch_settings_subpage(
        &state,
        &headers,
        &query,
        SettingsSection::Password,
        &sess.session,
        &locale,
    )
    .await
    {
        Ok(pair) => pair,
        Err(resp) => return resp,
    };
    if needs_step_up && !flow.recovery_handoff {
        return Redirect::to(&crate::auth::aal2_step_up_url("/settings/password")).into_response();
    }
    render_settings_subpage(
        &state,
        &headers,
        &csrf.0,
        InlineRenderSection::Password,
        &sess.identity_id,
        session,
        flow,
        banner,
        false,
        false,
        locale,
    )
    .await
}

#[cfg(all(test, feature = "identity-ory"))]
mod tests {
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

    async fn run(
        policy: SessionAssurancePolicy,
        method: &str,
        uri: &str,
        recovery_handoff_flow: bool,
    ) -> (StatusCode, Option<String>) {
        let request_url = if recovery_handoff_flow {
            "https://id.example.com/self-service/recovery?flow=rec1"
        } else {
            "https://id.example.com/self-service/settings/browser"
        };
        let kratos = axum::Router::new().fallback(move || async move {
            axum::Json(json!({
                "id": "f1",
                "state": "show_form",
                "request_url": request_url,
                "ui": {
                    "action": "https://kratos.test/self-service/settings?flow=f1",
                    "method": "POST",
                    "messages": [],
                    "nodes": [{
                        "type": "input",
                        "group": "password",
                        "attributes": { "name": "password", "type": "password" },
                        "messages": []
                    }]
                }
            }))
            .into_response()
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
            .route(
                "/settings/password",
                axum::routing::get(super::settings_password),
            )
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

    #[tokio::test]
    async fn settings_password_blocks_password_aal1_and_allows_only_recovery_handoff() {
        let step_up = Some("/login?aal=aal2&return_to=%2Fsettings%2Fpassword".to_string());

        // Password-only AAL1 is blocked both without and with ?flow=.
        assert_eq!(
            run(
                SessionAssurancePolicy::PasswordRequiresSecondFactor,
                "password",
                "/settings/password",
                false
            )
            .await,
            (StatusCode::SEE_OTHER, step_up.clone())
        );
        assert_eq!(
            run(
                SessionAssurancePolicy::PasswordRequiresSecondFactor,
                "password",
                "/settings/password?flow=f1",
                true
            )
            .await,
            (StatusCode::SEE_OTHER, step_up.clone())
        );

        // Under PasskeyOrAal2, code_recovery AAL1 can render ONLY an active recovery_handoff flow.
        assert_eq!(
            run(
                SessionAssurancePolicy::PasskeyOrAal2,
                "code_recovery",
                "/settings/password?flow=f1",
                true
            )
            .await
            .0,
            StatusCode::OK
        );
        assert_eq!(
            run(
                SessionAssurancePolicy::PasskeyOrAal2,
                "code_recovery",
                "/settings/password?flow=f1",
                false
            )
            .await,
            (StatusCode::SEE_OTHER, step_up.clone())
        );
        assert_eq!(
            run(
                SessionAssurancePolicy::PasskeyOrAal2,
                "code_recovery",
                "/settings/password",
                true
            )
            .await,
            (StatusCode::SEE_OTHER, step_up)
        );
    }
}
