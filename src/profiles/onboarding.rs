//! Post-signup "choose a username" step. `/oauth/login` sends a new account
//! here once, before accepting, when the app asked for `profile` and no handle
//! is set: an app that provisions local accounts from `preferred_username`
//! (Forgejo, Gitea) otherwise asks the user for one itself.

use askama::Template;
use axum::extract::{Query, State};
use axum::response::{IntoResponse, Redirect, Response};
use serde::Deserialize;

use crate::audit::AuditCtx;
use crate::csrf::CsrfForm;
use crate::extractors::RequireSettingsSession;
use crate::page_chrome::{Chrome, PageChrome};
use crate::render::render;
use crate::state::AppState;

/// Marker `/oauth/login` reads to skip the step for the rest of this flow.
const SKIP_PARAM: &str = "skip_username";

#[derive(Template)]
#[template(path = "onboarding_username.html")]
struct UsernameStepTemplate {
    chrome: PageChrome,
    return_to: String,
    skip_href: String,
    value: String,
    error: Option<String>,
}

#[derive(Debug, Deserialize)]
pub(crate) struct UsernameStepQuery {
    return_to: Option<String>,
}

#[derive(Debug, Deserialize)]
pub(crate) struct UsernameStepForm {
    #[serde(default)]
    username: String,
    #[serde(default)]
    return_to: String,
}

pub(crate) async fn username_step_get(
    State(state): State<AppState>,
    sess: RequireSettingsSession,
    Chrome(chrome): Chrome,
    Query(q): Query<UsernameStepQuery>,
) -> Response {
    let target = continue_target(&state.cfg, q.return_to.as_deref());
    let has_handle = crate::profiles::fetch(&state.db, &sess.identity_id)
        .await
        .ok()
        .and_then(|p| p.username)
        .is_some();
    if has_handle {
        return Redirect::to(&target).into_response();
    }
    render_step(chrome, &target, String::new(), None)
}

pub(crate) async fn username_step_post(
    State(state): State<AppState>,
    sess: RequireSettingsSession,
    actx: AuditCtx,
    Chrome(chrome): Chrome,
    CsrfForm(form): CsrfForm<UsernameStepForm>,
) -> Response {
    let target = continue_target(&state.cfg, Some(&form.return_to));
    let has_handle = crate::profiles::fetch(&state.db, &sess.identity_id)
        .await
        .ok()
        .and_then(|p| p.username)
        .is_some();
    if has_handle {
        return Redirect::to(&target).into_response();
    }
    if form.username.trim().is_empty() {
        return Redirect::to(&skip_target(&target)).into_response();
    }
    match crate::settings::profile::save_username(
        &state,
        &sess.identity_id,
        &sess.email,
        &actx,
        &form.username,
    )
    .await
    {
        Ok(()) => Redirect::to(&target).into_response(),
        Err(e) => {
            let msg = chrome.t(e.message_key());
            render_step(chrome, &target, form.username, Some(msg))
        }
    }
}

fn render_step(chrome: PageChrome, target: &str, value: String, error: Option<String>) -> Response {
    render(&UsernameStepTemplate {
        chrome,
        return_to: target.to_string(),
        skip_href: skip_target(target),
        value,
        error,
    })
}

/// Sanitized `return_to`, or the dashboard.
fn continue_target(cfg: &crate::config::AppConfig, return_to: Option<&str>) -> String {
    match return_to.filter(|s| !s.is_empty()) {
        Some(rt) => crate::web::safe_return_to(cfg, rt).to_string(),
        None => "/".to_string(),
    }
}

/// The continue target with the skip marker, so `/oauth/login` doesn't ask again.
fn skip_target(target: &str) -> String {
    if target == "/" {
        return target.to_string();
    }
    let sep = if target.contains('?') { '&' } else { '?' };
    format!("{target}{sep}{SKIP_PARAM}=1")
}

#[cfg(test)]
mod tests {
    use super::{continue_target, skip_target};

    #[test]
    fn continues_only_to_same_origin_targets() {
        let cfg = crate::config::AppConfig::test_fixture();
        assert_eq!(
            continue_target(&cfg, Some("/oauth/login?login_challenge=x")),
            "/oauth/login?login_challenge=x"
        );
        assert_eq!(continue_target(&cfg, Some("https://evil.example/")), "/");
        assert_eq!(continue_target(&cfg, None), "/");
    }

    #[test]
    fn skip_appends_the_marker() {
        assert_eq!(
            skip_target("/oauth/login?login_challenge=x"),
            "/oauth/login?login_challenge=x&skip_username=1"
        );
        assert_eq!(skip_target("/"), "/");
    }

    #[tokio::test]
    async fn onboarding_username_enforces_settings_aal2_and_blocks_overwrite() {
        use crate::backend::identity::{Aal, AuthMethod, Identity, Session, WhoamiOutcome};
        use crate::config::{AppConfig, SessionAssurancePolicy};
        use crate::orgs::middleware::CachedWhoami;
        use crate::state::AppState;
        use axum::body::Body;
        use axum::http::{Request, StatusCode, header};
        use std::sync::Arc;
        use tower::ServiceExt;

        let mut cfg = AppConfig::test_fixture();
        cfg.auth.session_assurance_policy = SessionAssurancePolicy::PasswordRequiresSecondFactor;
        let db = crate::db::test_pool().await;
        let identity = crate::backend::build_identity(
            &cfg,
            &db,
            &crate::secrets::Secrets::single(&[0x42; 32]),
        );
        let state = AppState::for_test(cfg, db.clone(), identity, &[0x42; 32]);
        let app = axum::Router::new()
            .route(
                "/onboarding/username",
                axum::routing::get(super::username_step_get).post(super::username_step_post),
            )
            .with_state(state);

        let mk_sess = |aal: Aal, method: &str, has_2fa: bool| {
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

        // 1. Passkey AAL1 on a 2FA-enrolled account MUST step up on both GET and POST.
        let mut get_req = Request::get("/onboarding/username")
            .body(Body::empty())
            .unwrap();
        get_req
            .extensions_mut()
            .insert(CachedWhoami(Arc::new(mk_sess(Aal::Aal1, "passkey", true))));
        let resp = app.clone().oneshot(get_req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::SEE_OTHER);
        assert_eq!(
            resp.headers()[header::LOCATION],
            "/login?aal=aal2&return_to=%2Fonboarding%2Fusername"
        );

        let mut post_req = Request::post("/onboarding/username")
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .header(header::COOKIE, "forseti_csrf=tok")
            .body(Body::from("_csrf=tok&username=hijacked&return_to=%2F"))
            .unwrap();
        post_req
            .extensions_mut()
            .insert(CachedWhoami(Arc::new(mk_sess(Aal::Aal1, "passkey", true))));
        let resp = app.clone().oneshot(post_req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::SEE_OTHER);
        assert_eq!(
            resp.headers()[header::LOCATION],
            "/login?aal=aal2&return_to=%2Fonboarding%2Fusername"
        );

        // 2. Once a handle is already set, POST /onboarding/username redirects without overwriting it.
        crate::profiles::set_username(&db, "u1", "original")
            .await
            .unwrap();
        let mut overwrite_req = Request::post("/onboarding/username")
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .header(header::COOKIE, "forseti_csrf=tok")
            .body(Body::from("_csrf=tok&username=changed&return_to=%2Fapp"))
            .unwrap();
        overwrite_req
            .extensions_mut()
            .insert(CachedWhoami(Arc::new(mk_sess(Aal::Aal2, "totp", true))));
        let resp = app.oneshot(overwrite_req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::SEE_OTHER);
        assert_eq!(resp.headers()[header::LOCATION], "/app");
        assert_eq!(
            crate::profiles::fetch(&db, "u1")
                .await
                .unwrap()
                .username
                .as_deref(),
            Some("original")
        );
    }
}
