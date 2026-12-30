//! `POST /logout`: Forseti CSRF check, then redirect to a fresh Kratos
//! logout URL so Kratos clears the session cookie.

use axum::extract::State;
use axum::http::HeaderMap;
use axum::response::{IntoResponse, Redirect, Response};

use crate::audit::{self, AuditCtx, AuditEvent, action};
use crate::backend::IdentityBackend;
use crate::cookies;
use crate::csrf;
use crate::extractors::OptionalSession;
use crate::page_chrome::{Chrome, PageChrome};
use crate::render::render;
use crate::state::AppState;
use crate::web::render_error_boundary;
use askama::Template;

#[derive(Template)]
#[template(path = "signed_out.html")]
struct SignedOutTemplate {
    chrome: PageChrome,
}

/// `GET /signed-out`: the landing Hydra's `urls.post_logout_redirect` points
/// at, so an RP-initiated logout without a `post_logout_redirect_uri` ends on
/// a page that says so instead of the sign-in form.
pub(crate) async fn signed_out(Chrome(chrome): Chrome) -> Response {
    render(&SignedOutTemplate { chrome })
}

/// POST-only on purpose: link prefetchers, scanners, and pasted URLs must not
/// be able to nuke a session.
pub(crate) async fn logout(
    State(state): State<AppState>,
    headers: HeaderMap,
    actx: AuditCtx,
    session: OptionalSession,
    crate::page_chrome::ReqLocale(locale): crate::page_chrome::ReqLocale,
    _: csrf::CsrfForm<csrf::NoPayload>,
) -> Response {
    let cookie = cookies::cookie_header(&headers);
    if session.is_upstream_error() {
        tracing::error!("logout: refusing logout while identity session lookup is unavailable");
        return logout_error_boundary(&state, &locale);
    }
    // Capture the actor before the redirect invalidates the session cookie:
    // this is the last window to record who logged out.
    let actor = session.identity_id().map(|id| {
        (
            id.to_string(),
            session.email().unwrap_or_default().to_string(),
        )
    });
    let kratos_session_id = session.ok().map(|s| s.id.clone());

    let secure = state.cfg.self_.is_https();
    match state.identity.fetch_logout_url(&cookie).await {
        Ok(Some(url)) => {
            if let Some((actor_id, actor_email)) = &actor {
                if let Some(ksid) = &kratos_session_id {
                    crate::oauth::op_sessions::end_op_sessions_for_browser(
                        &state.db,
                        &state.oauth,
                        actor_id,
                        ksid,
                        crate::oauth::op_sessions::GrantRevocation::Keep,
                    )
                    .await;
                }
                crate::oauth::op_sessions::sweep_dead_browser_sessions(
                    &state.db,
                    &state.identity,
                    &state.oauth,
                    actor_id,
                    None,
                )
                .await;
                let _ = audit::log(
                    &state.db,
                    AuditEvent::new(action::AUTH_LOGOUT)
                        .actor_user(actor_id, actor_email)
                        .with_ctx(&actx),
                )
                .await;
            }
            csrf::attach_csrf(
                Redirect::to(&url).into_response(),
                Some(csrf::delete_csrf_cookie(secure)),
            )
        }
        Ok(None) => csrf::attach_csrf(
            Redirect::to("/login").into_response(),
            Some(csrf::delete_csrf_cookie(secure)),
        ),
        Err(e) => {
            tracing::error!(error = ?e, "logout: failed to fetch Kratos logout URL");
            // Redirecting to /login on failure would look like a successful
            // logout while the session cookie is still valid.
            logout_error_boundary(&state, &locale)
        }
    }
}

fn logout_error_boundary(state: &AppState, locale: &crate::locale::LanguageIdentifier) -> Response {
    render_error_boundary(
        state,
        locale,
        &crate::i18n::lookup(locale, "error-boundary-logout-title"),
        &crate::i18n::lookup(locale, "error-boundary-logout-body"),
        "/",
        crate::i18n::lookup(locale, "error-boundary-cta-back-to-dashboard"),
    )
    .into_response()
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use axum::Router;
    use axum::body::Body;
    use axum::http::{Request, StatusCode, header};
    use axum::routing::post;
    use tower::ServiceExt as _;

    use crate::config::AppConfig;
    use crate::orgs::middleware::CachedWhoamiError;
    use crate::state::AppState;

    #[tokio::test]
    async fn logout_fails_closed_on_upstream_error_without_fetching_logout_url() {
        #[allow(unused_mut)]
        let mut cfg = AppConfig::test_fixture();
        #[cfg(feature = "identity-ory")]
        let hits = {
            use std::sync::atomic::{AtomicUsize, Ordering};
            let hits = Arc::new(AtomicUsize::new(0));
            let hits_cl = hits.clone();
            let kratos = Router::new().fallback(move || {
                let hits = hits_cl.clone();
                async move {
                    hits.fetch_add(1, Ordering::SeqCst);
                    axum::Json(serde_json::json!({
                        "logout_url": "https://kratos.test/self-service/logout?token=t"
                    }))
                }
            });
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let base = format!("http://{}", listener.local_addr().unwrap());
            tokio::spawn(async move { axum::serve(listener, kratos).await.unwrap() });
            cfg.kratos.public_url = base.clone();
            cfg.kratos.admin_url = base;
            hits
        };

        let db = crate::db::test_pool().await;
        let identity = crate::backend::build_identity(
            &cfg,
            &db,
            &crate::secrets::Secrets::single(&[0x42; 32]),
        );
        let app = Router::new()
            .route("/logout", post(super::logout))
            .with_state(AppState::for_test(cfg, db, identity, &[0x42; 32]));

        let mut req = Request::post("/logout")
            .header(header::COOKIE, "ory_kratos_session=tok; forseti_csrf=tok1")
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body(Body::from("_csrf=tok1"))
            .unwrap();
        req.extensions_mut()
            .insert(CachedWhoamiError(Arc::new("kratos admin 503".into())));
        let resp = app.oneshot(req).await.unwrap();

        assert_eq!(resp.status(), StatusCode::OK);
        assert!(resp.headers().get(header::LOCATION).is_none());
        #[cfg(feature = "identity-ory")]
        assert_eq!(
            hits.load(std::sync::atomic::Ordering::SeqCst),
            0,
            "logout must not hit Kratos logout endpoint when session lookup failed"
        );
        let bytes = axum::body::to_bytes(resp.into_body(), 1024 * 1024)
            .await
            .unwrap();
        let body = String::from_utf8_lossy(&bytes);
        assert!(body.contains(r#"href="/""#), "{body}");
    }
}
