//! Tower middleware firing the lazy Default-org floor when a Kratos session is
//! present, at most once per identity within [`FLOOR_SEEN_TTL`], kept out of
//! `RequireSession` so session resolution stays a pure read.
//!
//! Caches the resolved session in request extensions so the extractors skip a
//! second whoami. Any failure forwards silently; auto-join is opportunistic
//! and the next authenticated request retries.

use std::sync::Arc;
use std::time::Duration;

use axum::extract::{Request, State};
use axum::middleware::Next;
use axum::response::Response;

use crate::backend::IdentityBackend;
use crate::backend::identity::{Session, WhoamiOutcome};
use crate::cookies;
use crate::state::AppState;

/// A request to this exact path is mid external-self-serve join; force-
/// joining Default here first would strand the user in the wrong org.
const JOIN_CONFIRM_PATH: &str = "/join/confirm";

const FLOOR_SEEN_TTL: Duration = Duration::from_secs(60);
const FLOOR_SEEN_MAX: u64 = 10_000;

fn is_join_confirm_path(path: &str) -> bool {
    path == JOIN_CONFIRM_PATH
}

/// Identity ids whose Default floor held within [`FLOOR_SEEN_TTL`]; held in [`AppState::floor_seen`].
pub(crate) fn floor_seen_cache() -> moka::sync::Cache<String, ()> {
    moka::sync::Cache::builder()
        .max_capacity(FLOOR_SEEN_MAX)
        .time_to_live(FLOOR_SEEN_TTL)
        .build()
}

// A member-less identity (removed from Default, or its last org deleted) re-joins within the TTL.
async fn floor_once(state: &AppState, session: &Session) {
    let (identity_id, email) = session.principal();
    if identity_id.is_empty() || state.floor_seen.contains_key(&identity_id) {
        return;
    }
    if super::ensure_default_floor(
        &state.db,
        &state.cfg.admin,
        &identity_id,
        &email,
        session.addresses(),
    )
    .await
    {
        state.floor_seen.insert(identity_id, ());
    }
}

pub async fn auto_join_default_org(
    State(state): State<AppState>,
    mut req: Request,
    next: Next,
) -> Response {
    if state.identity.has_session_cookie(req.headers()) {
        let cookie = cookies::cookie_header(req.headers());
        match state
            .identity
            .whoami((!cookie.is_empty()).then_some(cookie.as_str()))
            .await
        {
            Ok(outcome) => {
                if let WhoamiOutcome::Ok(session) = &outcome
                    && !is_join_confirm_path(req.uri().path())
                    && !session
                        .requires_second_factor_step_up(state.cfg.auth.session_assurance_policy)
                {
                    floor_once(&state, session).await;
                }
                req.extensions_mut().insert(CachedWhoami(Arc::new(outcome)));
            }
            Err(e) => {
                tracing::debug!(error = ?e, "auto_join_default_org: whoami failed; forwarding");
                req.extensions_mut()
                    .insert(CachedWhoamiError(Arc::new(e.to_string())));
            }
        }
    }
    next.run(req).await
}

#[derive(Clone)]
pub(crate) struct CachedWhoami(pub(crate) Arc<WhoamiOutcome>);

/// Per-request cache of a `whoami` transport/upstream error from `auto_join_default_org`
/// so downstream extractors do not immediately amplify a failing upstream call 2x.
#[derive(Clone)]
pub(crate) struct CachedWhoamiError(pub(crate) Arc<String>);

#[cfg(test)]
mod tests {
    #[test]
    fn join_confirm_path_matches_exactly() {
        assert!(super::is_join_confirm_path("/join/confirm"));
        assert!(!super::is_join_confirm_path("/join/confirm/"));
        assert!(!super::is_join_confirm_path("/"));
        assert!(!super::is_join_confirm_path("/join/confirmx"));
    }

    #[tokio::test]
    async fn floor_runs_once_per_identity_within_the_ttl() {
        use crate::backend::identity::{Identity, Session};
        use crate::orgs::{DEFAULT_ORG_ID, Role, db, org_role};

        let state = crate::orgs::test_harness::OrgHarness::new().await.state;
        let session = Session {
            identity: Some(Box::new(Identity {
                id: "ident-1".into(),
                traits: Some(serde_json::json!({ "email": "user@example.com" })),
                ..Default::default()
            })),
            ..Default::default()
        };
        super::floor_once(&state, &session).await;
        assert_eq!(
            org_role(&state.db, "ident-1", DEFAULT_ORG_ID).await,
            Some(Role::Member)
        );

        db::remove_member(&state.db, DEFAULT_ORG_ID, "ident-1")
            .await
            .unwrap();
        super::floor_once(&state, &session).await;
        assert_eq!(org_role(&state.db, "ident-1", DEFAULT_ORG_ID).await, None);

        state.floor_seen.invalidate("ident-1");
        super::floor_once(&state, &session).await;
        assert_eq!(
            org_role(&state.db, "ident-1", DEFAULT_ORG_ID).await,
            Some(Role::Member)
        );
    }

    #[cfg(feature = "identity-ory")]
    #[tokio::test]
    async fn middleware_skips_default_org_floor_when_session_owes_step_up() {
        use axum::Router;
        use axum::body::Body;
        use axum::http::{Request, StatusCode, header};
        use axum::response::IntoResponse;
        use axum::routing::get;
        use tower::ServiceExt as _;

        use crate::config::{AppConfig, SessionAssurancePolicy};
        use crate::orgs::{DEFAULT_ORG_ID, Role, org_role};

        let kratos = Router::new().fallback(|req: axum::extract::Request| async move {
            let path = req.uri().path();
            if path == "/sessions/whoami" {
                let cookie = req
                    .headers()
                    .get(header::COOKIE)
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or_default();
                let (id, method) = if cookie.contains("passkey") {
                    ("ident-pk", "passkey")
                } else {
                    ("ident-pw", "password")
                };
                return axum::Json(serde_json::json!({
                    "id": "s1",
                    "active": true,
                    "authenticator_assurance_level": "aal1",
                    "authentication_methods": [{ "method": method, "aal": "aal1" }],
                    "identity": {
                        "id": id,
                        "schema_id": "default",
                        "schema_url": "",
                        "traits": { "email": format!("{id}@example.com") }
                    }
                }))
                .into_response();
            }
            axum::Json(serde_json::json!({
                "id": "ident-pw",
                "schema_id": "default",
                "schema_url": "",
                "traits": { "email": "ident-pw@example.com" },
                "credentials": { "password": { "config": { "hashed_password": "$argon2" } } }
            }))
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
        let identity = crate::backend::build_identity(
            &cfg,
            &db,
            &crate::secrets::Secrets::single(&[0x42; 32]),
        );
        let state = crate::state::AppState::for_test(cfg, db, identity, &[0x42; 32]);
        let app = Router::new()
            .route("/ok", get(|| async { StatusCode::OK }))
            .layer(axum::middleware::from_fn_with_state(
                state.clone(),
                super::auto_join_default_org,
            ));

        // Password AAL1 does NOT get auto-joined to Default org.
        let req = Request::get("/ok")
            .header(header::COOKIE, "ory_kratos_session=password")
            .body(Body::empty())
            .unwrap();
        assert_eq!(
            app.clone().oneshot(req).await.unwrap().status(),
            StatusCode::OK
        );
        assert_eq!(org_role(&state.db, "ident-pw", DEFAULT_ORG_ID).await, None);

        // Passkey AAL1 DOES get auto-joined to Default org.
        let req = Request::get("/ok")
            .header(header::COOKIE, "ory_kratos_session=passkey")
            .body(Body::empty())
            .unwrap();
        assert_eq!(app.oneshot(req).await.unwrap().status(), StatusCode::OK);
        assert_eq!(
            org_role(&state.db, "ident-pk", DEFAULT_ORG_ID).await,
            Some(Role::Member)
        );

        // When whoami fails in `auto_join_default_org`, `CachedWhoamiError` stops
        // downstream extractors from repeating the failing upstream call.
        let hits = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let hits_clone = hits.clone();
        let broken_kratos = Router::new().fallback(move || {
            let hits = hits_clone.clone();
            async move {
                hits.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                StatusCode::INTERNAL_SERVER_ERROR
            }
        });
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let broken_base = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(listener, broken_kratos).await.unwrap() });
        let mut broken_cfg = AppConfig::test_fixture();
        broken_cfg.kratos.public_url = broken_base.clone();
        broken_cfg.kratos.admin_url = broken_base;
        let broken_db = crate::db::test_pool().await;
        let broken_identity = crate::backend::build_identity(
            &broken_cfg,
            &broken_db,
            &crate::secrets::Secrets::single(&[0x42; 32]),
        );
        let broken_state =
            crate::state::AppState::for_test(broken_cfg, broken_db, broken_identity, &[0x42; 32]);
        let broken_app = Router::new()
            .route(
                "/protected",
                get(|_: crate::extractors::RequireSession| async { (StatusCode::OK, "PROTECTED") }),
            )
            .route(
                "/optional",
                get(|sess: crate::extractors::OptionalSession| async move {
                    if sess.is_upstream_error() {
                        StatusCode::OK
                    } else {
                        StatusCode::INTERNAL_SERVER_ERROR
                    }
                }),
            )
            .layer(axum::middleware::from_fn_with_state(
                broken_state.clone(),
                super::auto_join_default_org,
            ))
            .with_state(broken_state);
        let req = Request::get("/protected")
            .header(header::COOKIE, "ory_kratos_session=tok")
            .body(Body::empty())
            .unwrap();
        let resp = broken_app.clone().oneshot(req).await.unwrap();
        let body = axum::body::to_bytes(resp.into_body(), 1024 * 1024)
            .await
            .unwrap();
        assert!(
            !String::from_utf8_lossy(&body).contains("PROTECTED"),
            "RequireSession must render error boundary rather than entering handler"
        );
        assert_eq!(hits.load(std::sync::atomic::Ordering::SeqCst), 1);

        // OptionalSession also reuses `CachedWhoamiError` (1 upstream hit total for this request)
        // and surfaces `OptionalSession::UpstreamError` without a second Kratos round-trip.
        let opt_req = Request::get("/optional")
            .header(header::COOKIE, "ory_kratos_session=tok")
            .body(Body::empty())
            .unwrap();
        let opt_resp = broken_app.oneshot(opt_req).await.unwrap();
        assert_eq!(opt_resp.status(), StatusCode::OK);
        assert_eq!(hits.load(std::sync::atomic::Ordering::SeqCst), 2);
    }
}
