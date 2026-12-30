//! Retry membership cleanup for interrupted or ambiguous account deletions.

use std::{sync::Arc, time::Duration};

use chrono::Utc;
use diesel::prelude::*;
use tokio_util::sync::CancellationToken;

use crate::backend::{IdentityBackend, IdentityImpl};
use crate::db::{DbPool, rfc3339};
use crate::db_interact;
use crate::schema::org_identity_deletions as pending;

const INTERVAL: Duration = Duration::from_secs(60);
const BATCH: i64 = 20;

pub(crate) fn spawn(
    db: DbPool,
    identity: Arc<IdentityImpl>,
    shutdown: CancellationToken,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut ticker = tokio::time::interval(INTERVAL);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            tokio::select! {
                _ = shutdown.cancelled() => return,
                _ = ticker.tick() => {
                    if let Err(error) = reconcile(&db, &identity, &shutdown).await {
                        tracing::warn!(%error, "membership cleanup reconciliation failed");
                    }
                }
            }
        }
    })
}

async fn reconcile(
    db: &DbPool,
    identity: &IdentityImpl,
    shutdown: &CancellationToken,
) -> anyhow::Result<()> {
    let now = rfc3339(Utc::now());
    let rows: Vec<(String, String)> = db_interact!(db, |c| {
        pending::table
            .filter(pending::next_check_at.le(&now))
            .order((pending::next_check_at, pending::operation_id))
            .select((pending::operation_id, pending::identity_id))
            .limit(BATCH)
            .load(c)
    })?;
    for (operation, id) in rows {
        if shutdown.is_cancelled() {
            break;
        }
        let now = rfc3339(Utc::now());
        let next = rfc3339(Utc::now() + chrono::Duration::minutes(5));
        let claimed = db_interact!(db, |c| {
            diesel::update(
                pending::table
                    .find(&operation)
                    .filter(pending::next_check_at.le(&now)),
            )
            .set(pending::next_check_at.eq(&next))
            .execute(c)
        })?;
        if claimed == 0 {
            continue;
        }
        // Only explicit absence authorizes removal. A still-present account
        // may have a late backend DELETE pending; keep its reservation.
        if matches!(identity.admin_get_identity_optional(&id).await, Ok(None))
            && let Err(error) = crate::orgs::db::remove_member_everywhere(db, &id).await
        {
            tracing::warn!(%error, identity_id = %id, "membership cleanup will be retried");
        }
    }
    Ok(())
}

#[cfg(all(test, feature = "identity-ory"))]
mod tests {
    use super::*;
    use axum::{
        Json, Router, extract::Path, http::StatusCode, response::IntoResponse, routing::get,
    };
    use serde_json::json;

    async fn backend(db: &DbPool) -> Arc<IdentityImpl> {
        let app = Router::new().route("/complete", get(|| async { StatusCode::NO_CONTENT })).route(
            "/admin/identities/{id}",
            get(|Path(id): Path<String>| async move {
                match id.as_str() {
                    "gone" => (
                        StatusCode::NOT_FOUND,
                        Json(json!({"error":{"code":404,"message":"missing"}})),
                    )
                        .into_response(),
                    "offline" => StatusCode::SERVICE_UNAVAILABLE.into_response(),
                    "lookup-redirect" => axum::response::Redirect::to("/admin/identities/gone").into_response(),
                    _ => Json(json!({"id":id,"schema_id":"default","schema_url":"","traits":{},"state":"active"}))
                        .into_response(),
                }
            })
            .delete(|Path(id): Path<String>| async move {
                match id.as_str() {
                    "rejected" => StatusCode::FORBIDDEN.into_response(),
                    "alive" => StatusCode::ACCEPTED.into_response(),
                    "delete-redirect" => axum::response::Redirect::to("/complete").into_response(),
                    _ => StatusCode::BAD_GATEWAY.into_response(),
                }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut cfg = crate::config::AppConfig::test_fixture();
        cfg.kratos.admin_url = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        crate::backend::build_identity(&cfg, db, &crate::secrets::Secrets::single(&[0x42; 32]))
    }

    #[tokio::test]
    async fn an_uncertain_delete_is_not_cleared_just_because_the_identity_is_still_present() {
        use crate::identity::delete::{BackendDeletionFailure, delete_from_backend};
        let db = crate::db::test_pool().await;
        let identity = backend(&db).await;
        assert!(matches!(
            identity.admin_get_identity_optional("alive").await,
            Ok(Some(_))
        ));
        assert!(delete_from_backend(&identity, "gone").await.is_ok());
        assert!(matches!(
            delete_from_backend(&identity, "rejected").await,
            Err(BackendDeletionFailure::Rejected(_))
        ));
        for id in ["alive", "offline", "delete-redirect", "lookup-redirect"] {
            assert!(matches!(
                delete_from_backend(&identity, id).await,
                Err(BackendDeletionFailure::Uncertain(_))
            ));
        }
    }

    #[tokio::test]
    async fn membership_cleanup_retries_only_for_confirmed_missing_accounts() -> anyhow::Result<()>
    {
        use crate::orgs::{self, DEFAULT_ORG_ID, Role};
        let db = crate::db::test_pool().await;
        let identity = backend(&db).await;
        for id in ["gone", "alive", "offline"] {
            orgs::db::add_member_race_safe(&db, id, DEFAULT_ORG_ID, Role::Member)
                .await
                .unwrap();
            orgs::db::reserve_identity_deletion(&db, id, uuid::Uuid::new_v4(), false, false)
                .await
                .unwrap();
        }
        db_interact!(db, |c| {
            diesel::update(pending::table)
                .set(pending::next_check_at.eq(""))
                .execute(c)
        })
        .unwrap();
        reconcile(&db, &identity, &CancellationToken::new())
            .await
            .unwrap();
        assert_eq!(orgs::org_role(&db, "gone", DEFAULT_ORG_ID).await, None);
        for id in ["alive", "offline"] {
            assert_eq!(
                orgs::org_role(&db, id, DEFAULT_ORG_ID).await,
                Some(Role::Member)
            );
        }
        let retained: Vec<String> = db_interact!(db, |c| {
            pending::table
                .order(pending::identity_id)
                .select(pending::identity_id)
                .load(c)
        })
        .unwrap();
        assert_eq!(retained, ["alive", "offline"]);
        Ok(())
    }
}
