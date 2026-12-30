use std::sync::{Arc, Mutex};

use axum::extract::{Query, State};
use axum::http::{HeaderMap, Method, StatusCode, Uri, header};
use axum::response::IntoResponse;
use serde_json::{Value, json};

use super::{OAuthConsentQuery, oauth_consent};
use crate::extractors::{Csrf, OptionalSession};
use crate::oauth_client_metadata::{self, source};
use crate::orgs::{self, DEFAULT_ORG_ID};
use crate::state::AppState;

const AUTH: &str = "https://hydra.example.com/oauth2/auth";
const MCP: &str = "https://mcp.example.com/mcp";
const MCP_QUERY: &str = "client_id=c&state=s&resource=https%3A%2F%2Fmcp.example.com%2Fmcp";
const CONSENTS: &str = "GET /admin/oauth2/auth/sessions/consent";

/// What Hydra lists as the consent sessions of `bob`.
enum Listing {
    Pages(Vec<Value>),
    /// Every page links to a next one.
    Endless(Value),
    Broken,
}

/// An authorize request of `bob` whose consent Hydra reports as skipped.
struct Case {
    query: &'static str,
    skip_consent: bool,
    source: &'static str,
    org_id: &'static str,
    /// Whether `bob` belongs to `org_id`, when it isn't the Default org.
    member: bool,
    /// The `audience` on the client's Hydra record.
    record: &'static [&'static str],
    registry: &'static [&'static str],
    registry_enabled: bool,
    listing: Listing,
}

impl Default for Case {
    fn default() -> Self {
        Self {
            query: MCP_QUERY,
            skip_consent: false,
            source: source::ADMIN,
            org_id: DEFAULT_ORG_ID,
            member: false,
            record: &[MCP],
            registry: &[MCP],
            registry_enabled: true,
            listing: Listing::Pages(vec![json!([])]),
        }
    }
}

#[derive(Debug, PartialEq)]
enum Outcome {
    Granted,
    Restarted(String),
    Page { org_label: bool },
    Rejected(String),
}

fn consent_session(client_id: &str, audience: &[&str], remember: bool) -> Value {
    json!({
        "consent_request": { "client": { "client_id": client_id } },
        "grant_access_token_audience": audience,
        "remember": remember,
    })
}

fn listed(sessions: &[Value]) -> Listing {
    Listing::Pages(vec![json!(sessions)])
}

fn param(url: &str, key: &str) -> Option<String> {
    let url = url::Url::parse(url).unwrap();
    url.query_pairs()
        .find(|(k, _)| k == key)
        .map(|(_, v)| v.into_owned())
}

/// `GET /oauth/consent` as `bob`, and every call Hydra's admin API got.
async fn run(case: Case) -> (Outcome, Vec<String>) {
    let request_url = format!("{AUTH}?{}", case.query);
    let requested: Vec<String> = param(&request_url, "audience").into_iter().collect();
    let client = json!({
        "client_id": "c",
        "audience": case.record,
        "skip_consent": case.skip_consent,
    });
    let consent = json!({
        "subject": "bob",
        "skip": true,
        "request_url": request_url,
        "requested_scope": ["openid"],
        "requested_access_token_audience": requested,
        "client": client,
    });
    let calls = Arc::new(Mutex::new(Vec::new()));
    let rejected = Arc::new(Mutex::new(None));
    let (seen, refused) = (calls.clone(), rejected.clone());
    let listing = Arc::new(case.listing);
    let app =
        axum::Router::new().fallback(move |method: Method, uri: Uri, body: axum::body::Bytes| {
            let call = format!("{method} {}", uri.path());
            seen.lock().unwrap().push(call.clone());
            let next = |n: usize| {
                let link = format!("<{}?page_token={n}>; rel=\"next\"", uri.path());
                [(header::LINK, link)]
            };
            let resp = match call.as_str() {
                "GET /admin/oauth2/auth/requests/consent" => {
                    axum::Json(consent.clone()).into_response()
                }
                "GET /admin/clients/c" | "PATCH /admin/clients/c" => {
                    axum::Json(client.clone()).into_response()
                }
                CONSENTS => match &*listing {
                    Listing::Broken => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
                    Listing::Endless(page) => (next(1), axum::Json(page.clone())).into_response(),
                    Listing::Pages(pages) => {
                        let at = param(&format!("http://h{uri}"), "page_token")
                            .map_or(0, |t| t.parse::<usize>().unwrap());
                        let page = axum::Json(pages[at].clone());
                        if at + 1 < pages.len() {
                            (next(at + 1), page).into_response()
                        } else {
                            page.into_response()
                        }
                    }
                },
                "PUT /admin/oauth2/auth/requests/consent/accept" => {
                    axum::Json(json!({"redirect_to": "https://app.example/cb"})).into_response()
                }
                "PUT /admin/oauth2/auth/requests/consent/reject" => {
                    let body: Value = serde_json::from_slice(&body).unwrap();
                    *refused.lock().unwrap() = body["error"].as_str().map(str::to_string);
                    axum::Json(json!({"redirect_to": "https://app.example/cb"})).into_response()
                }
                other => panic!("unexpected call {other}"),
            };
            async move { resp }
        });
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });

    let mut cfg = crate::config::AppConfig::test_fixture();
    cfg.hydra.admin_url = base;
    // Refused at once, so the identity lookup does not wait on DNS.
    #[cfg(feature = "identity-ory")]
    {
        cfg.kratos.public_url = "http://127.0.0.1:1".to_string();
        cfg.kratos.admin_url = "http://127.0.0.1:1".to_string();
    }
    let db = crate::db::test_pool().await;
    let now = chrono::Utc::now();
    oauth_client_metadata::insert_form_created(
        &db,
        "c",
        "op@example.com",
        case.org_id,
        None,
        case.source,
        now,
    )
    .await
    .unwrap();
    if case.org_id != DEFAULT_ORG_ID {
        orgs::create_org(&db, case.org_id, "acme", "Acme", None)
            .await
            .unwrap();
    }
    if case.member {
        orgs::db::add_member_race_safe(&db, "bob", case.org_id, orgs::Role::Member)
            .await
            .unwrap();
    }
    for resource in case.registry {
        crate::resource_registry::insert(
            &db,
            crate::resource_registry::NewResource {
                resource: (*resource).to_string(),
                display_name: "MCP".to_string(),
                org_id: crate::orgs::DEFAULT_ORG_ID.to_string(),
                created_by: "op@example.com".to_string(),
            },
        )
        .await
        .unwrap();
    }
    for row in crate::resource_registry::list_all(&db).await.unwrap() {
        crate::resource_registry::set_enabled(&db, row.id, case.registry_enabled)
            .await
            .unwrap();
    }
    let secrets = crate::secrets::Secrets::single(&[0x42; 32]);
    let identity = crate::backend::build_identity(&cfg, &db, &secrets);
    let state = AppState::for_test(cfg, db, identity, &[0x42; 32]);

    let resp = oauth_consent(
        State(state),
        Query(OAuthConsentQuery {
            consent_challenge: "ch".to_string(),
        }),
        Uri::from_static("/oauth/consent"),
        HeaderMap::new(),
        Csrf("t".to_string()),
        OptionalSession::Ok {
            session: Box::default(),
            identity_id: "bob".to_string(),
            email: "bob@example.com".to_string(),
        },
        crate::audit::AuditCtx::default(),
    )
    .await;
    let location = resp
        .headers()
        .get(header::LOCATION)
        .map(|l| l.to_str().unwrap().to_string());
    let body = axum::body::to_bytes(resp.into_body(), usize::MAX)
        .await
        .unwrap();
    let body = String::from_utf8(body.to_vec()).unwrap();
    let calls = calls.lock().unwrap().clone();
    let rejected = rejected.lock().unwrap().clone();
    let accepted = calls.iter().any(|c| c.ends_with("/consent/accept"));
    let outcome = match (rejected, location) {
        _ if accepted => Outcome::Granted,
        (Some(error), _) => Outcome::Rejected(error),
        (_, Some(to)) => Outcome::Restarted(to),
        _ if body.contains(r#"name="consent_challenge""#) => Outcome::Page {
            org_label: body.contains("Added by your organization"),
        },
        _ => panic!("{body}"),
    };
    (outcome, calls)
}

async fn assert_restarts(what: &str, case: Case) {
    let (outcome, _) = run(case).await;
    let Outcome::Restarted(to) = outcome else {
        panic!("{what}: {outcome:?}");
    };
    assert!(to.starts_with(&format!("{AUTH}?")), "{what}: {to}");
    for (key, want) in [("prompt", "consent"), ("state", "s"), ("resource", MCP)] {
        assert_eq!(param(&to, key).as_deref(), Some(want), "{what}: {to}");
    }
}

#[tokio::test]
async fn an_audience_this_user_never_approved_restarts_with_prompt_consent() {
    // On the client's record since another user's consent.
    assert_restarts(
        "remembered without it",
        Case {
            listing: listed(&[consent_session("c", &[], true)]),
            ..Case::default()
        },
    )
    .await;
    assert_restarts(
        "a disabled resource another user's consent put on the client",
        Case {
            registry_enabled: false,
            ..Case::default()
        },
    )
    .await;
    assert_restarts(
        "org-vouched",
        Case {
            source: source::ORG,
            ..Case::default()
        },
    )
    .await;
    assert_restarts(
        "org-vouched with skip_consent",
        Case {
            source: source::ORG,
            skip_consent: true,
            ..Case::default()
        },
    )
    .await;
    assert_restarts(
        "approved but not remembered",
        Case {
            listing: listed(&[consent_session("c", &[MCP], false)]),
            ..Case::default()
        },
    )
    .await;
    assert_restarts(
        "approved for another client",
        Case {
            listing: listed(&[consent_session("other", &[MCP], true)]),
            ..Case::default()
        },
    )
    .await;
}

#[tokio::test]
async fn a_failed_or_truncated_listing_approves_nothing() {
    assert_restarts(
        "failed",
        Case {
            listing: Listing::Broken,
            ..Case::default()
        },
    )
    .await;
    assert_restarts(
        "truncated",
        Case {
            listing: Listing::Endless(json!([consent_session("c", &[], true)])),
            ..Case::default()
        },
    )
    .await;
}

#[tokio::test]
async fn an_approved_audience_is_granted_silently() {
    for (what, sessions) in [
        ("one consent", vec![consent_session("c", &[MCP], true)]),
        (
            "an older consent",
            vec![
                consent_session("c", &[], true),
                consent_session("c", &["https://other.example.com", MCP], true),
            ],
        ),
    ] {
        let case = Case {
            listing: listed(&sessions),
            ..Case::default()
        };
        assert_eq!(run(case).await.0, Outcome::Granted, "{what}");
    }

    let trailing_slash = Case {
        query: "client_id=c&resource=https%3A%2F%2Fmcp.example.com%2Fmcp%2F",
        listing: listed(&[consent_session("c", &[MCP], true)]),
        ..Case::default()
    };
    assert_eq!(run(trailing_slash).await.0, Outcome::Granted);

    let second_page = Case {
        listing: Listing::Pages(vec![
            json!([consent_session("other", &[], true)]),
            json!([consent_session("c", &[MCP], true)]),
        ]),
        ..Case::default()
    };
    assert_eq!(run(second_page).await.0, Outcome::Granted);
}

#[tokio::test]
async fn the_operators_word_or_no_audience_needs_no_listing() {
    for (what, case) in [
        (
            "skip_consent",
            Case {
                skip_consent: true,
                ..Case::default()
            },
        ),
        (
            "an audience the operator wrote",
            Case {
                query: "client_id=c&audience=stackpit-web",
                record: &["stackpit-web", MCP],
                ..Case::default()
            },
        ),
        (
            "the client's own id",
            Case {
                query: "client_id=c&audience=c",
                record: &["c"],
                ..Case::default()
            },
        ),
        (
            "none requested",
            Case {
                query: "client_id=c",
                ..Case::default()
            },
        ),
        (
            "an audience consent drops",
            Case {
                record: &[],
                registry: &[],
                ..Case::default()
            },
        ),
    ] {
        let (outcome, calls) = run(case).await;
        assert_eq!(outcome, Outcome::Granted, "{what}");
        assert!(!calls.iter().any(|c| c == CONSENTS), "{what}: {calls:?}");
    }
}

#[tokio::test]
async fn an_unapproved_audience_under_prompt_none_is_consent_required() {
    let case = Case {
        query: "client_id=c&prompt=none&resource=https%3A%2F%2Fmcp.example.com%2Fmcp",
        ..Case::default()
    };
    assert_eq!(
        run(case).await.0,
        Outcome::Rejected("consent_required".to_string())
    );
}

#[tokio::test]
async fn an_unapproved_audience_shows_the_page_where_no_restart_works() {
    for query in [
        "client_id=c&request=a.b.c&resource=https%3A%2F%2Fmcp.example.com%2Fmcp",
        "client_id=c&request_uri=x&resource=https%3A%2F%2Fmcp.example.com%2Fmcp",
        "resource=https%3A%2F%2Fmcp.example.com%2Fmcp",
        "client_id=c&prompt=consent&resource=https%3A%2F%2Fmcp.example.com%2Fmcp",
    ] {
        let case = Case {
            query,
            ..Case::default()
        };
        let page = Outcome::Page { org_label: false };
        assert_eq!(run(case).await.0, page, "{query}");
    }
}

#[tokio::test]
async fn the_org_label_shows_to_members_and_for_the_default_org() {
    for (org_id, member, org_label) in [
        ("acme-id", false, false),
        ("acme-id", true, true),
        (DEFAULT_ORG_ID, false, true),
    ] {
        let case = Case {
            query: "client_id=c&prompt=consent&resource=https%3A%2F%2Fmcp.example.com%2Fmcp",
            source: source::ORG,
            org_id,
            member,
            ..Case::default()
        };
        assert_eq!(
            run(case).await.0,
            Outcome::Page { org_label },
            "{org_id} member={member}"
        );
    }
}

#[tokio::test]
async fn a_non_members_remembered_consent_skips() {
    let case = Case {
        query: "client_id=c",
        source: source::ORG,
        org_id: "acme-id",
        ..Case::default()
    };
    assert_eq!(run(case).await.0, Outcome::Granted);
}
