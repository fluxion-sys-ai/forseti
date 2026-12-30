use super::*;
#[cfg(test)]
mod members_page_tests {
    use axum::http::StatusCode;

    use crate::audit::action;
    use crate::config::AppConfig;
    use crate::orgs::test_harness::{Actor, OrgHarness, insert_bulk_members};
    use crate::orgs::{self, Role};

    #[tokio::test]
    async fn hiding_yourself_again_writes_no_second_audit_row() {
        let h = OrgHarness::new().await;
        orgs::create_org(h.db(), "org-1", "acme", "Acme", None)
            .await
            .unwrap();
        let member = Actor::new("ident-1", "u@acme.test");
        orgs::db::add_member_race_safe(h.db(), &member.identity_id, "org-1", Role::Member)
            .await
            .unwrap();
        let uri = "/settings/organizations/acme/members/ident-1/hidden";
        for hidden in ["false", "true", "true", "true", "false", "false"] {
            let resp = h.post_form(uri, &member, &[("hidden", hidden)]).await;
            assert_eq!(resp.status, StatusCode::SEE_OTHER, "{}", resp.body);
        }
        for act in [
            action::ORG_MEMBER_DIRECTORY_HIDDEN,
            action::ORG_MEMBER_DIRECTORY_UNHIDDEN,
        ] {
            assert_eq!(h.audit(act).await.len(), 1, "{act}");
        }
    }

    #[tokio::test]
    async fn members_page_two_lists_the_rest() {
        let h = OrgHarness::new().await;
        orgs::create_org(h.db(), "org-big", "big", "Big", None)
            .await
            .unwrap();
        insert_bulk_members(h.db(), "org-big", 149).await;
        let owner = Actor::new("ident-owner", "owner@big.test");
        orgs::db::add_member_race_safe(h.db(), &owner.identity_id, "org-big", Role::Owner)
            .await
            .unwrap();
        let uri = "/settings/organizations/big/members";

        let first = h.get(uri, &owner).await;
        assert_eq!(first.status, StatusCode::OK, "{}", first.body);
        assert!(first.body.contains("/members/bulk-0099/role"));
        assert!(!first.body.contains("/members/bulk-0100/role"));
        assert!(first.body.contains("Page 1 of 2"), "{}", first.body);
        assert!(first.body.contains(&format!("{uri}?page=2\"")));

        let second = h.get(&format!("{uri}?page=2"), &owner).await;
        assert_eq!(second.status, StatusCode::OK, "{}", second.body);
        assert!(!second.body.contains("/members/bulk-0099/role"));
        assert!(second.body.contains("/members/bulk-0100/role"));
        assert!(second.body.contains("/members/bulk-0148/role"));
        assert!(second.body.contains("/members/ident-owner/hidden"));
        assert!(second.body.contains("Page 2 of 2"));
        assert!(second.body.contains(&format!("{uri}?page=1\"")));
        assert!(!second.body.contains("?page=3"));

        let clamped = h.get(&format!("{uri}?page=99"), &owner).await;
        assert!(clamped.body.contains("Page 2 of 2"), "{}", clamped.body);
        let low = h.get(&format!("{uri}?page=0"), &owner).await;
        assert!(low.body.contains("Page 1 of 2"), "{}", low.body);
    }

    async fn acme(h: &OrgHarness) -> Actor {
        orgs::create_org(h.db(), "acme-id", "acme", "Acme", None)
            .await
            .unwrap();
        let owner = Actor::new("ident-owner", "owner@acme.test");
        orgs::db::add_member_race_safe(h.db(), &owner.identity_id, "acme-id", Role::Owner)
            .await
            .unwrap();
        owner
    }

    async fn change(h: &OrgHarness, owner: &Actor, target: &str, verb: &str) -> StatusCode {
        let uri = format!("/settings/organizations/acme/members/{target}/{verb}");
        h.post_form(&uri, owner, &[("role", "member")]).await.status
    }

    async fn member_audit_rows(h: &OrgHarness) -> usize {
        h.audit(action::ORG_MEMBER_ROLE_CHANGED).await.len()
            + h.audit(action::ORG_MEMBER_REMOVED).await.len()
    }

    #[tokio::test]
    async fn changing_a_non_member_is_a_404_that_leaves_no_trace() {
        let h = OrgHarness::new().await;
        let owner = acme(&h).await;
        for verb in ["role", "remove"] {
            assert_eq!(
                change(&h, &owner, "stranger", verb).await,
                StatusCode::NOT_FOUND,
                "{verb}"
            );
        }
        assert_eq!(member_audit_rows(&h).await, 0);
        assert_eq!(
            orgs::org_role(h.db(), "stranger", orgs::DEFAULT_ORG_ID).await,
            None
        );
    }

    #[tokio::test]
    async fn the_last_owner_stays_and_a_second_one_can_go() {
        let h = OrgHarness::new().await;
        let owner = acme(&h).await;
        for verb in ["role", "remove"] {
            assert_eq!(
                change(&h, &owner, "ident-owner", verb).await,
                StatusCode::CONFLICT,
                "{verb}"
            );
        }
        assert_eq!(member_audit_rows(&h).await, 0);

        orgs::db::add_member_race_safe(h.db(), "ident-2", "acme-id", Role::Owner)
            .await
            .unwrap();
        for verb in ["role", "remove"] {
            assert_eq!(
                change(&h, &owner, "ident-2", verb).await,
                StatusCode::SEE_OTHER,
                "{verb}"
            );
        }
        assert_eq!(member_audit_rows(&h).await, 2);
        assert_eq!(
            orgs::org_role(h.db(), "ident-2", orgs::DEFAULT_ORG_ID).await,
            Some(Role::Member)
        );
    }

    #[tokio::test]
    async fn a_member_change_in_a_deleted_org_is_a_404() {
        let h = OrgHarness::new().await;
        let owner = acme(&h).await;
        orgs::db::add_member_race_safe(h.db(), "ident-2", "acme-id", Role::Member)
            .await
            .unwrap();
        h.lose_orgs_at_the_lock().await;
        for verb in ["role", "remove"] {
            assert_eq!(
                change(&h, &owner, "ident-2", verb).await,
                StatusCode::NOT_FOUND,
                "{verb}"
            );
        }
        assert_eq!(member_audit_rows(&h).await, 0);
    }

    #[tokio::test]
    async fn a_failed_member_change_is_a_500() {
        let h = OrgHarness::new().await;
        let owner = acme(&h).await;
        orgs::db::add_member_race_safe(h.db(), "ident-2", "acme-id", Role::Member)
            .await
            .unwrap();
        h.sql(
            "CREATE TRIGGER no_update BEFORE UPDATE ON organization_members \
             BEGIN SELECT RAISE(ABORT, 'no'); END",
        )
        .await;
        h.sql(
            "CREATE TRIGGER no_delete BEFORE DELETE ON organization_members \
             BEGIN SELECT RAISE(ABORT, 'no'); END",
        )
        .await;
        for verb in ["role", "remove"] {
            assert_eq!(
                change(&h, &owner, "ident-2", verb).await,
                StatusCode::INTERNAL_SERVER_ERROR,
                "{verb}"
            );
        }
        assert_eq!(member_audit_rows(&h).await, 0);
    }

    #[tokio::test]
    async fn members_page_shows_an_error_when_the_query_fails() {
        let mut cfg = AppConfig::test_fixture();
        cfg.admin.allowed_emails = vec!["admin@forseti.test".into()];
        let h = OrgHarness::with_config(cfg).await;
        let mut admin = Actor::new("ident-admin", "admin@forseti.test");
        admin.aal2 = true;
        let dropped: anyhow::Result<usize> = async {
            Ok(crate::db_interact!(h.db(), |conn| {
                use diesel::RunQueryDsl;
                diesel::sql_query("DROP TABLE organization_members").execute(conn)
            })?)
        }
        .await;
        dropped.unwrap();

        let page = h.get("/settings/organization/members", &admin).await;
        assert_eq!(page.status, StatusCode::OK, "{}", page.body);
        assert!(
            page.body.contains("Members could not be loaded"),
            "{}",
            page.body
        );
    }
}

#[cfg(test)]
mod remove_confirm_tests {
    use askama::Template as _;

    use super::{MemberView, MembersTemplate};
    use crate::orgs::{self, Org};
    use crate::page_chrome::PageChrome;

    #[test]
    fn a_member_email_stays_out_of_the_onsubmit_handler() {
        let html = MembersTemplate {
            chrome: PageChrome::from_brand_with_admin(
                crate::config::AppConfig::test_fixture().brand,
                String::new(),
                String::new(),
                false,
                "en".parse().unwrap(),
            ),
            org: Org {
                id: "org-acme".into(),
                slug: "acme".into(),
                name: "Acme".into(),
                logo_url: None,
                support_email: None,
                created_at: "2026-01-01T00:00:00Z".into(),
                created_by: None,
                member_visibility: "all".into(),
                theme_preset: None,
                brand_primary: None,
                brand_on_primary: None,
                brand_secondary: None,
                public_login_enabled: 0,
                has_logo: 0,
                access_mode: "internal".into(),
                domain_join_policy: "invite_only".into(),
            },
            members: vec![MemberView {
                identity_id: "ident-member".into(),
                email: "o'-alert`1`-'@evil.test".into(),
                display_name: String::new(),
                role: "member".into(),
                added_at: String::new(),
                is_self: false,
                avatar_url: String::new(),
                identicon_svg: String::new(),
                hidden: false,
            }],
            invites: Vec::new(),
            is_default: false,
            is_owner: true,
            direct_member_add_enabled: false,
            kratos_backend: false,
            visibility: "all".into(),
            profiles_enabled: false,
            nav: orgs::nav::OrgNav::default(),
            flash: String::new(),
            page: 1,
            pages: 1,
            total: 1,
            load_error: false,
        }
        .render()
        .unwrap();

        let handlers: Vec<&str> = html
            .split("onsubmit=\"")
            .skip(1)
            .map(|rest| rest.split('"').next().unwrap())
            .collect();
        assert_eq!(handlers, ["return confirm(this.dataset.confirm)"]);
        assert!(
            html.contains(r#"data-confirm="Remove o&#39;-alert`1`-&#39;@evil.test?""#),
            "{html}"
        );
    }
}

#[cfg(test)]
mod visibility_allowed_tests {
    use super::visibility_allowed;
    use crate::orgs::AccessMode;
    use crate::orgs::visibility::MemberVisibility;

    #[test]
    fn external_admins_only_allowed() {
        assert!(visibility_allowed(
            AccessMode::External,
            MemberVisibility::AdminsOnly
        ));
    }

    #[test]
    fn external_all_rejected() {
        assert!(!visibility_allowed(
            AccessMode::External,
            MemberVisibility::All
        ));
    }

    #[test]
    fn external_same_group_rejected() {
        assert!(!visibility_allowed(
            AccessMode::External,
            MemberVisibility::SameGroup
        ));
    }

    #[test]
    fn internal_all_allowed() {
        assert!(visibility_allowed(
            AccessMode::Internal,
            MemberVisibility::All
        ));
    }

    #[test]
    fn internal_admins_only_allowed() {
        assert!(visibility_allowed(
            AccessMode::Internal,
            MemberVisibility::AdminsOnly
        ));
    }
}

#[cfg(test)]
mod members_add_tests {
    use axum::http::StatusCode;

    use crate::audit::action;
    use crate::commercial::license::{Feature, License, LicenseStatus};
    use crate::commercial::{GRACE_DAYS, LicenseHandle};
    use crate::config::AppConfig;
    use crate::orgs::test_harness::{Actor, OrgHarness};
    use crate::orgs::{self, DEFAULT_ORG_ID, Role};

    struct TestIdentities {
        alice_id: String,
        bob_id: String,
        disabled_id: String,
        admin_id: String,
    }

    #[cfg(feature = "identity-ory")]
    async fn kratos_directory_stub() -> (String, TestIdentities) {
        use axum::{Json, Router, extract::Path, extract::RawQuery, routing::get};
        use serde_json::json;

        let ids = TestIdentities {
            alice_id: "11111111-1111-4111-8111-111111111111".into(),
            bob_id: "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb".into(),
            disabled_id: "33333333-3333-4333-8333-333333333333".into(),
            admin_id: "44444444-4444-4444-8444-444444444444".into(),
        };
        let alice = json!({
            "id": ids.alice_id,
            "schema_id": "default",
            "schema_url": "",
            "state": "active",
            "traits": { "email": "alice@acme.test", "name": { "first": "Alice", "last": "Ng" } },
            "verifiable_addresses": [
                { "value": "alice@acme.test", "via": "email", "status": "completed", "verified": true },
                { "value": "shared@acme.test", "via": "email", "status": "completed", "verified": true }
            ]
        });
        let bob = json!({
            "id": ids.bob_id,
            "schema_id": "default",
            "schema_url": "",
            "state": "active",
            "traits": { "email": "bob@acme.test" },
            "verifiable_addresses": [
                { "value": "bob@acme.test", "via": "email", "status": "sent", "verified": false },
                { "value": "bob-saml@acme.test", "via": "email", "status": "completed", "verified": true },
                { "value": "shared@acme.test", "via": "email", "status": "completed", "verified": true }
            ]
        });
        let disabled = json!({
            "id": ids.disabled_id,
            "schema_id": "default",
            "schema_url": "",
            "state": "inactive",
            "traits": { "email": "disabled@acme.test" },
            "verifiable_addresses": [{ "value": "disabled@acme.test", "via": "email", "status": "completed", "verified": true }]
        });
        let admin = json!({
            "id": ids.admin_id,
            "schema_id": "default",
            "schema_url": "",
            "state": "active",
            "traits": { "email": "admin@forseti.test" },
            "verifiable_addresses": [{ "value": "admin@forseti.test", "via": "email", "status": "completed", "verified": true }]
        });
        let no_state_id = "55555555-5555-4555-8555-555555555555";
        let no_state = json!({"id":no_state_id,"schema_id":"default","schema_url":"","traits":{}});
        let by_id = std::sync::Arc::new(std::collections::HashMap::from([
            (ids.alice_id.clone(), alice.clone()),
            (ids.bob_id.clone(), bob.clone()),
            (ids.disabled_id.clone(), disabled.clone()),
            (ids.admin_id.clone(), admin.clone()),
            (no_state_id.to_owned(), no_state),
        ]));
        // Credential lookup can return the unverified primary address, but
        // does not index Bob's verified SAML address.
        let by_email = std::sync::Arc::new(std::collections::HashMap::from([
            ("shared@acme.test".to_string(), alice.clone()),
            ("alice@acme.test".to_string(), alice),
            ("bob@acme.test".to_string(), bob),
            ("disabled@acme.test".to_string(), disabled),
            ("admin@forseti.test".to_string(), admin),
        ]));

        let by_id_list = std::sync::Arc::clone(&by_id);
        let by_email_list = std::sync::Arc::clone(&by_email);
        let app = Router::new()
            .route(
                "/admin/identities",
                get(move |RawQuery(q): RawQuery| {
                    let by_id = std::sync::Arc::clone(&by_id_list);
                    let by_email = std::sync::Arc::clone(&by_email_list);
                    async move {
                        let pairs: Vec<(String, String)> =
                            url::form_urlencoded::parse(q.unwrap_or_default().as_bytes())
                                .map(|(k, v)| (k.into_owned(), v.into_owned()))
                                .collect();
                        if let Some((_, email)) =
                            pairs.iter().find(|(k, _)| k == "credentials_identifier")
                        {
                            let out: Vec<_> = by_email
                                .get(&email.to_lowercase())
                                .cloned()
                                .into_iter()
                                .collect();
                            return Json(out);
                        }
                        let out: Vec<_> = pairs
                            .iter()
                            .filter(|(k, _)| k == "ids")
                            .filter_map(|(_, id)| by_id.get(id).cloned())
                            .collect();
                        Json(out)
                    }
                }),
            )
            .route(
                "/admin/identities/{id}",
                get(move |Path(id): Path<String>| {
                    let by_id = std::sync::Arc::clone(&by_id);
                    async move {
                        match by_id.get(&id) {
                            Some(val) => (StatusCode::OK, Json(val.clone())),
                            None => (
                                StatusCode::NOT_FOUND,
                                Json(json!({ "error": { "code": 404, "message": "not found" } })),
                            ),
                        }
                    }
                }),
            );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        (base, ids)
    }

    async fn setup_with_license(license: Option<LicenseHandle>) -> (OrgHarness, TestIdentities) {
        let mut cfg = AppConfig::test_fixture();
        cfg.orgs.direct_member_add_enabled = true;
        cfg.admin.allowed_emails = vec!["admin@forseti.test".into()];
        #[cfg(feature = "identity-ory")]
        let ids = {
            let (admin_url, ids) = kratos_directory_stub().await;
            cfg.kratos.admin_url = admin_url;
            ids
        };
        let h = match license {
            Some(lic) => OrgHarness::with_license(cfg, lic).await,
            None => OrgHarness::with_config(cfg).await,
        };
        #[cfg(feature = "identity-native")]
        let ids = {
            use crate::backend::IdentityBackend;
            use crate::backend::identity::IdentityState;

            let alice = h
                .state
                .identity
                .admin_create_identity_verified("default", "alice@acme.test", "Alice", "Ng")
                .await
                .unwrap()
                .unwrap();
            let bob = h
                .state
                .identity
                .admin_create_identity_verified("default", "bob@acme.test", "Bob", "Li")
                .await
                .unwrap()
                .unwrap();
            let disabled = h
                .state
                .identity
                .admin_create_identity_verified("default", "disabled@acme.test", "Dis", "Abled")
                .await
                .unwrap()
                .unwrap();
            h.state
                .identity
                .admin_update_identity_state(&disabled.id, IdentityState::Inactive)
                .await
                .unwrap();
            let admin = h
                .state
                .identity
                .admin_create_identity_verified("default", "admin@forseti.test", "Ad", "Min")
                .await
                .unwrap()
                .unwrap();
            TestIdentities {
                alice_id: alice.id,
                bob_id: bob.id,
                disabled_id: disabled.id,
                admin_id: admin.id,
            }
        };
        orgs::create_org(h.db(), "acme-id", "acme", "Acme", None)
            .await
            .unwrap();
        (h, ids)
    }

    async fn setup() -> (OrgHarness, TestIdentities) {
        setup_with_license(None).await
    }

    #[tokio::test]
    async fn a_disabled_rollout_hides_direct_add_and_rejects_submissions() {
        let h = OrgHarness::with_config(AppConfig::test_fixture()).await;
        let owner = Actor::new("ident-owner", "owner@acme.test");
        orgs::db::add_member_race_safe(h.db(), &owner.identity_id, DEFAULT_ORG_ID, Role::Owner)
            .await
            .unwrap();
        let page = h.get("/settings/organization/members", &owner).await;
        assert_eq!(page.status, StatusCode::OK);
        assert!(page.body.contains("/members/invite"));
        assert!(!page.body.contains("/members/add"));
        let response = h
            .post_form(
                "/settings/organization/members/add",
                &owner,
                &[("identifier", "alice@acme.test"), ("role", "member")],
            )
            .await;
        assert_eq!(response.status, StatusCode::NOT_FOUND);
    }

    #[cfg(feature = "identity-ory")]
    #[tokio::test]
    async fn direct_email_add_rejects_two_current_matches_and_ignores_stale_links() {
        let (h, ids) = setup().await;
        let owner = Actor::new("ident-owner", "owner@acme.test");
        orgs::db::add_member_race_safe(h.db(), &owner.identity_id, "acme-id", Role::Owner)
            .await
            .unwrap();
        for (email, other, expect) in [
            ("alice@acme.test", &ids.bob_id, Some(Role::Member)),
            ("shared@acme.test", &ids.bob_id, None),
        ] {
            crate::saml::db::upsert_link(h.db(), "previous-org", email, None, other)
                .await
                .unwrap();
            let resp = h
                .post_form(
                    "/settings/organizations/acme/members/add",
                    &owner,
                    &[("identifier", email), ("role", "member")],
                )
                .await;
            assert_eq!(resp.status, StatusCode::SEE_OTHER);
            if expect.is_some() {
                assert_eq!(
                    orgs::org_role(h.db(), &ids.alice_id, "acme-id").await,
                    expect
                );
                orgs::remove_member(h.db(), "acme-id", &ids.alice_id)
                    .await
                    .unwrap();
            } else {
                assert_eq!(orgs::org_role(h.db(), &ids.alice_id, "acme-id").await, None);
            }
            assert_eq!(orgs::org_role(h.db(), other, "acme-id").await, None);
        }
        assert_eq!(h.audit(action::ORG_MEMBER_ADDED).await.len(), 1);
    }

    #[tokio::test]
    async fn members_page_renders_direct_add_form_for_owner_only() {
        let (h, _) = setup().await;
        let owner = Actor::new("ident-owner", "owner@acme.test");
        let member = Actor::new("ident-member", "member@acme.test");
        orgs::db::add_member_race_safe(h.db(), &owner.identity_id, DEFAULT_ORG_ID, Role::Owner)
            .await
            .unwrap();
        orgs::db::add_member_race_safe(h.db(), &owner.identity_id, "acme-id", Role::Owner)
            .await
            .unwrap();
        orgs::db::add_member_race_safe(h.db(), &member.identity_id, "acme-id", Role::Member)
            .await
            .unwrap();

        let default_page = h.get("/settings/organization/members", &owner).await;
        assert_eq!(default_page.status, StatusCode::OK);
        assert!(
            default_page
                .body
                .contains(r#"action="/settings/organization/members/add""#),
            "{}",
            default_page.body
        );

        let named_owner = h.get("/settings/organizations/acme/members", &owner).await;
        assert_eq!(named_owner.status, StatusCode::OK);
        assert!(
            named_owner
                .body
                .contains(r#"action="/settings/organizations/acme/members/add""#),
            "{}",
            named_owner.body
        );

        #[cfg(feature = "identity-ory")]
        assert!(
            named_owner
                .body
                .contains("without sign-in credentials or a current SAML link")
        );

        let named_member = h.get("/settings/organizations/acme/members", &member).await;
        assert_eq!(named_member.status, StatusCode::OK);
        assert!(!named_member.body.contains("/members/add"));
    }

    #[tokio::test]
    async fn owner_adds_existing_user_by_email_without_mailer_or_changing_invites() {
        let (h, ids) = setup().await;
        assert!(!h.state.mailer.is_enabled());
        let owner = Actor::new("ident-owner", "owner@acme.test");
        orgs::db::add_member_race_safe(h.db(), &owner.identity_id, "acme-id", Role::Owner)
            .await
            .unwrap();
        orgs::db::add_member_race_safe(h.db(), &ids.alice_id, DEFAULT_ORG_ID, Role::Member)
            .await
            .unwrap();
        assert!(
            orgs::insert_invite(
                h.db(),
                "tok-alice",
                "acme-id",
                "alice@acme.test",
                Role::Owner,
                Some(&owner.identity_id),
                7,
            )
            .await
            .unwrap()
        );

        let resp = h
            .post_form(
                "/settings/organizations/acme/members/add",
                &owner,
                &[("identifier", "  Alice@Acme.test "), ("role", "member")],
            )
            .await;
        assert_eq!(resp.status, StatusCode::SEE_OTHER, "{}", resp.body);
        assert_eq!(
            resp.location(),
            Some("/settings/organizations/acme/members")
        );

        let row = orgs::find_member(h.db(), &ids.alice_id, "acme-id")
            .await
            .unwrap()
            .expect("alice added");
        assert_eq!(row.role, "member");
        assert_eq!(row.added_by.as_deref(), Some("ident-owner"));
        assert!(
            orgs::find_member(h.db(), &ids.alice_id, DEFAULT_ORG_ID)
                .await
                .unwrap()
                .is_none(),
            "non-admin Default floor should drop on named-org direct add"
        );
        let invites = orgs::list_org_invites(h.db(), "acme-id").await.unwrap();
        assert_eq!(
            invites.len(),
            1,
            "direct add should not revoke the Owner invite"
        );
        assert_eq!(invites[0].role, "owner");

        let added = h.audit(action::ORG_MEMBER_ADDED).await;
        assert_eq!(added.len(), 1);
        assert_eq!(added[0].target_id.as_deref(), Some(ids.alice_id.as_str()));
        let meta: serde_json::Value = serde_json::from_str(&added[0].metadata).unwrap();
        assert_eq!(meta["org_id"], "acme-id");
        assert_eq!(meta["role"], "member");
        assert_eq!(meta["via"], "owner_direct");

        let page = h.follow(&resp, &owner).await;
        assert_eq!(page.status, StatusCode::OK);
        assert!(page.body.contains("alice@acme.test"), "{}", page.body);
    }

    #[tokio::test]
    async fn owner_adds_user_by_uuid_as_owner_and_preserves_admin_default_floor() {
        let (h, ids) = setup().await;
        let owner = Actor::new("ident-owner", "owner@acme.test");
        orgs::db::add_member_race_safe(h.db(), &owner.identity_id, "acme-id", Role::Owner)
            .await
            .unwrap();
        orgs::db::add_member_race_safe(h.db(), &ids.admin_id, DEFAULT_ORG_ID, Role::Owner)
            .await
            .unwrap();

        let resp = h
            .post_form(
                "/settings/organizations/acme/members/add",
                &owner,
                &[
                    ("identifier", &ids.bob_id.to_uppercase()),
                    ("role", "owner"),
                ],
            )
            .await;
        assert_eq!(resp.status, StatusCode::SEE_OTHER, "{}", resp.body);
        assert_eq!(
            orgs::org_role(h.db(), &ids.bob_id, "acme-id").await,
            Some(Role::Owner)
        );

        // Verified allowlisted admin keeps their Default org membership when added to a named org.
        let resp = h
            .post_form(
                "/settings/organizations/acme/members/add",
                &owner,
                &[("identifier", "admin@forseti.test"), ("role", "member")],
            )
            .await;
        assert_eq!(resp.status, StatusCode::SEE_OTHER, "{}", resp.body);
        assert_eq!(
            orgs::org_role(h.db(), &ids.admin_id, "acme-id").await,
            Some(Role::Member)
        );
        assert_eq!(
            orgs::org_role(h.db(), &ids.admin_id, DEFAULT_ORG_ID).await,
            Some(Role::Owner)
        );
    }

    #[cfg(feature = "identity-ory")]
    #[tokio::test]
    async fn direct_email_add_finds_a_verified_saml_link_without_credentials() {
        let (h, ids) = setup().await;
        let owner = Actor::new("ident-owner", "owner@acme.test");
        orgs::db::add_member_race_safe(h.db(), &owner.identity_id, "acme-id", Role::Owner)
            .await
            .unwrap();
        crate::saml::db::upsert_link(
            h.db(),
            "previous-org",
            "bob-saml@acme.test",
            None,
            &ids.bob_id,
        )
        .await
        .unwrap();

        let resp = h
            .post_form(
                "/settings/organizations/acme/members/add",
                &owner,
                &[("identifier", "bob-saml@acme.test"), ("role", "member")],
            )
            .await;
        assert_eq!(resp.status, StatusCode::SEE_OTHER);
        assert_eq!(
            orgs::org_role(h.db(), &ids.bob_id, "acme-id").await,
            Some(Role::Member)
        );
    }

    #[cfg(feature = "identity-ory")]
    #[tokio::test]
    async fn direct_add_requires_a_known_active_account() {
        let (h, _) = setup().await;
        let owner = Actor::new("ident-owner", "owner@acme.test");
        orgs::db::add_member_race_safe(h.db(), &owner.identity_id, "acme-id", Role::Owner)
            .await
            .unwrap();
        let id = "55555555-5555-4555-8555-555555555555";
        let resp = h
            .post_form(
                "/settings/organizations/acme/members/add",
                &owner,
                &[("identifier", id), ("role", "member")],
            )
            .await;
        assert_eq!(resp.status, StatusCode::SEE_OTHER);
        assert_eq!(orgs::org_role(h.db(), id, "acme-id").await, None);
        assert!(h.audit(action::ORG_MEMBER_ADDED).await.is_empty());
    }

    #[cfg(feature = "identity-ory")]
    #[tokio::test]
    async fn direct_email_add_requires_a_verified_address() {
        let (h, ids) = setup().await;
        let owner = Actor::new("ident-owner", "owner@acme.test");
        orgs::db::add_member_race_safe(h.db(), &owner.identity_id, "acme-id", Role::Owner)
            .await
            .unwrap();

        let resp = h
            .post_form(
                "/settings/organizations/acme/members/add",
                &owner,
                &[("identifier", "bob@acme.test"), ("role", "member")],
            )
            .await;
        assert_eq!(resp.status, StatusCode::SEE_OTHER);
        assert_eq!(orgs::org_role(h.db(), &ids.bob_id, "acme-id").await, None);
        assert!(h.audit(action::ORG_MEMBER_ADDED).await.is_empty());
    }

    #[tokio::test]
    async fn direct_default_add_leaves_tenant_memberships_unchanged() {
        let (h, ids) = setup().await;
        let owner = Actor::new("ident-owner", "owner@acme.test");
        orgs::db::add_member_race_safe(h.db(), &owner.identity_id, DEFAULT_ORG_ID, Role::Owner)
            .await
            .unwrap();
        orgs::db::add_member_race_safe(h.db(), &ids.alice_id, "acme-id", Role::Member)
            .await
            .unwrap();

        let resp = h
            .post_form(
                "/settings/organization/members/add",
                &owner,
                &[("identifier", "alice@acme.test"), ("role", "member")],
            )
            .await;
        assert_eq!(resp.status, StatusCode::SEE_OTHER);
        assert_eq!(
            orgs::org_role(h.db(), &ids.alice_id, DEFAULT_ORG_ID).await,
            None
        );
        assert_eq!(
            orgs::org_role(h.db(), &ids.alice_id, "acme-id").await,
            Some(Role::Member)
        );
        assert!(h.audit(action::ORG_MEMBER_ADDED).await.is_empty());
    }

    #[tokio::test]
    async fn adding_existing_member_flashes_error_without_demoting_or_auditing() {
        let (h, ids) = setup().await;
        let owner = Actor::new("ident-owner", "owner@acme.test");
        orgs::db::add_member_race_safe(h.db(), &owner.identity_id, DEFAULT_ORG_ID, Role::Owner)
            .await
            .unwrap();
        orgs::db::add_member_race_safe(h.db(), &ids.alice_id, DEFAULT_ORG_ID, Role::Owner)
            .await
            .unwrap();

        let resp = h
            .post_form(
                "/settings/organization/members/add",
                &owner,
                &[("identifier", "alice@acme.test"), ("role", "member")],
            )
            .await;
        assert_eq!(resp.status, StatusCode::SEE_OTHER);
        assert_eq!(resp.location(), Some("/settings/organization/members"));
        let page = h.follow(&resp, &owner).await;
        assert!(
            page.body
                .contains("That user is already a member of this organization."),
            "{}",
            page.body
        );
        assert_eq!(
            orgs::org_role(h.db(), &ids.alice_id, DEFAULT_ORG_ID).await,
            Some(Role::Owner),
            "existing owner must not be demoted by add form"
        );
        assert!(h.audit(action::ORG_MEMBER_ADDED).await.is_empty());
    }

    #[tokio::test]
    async fn adding_inactive_missing_or_invalid_inputs_are_rejected() {
        let (h, ids) = setup().await;
        let owner = Actor::new("ident-owner", "owner@acme.test");
        orgs::db::add_member_race_safe(h.db(), &owner.identity_id, DEFAULT_ORG_ID, Role::Owner)
            .await
            .unwrap();

        let cases = [
            (
                "disabled@acme.test",
                "member",
                "No matching account found. Use a verified email address or the user ID.",
            ),
            (
                "nobody@acme.test",
                "member",
                "No matching account found. Use a verified email address or the user ID.",
            ),
            (
                "99999999-9999-4999-8999-999999999999",
                "member",
                "No matching account found. Use a verified email address or the user ID.",
            ),
            ("   ", "member", "Enter an email address or user ID."),
            (
                "not-an-email",
                "member",
                "Enter a valid email address or user ID.",
            ),
        ];
        for (ident, role, expected_flash) in cases {
            let resp = h
                .post_form(
                    "/settings/organization/members/add",
                    &owner,
                    &[("identifier", ident), ("role", role)],
                )
                .await;
            assert_eq!(resp.status, StatusCode::SEE_OTHER, "case {ident}");
            let page = h.follow(&resp, &owner).await;
            assert!(
                page.body.contains(expected_flash),
                "case {ident}: expected {expected_flash:?} in {}",
                page.body
            );
        }
        assert!(
            orgs::org_role(h.db(), &ids.disabled_id, DEFAULT_ORG_ID)
                .await
                .is_none()
        );

        let bad_role = h
            .post_form(
                "/settings/organization/members/add",
                &owner,
                &[("identifier", "alice@acme.test"), ("role", "superadmin")],
            )
            .await;
        assert_eq!(bad_role.status, StatusCode::BAD_REQUEST);
        assert!(h.audit(action::ORG_MEMBER_ADDED).await.is_empty());
    }

    #[tokio::test]
    async fn non_owner_is_forbidden_and_deleted_org_is_404() {
        let (h, ids) = setup().await;
        let member = Actor::new("ident-member", "member@acme.test");
        orgs::db::add_member_race_safe(h.db(), &member.identity_id, "acme-id", Role::Member)
            .await
            .unwrap();

        let forbidden = h
            .post_form(
                "/settings/organizations/acme/members/add",
                &member,
                &[("identifier", "alice@acme.test"), ("role", "member")],
            )
            .await;
        assert_eq!(forbidden.status, StatusCode::FORBIDDEN);
        assert!(
            orgs::org_role(h.db(), &ids.alice_id, "acme-id")
                .await
                .is_none()
        );

        let owner = Actor::new("ident-owner", "owner@acme.test");
        orgs::db::add_member_race_safe(h.db(), &owner.identity_id, "acme-id", Role::Owner)
            .await
            .unwrap();
        h.lose_orgs_at_the_lock().await;
        let gone = h
            .post_form(
                "/settings/organizations/acme/members/add",
                &owner,
                &[("identifier", "alice@acme.test"), ("role", "member")],
            )
            .await;
        assert_eq!(gone.status, StatusCode::NOT_FOUND);
        assert!(h.audit(action::ORG_MEMBER_ADDED).await.is_empty());
    }

    #[tokio::test]
    async fn grace_period_pauses_named_org_add_while_default_stays_open() {
        let expired = LicenseHandle::new(
            LicenseStatus::Grace(License {
                license_id: "test-grace".into(),
                customer: "Test Co".into(),
                email: "t@example.com".into(),
                issued_at: chrono::Utc::now() - chrono::Duration::days(40),
                expires_at: Some(chrono::Utc::now() - chrono::Duration::days(1)),
                features: vec![Feature::Orgs],
                max_orgs: None,
                max_seats: None,
            }),
            GRACE_DAYS,
        );
        let (h, ids) = setup_with_license(Some(expired)).await;
        let owner = Actor::new("ident-owner", "owner@acme.test");
        orgs::db::add_member_race_safe(h.db(), &owner.identity_id, "acme-id", Role::Owner)
            .await
            .unwrap();
        orgs::db::add_member_race_safe(h.db(), &owner.identity_id, DEFAULT_ORG_ID, Role::Owner)
            .await
            .unwrap();

        let named = h
            .post_form(
                "/settings/organizations/acme/members/add",
                &owner,
                &[("identifier", "alice@acme.test"), ("role", "member")],
            )
            .await;
        assert_eq!(named.status, StatusCode::SEE_OTHER);
        let page = h.follow(&named, &owner).await;
        assert!(
            page.body
                .contains("Adding members to this organization is paused"),
            "{}",
            page.body
        );
        assert!(
            orgs::org_role(h.db(), &ids.alice_id, "acme-id")
                .await
                .is_none()
        );

        // Default org is OSS and remains writable regardless of license status.
        let default = h
            .post_form(
                "/settings/organization/members/add",
                &owner,
                &[("identifier", "alice@acme.test"), ("role", "member")],
            )
            .await;
        assert_eq!(default.status, StatusCode::SEE_OTHER);
        assert_eq!(
            orgs::org_role(h.db(), &ids.alice_id, DEFAULT_ORG_ID).await,
            Some(Role::Member)
        );
    }

    #[tokio::test]
    async fn direct_add_is_rate_limited_per_actor() {
        let (h, _) = setup().await;
        let owner = Actor::new("ident-owner", "owner@acme.test");
        orgs::db::add_member_race_safe(h.db(), &owner.identity_id, DEFAULT_ORG_ID, Role::Owner)
            .await
            .unwrap();
        // Exhaust the actor's quota.
        while h.state.limits.org_member_add.admit(&owner.identity_id) {}

        let resp = h
            .post_form(
                "/settings/organization/members/add",
                &owner,
                &[("identifier", "alice@acme.test"), ("role", "member")],
            )
            .await;
        assert_eq!(resp.status, StatusCode::SEE_OTHER);
        let page = h.follow(&resp, &owner).await;
        assert!(
            page.body.contains("Too many add-member requests."),
            "{}",
            page.body
        );
    }
}
