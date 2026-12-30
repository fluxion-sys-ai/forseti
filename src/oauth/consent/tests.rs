#[test]
fn grant_path_derives_remember() {
    use super::GrantPath;
    assert!(GrantPath::Auto.remember());
    for remember in [true, false] {
        let path = GrantPath::Interactive { remember };
        assert_eq!(path.remember(), remember);
    }
}

#[test]
fn consent_hides_the_clients_own_id_from_the_audience_list() {
    let granted = vec![
        "client-1".to_string(),
        "https://api.example.com".to_string(),
    ];
    assert_eq!(
        super::third_party_audience(granted, "client-1"),
        vec!["https://api.example.com".to_string()]
    );
}

use super::{
    ClientAudience, build_access_token_claims, build_id_token_claims, claim_keys_for_audience,
    extract_resource_url, intersect_requested_scope, project_group_slugs, resolve_claim_active_org,
    resolve_granted_audience, resource_params, subject_is_signed_in, with_prompt_consent,
    with_prompt_login,
};
use crate::backend::identity::Identity;

fn en() -> crate::locale::LanguageIdentifier {
    crate::locale::default_locale()
}

fn de() -> crate::locale::LanguageIdentifier {
    "de".parse().unwrap()
}

fn prompt_values(url: &str) -> Vec<String> {
    url::Url::parse(url)
        .unwrap()
        .query_pairs()
        .filter(|(k, _)| k == "prompt")
        .flat_map(|(_, v)| v.split(' ').map(str::to_string).collect::<Vec<_>>())
        .filter(|s| !s.is_empty())
        .collect()
}

fn query_value(url: &str, key: &str) -> Option<String> {
    url::Url::parse(url)
        .unwrap()
        .query_pairs()
        .find(|(k, _)| k == key)
        .map(|(_, v)| v.into_owned())
}

/// The consent page for `openid email` plus `extra` rows.
fn consent_html(extra: &crate::oauth::claims_request::ClaimNames) -> String {
    consent_html_for(extra, "", false, origin("https://app.example.com"))
}

fn origin(o: &str) -> Option<super::RedirectTarget> {
    Some(super::RedirectTarget::Origin(o.to_string()))
}

/// [`consent_html`] for a verified client, CIMD-rendered when `cimd_host` is set.
fn consent_html_for(
    extra: &crate::oauth::claims_request::ClaimNames,
    cimd_host: &str,
    is_device: bool,
    return_to: Option<super::RedirectTarget>,
) -> String {
    askama::Template::render(&consent_page(extra, cimd_host, is_device, return_to)).unwrap()
}

fn consent_page(
    extra: &crate::oauth::claims_request::ClaimNames,
    cimd_host: &str,
    is_device: bool,
    return_to: Option<super::RedirectTarget>,
) -> super::ConsentTemplate {
    let chrome = crate::page_chrome::PageChrome::from_brand_with_admin(
        crate::config::AppConfig::test_fixture().brand,
        "a@example.com".to_string(),
        "csrf".to_string(),
        false,
        en(),
    );
    let mut scopes: Vec<super::ConsentScopeView> = ["openid", "email"]
        .iter()
        .map(|s| super::ConsentScopeView {
            name: (*s).to_string(),
            description: format!("desc {s}"),
            required: *s == "openid",
            claims_only: false,
            claims: Vec::new(),
        })
        .collect();
    scopes.extend(super::claim_rows(extra).into_iter().map(|(s, claims)| {
        super::ConsentScopeView {
            name: s.to_string(),
            description: format!("desc {s}"),
            required: false,
            claims_only: true,
            claims,
        }
    }));
    super::ConsentTemplate {
        chrome,
        consent_intro: "intro".to_string(),
        client_name: "App".to_string(),
        challenge: "ch".to_string(),
        scopes,
        verified: true,
        org_vouched: false,
        granted_audience: Vec::new(),
        client_id: "c".to_string(),
        has_logo: false,
        known_accounts: Vec::new(),
        cimd_host: cimd_host.to_string(),
        can_remember: true,
        cimd_client_name: String::new(),
        is_device,
        can_switch_account: !is_device,
        return_to,
    }
}

#[test]
fn a_reviewed_cimd_client_wears_the_badge_without_the_warning() {
    let page = consent_html_for(&Default::default(), "app.example.com", false, None);
    assert!(page.contains("Reviewed by your administrator"), "{page}");
    assert!(
        !page.contains("This application has not been reviewed by an administrator."),
        "{page}"
    );
}

#[test]
fn the_consent_page_shows_claims_rows_and_is_unchanged_without_them() {
    let plain = consent_html(&Default::default());
    let list: String = [
        r#"      <ul class="flex flex-col gap-stack-sm">"#,
        "        ",
        r#"          <li class="flex items-start gap-stack-sm">"#,
        "            ",
        "            ",
        r#"              <input type="hidden" name="grant_scope" value="openid">"#,
        r#"              <input type="checkbox""#,
        r#"                     id="scope-openid""#,
        "                     checked",
        "                     disabled",
        r#"                     class="mt-0.5 rounded border-outline-variant text-primary focus:ring-primary disabled:opacity-60">"#,
        r#"              <label for="scope-openid""#,
        r#"                     class="flex-1 font-body-sm text-body-sm text-on-surface">"#,
        "                desc openid",
        r#"                <span class="block font-label-sm text-label-sm text-on-surface-variant""#,
        r#"                      title="Required for sign-in">Required for sign-in</span>"#,
        "              </label>",
        "            ",
        "          </li>",
        "        ",
        r#"          <li class="flex items-start gap-stack-sm">"#,
        "            ",
        "            ",
        r#"              <input type="checkbox""#,
        r#"                     id="scope-email""#,
        r#"                     name="grant_scope""#,
        r#"                     value="email""#,
        "                     checked",
        r#"                     class="mt-0.5 rounded border-outline-variant text-primary focus:ring-primary">"#,
        r#"              <label for="scope-email""#,
        r#"                     class="flex-1 font-body-sm text-body-sm text-on-surface">desc email</label>"#,
        "            ",
        "          </li>",
        "        ",
        "      </ul>",
    ]
    .join("\n");
    assert!(plain.contains(&list), "{plain}");
    assert!(!plain.contains("grant_claim_scope"));
    let return_to = [
        r#"    <p class="font-body-sm text-body-sm text-on-surface-variant">You&#39;ll be sent back to https://app.example.com.</p>"#,
        "  ",
        "",
        r#"  <div class="flex flex-col gap-stack-sm">"#,
    ]
    .join("\n");
    assert!(plain.contains(&return_to), "{plain}");

    let extra = crate::oauth::claims_request::ClaimNames {
        id_token: vec!["name".to_string()],
        userinfo: vec!["given_name".to_string(), "name".to_string()],
    };
    let with = consent_html(&extra);
    let row = [
        r#"              <input type="checkbox""#,
        r#"                     id="claim-scope-profile""#,
        r#"                     name="grant_claim_scope""#,
        r#"                     value="profile""#,
        "                     checked",
        r#"                     class="mt-0.5 rounded border-outline-variant text-primary focus:ring-primary">"#,
        r#"              <label for="claim-scope-profile""#,
        r#"                     class="flex-1 font-body-sm text-body-sm text-on-surface">"#,
        "                desc profile",
        r#"                <span class="block font-label-sm text-label-sm text-on-surface-variant">name, given_name</span>"#,
        "              </label>",
    ]
    .join("\n");
    assert!(with.contains(&row), "{with}");
    assert_eq!(with.matches("<li ").count(), 3);
    assert!(!with.contains(
        r#"name="grant_scope"
                 value="profile""#
    ));
}

#[test]
fn claim_rows_group_both_targets_by_covering_scope_once() {
    let extra = crate::oauth::claims_request::ClaimNames {
        id_token: vec!["email".to_string(), "name".to_string()],
        userinfo: vec!["groups".to_string(), "name".to_string()],
    };
    assert_eq!(
        super::claim_rows(&extra),
        vec![
            ("email", vec!["email".to_string()]),
            ("profile", vec!["name".to_string()]),
            ("groups", vec!["groups".to_string()]),
        ]
    );
    assert!(super::claim_rows(&Default::default()).is_empty());
}

/// A request naming `id_token` and `userinfo` claims with null specs.
fn claims_request(
    id_token: &[&str],
    userinfo: &[&str],
) -> crate::oauth::claims_request::ClaimsRequest {
    let target = |names: &[&str]| {
        names
            .iter()
            .map(|n| ((*n).to_string(), Default::default()))
            .collect()
    };
    crate::oauth::claims_request::ClaimsRequest {
        id_token: target(id_token),
        userinfo: target(userinfo),
    }
}

fn strings(v: &[&str]) -> Vec<String> {
    v.iter().map(|s| (*s).to_string()).collect()
}

#[test]
fn forged_grant_claim_scope_cannot_widen_the_request() {
    let request = claims_request(&["sub"], &["email", "name"]);
    let ticked = |scope: &[&str], ticked: &[&str]| {
        super::ticked_claim_names(&request, &strings(scope), &strings(ticked))
    };
    let all = ticked(
        &["openid"],
        &["openid", "email", "profile", "groups", "orgs", "admin"],
    );
    assert!(all.id_token.is_empty());
    assert_eq!(all.userinfo, strings(&["email", "name"]));
    assert_eq!(
        ticked(&["openid"], &["email"]).userinfo,
        strings(&["email"])
    );
    assert!(
        ticked(&["openid"], &["groups", "admin", "sub"])
            .userinfo
            .is_empty()
    );
    // A requested scope releases its own claims; its name is not an extra one to tick.
    assert_eq!(
        ticked(&["openid", "profile"], &["email", "profile"]).userinfo,
        strings(&["email"])
    );
    let none = super::ticked_claim_names(
        &Default::default(),
        &strings(&["openid"]),
        &strings(&["email", "profile"]),
    );
    assert_eq!(none, Default::default());
}

#[test]
fn auto_grant_records_every_extra_name_and_userinfo_values() {
    let mut request = claims_request(&["email", "acr"], &["name", "orgs", "website"]);
    request.userinfo.get_mut("name").unwrap().value = Some(serde_json::json!("Someone Else"));
    let requested = strings(&["openid"]);
    let names = request.extra_names(&requested);
    let all = serde_json::json!({
        "email": "x@example.com",
        "email_verified": true,
        "name": "Jo Doe",
        "given_name": "Jo",
        "orgs": [],
    });
    let (id_token, granted) = super::released_for_grant(&request, all, &requested, names);
    assert_eq!(granted.names.id_token, strings(&["email"]));
    assert_eq!(
        granted.names.userinfo,
        strings(&["name", "orgs", "website"])
    );
    assert_eq!(
        serde_json::Value::Object(granted.userinfo),
        serde_json::json!({"orgs": []})
    );
    assert_eq!(id_token, serde_json::json!({"email": "x@example.com"}));
}

#[test]
fn a_claims_release_trips_no_debug_assert() {
    use crate::oauth::claims_request::{ClaimNames, effective_scope};
    let grant_scope = strings(&["openid"]);
    let names = ClaimNames {
        id_token: strings(&["email", "org"]),
        userinfo: strings(&["name", "bio", "groups", "orgs"]),
    };
    let request = claims_request(&["email", "org"], &["name", "bio", "groups", "orgs"]);
    let read = effective_scope(&grant_scope, &names);
    let read: Vec<&str> = read.iter().map(String::as_str).collect();
    let all = full_claims(&read);
    let (id_token, granted) = super::released_for_grant(&request, all, &grant_scope, names);
    let keys = |m: &serde_json::Map<String, serde_json::Value>| -> Vec<String> {
        let mut k: Vec<String> = m.keys().cloned().collect();
        k.sort();
        k
    };
    assert_eq!(
        keys(id_token.as_object().unwrap()),
        strings(&["email", "org"])
    );
    assert_eq!(
        keys(&granted.userinfo),
        strings(&["bio", "groups", "name", "orgs"])
    );
}

#[test]
fn subject_matches_signed_in_identity() {
    assert!(subject_is_signed_in("id-1", "id-1"));
}

#[test]
fn foreign_consent_subject_is_rejected() {
    // Victim signed in as id-2 clicking Allow on a challenge bound to id-1.
    assert!(!subject_is_signed_in("id-2", "id-1"));
}

#[test]
fn anonymous_caller_never_grants() {
    assert!(!subject_is_signed_in("", "id-1"));
}

#[test]
fn empty_consent_subject_never_grants() {
    assert!(!subject_is_signed_in("", ""));
    assert!(!subject_is_signed_in("id-1", ""));
}

fn signed_in(identity_id: &str) -> crate::extractors::OptionalSession {
    crate::extractors::OptionalSession::Ok {
        session: Box::default(),
        identity_id: identity_id.to_string(),
        email: format!("{identity_id}@example.com"),
    }
}

#[test]
fn session_gate_passes_the_consent_subject() {
    assert!(super::reject_unless_session_subject("id-1", &signed_in("id-1")).is_none());
}

#[test]
fn session_gate_sends_every_other_browser_to_the_error_page() {
    use crate::extractors::OptionalSession;
    for session in [
        signed_in("id-2"),
        OptionalSession::None,
        OptionalSession::InsufficientAal,
    ] {
        let resp = super::reject_unless_session_subject("id-1", &session)
            .expect("a foreign browser is refused");
        assert_eq!(resp.status(), axum::http::StatusCode::SEE_OTHER);
        assert_eq!(
            resp.headers().get(axum::http::header::LOCATION).unwrap(),
            "/error"
        );
    }
    assert!(super::reject_unless_session_subject("", &signed_in("")).is_some());
}

#[test]
fn downscope_registry_keeps_registry_scopes_for_their_audience_only() {
    use crate::resource_registry::{RegistryScopes, ScopeRow};
    let mut oauth = crate::config::OAuthConfig::default();
    oauth
        .scope_descriptions
        .insert("cfg:read".to_string(), "Read".to_string());
    let global = super::global_scopes(&oauth);
    let a = "https://a.example.com/mcp".to_string();
    let b = "https://b.example.com/mcp".to_string();
    let reg = RegistryScopes {
        counted: vec![
            ScopeRow {
                id: 1,
                resource: a.clone(),
                scopes: vec!["a:read".to_string(), "cfg:read".to_string()],
            },
            ScopeRow {
                id: 2,
                resource: b.clone(),
                scopes: vec!["b:read".to_string()],
            },
        ],
        // `off:read` belongs to a disabled row: listed, never counted.
        all_listed: ["a:read", "b:read", "cfg:read", "off:read"]
            .into_iter()
            .map(str::to_string)
            .collect(),
        budget_cut: false,
    };
    let grant = || {
        [
            "openid",
            "email",
            "cfg:read",
            "a:read",
            "off:read",
            "own:scope",
        ]
        .into_iter()
        .map(str::to_string)
        .collect::<Vec<_>>()
    };
    let down = |aud: &[String]| super::downscope_registry(grant(), &global, &reg, aud);

    assert_eq!(
        down(&[format!("{a}/")]),
        vec!["openid", "email", "cfg:read", "a:read", "own:scope"]
    );
    assert_eq!(
        down(std::slice::from_ref(&b)),
        vec!["openid", "email", "cfg:read", "own:scope"]
    );
    assert_eq!(down(&[]), vec!["openid", "email", "cfg:read", "own:scope"]);
}

#[test]
fn grant_scope_drops_unrequested_scopes() {
    let requested = vec!["openid".to_string(), "email".to_string()];
    let granted = vec![
        "openid".to_string(),
        "email".to_string(),
        "offline_access".to_string(),
    ];
    assert_eq!(
        intersect_requested_scope(granted, &requested),
        vec!["openid".to_string(), "email".to_string()]
    );
}

#[test]
fn grant_scope_keeps_a_subset() {
    let requested = vec!["openid".to_string(), "email".to_string()];
    assert_eq!(
        intersect_requested_scope(vec!["openid".to_string()], &requested),
        vec!["openid".to_string()]
    );
}

#[test]
fn grant_scope_empty_stays_empty() {
    let requested = vec!["openid".to_string()];
    assert!(intersect_requested_scope(Vec::new(), &requested).is_empty());
    assert!(intersect_requested_scope(vec!["openid".to_string()], &[]).is_empty());
}

#[test]
fn with_prompt_login_appends_when_absent() {
    let out = with_prompt_login("https://h/oauth2/auth?client_id=x", None).unwrap();
    assert_eq!(prompt_values(&out), vec!["login".to_string()]);
    assert_eq!(query_value(&out, "login_hint"), None);
}

#[test]
fn with_prompt_login_preserves_other_prompts() {
    let out = with_prompt_login("https://h/oauth2/auth?prompt=consent", None).unwrap();
    let mut got = prompt_values(&out);
    got.sort();
    assert_eq!(got, vec!["consent".to_string(), "login".to_string()]);
}

#[test]
fn with_prompt_login_dedups_existing_login() {
    let out = with_prompt_login("https://h/oauth2/auth?prompt=login", None).unwrap();
    assert_eq!(prompt_values(&out), vec!["login".to_string()]);
}

#[test]
fn with_prompt_login_appends_login_hint() {
    let out = with_prompt_login("https://h/oauth2/auth?client_id=x", Some("uuid-123")).unwrap();
    assert_eq!(query_value(&out, "login_hint").as_deref(), Some("uuid-123"));
    assert_eq!(prompt_values(&out), vec!["login".to_string()]);
}

#[test]
fn remember_and_auto_grant_follow_who_vouched() {
    use super::consent_policy;
    // (never_skip, cimd, verified, org_vouched, hydra_skip, skip_consent) -> (remember, auto)
    let p = |a, b, c, d, e, f| {
        let r = consent_policy(a, b, c, d, e, f);
        (r.can_remember, r.auto_grant)
    };
    assert_eq!(p(false, false, true, false, false, true), (true, true));
    assert_eq!(p(false, false, true, false, true, false), (true, true));
    assert_eq!(p(false, false, false, true, true, false), (true, true));
    assert_eq!(p(false, false, false, true, false, true), (true, false));
    assert_eq!(p(false, false, false, false, true, true), (false, false));
    assert_eq!(p(false, true, true, false, true, true), (false, false));
    assert_eq!(p(true, false, true, false, true, true), (false, false));
}

#[test]
fn a_device_flow_never_skips_or_remembers_for_a_vouched_skip_client() {
    use super::{consent_policy, request_is_device};
    let hydra =
        "http://host.containers.internal:3000/hydra/oauth2/device/verify?client_id=2f4d650a";
    let r = consent_policy(request_is_device(hydra), false, true, true, true, true);
    assert_eq!((r.can_remember, r.auto_grant), (false, false));
}

#[test]
fn request_is_device_reads_the_path_only() {
    use super::request_is_device;
    assert!(request_is_device(
        "http://host.containers.internal:3000/hydra/oauth2/device/verify?client_id=2f4d650a"
    ));
    assert!(request_is_device("https://id.example.com/oauth/device"));
    assert!(!request_is_device(
        "https://id.example.com/oauth2/auth?client_id=a&redirect_uri=https%3A%2F%2Fa.example%2Fcb"
    ));
    assert!(!request_is_device(
        "https://id.example.com/oauth2/authorize?client_id=a&response_type=code"
    ));
    assert!(!request_is_device(
        "https://id.example.com/oauth2/auth?redirect_uri=https%3A%2F%2Fa.example%2Foauth2%2Fdevice%2Fverify&state=/oauth/device"
    ));
    assert!(!request_is_device(
        "https://id.example.com/oauth/device/done"
    ));
    assert!(!request_is_device(""));
    assert!(!request_is_device("/oauth/device"));
}

#[test]
fn only_a_readable_non_device_request_may_skip_consent() {
    use super::request_may_skip;
    assert!(request_may_skip(
        "https://id.example.com/oauth2/auth?client_id=a&state=/oauth/device"
    ));
    assert!(!request_may_skip("https://id.example.com/oauth/device"));
    assert!(!request_may_skip(
        "http://host.containers.internal:3000/hydra/oauth2/device/verify?client_id=a"
    ));
    assert!(!request_may_skip(""));
    assert!(!request_may_skip("/oauth2/auth?client_id=a"));
}

#[test]
fn redirect_target_names_origin_device_or_scheme() {
    use super::{RedirectTarget, redirect_target};
    let scheme = |s: &str| Some(RedirectTarget::Scheme(s.to_string()));
    for (raw, want) in [
        (
            "https://u:p@App.Example:8443/cb?x=1",
            origin("https://app.example:8443"),
        ),
        ("https://app.example:443/cb", origin("https://app.example")),
        ("http://app.example:80/cb", origin("http://app.example")),
        (
            "https://bücher.example/cb",
            origin("https://xn--bcher-kva.example"),
        ),
        ("http://192.0.2.7:8080/cb", origin("http://192.0.2.7:8080")),
        (
            "http://localhost:3000/callback",
            Some(RedirectTarget::Loopback),
        ),
        ("https://localhost/cb", Some(RedirectTarget::Loopback)),
        ("http://127.0.0.1:5555/cb", Some(RedirectTarget::Loopback)),
        ("http://[::1]:1/cb", Some(RedirectTarget::Loopback)),
        ("com.example.app:/cb", scheme("com.example.app")),
        ("com.example.app://cb", scheme("com.example.app")),
        ("not a url", None),
        ("", None),
        ("https://", None),
    ] {
        assert_eq!(redirect_target(raw), want, "{raw}");
    }
}

#[test]
fn consent_redirect_target_reads_only_an_unambiguous_request() {
    use super::consent_redirect_target;
    let one = vec!["https://one.example/cb".to_string()];
    let two = vec![
        "https://one.example/cb".to_string(),
        "https://two.example/cb".to_string(),
    ];
    let base = "https://h.example/oauth2/auth?client_id=c";
    let sent = format!("{base}&redirect_uri=https%3A%2F%2Ftwo.example%2Fcb");
    assert_eq!(
        consent_redirect_target(&sent, &two),
        origin("https://two.example")
    );
    assert_eq!(
        consent_redirect_target(base, &one),
        origin("https://one.example")
    );
    assert_eq!(consent_redirect_target(base, &two), None);
    assert_eq!(consent_redirect_target(base, &[]), None);
    for extra in [
        "&redirect_uri=https%3A%2F%2Fone.example%2Fcb",
        "&request=eyJ",
        "&request_uri=urn%3Aietf%3Aparams%3Aoauth%3Arequest_uri%3Ax",
    ] {
        assert_eq!(
            consent_redirect_target(&format!("{sent}{extra}"), &two),
            None
        );
    }
    let form_post = "https://h.example/oauth2/auth";
    assert_eq!(consent_redirect_target(form_post, &one), None);
    assert_eq!(consent_redirect_target("", &one), None);
}

#[test]
fn the_consent_page_names_where_the_user_is_sent_back_to() {
    use super::RedirectTarget;
    let line = |target| consent_html_for(&Default::default(), "", false, target);
    let page = line(origin("https://app.example:8443"));
    assert!(
        page.contains("be sent back to https://app.example:8443."),
        "{page}"
    );
    let page = line(Some(RedirectTarget::Loopback));
    assert!(
        page.contains("be sent back to an app on this device."),
        "{page}"
    );
    let page = line(Some(RedirectTarget::Scheme("com.example.app".to_string())));
    assert!(
        page.contains("be sent back to the app that opens com.example.app links."),
        "{page}"
    );
    let page = line(origin("https://a.example/<b>"));
    assert!(page.contains("https://a.example/&#60;b&#62;"), "{page}");
    let page = line(None);
    assert!(!page.contains("be sent back to"), "{page}");
}

#[test]
fn a_device_flow_shows_the_device_notice() {
    let notice = "authorizing a device to sign in as you";
    let page = consent_html_for(&Default::default(), "", true, None);
    assert!(page.contains(notice), "{page}");
    let page = consent_html_for(&Default::default(), "", false, None);
    assert!(!page.contains(notice), "{page}");
}

#[test]
fn only_a_non_device_consent_offers_the_account_switch() {
    let html = |is_device, is_pam_client, request_url| {
        let mut page = consent_page(&Default::default(), "", is_device, None);
        page.can_switch_account = super::may_switch_account(is_pam_client, request_url);
        page.known_accounts = vec![super::ConsentAccountView {
            id: "id-2".to_string(),
            label: "b@example.com".to_string(),
        }];
        askama::Template::render(&page).unwrap()
    };
    let offers_switch = |page: &str| {
        let switch = page.contains("Not you? Use a different account")
            && page.contains(r#"value="switch_account""#);
        let chooser = page.contains("/oauth/consent/switch") && page.contains("b@example.com");
        assert_eq!(switch, chooser, "{page}");
        switch
    };
    let auth = "https://id.example.com/oauth2/auth?client_id=c";
    let device = "https://id.example.com/oauth/device";
    assert!(offers_switch(&html(false, false, auth)));
    let page = html(true, false, device);
    assert!(!offers_switch(&page));
    assert!(page.contains("Signed in as"), "{page}");
    assert!(page.contains("authorizing a device to sign in as you"));
    let page = html(false, true, device);
    assert!(!offers_switch(&page));
    assert!(!page.contains("authorizing a device to sign in as you"));
}

#[test]
fn a_device_flow_or_the_pam_client_may_not_switch_account() {
    use super::may_switch_account;
    assert!(may_switch_account(
        false,
        "https://id.example.com/oauth2/auth?client_id=c"
    ));
    assert!(!may_switch_account(
        false,
        "https://id.example.com/oauth/device?user_code=BCDF-GHJK"
    ));
    assert!(!may_switch_account(
        false,
        "https://hydra.example.com/oauth2/device/verify?device_challenge=x"
    ));
    assert!(!may_switch_account(
        true,
        "https://id.example.com/oauth2/auth?client_id=c"
    ));
}

#[test]
fn a_client_that_cannot_remember_never_yields_remember() {
    use super::{GrantPath, consent_policy};
    assert!(GrantPath::Auto.remember());
    for bits in 0u8..64 {
        let b = |i: u8| bits & (1 << i) != 0;
        let r = consent_policy(b(0), b(1), b(2), b(3), b(4), b(5));
        assert!(r.can_remember || !r.auto_grant, "{bits:06b}");
    }
}

#[test]
fn with_prompt_login_never_produces_none_login() {
    let out = with_prompt_login("https://h/oauth2/auth?prompt=none", None).unwrap();
    assert_eq!(prompt_values(&out), vec!["login".to_string()]);
}

#[test]
fn with_prompt_login_empty_returns_none() {
    assert_eq!(with_prompt_login("", None), None);
}

#[test]
fn with_prompt_login_unparseable_returns_none() {
    assert_eq!(with_prompt_login("not a url", None), None);
}

#[test]
fn with_prompt_consent_replaces_none_and_login_and_keeps_the_rest() {
    for (query, want) in [
        ("client_id=x", "consent"),
        ("client_id=x&prompt=none", "consent"),
        ("client_id=x&prompt=login", "consent"),
        (
            "client_id=x&prompt=login+select_account",
            "select_account consent",
        ),
    ] {
        let out = with_prompt_consent(&format!("https://h/oauth2/auth?{query}")).unwrap();
        assert_eq!(
            query_value(&out, "prompt").as_deref(),
            Some(want),
            "{query}"
        );
    }

    let out = with_prompt_consent(
        "https://h/oauth2/auth?client_id=x&state=a%26b&login_hint=u%40x.test\
         &resource=https%3A%2F%2Fa.example&resource=https%3A%2F%2Fb.example&max_age=60",
    )
    .unwrap();
    assert!(out.starts_with("https://h/oauth2/auth?"), "{out}");
    for (key, want) in [
        ("state", "a&b"),
        ("login_hint", "u@x.test"),
        ("max_age", "60"),
    ] {
        assert_eq!(query_value(&out, key).as_deref(), Some(want), "{out}");
    }
    assert_eq!(
        super::resource_params(&out),
        ["https://a.example", "https://b.example"]
    );

    let out = with_prompt_consent("https://h/oauth2/auth?client_id=x&max_age=0").unwrap();
    assert_eq!(query_value(&out, "max_age"), None, "{out}");
}

#[test]
fn with_prompt_consent_refuses_a_url_it_cannot_restart() {
    for url in [
        "",
        "not a url",
        "https://h/oauth2/auth",
        "https://h/oauth2/auth?state=s",
        "https://h/oauth2/auth?client_id=x&request=a.b.c",
        "https://h/oauth2/auth?client_id=x&request_uri=https%3A%2F%2Fa.example%2Fr",
        "https://h/oauth2/auth?client_id=x&prompt=consent",
        "https://h/oauth2/auth?client_id=x&prompt=login+consent",
    ] {
        assert_eq!(with_prompt_consent(url), None, "{url}");
    }
}

#[test]
fn extract_resource_url_picks_rfc8707_resource_param() {
    let request_url =
        "https://hydra.example.com/oauth2/auth?client_id=x&resource=https%3A%2F%2Fapi.example.com";
    let audience = vec![];
    assert_eq!(
        extract_resource_url(request_url, &audience),
        Some("https://api.example.com".to_string())
    );
}

#[test]
fn extract_resource_url_falls_back_to_requested_audience() {
    let request_url = "https://hydra.example.com/oauth2/auth?client_id=x";
    let audience = vec!["https://api.example.com".to_string()];
    assert_eq!(
        extract_resource_url(request_url, &audience),
        Some("https://api.example.com".to_string())
    );
}

#[test]
fn extract_resource_url_prefers_resource_when_both_present() {
    let request_url = "https://hydra.example.com/oauth2/auth?resource=https%3A%2F%2Fa.example";
    let audience = vec!["https://b.example".to_string()];
    assert_eq!(
        extract_resource_url(request_url, &audience),
        Some("https://a.example".to_string())
    );
}

#[test]
fn extract_resource_url_neither_present_returns_none() {
    let request_url = "https://hydra.example.com/oauth2/auth?client_id=x";
    let audience: Vec<String> = vec![];
    assert_eq!(extract_resource_url(request_url, &audience), None);
}

#[test]
fn extract_resource_url_empty_request_url_uses_audience() {
    let audience = vec!["https://api.example.com".to_string()];
    assert_eq!(
        extract_resource_url("", &audience),
        Some("https://api.example.com".to_string())
    );
}

#[test]
fn extract_resource_url_skips_empty_audience_entries() {
    let audience = vec!["".to_string(), "  ".to_string(), "https://api".to_string()];
    assert_eq!(
        extract_resource_url("", &audience),
        Some("https://api".to_string())
    );
}

#[test]
fn extract_resource_url_handles_unparseable_url() {
    // Non-URL request_url with no `resource=` falls through to audience.
    let audience = vec!["https://api".to_string()];
    assert_eq!(
        extract_resource_url("garbage", &audience),
        Some("https://api".to_string())
    );
}

#[test]
fn extract_resource_url_trims_resource_value() {
    let request_url = "https://hydra.example.com/oauth2/auth?resource=%20%20https%3A%2F%2Fapi%20";
    assert_eq!(
        extract_resource_url(request_url, &[]),
        Some("https://api".to_string())
    );
}

const MCP: &str = "https://stackpit.gofranz.com/mcp";

fn auth_url(query: &str) -> String {
    format!("https://hydra.example.com/oauth2/auth?client_id=x&{query}")
}

fn resource_query(resource: &str) -> String {
    let encoded: String = url::form_urlencoded::byte_serialize(resource.as_bytes()).collect();
    format!("resource={encoded}")
}

#[test]
fn resource_params_returns_every_value_in_order() {
    let url = auth_url(&format!(
        "{}&{}",
        resource_query("https://a.example/x"),
        resource_query("https://b.example/y")
    ));
    assert_eq!(
        resource_params(&url),
        vec![
            "https://a.example/x".to_string(),
            "https://b.example/y".to_string()
        ]
    );
}

#[test]
fn resource_params_drops_blanks_and_unparseable_urls() {
    assert!(resource_params(&auth_url("resource=&resource=%20%20")).is_empty());
    assert!(resource_params("").is_empty());
    assert!(resource_params("garbage").is_empty());
}

/// A client with nothing on its registered `audience` — the allow-list is
/// the only policy in play.
fn granted(requested_audience: &[&str], query: &str, allowed: &[&str]) -> Vec<String> {
    granted_for(requested_audience, query, allowed, &[])
}

fn granted_for(
    requested_audience: &[&str],
    query: &str,
    allowed: &[&str],
    registered: &[&str],
) -> Vec<String> {
    let owned = |xs: &[&str]| xs.iter().map(|s| (*s).to_string()).collect::<Vec<String>>();
    resolve_granted_audience(
        "client-1",
        &owned(requested_audience),
        &auth_url(query),
        &owned(allowed),
        &owned(registered),
    )
}

#[test]
fn allowed_resource_is_granted_as_audience() {
    assert_eq!(granted(&[], &resource_query(MCP), &[MCP]), vec![MCP]);
}

#[test]
fn unlisted_resource_is_ignored() {
    assert!(
        granted(&[], &resource_query("https://evil.example/mcp"), &[MCP]).is_empty(),
        "attacker-chosen audience must not be minted"
    );
}

#[test]
fn resource_is_ignored_when_no_allow_list_is_configured() {
    assert!(granted(&[], &resource_query(MCP), &[]).is_empty());
}

#[test]
fn multiple_resources_grant_only_the_allowed_ones() {
    let query = format!(
        "{}&{}&{}",
        resource_query(MCP),
        resource_query("https://evil.example/mcp"),
        resource_query("https://other.example/api")
    );
    assert_eq!(
        granted(&[], &query, &[MCP, "https://other.example/api"]),
        vec![MCP.to_string(), "https://other.example/api".to_string()]
    );
}

#[test]
fn trailing_slash_matches_either_side_and_grants_the_bare_form() {
    // Client sends the slash, operator configured it without.
    assert_eq!(
        granted(
            &[],
            &resource_query("https://stackpit.gofranz.com/mcp/"),
            &[MCP]
        ),
        vec![MCP]
    );
    // ...and the other way round.
    assert_eq!(
        granted(
            &[],
            &resource_query(MCP),
            &["https://stackpit.gofranz.com/mcp/"]
        ),
        vec![MCP]
    );
}

#[test]
fn unlisted_audience_parameter_is_dropped() {
    // Hydra's non-standard `audience=` arrives as
    // `requested_access_token_audience`; with anonymous DCR the caller also
    // writes the client record fosite validates it against, so it is not a
    // permission.
    assert!(
        granted(
            &["https://not-on-the-allowlist.example.com/mcp"],
            "scope=openid",
            &[MCP]
        )
        .is_empty()
    );
}

#[test]
fn audience_parameter_is_dropped_when_no_allow_list_is_configured() {
    assert!(granted(&["https://stackpit.gofranz.com"], "scope=openid", &[]).is_empty());
}

#[test]
fn allowed_audience_parameter_is_granted() {
    assert_eq!(granted(&[MCP], "scope=openid", &[MCP]), vec![MCP]);
}

#[test]
fn a_self_written_record_dedups_the_write_but_is_never_policy() {
    // The two uses of one record, which the audience-duplication bug
    // conflated: dedup material for the write-back, and never a grant.
    let self_written = "http://127.0.0.1:3333/mcp";
    let audience = ClientAudience::split(vec![self_written.to_string()], false);
    assert!(audience.policy.is_empty());
    assert_eq!(audience.on_record, vec![self_written.to_string()]);
    assert!(
        resolve_granted_audience(
            "client-1",
            &[self_written.to_string()],
            &auth_url("scope=openid"),
            &[MCP.to_string()],
            &audience.policy,
        )
        .is_empty(),
        "an unregistered resource must stay denied even when it sits on the client record"
    );
}

#[test]
fn an_operator_written_record_is_policy_and_write_state_alike() {
    let audience = ClientAudience::split(vec!["stackpit-web".to_string()], true);
    assert_eq!(audience.policy, audience.on_record);
}

#[test]
fn a_dcr_clients_own_record_is_never_policy() {
    // `read_client_audience` hands the resolver an empty `policy` for every
    // client Forseti didn't see an operator create, so a record the client
    // wrote itself (RFC 7592 PUT with its registration access token, or a
    // registration straight at Hydra) buys it nothing.
    let self_written = "http://127.0.0.1:3333/mcp";
    assert!(
        granted_for(&[self_written], "scope=openid", &[MCP], &[]).is_empty(),
        "a self-written audience must not be minted"
    );
    assert!(
        granted_for(&[], &resource_query(self_written), &[MCP], &[]).is_empty(),
        "...by either carrier"
    );
}

#[test]
fn non_uri_allow_list_entry_is_matched_verbatim() {
    // The remedy for a client created outside Forseti: an audience
    // identifier that isn't a URI can still be listed by the operator.
    assert_eq!(
        granted_for(&["stackpit-web"], "scope=openid", &["stackpit-web"], &[]),
        vec!["stackpit-web"]
    );
}

#[test]
fn bare_hostname_audience_registered_on_the_client_is_granted() {
    // Stackpit's web SSO sends `audience=stackpit.gofranz.com` — an
    // identifier, not a URI, so it never survives canonicalisation. An
    // operator-created client carries it on its record, which is the grant.
    assert_eq!(
        granted_for(
            &["stackpit.gofranz.com"],
            "scope=openid",
            &[],
            &["stackpit.gofranz.com"]
        ),
        vec!["stackpit.gofranz.com"]
    );
    assert_eq!(
        granted_for(&["stackpit-web"], "scope=openid", &[], &["stackpit-web"]),
        vec!["stackpit-web"]
    );
}

#[test]
fn bare_hostname_audience_is_dropped_when_not_registered() {
    assert!(
        granted_for(
            &["stackpit.gofranz.com"],
            "scope=openid",
            &[MCP],
            &["something-else"]
        )
        .is_empty()
    );
}

#[test]
fn registered_audience_is_compared_verbatim() {
    // No canonicalisation on this arm, so a near-miss is still a miss.
    assert!(granted_for(&["stackpit-web "], "scope=openid", &[], &["stackpit-webb"]).is_empty());
    // ...and the trimmed form of the same request matches.
    assert_eq!(
        granted_for(&["stackpit-web "], "scope=openid", &[], &["stackpit-web"]),
        vec!["stackpit-web"]
    );
}

#[test]
fn registered_audience_grants_a_uri_the_allow_list_omits() {
    // An operator-written record is policy in its own right; fosite already
    // refuses any `audience=` outside it.
    assert_eq!(
        granted_for(
            &["https://internal.example/api"],
            "scope=openid",
            &[MCP],
            &["https://internal.example/api"]
        ),
        vec!["https://internal.example/api"]
    );
}

#[test]
fn registered_resource_is_granted_via_the_rfc_8707_carrier() {
    assert_eq!(
        granted_for(&[], &resource_query(MCP), &[], &[MCP]),
        vec![MCP]
    );
}

#[test]
fn allow_list_still_grants_what_the_record_does_not_carry_yet() {
    // The DCR path: first consent grants from the allow-list, and the
    // record is patched afterwards so the refresh grant keeps working.
    assert_eq!(
        granted_for(&[], &resource_query(MCP), &[MCP], &[]),
        vec![MCP]
    );
}

#[test]
fn both_carriers_are_unioned_and_filtered() {
    let query = format!(
        "{}&{}",
        resource_query(MCP),
        resource_query("https://evil.example/mcp")
    );
    assert_eq!(
        granted(
            &["https://other.example/api", "https://evil.example/api"],
            &query,
            &[MCP, "https://other.example/api"]
        ),
        vec!["https://other.example/api".to_string(), MCP.to_string()]
    );
}

#[test]
fn repeated_resource_is_granted_once() {
    let query = format!(
        "{}&{}",
        resource_query(MCP),
        resource_query("https://stackpit.gofranz.com/mcp/")
    );
    assert_eq!(granted(&[MCP], &query, &[MCP]), vec![MCP]);
}

#[test]
fn unparseable_requested_audience_is_dropped() {
    assert!(granted(&["not a uri", ""], "scope=openid", &[MCP]).is_empty());
}

#[test]
fn project_group_slugs_sorts_dedups_caps() {
    let raw = vec!["sre".to_string(), "platform".to_string(), "sre".to_string()];
    let (out, truncated) = project_group_slugs(&raw, 10);
    assert_eq!(out, vec!["platform".to_string(), "sre".to_string()]);
    assert!(!truncated);

    let many: Vec<String> = (0..5).map(|i| format!("t{i}")).collect();
    let (capped, was_trunc) = project_group_slugs(&many, 3);
    assert_eq!(
        capped,
        vec!["t0".to_string(), "t1".to_string(), "t2".to_string()]
    );
    assert!(was_trunc);
}

#[test]
fn groups_claim_absent_without_scope() {
    let v = build_id_token_claims(
        &Default::default(),
        None,
        &["openid".to_string()],
        &[],
        None,
        None,
        &["platform".to_string()],
        false,
        false,
        &en(),
    );
    assert!(v.get("groups").is_none());
}

#[test]
fn groups_claim_empty_array_when_granted_no_teams() {
    let v = build_id_token_claims(
        &Default::default(),
        None,
        &["openid".to_string(), "groups".to_string()],
        &[],
        None,
        None,
        &[],
        false,
        false,
        &en(),
    );
    assert_eq!(v.get("groups").unwrap(), &serde_json::json!([]));
    assert!(v.get("groups_truncated").is_none());
}

#[test]
fn groups_claim_emits_slugs_and_truncation_flag() {
    let slugs = vec!["platform".to_string(), "sre".to_string()];
    let v = build_id_token_claims(
        &Default::default(),
        None,
        &["groups".to_string()],
        &[],
        None,
        None,
        &slugs,
        true,
        false,
        &en(),
    );
    assert_eq!(
        v.get("groups").unwrap(),
        &serde_json::json!(["platform", "sre"])
    );
    assert_eq!(
        v.get("groups_truncated").unwrap(),
        &serde_json::Value::Bool(true)
    );
}

fn sample_memberships(n: usize) -> Vec<crate::orgs::Membership> {
    (0..n)
        .map(|i| crate::orgs::Membership {
            org_id: format!("org-{i}"),
            slug: format!("org-{i}"),
            name: format!("Org {i}"),
            role: "member".to_string(),
            theme_preset: None,
            brand_primary: None,
            brand_on_primary: None,
            brand_secondary: None,
            has_logo: 0,
        })
        .collect()
}

fn mem(org_id: &str) -> crate::orgs::Membership {
    crate::orgs::Membership {
        org_id: org_id.to_string(),
        slug: org_id.to_string(),
        name: org_id.to_string(),
        role: "member".to_string(),
        theme_preset: None,
        brand_primary: None,
        brand_on_primary: None,
        brand_secondary: None,
        has_logo: 0,
    }
}

#[test]
fn pinned_org_selects_matching_membership() {
    let ms = vec![mem("a"), mem("b")];
    let got = resolve_claim_active_org(Some("b"), &ms, Some(&ms[0]));
    assert_eq!(got.map(|m| m.org_id), Some("b".to_string()));
}

#[test]
fn pinned_org_not_a_member_suppresses_claim() {
    let ms = vec![mem("a"), mem("b")];
    // requested "z": not a member -> None, even though a cookie_choice exists.
    assert!(resolve_claim_active_org(Some("z"), &ms, Some(&ms[0])).is_none());
}

#[test]
fn no_pin_uses_cookie_choice() {
    let ms = vec![mem("a"), mem("b")];
    let got = resolve_claim_active_org(None, &ms, Some(&ms[1]));
    assert_eq!(got.map(|m| m.org_id), Some("b".to_string()));
}

#[test]
fn empty_pin_uses_cookie_choice() {
    let ms = vec![mem("a")];
    let got = resolve_claim_active_org(Some(""), &ms, Some(&ms[0]));
    assert_eq!(got.map(|m| m.org_id), Some("a".to_string()));
}

#[test]
fn resolve_claim_active_org_pins_by_canonical_id() {
    let m = mem("o1");
    assert_eq!(
        super::resolve_claim_active_org(Some("o1"), std::slice::from_ref(&m), None)
            .map(|x| x.org_id),
        Some("o1".to_string())
    );
    // An unresolved slug would not match an id -> suppressed:
    assert!(
        super::resolve_claim_active_org(Some("acme"), std::slice::from_ref(&m), None).is_none()
    );
}

#[test]
fn member_less_identity_suppresses_org_claim() {
    // A brand-new identity can hit consent before the floor middleware adds
    // Default: zero memberships must suppress `org`, not default or panic.
    let active = resolve_claim_active_org(None, &[], None);
    assert!(active.is_none());
    let v = build_id_token_claims(
        &Default::default(),
        None,
        &["openid".to_string(), "org".to_string(), "orgs".to_string()],
        &[],
        active.as_ref(),
        None,
        &[],
        false,
        false,
        &en(),
    );
    assert!(v.get("org").is_none());
    assert_eq!(v.get("orgs").unwrap(), &serde_json::json!([]));
}

#[test]
fn orgs_truncated_absent_when_under_cap() {
    let memberships = sample_memberships(3);
    let v = build_id_token_claims(
        &Default::default(),
        None,
        &["orgs".into()],
        &memberships,
        None,
        None,
        &[],
        false,
        false,
        &en(),
    );
    assert!(v.get("orgs_truncated").is_none());
    assert_eq!(v["orgs"].as_array().unwrap().len(), 3);
}

#[test]
fn orgs_truncated_true_when_over_cap() {
    let v = build_id_token_claims(
        &Default::default(),
        None,
        &["orgs".into()],
        &[],
        None,
        None,
        &[],
        false,
        true,
        &en(),
    );
    assert_eq!(
        v.get("orgs_truncated").unwrap(),
        &serde_json::Value::Bool(true)
    );
}

fn bare_identity() -> Identity {
    Identity {
        id: "id".to_string(),
        traits: Some(serde_json::json!({"email": "x@example.com"})),
        ..Default::default()
    }
}

#[test]
#[cfg(feature = "identity-ory")]
fn kratos_username_is_authoritative_and_requires_granted_profile() {
    use crate::config::PreferredUsernameSource::{Forseti, KratosUsername};
    let local = crate::profiles::Profile {
        username: Some("local".into()),
        ..Default::default()
    };
    let claims = |source, scope: &str, traits, profile| {
        let identity = Identity {
            traits: Some(traits),
            ..bare_identity()
        };
        build_id_token_claims(
            &crate::config::OAuthConfig {
                preferred_username_source: source,
                ..Default::default()
            },
            Some(&identity),
            &[scope.into()],
            &[],
            None,
            profile,
            &[],
            false,
            false,
            &en(),
        )
    };
    let valid = serde_json::json!({"username": "Canonical", "email": "private@example.com"});
    for profile in [None, Some(&local)] {
        assert_eq!(
            claims(KratosUsername, "profile", valid.clone(), profile)["preferred_username"],
            "Canonical"
        );
        assert!(
            claims(KratosUsername, "openid", valid.clone(), profile)
                .get("preferred_username")
                .is_none()
        );
    }
    assert_eq!(
        claims(Forseti, "profile", valid, Some(&local))["preferred_username"],
        "local"
    );
    for value in [
        serde_json::Value::Null,
        serde_json::json!(42),
        serde_json::json!("  "),
        serde_json::json!(["name"]),
    ] {
        assert!(
            claims(
                KratosUsername,
                "profile",
                serde_json::json!({"username":value}),
                Some(&local)
            )
            .get("preferred_username")
            .is_none()
        );
    }
    assert!(
        claims(
            KratosUsername,
            "profile",
            serde_json::json!({"email":"private@example.com"}),
            Some(&local)
        )
        .get("preferred_username")
        .is_none()
    );
}

#[cfg(feature = "identity-ory")]
#[test]
fn profile_claim_map_uses_only_granted_authoritative_fields() {
    let oauth = crate::config::OAuthConfig {
        preferred_username_source: crate::config::PreferredUsernameSource::KratosUsername,
        profile_claims: [
            ("preferred_username", "traits.alias"),
            ("family_name", "traits.missing"),
            ("given_name", "traits.display.first"),
            ("picture", "traits.avatar"),
            ("website", "traits.home"),
            ("updated_at", "traits.stamp"),
            ("x_team_label", "traits.team"),
            ("x_object", "traits.display"),
            ("x_blank", "traits.blank"),
        ]
        .into_iter()
        .map(|(k, v)| (k.into(), v.into()))
        .collect(),
        ..Default::default()
    };
    let identity = Identity {
        traits: Some(
            serde_json::json!({"name":{"first":"Built","last":"In"},"username":"legacy", "alias":"map", "display":{"first":"Mapped"}, "team":"Support", "stamp":123,"avatar":"http://localhost/image","home":"https://www.example.com/","blank":"  "}),
        ),
        ..bare_identity()
    };
    let claims = |scope: &str| {
        build_id_token_claims(
            &oauth,
            Some(&identity),
            &[scope.into()],
            &[],
            None,
            None,
            &[],
            false,
            false,
            &en(),
        )
    };
    let v = claims("profile");
    assert_eq!(v["preferred_username"], "map");
    assert_eq!(v["given_name"], "Mapped");
    assert_eq!(v["name"], "Built In");
    assert_eq!(v["x_team_label"], "Support");
    assert_eq!(v["updated_at"], 123);
    assert_eq!(v["website"], "https://www.example.com/");
    for missing in ["family_name", "picture", "x_object", "x_blank", "email"] {
        assert!(v.get(missing).is_none(), "{missing}");
    }
    assert_eq!(claims("openid"), serde_json::json!({}));
    assert!(
        super::mapped_profile_claim("updated_at", "traits.alias", identity.traits.as_ref())
            .is_none()
    );
}

#[test]
fn preferred_username_omitted_when_unset() {
    // Absent, not defaulted to the email: a synthesised email-shaped
    // handle is what RPs key accounts on (OIDC Core 5.7).
    let profile = crate::profiles::Profile {
        updated_at: "2026-07-31T10:00:00+00:00".to_string(),
        ..Default::default()
    };
    let v = build_id_token_claims(
        &Default::default(),
        Some(&bare_identity()),
        &["openid".to_string(), "profile".to_string()],
        &[],
        None,
        Some(&profile),
        &[],
        false,
        false,
        &en(),
    );
    assert!(v.get("preferred_username").is_none());
    assert_eq!(v.get("updated_at").unwrap(), &serde_json::json!(1785492000));
}

#[test]
fn picture_requires_https() {
    let claims_for = |avatar: &str| {
        let profile = crate::profiles::Profile {
            avatar_url: Some(avatar.to_string()),
            ..Default::default()
        };
        build_id_token_claims(
            &Default::default(),
            Some(&bare_identity()),
            &["openid".to_string(), "profile".to_string()],
            &[],
            None,
            Some(&profile),
            &[],
            false,
            false,
            &en(),
        )
    };
    assert_eq!(
        claims_for("https://cdn.example.com/me.png")["picture"],
        serde_json::json!("https://cdn.example.com/me.png")
    );
    for unsafe_url in [
        "http://cdn.example.com/me.png",
        "https://127.0.0.1/me.png",
        "https://intranet.local/me.png",
        "javascript:alert(1)",
    ] {
        assert!(
            claims_for(unsafe_url).get("picture").is_none(),
            "{unsafe_url}"
        );
    }
}

#[test]
fn preferred_username_emitted_under_profile_scope() {
    let profile = crate::profiles::Profile {
        username: Some("j.doe".to_string()),
        updated_at: "2026-07-31T10:00:00+00:00".to_string(),
        ..Default::default()
    };
    let v = build_id_token_claims(
        &Default::default(),
        Some(&bare_identity()),
        &["openid".to_string(), "profile".to_string()],
        &[],
        None,
        Some(&profile),
        &[],
        false,
        false,
        &en(),
    );
    assert_eq!(
        v.get("preferred_username").unwrap(),
        &serde_json::json!("j.doe")
    );
}

#[test]
fn preferred_username_absent_without_profile_scope() {
    let profile = crate::profiles::Profile {
        username: Some("j.doe".to_string()),
        ..Default::default()
    };
    let v = build_id_token_claims(
        &Default::default(),
        Some(&bare_identity()),
        &["openid".to_string(), "email".to_string()],
        &[],
        None,
        Some(&profile),
        &[],
        false,
        false,
        &en(),
    );
    assert!(v.get("preferred_username").is_none());
    assert!(v.get("updated_at").is_none());
}

#[test]
fn access_token_claims_copy_only_listed_metadata_admin_keys() {
    let identity = Identity {
        id: "id".to_string(),
        metadata_admin: Some(serde_json::json!({
            "forgejo_aud": "u:1:abc",
            "note": "operator only",
            "cleared": null,
        })),
        metadata_public: Some(serde_json::json!({"forgejo_aud": "u:2:public"})),
        ..Default::default()
    };
    let keys = [
        "forgejo_aud".to_string(),
        "cleared".to_string(),
        "missing".to_string(),
    ];
    let claims = build_access_token_claims(Some(&identity), &keys);
    assert_eq!(
        serde_json::Value::Object(claims),
        serde_json::json!({"forgejo_aud": "u:1:abc"})
    );
    assert!(build_access_token_claims(Some(&identity), &[]).is_empty());
    assert!(build_access_token_claims(None, &keys).is_empty());

    let no_metadata = Identity {
        id: "id".to_string(),
        ..Default::default()
    };
    assert!(build_access_token_claims(Some(&no_metadata), &keys).is_empty());
    let not_an_object = Identity {
        metadata_admin: Some(serde_json::json!(["forgejo_aud"])),
        ..no_metadata.clone()
    };
    assert!(build_access_token_claims(Some(&not_an_object), &keys).is_empty());
}

#[test]
fn claim_keys_follow_only_granted_registry_resources() {
    let rows = vec![
        (
            "https://mcp.git.example.com/mcp".to_string(),
            vec!["forgejo_aud".to_string()],
        ),
        (
            "https://other.example.com/mcp".to_string(),
            vec!["other".to_string(), "forgejo_aud".to_string()],
        ),
        ("bare-identifier".to_string(), vec!["bare".to_string()]),
    ];
    let granted = |g: &[&str]| g.iter().map(|s| s.to_string()).collect::<Vec<_>>();

    assert!(claim_keys_for_audience(&rows, &[]).is_empty());
    assert_eq!(
        claim_keys_for_audience(&rows, &granted(&["https://mcp.git.example.com/mcp"])),
        vec!["forgejo_aud".to_string()]
    );
    // Canonical match across a trailing slash, as the audience resolver does.
    assert_eq!(
        claim_keys_for_audience(&rows, &granted(&["https://mcp.git.example.com/mcp/"])),
        vec!["forgejo_aud".to_string()]
    );
    assert_eq!(
        claim_keys_for_audience(
            &rows,
            &granted(&[
                "https://mcp.git.example.com/mcp",
                "https://other.example.com/mcp"
            ])
        ),
        vec!["forgejo_aud".to_string(), "other".to_string()]
    );
    assert_eq!(
        claim_keys_for_audience(&rows, &granted(&["bare-identifier"])),
        vec!["bare".to_string()]
    );
    assert!(
        claim_keys_for_audience(&rows, &granted(&["https://unlisted.example.com/mcp"])).is_empty()
    );
    assert!(claim_keys_for_audience(&rows, &granted(&["client-id"])).is_empty());
}

#[test]
fn locale_claim_absent_without_profile_scope() {
    // identity with preferred_language set, but profile not granted
    let mut traits = serde_json::Map::new();
    traits.insert("preferred_language".to_string(), serde_json::json!("de"));
    let identity = Identity {
        id: "id".to_string(),
        traits: Some(serde_json::Value::Object(traits)),
        ..Default::default()
    };
    let v = build_id_token_claims(
        &Default::default(),
        Some(&identity),
        &["openid".to_string(), "email".to_string()],
        &[],
        None,
        None,
        &[],
        false,
        false,
        &en(),
    );
    assert!(v.get("locale").is_none());
}

#[test]
fn locale_claim_from_preferred_language_trait() {
    // preferred_language="de" wins over consent_locale="en"
    let mut traits = serde_json::Map::new();
    traits.insert("email".to_string(), serde_json::json!("x@example.com"));
    traits.insert("preferred_language".to_string(), serde_json::json!("de"));
    let identity = Identity {
        id: "id".to_string(),
        traits: Some(serde_json::Value::Object(traits)),
        ..Default::default()
    };
    let v = build_id_token_claims(
        &Default::default(),
        Some(&identity),
        &["openid".to_string(), "profile".to_string()],
        &[],
        None,
        None,
        &[],
        false,
        false,
        &en(),
    );
    assert_eq!(v.get("locale").unwrap().as_str().unwrap(), "de");
}

#[test]
fn locale_claim_falls_back_to_consent_locale() {
    // no preferred_language trait; consent_locale="de" is used
    let mut traits = serde_json::Map::new();
    traits.insert("email".to_string(), serde_json::json!("x@example.com"));
    let identity = Identity {
        id: "id".to_string(),
        traits: Some(serde_json::Value::Object(traits)),
        ..Default::default()
    };
    let v = build_id_token_claims(
        &Default::default(),
        Some(&identity),
        &["openid".to_string(), "profile".to_string()],
        &[],
        None,
        None,
        &[],
        false,
        false,
        &de(),
    );
    assert_eq!(v.get("locale").unwrap().as_str().unwrap(), "de");
}

#[test]
fn locale_claim_unsupported_trait_falls_back_to_consent_locale() {
    // preferred_language="ja" is not supported; consent_locale="de" is used
    let mut traits = serde_json::Map::new();
    traits.insert("preferred_language".to_string(), serde_json::json!("ja"));
    let identity = Identity {
        id: "id".to_string(),
        traits: Some(serde_json::Value::Object(traits)),
        ..Default::default()
    };
    let v = build_id_token_claims(
        &Default::default(),
        Some(&identity),
        &["profile".to_string()],
        &[],
        None,
        None,
        &[],
        false,
        false,
        &de(),
    );
    assert_eq!(v.get("locale").unwrap().as_str().unwrap(), "de");
}

/// Claim keys for `scope` from an identity, profile and org fixture that fills every claim.
fn full_claim_keys(scope: &[&str]) -> std::collections::BTreeSet<String> {
    full_claims(scope)
        .as_object()
        .unwrap()
        .keys()
        .cloned()
        .collect()
}

/// The claims for `scope` from an identity, profile and org fixture that fills every claim.
fn full_claims(scope: &[&str]) -> serde_json::Value {
    let identity = Identity {
        id: "id".to_string(),
        traits: Some(serde_json::json!({
            "email": "x@example.com",
            "name": {"first": "Jo", "last": "Doe"},
            "preferred_language": "de",
        })),
        verifiable_addresses: Some(vec![crate::backend::identity::VerifiableAddress {
            value: "x@example.com".to_string(),
            verified: true,
            ..Default::default()
        }]),
        ..Default::default()
    };
    let profile = crate::profiles::Profile {
        bio: Some("bio".to_string()),
        pronouns: Some("they/them".to_string()),
        website: Some("https://example.com".to_string()),
        avatar_url: Some("https://cdn.example.com/me.png".to_string()),
        links: vec![crate::profiles::ProfileLink {
            label: "Home".to_string(),
            url: "https://example.com".to_string(),
        }],
        updated_at: "2026-07-31T10:00:00+00:00".to_string(),
        username: Some("j.doe".to_string()),
        ..Default::default()
    };
    let memberships = sample_memberships(2);
    let scope: Vec<String> = scope.iter().map(|s| (*s).to_string()).collect();
    build_id_token_claims(
        &Default::default(),
        Some(&identity),
        &scope,
        &memberships,
        memberships.first(),
        Some(&profile),
        &["platform".to_string()],
        true,
        true,
        &en(),
    )
}

#[test]
fn every_emitted_claim_has_a_scope() {
    let all: Vec<&str> = super::SCOPE_CLAIMS.iter().map(|(s, _)| *s).collect();
    let mut sets: Vec<Vec<&str>> = all.iter().map(|s| vec!["openid", s]).collect();
    sets.push([&["openid"][..], &all].concat());
    for scope in sets {
        let released: std::collections::BTreeSet<String> = super::SCOPE_CLAIMS
            .iter()
            .filter(|(s, _)| scope.contains(s))
            .flat_map(|(_, keys)| keys.iter().map(|k| (*k).to_string()))
            .collect();
        assert_eq!(full_claim_keys(&scope), released, "{scope:?}");
    }
}

#[test]
fn id_token_claim_keys_per_scope() {
    let keys = |k: &[&str]| -> std::collections::BTreeSet<String> {
        k.iter().map(|s| (*s).to_string()).collect()
    };
    assert!(full_claim_keys(&["openid"]).is_empty());
    assert_eq!(
        full_claim_keys(&["openid", "email"]),
        keys(&["email", "email_verified"])
    );
    assert_eq!(
        full_claim_keys(&["openid", "profile"]),
        keys(&[
            "name",
            "given_name",
            "family_name",
            "picture",
            "website",
            "preferred_username",
            "updated_at",
            "locale",
        ])
    );
    assert_eq!(
        full_claim_keys(&["openid", "extended_profile", "org", "groups"]),
        keys(&[
            "bio",
            "pronouns",
            "links",
            "org",
            "groups",
            "groups_truncated"
        ])
    );
    assert_eq!(
        full_claim_keys(&["orgs", "unknown"]),
        keys(&["orgs", "orgs_truncated"])
    );
}

#[test]
fn claims_for_scope_keeps_only_released_keys() {
    let snapshot = serde_json::json!({
        "email": "x@example.com",
        "email_verified": true,
        "name": "Jo",
        "org": {"id": "o"},
        "custom": 1,
    });
    let serde_json::Value::Object(m) = snapshot else {
        unreachable!()
    };
    assert_eq!(
        serde_json::Value::Object(super::claims_for_scope(
            m.clone(),
            "openid email".split(' ')
        )),
        serde_json::json!({"email": "x@example.com", "email_verified": true})
    );
    assert!(super::claims_for_scope(m, ["openid"]).is_empty());
}
