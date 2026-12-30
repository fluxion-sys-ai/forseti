//! Members page — list + role + remove. Includes pending-invites.

use askama::Template;
use axum::extract::{OriginalUri, Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Redirect, Response};
use serde::{Deserialize, Serialize};

use crate::audit::{self, AuditCtx, AuditEvent, action, target_kind};
use crate::audit_metadata;
use crate::backend::IdentityBackend;
use crate::backend::identity::{Identity, IdentityState};
use crate::csrf::CsrfForm;
use crate::extractors::{Csrf, RequireSettingsSession};
use crate::orgs::db::direct::{
    AddMemberOutcome, DirectMemberTarget, add_member_direct, membership_cleanup_epoch,
};
use crate::orgs::{self, MemberWrite, Org, Role};
use crate::page_chrome::{PageChrome, ReqLocale, ThemedChrome};
use crate::render::render;
use crate::state::AppState;

use super::{
    OrgSlug, SettingsCtx, build_nav, require_org_license, require_org_owner,
    require_org_owner_with_license, resolve_org_or_404, settings_ctx,
};

/// External orgs hard-enforce an admins-only member directory (spec §4); any
/// other visibility is rejected for them. Internal orgs allow any policy.
fn visibility_allowed(
    mode: crate::orgs::AccessMode,
    policy: crate::orgs::visibility::MemberVisibility,
) -> bool {
    match mode {
        crate::orgs::AccessMode::External => {
            policy == crate::orgs::visibility::MemberVisibility::AdminsOnly
        }
        crate::orgs::AccessMode::Internal => true,
    }
}

#[derive(Serialize, Clone)]
struct MemberView {
    identity_id: String,
    email: String,
    /// "First Last" composite. Empty when no `traits.name`; template falls
    /// back to the email.
    display_name: String,
    role: String,
    /// Human-friendly relative timestamp.
    added_at: String,
    /// True for the viewing user's own row. Drives the "(you)" hint.
    is_self: bool,
    /// External avatar URL. Empty falls through to `identicon_svg`.
    avatar_url: String,
    /// Deterministic SVG identicon, inlined via `|safe`. Always present.
    identicon_svg: String,
    /// Member has opted out of the directory; shown to owners as a badge.
    hidden: bool,
}

#[derive(Serialize, Clone)]
struct InviteView {
    /// Stored token hash; the revoke form posts it back.
    id: String,
    email: String,
    role: String,
    expires_at: String,
    invited_at: String,
}

#[derive(Template)]
#[template(path = "orgs/members.html")]
struct MembersTemplate {
    chrome: PageChrome,
    org: Org,
    members: Vec<MemberView>,
    invites: Vec<InviteView>,
    is_default: bool,
    is_owner: bool,
    direct_member_add_enabled: bool,
    kratos_backend: bool,
    /// Active directory-visibility policy; drives the policy statement shown
    /// to non-owners.
    visibility: String,
    /// Gates whether the name links to `/users/{id}`; avatar always renders.
    profiles_enabled: bool,
    nav: orgs::nav::OrgNav,
    flash: String,
    /// 1-indexed page of the raw member rows, clamped to `1..=pages`.
    page: i64,
    pages: i64,
    /// Every member of the org, before the visibility filter.
    total: i64,
    /// The member query failed; shown instead of an empty list.
    load_error: bool,
}

const MEMBERS_PAGE_SIZE: i64 = 100;

#[derive(Debug, Deserialize)]
pub(super) struct PageQuery {
    #[serde(default)]
    page: Option<i64>,
}

pub(super) async fn members(
    State(state): State<AppState>,
    OrgSlug(slug): OrgSlug,
    Query(query): Query<PageQuery>,
    headers: HeaderMap,
    sess: RequireSettingsSession,
    crate::page_chrome::ReqLocale(locale): crate::page_chrome::ReqLocale,
    themed: ThemedChrome,
) -> Response {
    let ctx = settings_ctx(&sess, &themed.chrome.csrf_token, locale);
    let target = match resolve_org_or_404(&state, slug.as_deref()).await {
        Ok(t) => t,
        Err(r) => return r,
    };
    if let Err(r) = require_org_license(&state, &ctx.csrf_token, &ctx.user_email, &target.org.id) {
        return r;
    }
    let role = orgs::org_role(&state.db, &ctx.identity_id, &target.org.id).await;
    let admin_aal2 = state
        .cfg
        .admin
        .is_admin_actor(&ctx.user_email, sess.session.addresses())
        && sess.session.satisfies_aal2();
    if role.is_none() && !admin_aal2 {
        return (StatusCode::NOT_FOUND, "unknown organization").into_response();
    }
    let (flash, clear_flash) = state.take_flash(&headers, &format!("{}/members", target.base_path));
    let resp = render_members(
        &state,
        &headers,
        &ctx,
        target.org,
        role,
        admin_aal2,
        &themed.memberships,
        themed.chrome,
        flash,
        query.page.unwrap_or(1),
    )
    .await;
    crate::flash::attach_set_cookie(resp, clear_flash)
}

#[allow(clippy::too_many_arguments)]
async fn render_members(
    state: &AppState,
    headers: &HeaderMap,
    ctx: &SettingsCtx,
    org: Org,
    role: Option<Role>,
    admin_aal2: bool,
    memberships: &[orgs::Membership],
    chrome: PageChrome,
    flash: String,
    requested_page: i64,
) -> Response {
    let org_id = &org.id;
    let is_owner = role == Some(Role::Owner);
    let policy = crate::orgs::visibility::parse_visibility(&org.member_visibility);
    let co: std::collections::HashSet<String> =
        if policy == crate::orgs::visibility::MemberVisibility::SameGroup {
            crate::orgs::teams::co_team_member_ids(&state.db, &org.id, &ctx.identity_id)
                .await
                .unwrap_or_default()
                .into_iter()
                .collect()
        } else {
            std::collections::HashSet::new()
        };
    // Pages over the raw rows; the visibility filter below can leave a
    // non-owner with a short page.
    let loaded = match orgs::count_members(&state.db, org_id).await {
        Ok(total) => {
            let pages = ((total + MEMBERS_PAGE_SIZE - 1) / MEMBERS_PAGE_SIZE).max(1);
            let page = requested_page.clamp(1, pages);
            let offset = (page - 1) * MEMBERS_PAGE_SIZE;
            orgs::list_member_profiles(
                &state.db,
                &state.identity,
                org_id,
                MEMBERS_PAGE_SIZE,
                offset,
            )
            .await
            .map(|triples| (total, pages, page, triples))
        }
        Err(e) => Err(e),
    };
    let (total, pages, page, triples, load_error) = match loaded {
        Ok((total, pages, page, triples)) => (total, pages, page, triples, false),
        Err(e) => {
            tracing::error!(error = ?e, org_id = %org_id, "members page: member query failed");
            (0, 1, 1, Vec::new(), true)
        }
    };
    let profiles_enabled = state.cfg.profiles.enabled;
    // One query, skipped when profiles are off so OSS doesn't pay for it.
    let profiles_by_id = if profiles_enabled {
        let ids: Vec<&str> = triples
            .iter()
            .map(|(m, _, _)| m.identity_id.as_str())
            .collect();
        crate::profiles::fetch_many(&state.db, &ids)
            .await
            .unwrap_or_default()
    } else {
        std::collections::HashMap::new()
    };
    let mut members: Vec<MemberView> = Vec::with_capacity(triples.len());
    for (m, email, display_name) in triples {
        let is_self = m.identity_id == ctx.identity_id;
        let hidden = m.hidden_from_directory != 0;
        if !crate::orgs::visibility::visible(
            policy,
            is_self,
            is_owner,
            admin_aal2,
            hidden,
            co.contains(&m.identity_id),
        ) {
            continue;
        }
        let avatar_url = profiles_by_id
            .get(&m.identity_id)
            .and_then(|p| p.avatar_url.as_deref())
            .and_then(|u| crate::web::safe_external_uri(u, false))
            .unwrap_or_default();
        let identicon_svg = crate::profiles::identicon::render(&m.identity_id);
        members.push(MemberView {
            is_self,
            identity_id: m.identity_id,
            email,
            display_name,
            role: m.role,
            added_at: crate::format::humanise_timestamp(&ctx.locale, &m.added_at),
            avatar_url,
            identicon_svg,
            hidden,
        });
    }
    // Pending invites are owner-only; non-owners get an empty list.
    let invites: Vec<InviteView> = if is_owner {
        orgs::list_org_invites(&state.db, org_id)
            .await
            .unwrap_or_default()
            .into_iter()
            .map(|i| InviteView {
                id: i.token,
                email: i.email,
                role: i.role,
                expires_at: crate::format::humanise_timestamp(&ctx.locale, &i.expires_at),
                invited_at: crate::format::humanise_timestamp(&ctx.locale, &i.created_at),
            })
            .collect()
    } else {
        Vec::new()
    };
    let nav = build_nav(state, headers, &ctx.identity_id, Some(memberships)).await;
    let visibility = policy.as_str().to_string();
    let mut resp = render(&MembersTemplate {
        chrome,
        is_default: org.id == orgs::DEFAULT_ORG_ID,
        org,
        members,
        invites,
        is_owner,
        direct_member_add_enabled: state.cfg.orgs.direct_member_add_enabled,
        kratos_backend: cfg!(feature = "identity-ory"),
        visibility,
        profiles_enabled,
        nav,
        flash,
        page,
        pages,
        total,
        load_error,
    });
    resp.headers_mut().insert(
        axum::http::header::CACHE_CONTROL,
        axum::http::HeaderValue::from_static("private, no-store"),
    );
    resp
}

#[derive(Debug, Deserialize)]
pub(super) struct AddMemberForm {
    identifier: String,
    role: String,
}

fn has_verified_email(identity: &Identity, email: &str) -> bool {
    identity
        .addresses()
        .unwrap_or_default()
        .iter()
        .any(|a| a.via == "email" && a.verified && a.value.to_lowercase() == email)
}

#[cfg(feature = "identity-native")]
async fn direct_add_email_identity(
    state: &AppState,
    email: &str,
) -> anyhow::Result<Option<String>> {
    Ok(state
        .identity
        .admin_find_identity_by_email(email)
        .await?
        .filter(|(identity, verified)| *verified && !identity.id.is_empty())
        .map(|(identity, _)| identity.id))
}

#[cfg(feature = "identity-ory")]
async fn direct_add_email_identity(
    state: &AppState,
    email: &str,
) -> anyhow::Result<Option<String>> {
    const LIMIT: i64 = 10;
    let results = state
        .identity
        .list_identities(LIMIT, None, Some(email))
        .await?;
    if results.len() >= LIMIT as usize {
        return Ok(None);
    }
    // The credentials index misses SAML JIT accounts. Check the live
    // identities behind the links: stale links don't own the address.
    let links = crate::saml::db::identities_for_email(&state.db, email, LIMIT).await?;
    if links.len() >= LIMIT as usize {
        return Ok(None);
    }
    let linked = state
        .identity
        .admin_list_identities_by_ids(links.clone())
        .await?;
    let mut ids: Vec<_> = results
        .into_iter()
        .chain(linked.into_iter().filter(|id| links.contains(&id.id)))
        .filter(|id| !id.id.is_empty() && has_verified_email(id, email))
        .map(|id| id.id)
        .collect();
    ids.sort_unstable();
    ids.dedup();
    Ok(if ids.len() == 1 { ids.pop() } else { None })
}

/// The login/step-up redirect returns with GET; never replay the form POST.
pub(super) async fn members_add_return(OriginalUri(uri): OriginalUri) -> Redirect {
    // Only registered for the local `/settings/.../members/add` routes.
    Redirect::to(
        uri.path()
            .strip_suffix("/add")
            .unwrap_or("/settings/organization/members"),
    )
}

pub(super) async fn members_add(
    State(state): State<AppState>,
    OrgSlug(slug): OrgSlug,
    sess: RequireSettingsSession,
    csrf: Csrf,
    actx: AuditCtx,
    ReqLocale(locale): ReqLocale,
    CsrfForm(form): CsrfForm<AddMemberForm>,
) -> Response {
    if !state.cfg.orgs.direct_member_add_enabled {
        return StatusCode::NOT_FOUND.into_response();
    }
    let target = match resolve_org_or_404(&state, slug.as_deref()).await {
        Ok(t) => t,
        Err(r) => return r,
    };
    let org_id = &target.org.id;
    let members_url = format!("{}/members", target.base_path);
    let actor = &sess.identity_id;
    let actor_email = &sess.email;
    if let Err(r) = require_org_owner(&state, actor, org_id).await {
        return r;
    }
    // Named orgs require an active (non-grace) license; Default org is OSS.
    if org_id != orgs::DEFAULT_ORG_ID {
        match crate::extractors::gate_orgs_feature_or_upsell(&state, &csrf.0, actor_email) {
            Ok(crate::commercial::FeatureStatus::Allowed) => {}
            Ok(_) => {
                let msg = crate::i18n::lookup(&locale, "org-add-member-license-grace");
                return state.flash_redirect(&members_url, &msg);
            }
            Err(r) => return r,
        }
    }
    let Ok(role) = form.role.parse::<Role>() else {
        return (StatusCode::BAD_REQUEST, "invalid role").into_response();
    };
    let raw = form.identifier.trim();
    if raw.is_empty() {
        let msg = crate::i18n::lookup(&locale, "orgs-members-add-empty");
        return state.flash_redirect(&members_url, &msg);
    }
    let email = if crate::format::looks_like_uuid(raw) {
        None
    } else {
        let email = raw.to_lowercase();
        if !crate::mailer::is_valid_email(&email) {
            let msg = crate::i18n::lookup(&locale, "orgs-members-add-invalid-identifier");
            return state.flash_redirect(&members_url, &msg);
        }
        Some(email)
    };
    if !state.limits.org_member_add.admit(actor) {
        tracing::warn!(org_id = %org_id, actor = %actor, "direct member add rate-limited");
        let msg = crate::i18n::lookup(&locale, "orgs-members-add-rate-limited");
        return state.flash_redirect(&members_url, &msg);
    }
    let cleanup_epoch = match membership_cleanup_epoch(&state.db).await {
        Ok(epoch) => epoch,
        Err(e) => {
            tracing::error!(error = ?e, org_id = %org_id, "members_add: membership snapshot failed");
            let msg = crate::i18n::lookup(&locale, "orgs-members-add-lookup-failed");
            return state.flash_redirect(&members_url, &msg);
        }
    };
    let identity_id = match email.as_deref() {
        None => raw.to_ascii_lowercase(),
        Some(email) => match direct_add_email_identity(&state, email).await {
            Ok(Some(id)) => id,
            Ok(None) => {
                let msg = crate::i18n::lookup(&locale, "orgs-members-add-not-found");
                return state.flash_redirect(&members_url, &msg);
            }
            Err(_) => {
                // Upstream errors may carry a request URL with the submitted email.
                tracing::error!(org_id = %org_id, "members_add: identity lookup failed");
                let msg = crate::i18n::lookup(&locale, "orgs-members-add-lookup-failed");
                return state.flash_redirect(&members_url, &msg);
            }
        },
    };
    let identity = match state
        .identity
        .admin_get_identity_optional(&identity_id)
        .await
    {
        Ok(Some(identity)) if identity.id == identity_id => identity,
        Ok(None) => {
            let msg = crate::i18n::lookup(&locale, "orgs-members-add-not-found");
            return state.flash_redirect(&members_url, &msg);
        }
        _ => {
            tracing::error!(org_id = %org_id, "members_add: identity recheck failed");
            let msg = crate::i18n::lookup(&locale, "orgs-members-add-lookup-failed");
            return state.flash_redirect(&members_url, &msg);
        }
    };
    if email
        .as_ref()
        .is_some_and(|email| !has_verified_email(&identity, email))
    {
        let msg = crate::i18n::lookup(&locale, "orgs-members-add-not-found");
        return state.flash_redirect(&members_url, &msg);
    }
    if identity.state != Some(IdentityState::Active) {
        let msg = crate::i18n::lookup(&locale, "orgs-members-add-not-found");
        return state.flash_redirect(&members_url, &msg);
    }
    let primary = identity
        .traits
        .as_ref()
        .and_then(|t| t.get("email"))
        .and_then(serde_json::Value::as_str)
        .unwrap_or("");
    let operator = state
        .cfg
        .admin
        .is_admin_actor(primary, identity.addresses());
    match add_member_direct(
        &state.db,
        org_id,
        DirectMemberTarget {
            id: &identity_id,
            operator,
            cleanup_epoch,
        },
        role,
        actor,
    )
    .await
    {
        Ok(AddMemberOutcome::Added) => {
            let _ = audit::log(
                &state.db,
                AuditEvent::new(action::ORG_MEMBER_ADDED)
                    .actor_user(actor.as_str(), actor_email.as_str())
                    .target(target_kind::IDENTITY, identity_id)
                    .with_ctx(&actx)
                    .metadata(audit_metadata!(
                        "org_id" => org_id.as_str(),
                        "role" => role.as_str(),
                        "via" => "owner_direct",
                    )),
            )
            .await;
            Redirect::to(&members_url).into_response()
        }
        Ok(AddMemberOutcome::AlreadyMember) => {
            let msg = crate::i18n::lookup(&locale, "orgs-members-add-already-member");
            state.flash_redirect(&members_url, &msg)
        }
        Ok(AddMemberOutcome::NotOwner) => {
            (StatusCode::FORBIDDEN, "owner role required").into_response()
        }
        Ok(
            outcome @ (AddMemberOutcome::DefaultPolicy
            | AddMemberOutcome::StaleIdentityLookup
            | AddMemberOutcome::DeletionPending),
        ) => {
            let key = if outcome == AddMemberOutcome::DefaultPolicy {
                "orgs-members-add-default-policy"
            } else {
                "orgs-members-add-lookup-failed"
            };
            let msg = crate::i18n::lookup(&locale, key);
            state.flash_redirect(&members_url, &msg)
        }
        Ok(AddMemberOutcome::OrgGone) => {
            (StatusCode::NOT_FOUND, "unknown organization").into_response()
        }
        Err(e) => {
            tracing::error!(error = ?e, org_id = %org_id, "add_member_direct failed");
            (StatusCode::INTERNAL_SERVER_ERROR, "save failed").into_response()
        }
    }
}

#[derive(Debug, Deserialize)]
pub(super) struct RoleForm {
    role: String,
}

/// Org slug (`None` for Default) + the member identity being acted on, bundled
/// to keep the handlers under clippy's argument limit. Deserialized from the
/// route path; `slug` is absent on the singular Default-org route.
#[derive(Deserialize)]
pub(super) struct MemberTarget {
    #[serde(default)]
    pub(super) slug: Option<String>,
    pub(super) identity_id: String,
}

/// `None` when the write happened.
fn refused_member_write(
    written: anyhow::Result<MemberWrite>,
    last_owner: &'static str,
) -> Option<Response> {
    let refusal = match written {
        Ok(MemberWrite::Done) => return None,
        Ok(MemberWrite::LastOwner) => (StatusCode::CONFLICT, last_owner),
        Ok(MemberWrite::NotMember | MemberWrite::OrgGone) => (StatusCode::NOT_FOUND, "not found"),
        Err(e) => {
            tracing::error!(error = ?e, "membership write failed");
            (StatusCode::INTERNAL_SERVER_ERROR, "save failed")
        }
    };
    Some(refusal.into_response())
}

pub(super) async fn members_role(
    State(state): State<AppState>,
    Path(MemberTarget {
        slug,
        identity_id: target_identity,
    }): Path<MemberTarget>,
    sess: RequireSettingsSession,
    csrf: Csrf,
    actx: AuditCtx,
    CsrfForm(form): CsrfForm<RoleForm>,
) -> Response {
    let target = match resolve_org_or_404(&state, slug.as_deref()).await {
        Ok(t) => t,
        Err(r) => return r,
    };
    let org_id = &target.org.id;
    let actor = &sess.identity_id;
    let actor_email = &sess.email;
    if let Err(r) =
        require_org_owner_with_license(&state, &csrf.0, actor, actor_email, org_id).await
    {
        return r;
    }
    let Ok(role) = form.role.parse::<Role>() else {
        return (StatusCode::BAD_REQUEST, "invalid role").into_response();
    };
    let written = orgs::update_role(&state.db, org_id, &target_identity, role).await;
    if let Some(refusal) = refused_member_write(written, "cannot demote the last owner") {
        return refusal;
    }
    let _ = audit::log(
        &state.db,
        AuditEvent::new(action::ORG_MEMBER_ROLE_CHANGED)
            .actor_user(actor.as_str(), actor_email.as_str())
            .target(target_kind::IDENTITY, target_identity.clone())
            .with_ctx(&actx)
            .metadata(audit_metadata!(
                "org_id" => org_id.as_str(),
                "new_role" => role.as_str(),
            )),
    )
    .await;
    Redirect::to(&format!("{}/members", target.base_path)).into_response()
}

#[derive(Debug, Deserialize)]
pub(super) struct VisibilityForm {
    visibility: String,
}

pub(super) async fn members_visibility(
    State(state): State<AppState>,
    OrgSlug(slug): OrgSlug,
    sess: RequireSettingsSession,
    csrf: Csrf,
    actx: AuditCtx,
    CsrfForm(form): CsrfForm<VisibilityForm>,
) -> Response {
    let target = match resolve_org_or_404(&state, slug.as_deref()).await {
        Ok(t) => t,
        Err(r) => return r,
    };
    let org_id = &target.org.id;
    let actor = &sess.identity_id;
    let actor_email = &sess.email;
    if let Err(r) =
        require_org_owner_with_license(&state, &csrf.0, actor, actor_email, org_id).await
    {
        return r;
    }
    let Ok(policy) = form
        .visibility
        .parse::<crate::orgs::visibility::MemberVisibility>()
    else {
        return (StatusCode::BAD_REQUEST, "invalid visibility").into_response();
    };
    // same_group only makes sense once at least one team exists; otherwise
    // it silently hides every peer from every non-owner (no team to share).
    if policy == crate::orgs::visibility::MemberVisibility::SameGroup
        && crate::orgs::teams::list_teams(&state.db, org_id)
            .await
            .unwrap_or_default()
            .is_empty()
    {
        return (
            StatusCode::BAD_REQUEST,
            "create a team before restricting to same-group",
        )
            .into_response();
    }
    let access_mode = crate::orgs::parse_access_mode(&target.org.access_mode);
    if !visibility_allowed(access_mode, policy) {
        let _ = audit::log(
            &state.db,
            AuditEvent::new(action::ORG_VISIBILITY_CHANGED)
                .actor_user(actor.as_str(), actor_email.as_str())
                .target(target_kind::ORG, org_id.clone())
                .with_ctx(&actx)
                .severity(audit::severity::WARNING)
                .failed("visibility_loosening_blocked")
                .metadata(audit_metadata!(
                    "org_id" => org_id.as_str(),
                    "attempted_visibility" => policy.as_str(),
                )),
        )
        .await;
        return (
            StatusCode::BAD_REQUEST,
            "external organizations keep the member directory administrators-only",
        )
            .into_response();
    }
    if let Err(e) = orgs::set_member_visibility(&state.db, org_id, policy).await {
        tracing::error!(error = ?e, "set_member_visibility failed");
    } else {
        let _ = audit::log(
            &state.db,
            AuditEvent::new(action::ORG_VISIBILITY_CHANGED)
                .actor_user(actor.as_str(), actor_email.as_str())
                .target(target_kind::ORG, org_id.clone())
                .with_ctx(&actx)
                .metadata(audit_metadata!(
                    "org_id" => org_id.as_str(),
                    "visibility" => policy.as_str(),
                )),
        )
        .await;
    }
    Redirect::to(&format!("{}/members", target.base_path)).into_response()
}

#[derive(Debug, Deserialize)]
pub(super) struct HiddenForm {
    hidden: String,
}

pub(super) async fn members_hidden(
    State(state): State<AppState>,
    Path(MemberTarget {
        slug,
        identity_id: target_identity,
    }): Path<MemberTarget>,
    sess: RequireSettingsSession,
    actx: AuditCtx,
    CsrfForm(form): CsrfForm<HiddenForm>,
) -> Response {
    let target = match resolve_org_or_404(&state, slug.as_deref()).await {
        Ok(t) => t,
        Err(r) => return r,
    };
    let org_id = &target.org.id;
    let actor = &sess.identity_id;
    let actor_email = &sess.email;
    // Owner may toggle anyone; a non-owner may only toggle their own row.
    let is_owner = orgs::org_role(&state.db, actor, org_id).await == Some(Role::Owner);
    if !is_owner && actor != &target_identity {
        return (StatusCode::FORBIDDEN, "owner role required").into_response();
    }
    if orgs::org_role(&state.db, &target_identity, org_id)
        .await
        .is_none()
    {
        return (StatusCode::NOT_FOUND, "not found").into_response();
    }
    let hidden = form.hidden == "true";
    let changed = orgs::set_member_hidden(&state.db, org_id, &target_identity, hidden)
        .await
        .unwrap_or_else(|e| {
            tracing::error!(error = ?e, "set_member_hidden failed");
            false
        });
    if changed {
        let act = if hidden {
            action::ORG_MEMBER_DIRECTORY_HIDDEN
        } else {
            action::ORG_MEMBER_DIRECTORY_UNHIDDEN
        };
        let _ = audit::log(
            &state.db,
            AuditEvent::new(act)
                .actor_user(actor.as_str(), actor_email.as_str())
                .target(target_kind::IDENTITY, target_identity.clone())
                .with_ctx(&actx)
                .metadata(audit_metadata!(
                    "org_id" => org_id.as_str(),
                )),
        )
        .await;
    }
    Redirect::to(&format!("{}/members", target.base_path)).into_response()
}

pub(super) async fn members_remove(
    State(state): State<AppState>,
    Path(MemberTarget {
        slug,
        identity_id: target_identity,
    }): Path<MemberTarget>,
    sess: RequireSettingsSession,
    csrf: Csrf,
    actx: AuditCtx,
    _: CsrfForm<crate::csrf::NoPayload>,
) -> Response {
    let target = match resolve_org_or_404(&state, slug.as_deref()).await {
        Ok(t) => t,
        Err(r) => return r,
    };
    let org_id = &target.org.id;
    let actor = &sess.identity_id;
    let actor_email = &sess.email;
    if let Err(r) =
        require_org_owner_with_license(&state, &csrf.0, actor, actor_email, org_id).await
    {
        return r;
    }
    let written = orgs::remove_member(&state.db, org_id, &target_identity).await;
    if let Some(refusal) = refused_member_write(written, "cannot remove the last owner") {
        return refusal;
    }
    // Floor maintenance: leaving a genuine last non-default org re-homes the
    // ex-member into Default (as Member). No-op for an operator who still
    // holds a Default Owner row (the swallowed duplicate keeps Owner).
    if org_id != orgs::DEFAULT_ORG_ID
        && let Err(e) =
            crate::orgs::db::add_default_floor_member_txn(&state.db, &target_identity).await
    {
        tracing::error!(error = ?e, identity_id = %target_identity, "failed to re-add Default floor on member removal");
    }
    let _ = audit::log(
        &state.db,
        AuditEvent::new(action::ORG_MEMBER_REMOVED)
            .actor_user(actor.as_str(), actor_email.as_str())
            .target(target_kind::IDENTITY, target_identity.clone())
            .with_ctx(&actx)
            .metadata(audit_metadata!(
                "org_id" => org_id.as_str(),
            )),
    )
    .await;
    Redirect::to(&format!("{}/members", target.base_path)).into_response()
}

#[cfg(test)]
mod tests;
