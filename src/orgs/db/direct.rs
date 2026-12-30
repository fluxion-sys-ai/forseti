//! Transaction for an owner to add an already resolved identity.

use diesel::prelude::*;

use super::{NewMember, org_lock};
use crate::db::DbPool;
use crate::db_interact;
use crate::orgs::{DEFAULT_ORG_ID, Role};
use crate::schema::{org_identity_deletions, organization_members, organizations};

/// Outcome of an owner directly adding an existing identity to an org.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum AddMemberOutcome {
    Added,
    AlreadyMember,
    NotOwner,
    OrgGone,
    DefaultPolicy,
    StaleIdentityLookup,
    DeletionPending,
}

// A snapshot is read before looking up the account. Its epoch is stored on
// Default, which joins already lock. A cleanup that wins the lock invalidates
// pending snapshots; one that loses the lock removes the newly inserted row.
pub(crate) struct DirectMemberTarget<'a> {
    pub id: &'a str,
    pub operator: bool,
    pub cleanup_epoch: i64,
}

#[diesel::dsl::auto_type]
fn cleanup_epoch_query(default_id: &'static str) -> _ {
    organizations::table
        .filter(organizations::id.eq(default_id))
        .select(organizations::membership_cleanup_epoch)
}

pub(crate) async fn membership_cleanup_epoch(db: &DbPool) -> anyhow::Result<i64> {
    Ok(db_interact!(db, |c| {
        cleanup_epoch_query(DEFAULT_ORG_ID).first(c)
    })?)
}

/// Adds an existing identity without overwriting its role or its invitations.
pub(crate) async fn add_member_direct(
    db: &DbPool,
    org_id: &str,
    target: DirectMemberTarget<'_>,
    role: Role,
    actor_id: &str,
) -> anyhow::Result<AddMemberOutcome> {
    let org = org_id.to_string();
    let ident = target.id.to_string();
    let operator = target.operator;
    let cleanup_epoch = target.cleanup_epoch;
    let role_s = role.as_str();
    let actor = actor_id.to_string();
    let outcome = crate::serialized_txn!(db, AddMemberOutcome, diesel::result::Error, |c| {
        if !lock_for_join!(c, org) {
            return Ok(AddMemberOutcome::OrgGone);
        }
        let owns: i64 = organization_members::table
            .filter(organization_members::org_id.eq(&org))
            .filter(organization_members::identity_id.eq(&actor))
            .filter(organization_members::role.eq(Role::Owner.as_str()))
            .count()
            .get_result(c)?;
        if owns == 0 {
            return Ok(AddMemberOutcome::NotOwner);
        }
        if diesel::select(diesel::dsl::exists(
            org_identity_deletions::table
                .filter(org_identity_deletions::identity_id.eq_any([&actor, &ident])),
        ))
        .get_result::<bool>(c)?
        {
            return Ok(AddMemberOutcome::DeletionPending);
        }
        let current_epoch: i64 = cleanup_epoch_query(DEFAULT_ORG_ID).first(c)?;
        if current_epoch != cleanup_epoch {
            return Ok(AddMemberOutcome::StaleIdentityLookup);
        }
        if org == DEFAULT_ORG_ID {
            let existing = organization_members::table
                .find((&org, &ident))
                .select(organization_members::role)
                .first::<String>(c)
                .optional()?;
            if existing.is_some() {
                return Ok(AddMemberOutcome::AlreadyMember);
            }
            let eligible_role = if operator { Role::Owner } else { Role::Member };
            if role != eligible_role {
                return Ok(AddMemberOutcome::DefaultPolicy);
            }
            if !operator
                && diesel::select(diesel::dsl::exists(
                    organization_members::table
                        .filter(organization_members::identity_id.eq(&ident))
                        .filter(organization_members::org_id.ne(DEFAULT_ORG_ID)),
                ))
                .get_result::<bool>(c)?
            {
                return Ok(AddMemberOutcome::DefaultPolicy);
            }
        }
        let inserted = diesel::insert_into(organization_members::table)
            .values(NewMember {
                org_id: &org,
                identity_id: &ident,
                role: role_s,
                added_at: crate::db::now_rfc3339(),
                added_by: Some(&actor),
            })
            .on_conflict((
                organization_members::org_id,
                organization_members::identity_id,
            ))
            .do_nothing()
            .execute(c)?;
        if inserted == 0 {
            return Ok(AddMemberOutcome::AlreadyMember);
        }
        if !operator && org != DEFAULT_ORG_ID {
            // Match the existing join behavior: leave Default team assignments
            // dormant while the person is not a member of that organization.
            diesel::delete(
                organization_members::table
                    .filter(organization_members::identity_id.eq(&ident))
                    .filter(organization_members::org_id.eq(DEFAULT_ORG_ID))
                    .filter(organization_members::role.ne(Role::Owner.as_str())),
            )
            .execute(c)?;
        }
        Ok(AddMemberOutcome::Added)
    })?;
    Ok(outcome)
}
