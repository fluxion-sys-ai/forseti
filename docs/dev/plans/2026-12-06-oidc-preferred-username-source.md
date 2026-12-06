---
title: OIDC preferred username source - Plan
type: feat
date: 2026-12-06
---

# OIDC preferred username source - Plan

## Goal Capsule

Let an existing Kratos deployment keep its canonical username when adopting Forseti for OAuth login and consent. A client requiring `preferred_username` should not reject an already-linked identity just because its Forseti profile is empty. Deliver the configuration, behavior, tests and operator guidance together, independently of the recovery-code fix.

## Product Contract

- Default: emit the Forseti handle exactly as today. In opt-in mode, emit **only** the current authenticated identity's top-level `traits.username`, even when a different Forseti handle exists. No lookup by email, no automatic account linking and no copy into the Forseti database.
- Require the **granted** `profile` scope. A missing, blank or non-string trait omits the claim. Do not prompt for a Forseti handle that cannot affect the claim; all other login/consent and assurance checks still apply.
- This change is limited to `preferred_username`. `email` and `email_verified` keep their identity/address rules; name fields and locale retain their current rules; profile attributes, orgs, groups, resource access-token claims and protocol-managed fields such as `iss` and `sub` are unchanged. No general trait passthrough, client override or database migration.

## Planning Contract

Use a typed deployment-wide `[oauth].preferred_username_source` with `forseti` (default) and `kratos_username` (requires `identity-ory`). Reject unknown or unsupported modes on config load. Scope and subject continue to come from the existing authorization flow, not the mapping. The mapping changes a display/provisioning claim, never the stable client account key `(iss, sub)`.

## Implementation Units

1. Define the source selector in `src/config.rs`, cover defaulting and invalid values, and document TOML/environment use.
2. In `src/oauth/consent.rs`, choose the username independently of whether Forseti has a profile row. Keep the existing consent builder shared by interactive and remembered grants. In `src/oauth/login.rs`, run local-handle onboarding only when local handles supply the claim. Keep local profile data intact.
3. Document the source of truth, migration prerequisites and rollback. Operators must audit collisions, renames/reuse and unsafe relying-party account-linking policies before switching. The opt-in source does not inherit the local handle registry's tombstones or uniqueness rules.

## Verification Contract

- With an absent or conflicting local handle, a valid Kratos username is emitted only in trait mode and only with `profile`. Without it, and for invalid traits, assert absence, not an empty claim or a fallback.
- Verify unchanged default and native behavior, native rejection of the Kratos-only setting, no spurious local-handle onboarding, and unchanged email/sub handling. Use the repository Rust feature builds and tests; supplement with an isolated OIDC client when available.
- For deployment acceptance, start a fresh authorization for an existing linked subject. Verify ID token/UserInfo username and stable subject, no local profile setup, and no username with `openid` alone. Existing tokens do not change retroactively.

## Definition of Done

Operator can enable and roll back with configuration and a restart; default installations need no changes. No production credentials, test identities, data migrations or production deployment are part of implementation.
