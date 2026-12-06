---
title: Configurable OIDC profile claim sources
type: feat
date: 2026-12-06
---

# Configurable OIDC profile claim sources

## Goal

Keep the Kratos identity authoritative when switching consent UIs, without rewriting Forseti for each new display field. The initial `preferred_username_source` option remains compatible; a deployment-wide `claim → trait path` map supersedes it for new configurations. No migration, account linking or changes to `(iss, sub)`.

## Contract and implementation

1. Read `[oauth.profile_claims]` from `config.toml`. Keys are standard OIDC profile claims or explicitly namespaced custom profile attributes (`x_…`); values select one object path under the subject's `traits`. No wildcard, expression, metadata access, automatic forwarding or client-controlled mapping. Reject invalid configurations on startup, including nonempty maps on native identity builds.
2. Apply each mapping only with **granted** `profile` scope. Mapped values replace the built-in source, including when missing (omit, never fall back). Unmapped claims keep their defaults. Text claims require nonblank strings, URLs require safe public HTTPS URLs, and `updated_at` requires integer epoch seconds. Custom names carry text only. Email/phone verification, subject, token metadata, groups/roles, organizations, access tokens and extended-profile claims cannot be overwritten by the map.
3. Route the username onboarding gate and settings hint through the effective source. Mapping another field must not disable local username onboarding. If both username options exist, the explicit map wins. Account bindings remain based on `(iss, sub)`, never on mutable profile data.
4. Advertise added claim names in built-in OAuth discovery; Hydra manages its own discovery document. Document examples, scope/data exposure, startup errors, and rollback. Changing a custom profile trait or adding another `x_` field requires only schema/data (if needed), TOML and restart.

## Verification and rollout

- At startup compare effective paths (including the legacy selector) with Kratos schema declarations. Warn by schema, never require optional values or gate readiness on Kratos.
- Check nested and custom fields, absent/invalid values and collisions with defaults. Verify granted vs declined `profile`, URL safety, type rules, unchanged unmapped claims, access-token isolation and negative cases for config validation.
- Verify a refresh narrowed to `openid` suppresses profile claims in both the built-in ID token and UserInfo, even for mappings later removed from config.
- Test native identity rejection, native OAuth discovery and legacy username behavior. Exchange a fresh authorization code against an isolated Hydra/Kratos pair and compare ID token and UserInfo with and without `profile`.
- Before enabling: compare usernames under each relying party's normalization rules, verify ownership by `(iss, sub)`, and resolve collisions or disable username-based auto-linking. Review all mapped data for disclosure to **every** client granted `profile`. Remove the map/legacy setting and restart to restore defaults for new grants; issued tokens are unchanged. No production deployment is part of this change.
