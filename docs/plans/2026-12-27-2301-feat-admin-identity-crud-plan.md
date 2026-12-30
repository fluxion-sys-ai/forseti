---
title: Admin User Management CRUD - Plan
type: feat
date: 2026-12-27
topic: admin-identity-crud
artifact_contract: ce-unified-plan/v1
product_contract_source: ce-brainstorm
execution: code
---

# Admin User Management CRUD - Plan

## Goal Capsule

- **Objective:** Enable Tier-1 operators to provision and maintain user identities directly from the admin portal without falling back to self-registration or raw backend API calls.
- **Means:** Extend `IdentityBackend` (`KratosBackend` and `NativeBackend`) and `/admin/identities` with create, edit, email-verification toggle, Kratos custom traits JSON, and session-revoking password reset flows (KTD1, KTD2, KTD3).
- **Product Authority:** Confirmed scoping synthesis and operator decisions from the current session (Product Contract unchanged).
- **Execution Profile:** Single PR / atomic unit commits on the active feature branch, verified on both `identity-ory,oauth-ory` and `identity-native,oauth-native` builds.
- **Stop Conditions:** Stop on invalidated backend API assumptions, unresolved test failures, or missing prerequisites.
- **Open Blockers:** None.

---

## Product Contract

### Summary

Complete the admin user management lifecycle by adding user creation and editing to the existing admin identities surface across both Kratos and Native identity backends. Operators can create accounts with structured profile fields, email verification state, and an optional initial password, and can edit existing accounts' profile fields, email verification state, Kratos custom traits, or reset passwords with automatic session and OAuth grant revocation.

### Problem Frame

The admin identities surface currently supports viewing, searching, disabling/enabling, minting recovery codes, resetting 2FA, removing passwords, and deleting accounts, but offers no way to create a user or edit an existing user's attributes or verification state. Deployments that disable self-registration or maintain custom Kratos traits (such as `username`) have to bypass the portal and call backend APIs or scripts directly, losing unified validation, access gating, and audit trails.

### Key Decisions

- **Full CRUD with structured fields plus Kratos custom traits JSON** (session-settled: user-directed — chosen over minimal create-only or raw JSON-only editing: covers both daily onboarding and custom Kratos schemas without degrading Native UX). Governs R1, R3, R4, R6, R7.
- **Optional initial password on create; direct password reset on edit revokes all sessions and OAuth grants** (session-settled: user-directed — chosen over mandatory initial password or recovery-only password changes: supports both passwordless recovery-link onboarding and immediate operator resets without leaving compromised sessions alive). Governs R2, R8, R9.
- **Fixed Native schema preserved; Kratos-only schema and custom traits controls hidden on Native** (session-settled: user-directed — chosen over adding a Native custom traits database column: respects the existing Native fixed-schema contract while preserving full Kratos flexibility). Governs R4, R7.
- **Tier-1 operator access only and independent of self-registration switch** (session-settled: user-approved — chosen over org-scoped access or honoring the public self-registration switch: identities are global across organizations and closing public registration must not block operator provisioning). Governs R11, R12.
- **Default email verified on create; admin email edits apply immediately** (session-settled: user-approved — chosen over defaulting unverified or requiring a self-service confirmation loop: operator provisioning is an explicit trust assertion, with an explicit toggle when unverified state is desired). Governs R1, R5, R6.

### Requirements

**Creating identities**

- R1. Operators can create a new identity from the admin identities section by supplying an email address, optional first and last name, optional preferred language, and an email-verified flag that defaults to verified.
- R2. Operators may leave the initial password blank to create an account without a password (then mint a recovery code/link from its detail page) or supply an initial password that becomes active immediately.
- R3. When the identity email already exists or input fails validation (invalid email, name length, or password policy), creation is rejected with an inline error message and preserves non-secret form inputs without echoing any submitted password.
- R4. On Kratos builds, the create form additionally exposes a schema selector when more than one identity schema exists and an optional additional traits JSON input merged with the structured fields; on Native builds these Kratos-only controls are omitted.

**Editing identities and verification state**

- R5. Operators can open an edit form from an identity's detail page to update its email address, email verification state (verified or unverified), first name, last name, and preferred language.
- R6. Changing an identity's email address applies immediately with the form's selected verification state, cancels any pending Native self-service email-change verification flow for that identity, and rejects collisions with an existing email address.
- R7. On Kratos builds, the edit form exposes additional custom traits (all traits outside the structured fields) as editable JSON, preserves untouched custom traits across saves, and rejects malformed JSON or keys that conflict with the structured email field; on Native builds this control is omitted.

**Admin password reset**

- R8. Operators can set or reset an identity's password from the edit flow subject to the active backend's password policy, leaving the existing password unchanged when the new-password field is left blank.
- R9. Setting or resetting an identity's password revokes all active browser sessions and ends all OAuth login sessions and consent grants for that identity, including when an operator resets their own password.
- R10. Clearing or updating a password on Native clears that identity's password consecutive-failure counter and queues a password-changed notice email when the address is verified.

**Access control, audit, and localization**

- R11. All identity create and edit routes require Tier-1 operator authorization (active session, verified allowlisted admin email, AAL2) and CSRF protection on every state-changing submit.
- R12. Admin identity creation succeeds even when public self-registration is disabled.
- R13. Every create, profile/trait update, email verification state change, and password reset records an audit event attributed to the operator and targeting the identity, marking password resets and verification changes as critical and never recording plaintext passwords.
- R14. All new user-facing labels, hints, buttons, flash messages, and error strings are localized across all 10 shipped locales.

### Key Flows

- F1. Create identity with optional password
  - **Trigger:** Operator clicks the create action on the identities list page.
  - **Steps:** Operator enters email, verification toggle (default on), optional name/language, optional password, and on Kratos optional schema and additional traits JSON, then submits. System validates inputs, creates the identity via the active backend, writes an audit event, and redirects to the new identity's detail page with a confirmation flash.
  - **Covered by:** R1, R2, R3, R4, R11, R12, R13.
- F2. Edit identity attributes and verification state
  - **Trigger:** Operator opens the edit action on an identity's detail page.
  - **Steps:** Form loads current traits, email verification state, and on Kratos the remaining custom traits as pretty JSON. Operator edits fields and submits. System validates and persists changes without clobbering untouched metadata or custom traits, writes audit entries for changed attributes/verification state, and redirects to the detail page with a flash message.
  - **Covered by:** R5, R6, R7, R11, R13.
- F3. Admin password reset during edit
  - **Trigger:** Operator submits a non-empty new password on the edit page.
  - **Steps:** System validates the password against backend policy, updates the password credential, revokes all active browser sessions and OAuth sessions/grants for the identity, logs a critical audit event without secret material, and redirects to the detail page (or login if the operator reset their own password).
  - **Covered by:** R8, R9, R10, R11, R13.

### Acceptance Examples

- AE1. Passwordless creation with closed self-registration
  - **Covers R1, R2, R12.**
  - **Given** public self-registration is disabled and a Tier-1 operator is signed in at AAL2.
  - **When** the operator submits the create form with a valid email, verified checked, and blank password.
  - **Then** the identity is created with a verified email and no password credential, the operator lands on its detail page where they can mint a recovery code, and an audit row is written.
- AE2. Duplicate email rejected without leaking password
  - **Covers R3.**
  - **Given** an identity already exists for `alice@example.com`.
  - **When** an operator submits the create form with `alice@example.com` and an initial password.
  - **Then** the form re-renders with an inline duplicate-email error, preserves entered non-secret fields, and leaves the password input blank.
- AE3. Kratos custom traits preserved and editable
  - **Covers R4, R7.**
  - **Given** a Kratos identity has traits `{"email":"a@example.com","name":{"first":"A","last":"B"},"username":"alice","department":"ops"}`.
  - **When** an operator opens the edit form, changes `first` to `"Ada"` and updates `department` to `"sec"` in the custom traits JSON, and saves.
  - **Then** the saved identity retains `"username":"alice"`, updates `name.first` and `department`, and preserves `metadata_admin`, `metadata_public`, and `external_id`.
- AE4. Email verification toggle on edit
  - **Covers R5, R6.**
  - **Given** an existing identity with an unverified email address.
  - **When** an operator toggles email verified on and saves.
  - **Then** the identity's email address shows as verified on its detail page and a critical audit event records the change.
- AE5. Password reset revokes browser and OAuth sessions
  - **Covers R8, R9, R10, R13.**
  - **Given** an active user holds a browser session and an OAuth grant.
  - **When** an operator sets a new password on the edit page.
  - **Then** the user can sign in with the new password, all previous browser sessions and OAuth sessions/grants are revoked, and a critical audit event is recorded with no password value.
- AE6. Tier-2 org owner denied
  - **Covers R11.**
  - **Given** an authenticated AAL2 user who is an org owner but not in `[admin].allowed_emails`.
  - **When** they request the create or edit identity endpoints (with or without `?org=`).
  - **Then** the server returns 403 Forbidden.

### Scope Boundaries

- Adding a custom traits JSON database column to the Native identity backend is out of scope; Native keeps its fixed schema.
- Tier-2 organization-owner access to `/admin/identities/*` is out of scope.
- Considered and not built: separate confirmation interstitial before saving an edit or password reset — password reset already requires Tier-1 AAL2 operator auth and CSRF, and leaving the new-password field blank is a no-op; add a separate confirmation step only if operators report accidental resets.

### Deferred to Follow-Up Work

- Bulk CSV/JSON user import or export.
- `forseti create-identity` CLI subcommand reusing the new `IdentityBackend` methods.

---

## Planning Contract

### Key Technical Decisions

- KTD1. **Typed admin identity create/update inputs and structured errors on `IdentityBackend`.** Introduce `AdminCreateIdentity`, `AdminUpdateIdentity`, `AdminUpdateOutcome`, and `AdminIdentityError` (`EmailTaken`, `InvalidInput(String)`, `NotFound`, `Backend(anyhow::Error)`) in `src/backend/identity.rs` with `admin_create_identity` and `admin_update_identity` on `IdentityBackend` (`src/backend/mod.rs`). Typed errors allow handlers to render inline form validation messages for duplicate email and invalid input without string-matching `anyhow::Error` (Governs R1, R3, R5, R6, R8).
- KTD2. **Kratos write choreography: `POST` with optional credentials + `PUT` round-trip + conditional `PATCH` for verification status.** On create, extend `CreateIdentityBody` with optional `credentials.password.config.password` and explicit `verifiable_addresses` entry matching `email_verified`. On update, read the current identity, round-trip `external_id`, `metadata_admin`, `metadata_public`, `state`, and `schema_id` into `UpdateIdentityBody` (attaching `credentials.password` only when `new_password` is provided); revoke Kratos sessions before and after when setting a password (mirroring `admin_remove_password`); and when the target email's `verified` flag differs from the requested `email_verified`, send a `PATCH /admin/identities/{id}` replacing `/verifiable_addresses/{idx}/verified` and `/verifiable_addresses/{idx}/status` (Governs R2, R4, R6, R7, R8, R9).
- KTD3. **Native single-transaction writes with Argon2 permit pool and policy enforcement.** On Native, validate email via `store::ensure_mailable`, names against `store::NAME_MAX_CHARS`, language against `locale::SUPPORTED`, and optional password via `password::normalise` + `password::check_policy` + optional `BreachCheck::is_breached` + permit-bounded `password::hash_password`. Execute create in one `serialized_txn!` (`identities` + optional `identity_credentials`), and update in one `serialized_txn!` behind `identity_lock` that updates columns, clears pending `Verification` flows/codes when email changes, upserts the `password` credential, clears `Factor::Password` failure counts, and revokes live sessions atomically, then queues `mail::Notice::PasswordChanged` when verified (Governs R2, R3, R6, R8, R9, R10).
- KTD4. **Structured-plus-extra-JSON traits split and conflict-checked merge on Kratos.** On Kratos edit load, extract `email`, `name.first`, `name.last`, and `preferred_language` into form fields and serialize all remaining trait keys as pretty JSON in the extra traits textarea. On submit, parse extra traits JSON as an object (empty input = `{}`), reject malformed JSON, non-object JSON, or any top-level `"email"` key that disagrees with the structured email field (and conflicting `"name"`/`"preferred_language"` keys when explicitly supplied in both places), then merge structured fields cleanly without losing sibling keys (such as `username`, `department`, or extra subkeys inside `name`) (Governs R4, R7).
- KTD5. **Single shared Askama form template (`templates/admin/identity_form.html`) and explicit audit actions.** Follow the existing admin form conventions (`templates/admin/hosts_new.html`, `templates/admin/client_form.html`) with a shared create/edit template that renders Kratos-only fields conditionally via compile-time backend flag (`cfg!(feature = "identity-ory")`), never echoes submitted passwords, and emits distinct audit actions (`admin.identity.created`, `admin.identity.updated`, `admin.identity.verification_changed`, `admin.identity.password_set`) through `SafeMetadata` with zero secret fields (Governs R3, R4, R7, R11, R13, R14).

### High-Level Technical Design

```mermaid
flowchart TB
  UI["/admin/identities/new & /{id}/edit (RequireAdmin + CsrfForm)"] --> V["Validate form + merge Kratos extra traits JSON"]
  V -->|validation error| Re["Re-render form (preserve non-secret fields, clear password)"]
  V -->|valid| B["IdentityBackend::admin_create_identity / admin_update_identity"]
  B -->|identity-ory| K["Kratos: POST / PUT (+ PATCH verifiable_addresses + revoke sessions on pwd)"]
  B -->|identity-native| N["Native: password policy + Argon2 + serialized_txn! (+ revoke sessions + notice)"]
  K --> Post["If password set: end_op_sessions_for_subject(GrantRevocation::Revoke)"]
  N --> Post
  Post --> Audit["Audit log (created / updated / verification_changed / password_set)"]
  Audit --> Redir["Flash redirect to /admin/identities/{id}"]
```

### Risks & Dependencies

- Kratos `400 Bad Request` responses on schema validation or weak password return structured JSON error messages; extract a clean user-facing error reason from Kratos's response body rather than surfacing opaque status codes.
- Changing an identity's email on Kratos via `PUT /admin/identities/{id}` resets or recreates `verifiable_addresses`; re-reading the `PUT` response's `verifiable_addresses` before deciding whether to `PATCH` ensures the final `verified` state always matches the admin's choice.
- Both `identity-ory,oauth-ory` and `identity-native,oauth-native` builds share `src/admin/identities.rs`, so feature-gated branches must compile cleanly with zero warnings under both feature sets.

---

## Implementation Units

### U1. Backend Admin Identity Contracts and Kratos Implementation

- **Goal:** Define typed create/update/error contracts on `IdentityBackend` and implement them on `KratosBackend` (POST with optional password/verified/traits, PUT round-trip preserving metadata + optional password + session revocation, and conditional PATCH for `verifiable_addresses`).
- **Requirements:** R1, R2, R3, R4, R5, R6, R7, R8, R9, KTD1, KTD2.
- **Dependencies:** None.
- **Files:**
  - `src/backend/identity.rs` (modify)
  - `src/backend/mod.rs` (modify)
  - `src/ory/kratos_wire.rs` (modify)
  - `src/ory/kratos.rs` (modify)
  - `src/ory/kratos_backend.rs` (modify)
  - `src/ory/kratos/tests.rs` (test — verifies exact HTTP wire payloads, 409/400/404 mapping, and session revocation without requiring a live Kratos daemon)
- **Approach:**
  1. Add `AdminCreateIdentity`, `AdminUpdateIdentity`, `AdminUpdateOutcome`, and `AdminIdentityError` in `src/backend/identity.rs`, and add `admin_create_identity` / `admin_update_identity` to `IdentityBackend` in `src/backend/mod.rs`.
  2. Extend `CreateIdentityBody` and `UpdateIdentityBody` in `src/ory/kratos_wire.rs` with optional `credentials` (password config) and ensure `CreateIdentityBody` supports explicit `verified: true | false`.
  3. Add Kratos client functions in `src/ory/kratos.rs` that parse 400 error details cleanly into `AdminIdentityError::InvalidInput`, map 409 to `EmailTaken`, map 404 to `NotFound`, round-trip `external_id`/`metadata_admin`/`metadata_public`/`state`/`schema_id` on `PUT`, revoke sessions before and after password changes, and issue `PATCH /admin/identities/{id}` for `/verifiable_addresses/{idx}/verified` and `/status` whenever the returned address verification flag differs from the requested value.
  4. Wire `KratosBackend` in `src/ory/kratos_backend.rs`.
- **Patterns to follow:** `admin_create_identity_verified`, `admin_set_identity_language`, `admin_remove_password`, and `patch_metadata_admin_key` in `src/ory/kratos.rs`.
- **Test scenarios:**
  - Happy path: `admin_create_identity` with verified email, custom traits, and optional password sends `POST /admin/identities` with `credentials.password.config.password` and `verifiable_addresses` verified `true`.
  - Happy path: `admin_create_identity` without password omits `credentials` and sends `verified: false` when unchecked.
  - Error path: Kratos `409 Conflict` maps to `AdminIdentityError::EmailTaken`; `400 Bad Request` maps to `AdminIdentityError::InvalidInput` carrying the upstream reason.
  - Happy path (Covers AE3, AE4): `admin_update_identity` round-trips `external_id`, `metadata_admin`, `metadata_public`, and `state`, sends updated `traits`, and sends `PATCH /admin/identities/{id}` when `email_verified` flips from `false` to `true` (and vice versa).
  - Security path (Covers AE5): `admin_update_identity` with `new_password: Some(...)` revokes sessions before and after `PUT`, includes `credentials.password`, and reports `sessions_revoked`.
  - Edge case: `admin_update_identity` with `new_password: None` omits `credentials` and revokes no sessions.
- **Verification:** Kratos unit tests in `src/ory/kratos/tests.rs` pass under default features.

### U2. Native Identity Backend Create, Update, and Password-Set Implementation

- **Goal:** Implement `admin_create_identity` and `admin_update_identity` on `NativeBackend` with transactional storage writes, full password policy enforcement, session revocation, failure-counter reset, and password-changed notice queueing.
- **Requirements:** R1, R2, R3, R5, R6, R8, R9, R10, R12, KTD1, KTD3.
- **Dependencies:** U1.
- **Files:**
  - `src/identity_native/store.rs` (modify)
  - `src/identity_native/backend.rs` (modify — includes unit tests testing SQLite transactions, session revocation, failure reset, and notice queueing end-to-end in-process)
- **Approach:**
  1. In `src/identity_native/backend.rs`, validate email (`store::ensure_mailable`), first/last name lengths (`store::NAME_MAX_CHARS`), optional language (`locale::SUPPORTED`), and optional password (`password::normalise`, `password::check_policy`, optional `breach_check.is_breached`, and `password::hash_password` under `self.hash_permits`).
  2. Add `store::admin_create` in `src/identity_native/store.rs` inserting the `identities` row (with `preferred_language`, `email_verified_at`/`first_verified_at` when verified) and optional `identity_credentials` (`kind = "password"`) atomically in `serialized_txn!`, mapping unique violation to `EmailTaken`.
  3. Add `store::admin_update` in `src/identity_native/store.rs` running behind `identity_lock` inside `serialized_txn!`: check existence (`NotFound`), update `email`/`email_norm` (mapping unique violation to `EmailTaken`), `first_name`, `last_name`, `preferred_language`, `email_verified_at`/`first_verified_at`; when email changes, delete pending `Verification` flows and their codes; when password hash is provided, upsert `identity_credentials` (`kind = "password"`), clear `Factor::Password` failure count via `failures::clear_in`, and revoke all live sessions via `session::revoke_live_in`.
  4. On password change in `NativeBackend::admin_update_identity`, queue `mail::Notice::PasswordChanged` when the updated identity has a verified address.
- **Patterns to follow:** `store::create_with_first_credential`, `store::remove_password`, `store::update_profile`, and `NativeBackend::admin_remove_password`.
- **Test scenarios:**
  - Happy path (Covers AE1): Creating an identity with `registration_enabled = false`, verified email, and blank password succeeds and produces no password credential.
  - Happy path: Creating an identity with an initial password hashes and stores the password credential so password sign-in succeeds, and sets `preferred_language`.
  - Error paths (Covers AE2): Duplicate email (case-insensitive) returns `EmailTaken`; password violating `password_min_length` or similarity returns `InvalidInput`; invalid email returns `InvalidInput`.
  - Happy path (Covers AE4): Updating email verified from `false` to `true` stamps `email_verified_at` and `first_verified_at`; toggling to `false` clears `email_verified_at`.
  - Integration path: Changing an identity's email takes effect immediately and deletes any pending self-service `Verification` flow and its codes; changing to another user's email returns `EmailTaken` without mutating the row.
  - Security path (Covers AE5): Updating with a new password replaces/inserts the password credential, clears `Factor::Password` consecutive failures, revokes all live browser sessions, and queues `Notice::PasswordChanged` when verified.
- **Verification:** `cargo test --lib --no-default-features --features identity-native,oauth-native` passes all Native backend and store tests.

### U3. Audit Actions, Admin Identity Create/Edit Handlers, and Templates

- **Goal:** Wire `/admin/identities/new` and `/admin/identities/{id}/edit` handlers, Kratos extra-traits split/merge validation, OAuth session/grant revocation on password reset, audit events, and Askama templates.
- **Requirements:** R1, R2, R3, R4, R5, R6, R7, R8, R9, R11, R12, R13, KTD4, KTD5.
- **Dependencies:** U1, U2.
- **Files:**
  - `src/audit/mod.rs` (modify)
  - `src/admin/mod.rs` (modify)
  - `src/admin/identities.rs` (modify — includes router/handler unit tests verifying Tier-1 gating, CSRF, form validation, Kratos traits merge, OAuth revocation, and audit rows)
  - `templates/admin/identities_list.html` (modify)
  - `templates/admin/identity_show.html` (modify)
  - `templates/admin/identity_form.html` (create)
- **Approach:**
  1. Add `ADMIN_IDENTITY_CREATED`, `ADMIN_IDENTITY_UPDATED`, `ADMIN_IDENTITY_VERIFICATION_CHANGED`, and `ADMIN_IDENTITY_PASSWORD_SET` to `src/audit/mod.rs`.
  2. Mount `GET`/`POST /admin/identities/new` and `GET`/`POST /admin/identities/{id}/edit` in `src/admin/mod.rs`.
  3. Implement `identities::new`, `identities::create`, `identities::edit`, and `identities::update` in `src/admin/identities.rs` guarded by `RequireAdmin` and `CsrfForm`.
  4. On Kratos (`cfg!(feature = "identity-ory")`), load schemas via `list_identity_schemas` (defaulting to `"default"` if single/empty), split existing traits into structured fields plus extra JSON on edit, and parse/validate/merge extra traits JSON on submit (rejecting invalid JSON, non-object JSON, or conflicting keys).
  5. On create/edit error, re-render `identity_form.html` with inline error message, preserving non-secret fields and clearing the password field.
  6. On successful password reset during edit, call `end_op_sessions_for_subject(&state.db, &state.oauth, &id, None, GrantRevocation::Revoke)` and record `ADMIN_IDENTITY_PASSWORD_SET` as critical; record `ADMIN_IDENTITY_VERIFICATION_CHANGED` as critical when verification state changed; record `ADMIN_IDENTITY_UPDATED` when attributes changed.
  7. Add "Create identity" CTA to `templates/admin/identities_list.html`, "Edit" action button to `templates/admin/identity_show.html`, and create `templates/admin/identity_form.html` using existing Fluxion admin styling.
- **Patterns to follow:** `src/admin/hosts.rs`, `src/admin/identities.rs` (`remove_password`, `disable`), `templates/admin/hosts_new.html`, `templates/admin/clients_list.html`.
- **Test scenarios:**
  - Security path (Covers AE6): Tier-2 org owner (not in `allowed_emails`) receives 403 on `GET`/`POST /admin/identities/new` and `/admin/identities/{id}/edit`; unauthenticated user redirects to `/login`.
  - Happy path (Covers AE1): `POST /admin/identities/new` with valid email, verified checked, and blank password creates the identity, writes `admin.identity.created` audit row, and redirects to `/admin/identities/{id}`.
  - Error path (Covers AE2): `POST /admin/identities/new` with duplicate email or invalid password re-renders form with inline error, retains non-secret fields, and leaves password value empty in HTML response.
  - Kratos traits unit tests (Covers AE3): splitting traits separates `email`, `name.first`, `name.last`, `preferred_language` while preserving `username` and extra subkeys; merging updates structured fields + edited extra JSON while rejecting malformed JSON, non-object JSON, or conflicting `email` key.
  - Happy path (Covers AE4): `POST /admin/identities/{id}/edit` toggling `email_verified` updates state and writes critical `admin.identity.verification_changed` audit row.
  - Security path (Covers AE5): `POST /admin/identities/{id}/edit` with new password revokes browser sessions and OAuth sessions/grants, writes critical `admin.identity.password_set` audit row containing zero password material, and flashes confirmation.
  - Edge case: `POST /admin/identities/{id}/edit` with blank password preserves existing password credential and revokes no sessions.
- **Verification:** Handler and template unit tests in `src/admin/identities.rs` pass under both `identity-ory,oauth-ory` and `identity-native,oauth-native`.

### U4. Localization Across All 10 Locales

- **Goal:** Add all new admin identity create/edit UI strings, validation messages, and flash messages to all 10 shipped `locales/*/admin.ftl` files.
- **Requirements:** R14.
- **Dependencies:** U3.
- **Files:**
  - `locales/en/admin.ftl` (modify)
  - `locales/zh/admin.ftl` (modify)
  - `locales/de/admin.ftl` (modify)
  - `locales/fr/admin.ftl` (modify)
  - `locales/es/admin.ftl` (modify)
  - `locales/it/admin.ftl` (modify)
  - `locales/pt/admin.ftl` (modify)
  - `locales/ru/admin.ftl` (modify)
  - `locales/th/admin.ftl` (modify)
  - `locales/ar/admin.ftl` (modify)
- **Approach:** Define canonical English and Chinese keys in `en`/`zh`, translate cleanly into the remaining 8 locales, and confirm zero missing keys across all 10 locales using the existing `i18n` unit tests.
- **Patterns to follow:** Existing `admin-identities-*`, `admin-identity-*`, `admin-hosts-*`, and `flash-identity-*` keys in `locales/*/admin.ftl`.
- **Test scenarios:**
  - Locale parity check: existing `i18n` tests confirm every new Fluent key parses cleanly and exists across all 10 locales (`ar`, `de`, `en`, `es`, `fr`, `it`, `pt`, `ru`, `th`, `zh`).
- **Verification:** `i18n` unit tests pass with zero missing or malformed Fluent keys.

### U5. Documentation and Full Feature-Matrix Verification

- **Goal:** Document `/admin/identities/new` and `/admin/identities/{id}/edit` in the operator guides and run full compile, clippy, formatting, and test checks across both identity/OAuth backend builds.
- **Requirements:** R1, R4, R5, R8, R12.
- **Dependencies:** U1, U2, U3, U4.
- **Files:**
  - `docs/operator-guide.md` (modify)
  - `docs/operator-guide-native.md` (modify)
- **Approach:**
  1. Update the Admin pages table in `docs/operator-guide.md` to list `/admin/identities/new` and `/admin/identities/{id}/edit`.
  2. Update `docs/operator-guide-native.md` ("Closing self-registration" and admin management notes) so operators know Tier-1 admins can still create and edit accounts from `/admin/identities` when self-registration is closed.
  3. Rebuild Tailwind CSS if any new utility classes were introduced (`static/styles.css` check) and run full verification commands.
- **Patterns to follow:** Existing admin table entries in `docs/operator-guide.md` and native admin subsections in `docs/operator-guide-native.md`.
- **Test scenarios:**
  - Test expectation: none -- documentation-only unit; verified by full workspace build, lint, and test gates.
- **Verification:** Docs accurately match implemented routes and backend behavior; full Verification Contract passes.

---

## Verification Contract

| Gate | Command | Applies To |
|---|---|---|
| Format check | `mise x rust@1.100.1 -- cargo fmt --check` | All units |
| Default build + tests (`identity-ory,oauth-ory`) | `mise x rust@1.100.1 -- cargo test --lib` | U1, U3, U4, U5 |
| Standalone build + tests (`identity-native,oauth-native`) | `mise x rust@1.100.1 -- cargo test --lib --no-default-features --features identity-native,oauth-native` | U2, U3, U4, U5 |
| Default clippy (`-D warnings`) | `mise x rust@1.100.1 -- cargo clippy --tests -- -D warnings` | All units |
| Standalone clippy (`-D warnings`) | `mise x rust@1.100.1 -- cargo clippy --tests --no-default-features --features identity-native,oauth-native -- -D warnings` | All units |
| Cross-build compile check (`identity-native,oauth-ory` & `identity-ory,oauth-native`) | `mise x rust@1.100.1 -- cargo check --tests --no-default-features --features identity-native,oauth-ory` and `--features identity-ory,oauth-native` | U1, U2, U3 |

---

## Definition of Done

- All 5 implementation units (U1–U5) are implemented and committed cleanly in dependency order.
- Every Acceptance Example (AE1–AE6) is covered by automated tests passing on the applicable backend build(s).
- Both default (`identity-ory,oauth-ory`) and standalone (`identity-native,oauth-native`) builds compile cleanly, pass `clippy -D warnings`, pass `cargo fmt --check`, and pass all unit tests, and the two mixed feature pairs compile cleanly.
- All 10 locales contain complete, valid Fluent translations for every new key.
- No abandoned or dead-end experimental code remains in the diff, and no plaintext password can appear in logs, audit metadata, or re-rendered HTML.
