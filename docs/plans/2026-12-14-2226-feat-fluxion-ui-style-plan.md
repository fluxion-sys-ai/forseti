---
title: "feat: Restyle Forseti for Fluxion"
date: 2026-12-14
type: feat
artifact_contract: ce-unified-plan/v1
product_contract_source: ce-plan-bootstrap
execution: code
---

# Restyle Forseti for Fluxion

> **Reference correction:** Use `~/dev/fluxion/src/llm-web/web` (`e69c83a69`), not the `new-api` checkout. Its `src/styles/theme.css`, `ThemeProvider`, and `features/auth/auth-layout.tsx` establish the revised visual target: default light even on a dark OS, white surfaces, graphite primary actions, indigo focus, Geist Variable, and a narrow unboxed auth column. Keep Forseti’s explicit Dark/System preferences, configurable branding and auth flows.

## Goal Capsule

Give Forseti on the `fluxion` branch the visual language of the local `llm-web` frontend. Keep Forseti’s auth routes, action hierarchy, configurable branding and server-rendered stack. Deliver one PR against `flux/master` if available.

## Product Contract

### Requirements

- R1. Make shared pages read like the reference: white surfaces, subtle borders, compact type and spacing, graphite actions, and indigo focus on a light default. Keep optional dark and system modes.
- R2. Use a clean, unboxed sign-in layout with brand above and an easy-to-scan form on desktop and mobile. Registration, recovery, consent and other users of the card shell must retain their content and actions.
- R3. Make application chrome and the existing settings and admin navs feel like the reference console: a compact top bar and soft selected rows. Keep destinations, permission-dependent visibility and selected states; keep navigation reachable on mobile.
- R4. Preserve server-resolved branding, theme overrides, language switching, RTL, status colors, keyboard focus, CSRF form fields, passkey/provider hooks and legal links. Use Fluxion’s brand, and link only to its canonical English Terms and Privacy policies by default.

### Scope Boundaries

Reuse only the reference logo and the matching open-licensed font assets. Do not switch frameworks, add permissions or client-side routing, change the names or behavior of forms, or deploy. Screens outside the representative shells inherit the token refresh rather than a per-screen rewrite.

## Planning Contract

- KTD1 (session-settled: user-directed). Match the named local `llm-web` reference instead of designing an unrelated Forseti theme. Use its compact layout, color relationships, form and navigation density; implement them independently on Forseti’s existing primitives.
- KTD2. Keep Tailwind v4 source and generated CSS in their existing locations. Self-host the matching Geist Variable subsets. Do not add a frontend runtime dependency.
- KTD3. Put the graphite primary in the existing `default` preset because PageChrome emits resolved colors inline. Keep other presets and explicit global or tenant values authoritative. Use the same default preset for the branding form’s unset color fields so saving another setting does not restore old colors. Use semantic status tokens separately from the accent and preserve visible input boundaries and focus.
- KTD4. Keep the top-level links in a compact second row on narrow viewports. Reuse the existing side-nav groups and URLs, with mobile wrapping rather than a new menu requiring JavaScript. Use logical positioning for RTL.

### High-Level Technical Design

Directional layout and style map: Tailwind tokens + resolved brand/theme override → common template shells → shared form and nav elements, inherited by existing routes. `card.html` has an independent document root, so update it and `base.html` together. Desktop app: compact bar above content with a section rail where one exists. Mobile: wrapping top bar above the same content; the rail becomes a compact in-flow nav, without hiding destinations.

## Implementation Units

### U1. Align shared tokens and shells

**Covers:** R1, R2, R3, R4; KTD1–4. **Dependencies:** None.

**Files:** `assets/input.css`, `static/styles.css`, `src/theming/preset.rs`, `src/orgs/settings_page/branding.rs`, `templates/base.html`, `templates/card.html`, `templates/partials/flow_node.html`, `templates/partials/oidc_button.html`, `templates/partials/settings_nav.html`, `templates/partials/admin_nav.html`, `templates/admin/admin_shell.html`, and relevant existing localized nav labels as needed. Refresh dashboard and settings hub presentation only where shared styles are insufficient. Preserve the remaining template contracts.

**Patterns:** `llm-web` `styles/theme.css` (white and charcoal, graphite actions, indigo focus), `features/auth/auth-layout.tsx` and `features/auth/sign-in/index.tsx` (brand corner, frameless 384px auth column), `components/layout/components/section-page-layout.tsx` (compact title and action rhythm), and `components/ui/button.tsx` / `input.tsx` (quiet compact controls). Existing `src/theming/mod.rs` tests cover explicit and derived theme contrast and override precedence.

**Scenarios:** Login with a rendered credentials form: primary and secondary controls remain distinct; tab to controls and confirm visible focus. At approximately 390px and 1440px, confirm no page-level overflow and no clipped controls. Settings and admin render the correct selected link, still show all original destinations and maintain the privileges notice. Toggle light/dark and ensure explicit brand/accent overrides still flow through; check RTL placement and a longer locale where available. Verify normal-size default accent links reach 4.5:1 and their focus indicator reaches 3:1 against rendered adjacent surfaces in both schemes. Verify empty branding form/error fallbacks follow the default preset without replacing explicit colors.

## Verification Contract

- Rebuild `static/styles.css` with `make css` and the release workflow’s pinned Tailwind CLI. Rerun and verify the generated output is identical.
- Run `cargo fmt --all -- --check` and the library suite using an available recent Rust toolchain. Use the affected native backend pairing or the repository default, depending on the browser fixture. Compile Askama templates rather than only inspecting static HTML.
- Browser-check a local sign-in page and settings/admin views at desktop and mobile widths in light and dark. Prefer a real local app with disposable state; if a backend cannot be started, use a rendered Askama fixture (existing `src/settings/mod.rs::tests::render_settings_hub_demo` for settings) with the actual generated CSS and disclose that limitation. Do not use production accounts or data.

## Definition of Done

- The shared login, authenticated, settings and admin surfaces reflect the llm-web design while retaining the existing authentication flows.
- Defaults are accessible and brand precedence is preserved; no live auth or backend changes are introduced.
- Generated CSS, Rust checks, and browser evidence are recorded; any gap is explicit in the handoff.
