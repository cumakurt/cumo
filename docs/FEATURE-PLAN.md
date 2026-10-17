# Cumo product value plan

This plan adds six workflow improvements to the existing local Rust application. It preserves the workspace format's backward compatibility, the current scan flow, local-first data handling, and the rule that credential secrets are not exported or logged.

## Phase 1 — Change tracking and evidence timelines

- Compare two completed tasks on demand, with the newer scan as the current state and an explicitly selected baseline.
- Report added/removed hosts and services, changed service fingerprints, and finding changes without treating an unobserved host as definitely removed unless both scans cover the same scope.
- Preserve finding observation and triage events, then show a per-finding timeline across scans.
- Acceptance: pure Rust comparison tests cover added/removed/changed data, mismatched scope, and finding transitions; older workspace JSON still loads.

## Phase 2 — Remediation plan export

- Export selected findings as a spreadsheet-safe CSV with severity, endpoint, rule, evidence summary, recommended action, review status, and asset owner/context where available.
- Keep passwords and credential material out of every export.
- Acceptance: CSV escaping/formula-injection tests and an export contract test verify selected-task filtering and columns.

## Phase 3 — Safer credential-audit profiles

- Add conservative, balanced, and explicitly custom audit profiles with backend-enforced attempt/delay bounds, protocol selection, and account-list scope.
- Make lockout risk and per-service limits clear before task submission; retain bundled dictionaries when no custom pair list is supplied.
- Acceptance: Rust validation tests reject profile overrides outside bounds and UI tests verify safe defaults and required scope labels.

## Phase 4 — Completion summaries and local notifications

- Derive a compact scan summary (assets, services, findings by severity, accepted accounts, errors) from persisted task data when a task finishes; avoid duplicating state.
- Show an in-app completion notice and provide opt-in browser desktop notifications. Never request notification permission until the user enables it.
- Acceptance: summary tests cover completed, stopped, and failed tasks; notification flow is tested without requiring browser permission.

## Phase 5 — Accessibility and localization coverage

- Audit navigation, dialogs, forms, tables, status updates, keyboard focus, live regions, and English/Turkish labels through development checks and UI contract tests. The in-app quality-check panel was subsequently removed at the user’s request.
- Add a repeatable audit that finds untranslated visible UI strings and missing accessible names in the rendered interface; contract tests cover its detection behavior.
- Acceptance: both locales pass the UI audit, key actions are keyboard accessible, and generated text updates preserve focus and screen-reader announcements.

## Phase 6 — Integration and release verification

- Run formatting, focused tests, the full Rust suite, Clippy, release build, UI syntax/contracts, and the localization/accessibility audit.
- Update feature documentation and `docs/VALIDATION.md` with passing checks and any environment-blocked tests.

## Delivered

All six phases are implemented in the local engine and embedded UI. Scan
comparison, remediation CSV export, credential-audit profiles, completion
summaries with opt-in desktop notifications, and English/Turkish accessibility
coverage are available. Interface quality checks remain in development
validation rather than an in-app menu. Acceptance is checked with Rust tests and
UI contract fixtures; environment-blocked live paths are recorded in
[VALIDATION.md](VALIDATION.md). Feature coverage and remaining intentional gaps
are documented in [FEATURES.md](FEATURES.md).
