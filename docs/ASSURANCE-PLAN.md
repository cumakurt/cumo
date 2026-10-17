# Assurance expansion plan

Implement six capabilities in the existing local Rust engine and embedded UI.
Configuration defaults remain backward compatible; no real targets or external
notifications are exercised during development.

1. Central scan policy: allow/deny network scopes, allowed ports, UTC hours,
   discovery cadence and concurrency limits. Enforce at creation, execution and
   work boundaries, including recurring scans, reruns and targeted verification.
   Under enforcement, require literal IP targets and socket discovery so unpinned
   DNS resolution in external tools cannot escape an approved network scope.
2. Coverage ledger: actual TCP connection outcomes, UDP/ICMP observations, DNS
   errors and observation age. Bounded detailed history, explicit truncation,
   paged endpoint views, historical unknowns and no inferred closed ports.
3. Investigations: explicit host/profile-based correlation of recorded alerts and
   finding cases, immutable evidence-reference snapshots, owner/status/notes and
   timeline. Relationships identify common recorded assets, not attack causality.
4. Remediation SLAs: severity deadlines, manual due-date overrides, reopening
   anchors, preview and opt-in bounded escalation through the existing outbox.
5. Expected-state rules: declared allowed TCP ports, management exposure policy
   and positive evidence of cleartext where TLS is required. Show recorded drift,
   unknown/stale evidence and source links; do not claim exhaustive compliance.
6. Expected inventory: validated CSV preview and digest-bound import, explicit
   profile mapping, unmatched/ambiguous/unobserved reconciliation and freshness.
   Import changes expected records only; raw observations are preserved.

Order: data contracts/validation → policy and coverage in the engine → offline
analysis and maintenance → API and UI → regression tests, browser QA, docs/build.

Acceptance: all visible controls call real APIs; policy denials precede probes;
old workspaces load; history is never fabricated; escalations are deduplicated;
CSV errors/stale previews are transactional; identity matches require review;
UI works with keyboard, EN/TR, light/dark and narrow screens.

## Delivered

All six capabilities are implemented in the engine and the Control and assurance
screen. Strict scope mode fails closed for unsupported external executors instead
of claiming to sandbox them. Coverage distinguishes unattempted, unknown and
actual negative evidence. Source scans are preserved by offline workflows and
policy-rejected reruns. See [ASSURANCE.md](ASSURANCE.md) for exact behavior and
[VALIDATION.md](VALIDATION.md) for executed checks.
