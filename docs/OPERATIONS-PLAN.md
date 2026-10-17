# Operations expansion plan

The eight features share a versioned, backward-compatible operations document in
the local workspace. Network actions remain opt-in; existing scans and reviews
remain available. No credentials are copied into recurring scan definitions.

1. Recurring monitoring: saved scan scope, interval and UTC maintenance window;
   one queued run per monitor, missed-run coalescing, retained scan history and
   scope-aware changes/alerts using the existing comparison engine.
2. Finding workflow: persistent case identity, assignee, due date, notes, decisions,
   rationale, risk/false-positive expiry and an auditable event timeline.
3. Targeted verification: an explicit one-host/one-port check, selected rule only,
   previous/current evidence and matched/not-observed/inconclusive outcomes.
   An error, unsupported check or closed service never silently resolves a case.
4. Asset identity: stable operator-managed asset profiles, aliases, evidence-based
   merge suggestions, explicit merge/split and observation timelines.
5. Explainable priorities: user-declared environment/criticality/exposure combined
   with severity, evidence class and KEV references; every factor is visible.
6. Certificate inventory: collect structured TLS validity, subject/issuer, digest
   and name-match evidence during normal identification; centrally list expiry,
   certificate changes and affected endpoints without claiming CA trust.
7. Encrypted recovery: authenticated encrypted workspace/screenshot snapshots,
   retention, optional scheduled backups using a protected local key file,
   password/integrity preview and explicit restore with a recovery checkpoint.
8. Event integrations: opt-in HTTPS webhook subscriptions, severity/type filters,
   deduplication, persistent outbox, bounded retries and visible delivery results.
   Generic event payloads support external ticket automation; local work items
   and event references remain available without a connected external service.

Implementation order: persistence/validation → offline operations and scheduling →
verification/certificates → backup/restore → delivery worker → UI → migration,
security/behavior tests, browser QA and release build.

Acceptance: every visible control calls an implemented API; old workspaces load;
changes do not invent removals across mismatched scope; distinct Nuclei identities
remain distinct; no automatic exploitation or credentials in event payloads;
wrong passwords/tampered backups are rejected before restore; failing delivery
never blocks scans; all network/backup defaults are disabled until configured.

## Delivered

All eight features are implemented in the local engine and Operations center.
The existing Analysis module remains the graphical exploration surface; the new
center links recorded evidence to operational decisions and actions. Implementation
and limits are documented in [OPERATIONS.md](OPERATIONS.md). Acceptance is checked
with isolated Rust, stdio API and browser fixtures; external webhook/ticket systems
and live target verification require the operator's own configuration and scope.
