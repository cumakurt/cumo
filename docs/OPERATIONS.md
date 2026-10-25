# Operations center

Open **Operations → Operations center**. This module uses the same local workspace,
scan evidence and embedded UI as the existing overview and Analysis module. It
adds six operational views; all configuration and decisions persist in
`workspace.json`. Old workspaces receive default operations records without
starting scans, delivering notifications or importing invented observations.

## Monitoring

Create a recurring monitor from an existing scan. The monitor retains that source
scope and configured checks, including its Nuclei selection when configured.
Credential auditing is always disabled on recurring copies; passwords are never
copied. A source scan must remain available.

Intervals range from 15 minutes to 365 days. Maintenance windows use UTC hours;
equal start/end permits all day, and overnight windows are supported. The running
server checks schedules every 15 seconds. Missed runs are coalesced, with at most
one queued/running/paused run per monitor. `Last run` records enqueue time. The
ordinary scan scheduler can run up to eight scans at once per workspace. A 200-task limit produces a
visible monitor error; export/remove old scans to continue. Cumo must be running;
this is not an operating-system timer.

Subsequent comparable scans produce acknowledged/unacknowledged service,
finding, certificate and scan-failure events. Scope differences suppress missing
service claims using the existing comparison engine. Missing is an observation
from comparable scans, not proof of remediation. Imported history seeds work
items without sending retrospective change notifications. The alert register
retains 1,000 events and displays the newest 100.

## Finding work queue and verification

The queue retains a case identity across observations, keyed by endpoint, rule,
evidence class and original stable finding ID. Distinct Nuclei path/matcher IDs
remain distinct. Assign a team, due date, work note or external ticket reference;
review the decision timeline and original evidence. Resolved cases reopen when a
newer open observation appears.

Operations decisions include open, reviewed, accepted risk, resolved and false
positive. Accepted/false-positive decisions require a rationale and future expiry;
expiry reopens affected observations. Legacy finding-dialog decisions retain their
existing semantics; use Operations to add an expiring decision. Timelines retain
128 entries per case. The queue is bounded at 30,000 identities; if full,
additional findings remain in scan evidence and a visible error is reported.

**Request targeted verification** explicitly queues a fresh check of one recorded
host/port and selected rule. It waits for scans and the Nuclei updater to finish.
The verification history displays previous and current evidence. Supported checks
include built-in exposure rules, supported passive custom matchers, version/CVE
candidates using the current intelligence snapshot, and the exact original Nuclei
template/endpoint. Nuclei verification disables headless, fuzzing, unsigned and
out-of-band templates and uses bounded concurrency, rate and execution time.
Unsupported checks, unavailable services, incomplete negative evidence and
execution failures are inconclusive. A version match remains a candidate. No
verification result automatically changes a review decision. Restarted running
checks become inconclusive. Up to 500 verification records are retained.

## Asset profiles and transparent priority

Create durable asset IDs with explicit IP/DNS aliases, owner, environment,
importance, declared exposure and notes. An alias belongs to one profile.
Observed shared MACs or certificate digests produce suggestions only; review them
before merging. Shared certificates do not establish that two hosts are the same
asset. Explicit merge/split preserves task evidence and the identity timeline.

Work priority is an explained ordering score: severity contributes 0–40; a KEV
reference adds 20; declared critical/important importance adds 20/10; production adds
10; declared internet exposure adds 10. Evidence-class caveats remain visible.
The score does not estimate exploit probability or confirm exploitation.

## Certificates

New service identification records structured certificate SHA-256, subject,
issuer, validity and DNS/IP name match. The inventory shows the newest recorded
certificate per host/port, observation time, remaining days and linked evidence.
Historical hash-only records remain inspectable without fabricated validity.
Inventory TLS handshakes do not establish CA trust. Certificate metadata is
observed evidence, not a current availability guarantee.

The server checks recorded expiry hourly and emits deduplicated 30-day, 7-day and
expired threshold events. Later scans can report certificate changes. Verify the
current endpoint when acting on an old observation.

## Encrypted recovery

Create/download/upload encrypted snapshots of workspace records and referenced
PNGs. Snapshots exclude the regenerable NVD mirror, external key files and retained
credential-audit passwords. The serialized snapshot limit is 64 MiB. Encryption
uses the system OpenSSL AES-256-GCM provider, fresh random salt/nonce, PBKDF2-HMAC-
SHA256 with 600,000 iterations and a 12–1024 byte passphrase. Header and ciphertext
are authenticated. Keep the passphrase separately; Cumo does not store it.

Preview decrypts and validates integrity, settings and screenshot references;
review the replacement counts. Restore requires the preview digest and typing
`RESTORE`. Stop scans and wait for active operation workers first. Cumo creates
an encrypted recovery checkpoint before replacing records and screenshots.
A private local transaction journal rolls back an interrupted restore on next
startup. Restored monitors, webhook subscriptions and scheduled backups are
disabled; unfinished jobs are cancelled/inconclusive. Review before reenabling.
This deliberately replaces the current workspace; it does not merge two backups.
The current central scan policy is preserved. Restored assurance SLA escalation
and expected-state alerts are disabled pending review; see [Assurance](ASSURANCE.md).

Scheduled backups are opt-in. Create a dedicated passphrase file outside the
workspace, owned by the account running Cumo, with permissions `0600` or stricter.
Use an absolute path; symlinks, public permissions and invalid lengths are rejected.
The server reads this file when a backup is due. Keep 1–90 snapshots; scheduled
retention applies to all encrypted files in this workspace's `backups/` directory,
including manual/uploaded snapshots and recovery checkpoints. Download copies you
want to retain separately. Failures are visible and retried no faster than five
minutes. File permissions are private (`0700` directory, `0600` files).

The envelope format is `CUMOBK01 | salt[16] | nonce[12] | tag[16] | ciphertext`;
the first 36 bytes are GCM additional authenticated data. Plaintext is a version-1
JSON snapshot. This format is independent of JSON task export, which retains its
existing behavior.

## Event integrations and ticket automation

Subscriptions are disabled by default. Configure a printable HTTPS destination,
minimum severity and event types; none selected means all types. Enabling a
subscription authorizes delivery of future matching events. Destination URLs are
hidden in the UI/API after saving and may be replaced during editing. Optional
HMAC-SHA256 signing uses a private local key file with the same validation as
backup keys.

Version-1 JSON events contain event ID, kind, severity, timestamp, summary, task ID
and host. They exclude raw evidence and credentials. Headers include
`X-Cumo-Event-Id` and, when configured, `X-Cumo-Signature: sha256=<hex>` over the
exact JSON body. Receivers must deduplicate event IDs: an interrupted delivery can
be repeated after restart. Certificate trust is verified; redirects are disabled.
Timeout is 20 seconds and at most five attempts occur with exponential backoff.
The outbox persists payloads independently of alert retention and exposes HTTP
status/errors and explicit failed-delivery retry. It retains at most 2,000 entries;
finished entries are reclaimed first, while a full pending queue raises an error.

Connect the generic webhook to your own ticket automation endpoint. The local case
can store the resulting external ticket reference. No vendor-specific Jira/GitLab
adapter, remote ticket credentials or automatic remote-ticket synchronization is
claimed or configured.

## API and verification

`GET /api/operations` returns cases, explained priorities, certificates, identity
suggestions, backup inventory and redacted configuration. Operations mutations use
`POST /api/operations/{monitor,monitor-delete,case,asset,asset-merge,asset-split,
acknowledge,webhook,webhook-delete,delivery-retry,verify,backup-policy}`.
Backup actions are `POST /api/operations/backups/{create,upload,preview,restore}`;
`GET /backups/<safe-id>` downloads an encrypted attachment. Local origin checks
apply. `--stdio` supports configuration and recovery without starting the scheduler
or network workers.

Run the checks listed in [VALIDATION.md](VALIDATION.md). Optional browser QA uses
Playwright externally and an isolated real stdio workspace:

```sh
CUMO_PLAYWRIGHT_MODULE=/absolute/path/to/playwright-core node tests/operations_browser.cjs
```

The browser test uses synthetic scan/certificate fixtures and starts no scans or
external deliveries. Downloads use a temporary local fixture HTTP listener.
`CUMO_TEST_BINARY` optionally selects the compiled engine; default is
`target/debug/cumo`. Screenshots go to the temporary directory printed by the test.

## Recovery and certificate review safeguards

Restoring also disables all detection-feed schedules and cancels pending AD follow-ups. Reactivate schedules or create a new authorized discovery explicitly. Backup preview validates discovery scopes, safe task/profile consistency, AD/detection bounds and service evidence before replacement. The native scanner treats the task's safe profile as authoritative.

The private restore journal preserves existing custom dictionaries during rollback; these already belong to the owner-only persisted workspace. Transient task password lists remain excluded. Catalog write failure during workspace deletion leaves the existing workspace registered and its workers usable.

Certificate Inspect opens recorded evidence. Certificate Verify selects a linked `tls-cert-*` finding rather than an unrelated issue on the same host/port; without an eligible case it remains an explicit unavailable operation.
