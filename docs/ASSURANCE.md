# Control and assurance

Open **Operations → Control and assurance** (`#assurance`). Six views extend the
existing Operations center. Settings and evidence persist in the backward-
compatible `workspace.json` assurance document. Defaults enable no central
restrictions, SLA notifications or expected-state rules. Imported task history
never starts a scan. No new runtime or frontend dependency is required.

## Central scan policy

Configure allowed and denied IP/network expressions, allowed TCP/UDP ports,
maximum discovery probes per second, concurrency and UTC hours. Denial wins over
allowance. Large CIDRs are checked as intervals, without address expansion. Equal
UTC hours allow all day; overnight windows work.

Use **Check draft policy** before saving. Editing requires active/paused scans and
running verifications to finish. New scans and reruns are checked before queueing;
rerun rejection leaves prior evidence intact. Recurring copies and queued work are
checked again before execution. Queued scans wait for the central UTC window.
Running scans fail closed when the UTC window ends: `wait_until_runnable`
marks the task failed so later probes are not started. In-flight bounded
connect/probe calls may still finish draining. Stop remains responsive while
waiting for discovery cadence. Discovery rate and concurrency are upper limits,
combined with existing settings. The rate controls initial TCP/UDP discovery,
not every request made during subsequent identification.

An enabled policy is deliberately a strict **native IP scan** mode:

- Literal IPv4/IPv6 targets and expanded network/range targets are supported.
- DNS targets are rejected; separate tools can otherwise resolve a different
  destination after the engine's initial scope check.
- Credential auditing, external Nuclei execution, ICMP and the network PoC fixture
  runner are rejected. Browser screenshot capture is skipped with an explicit
  capture explanation. These executors do not guarantee destination confinement.
- Native TCP identification, bounded evidence checks and selected UDP probes
  remain available. Socket discovery enforces the configured discovery cadence.
- Targeted verification is checked against the current policy as well; external
  Nuclei verification cannot bypass it. Offline PoC evaluation remains available.

With policy disabled, existing DNS, Pcap, Nuclei, credential and browser workflows
retain their behavior. This is an application scan policy, not an OS firewall;
intelligence updates, event delivery and explicitly configured enrichment are
separate application services.

## Coverage and freshness

Select a scan, host substring, optional port and TCP/UDP/ICMP protocol, then press
**Inspect coverage**. Endpoint pages contain at most 50 entries. **Coverage map**
expands a grid of the same recorded results; outcomes have text as well as color.
Refresh reloads the selected coverage query. Source service inspection remains
available for positive TCP evidence.

New TCP scans retain actual connection-established, connection-refused,
no-response and error outcomes. Pcap provides positive SYN-ACK evidence and,
only after all planned sends finish, a distinct no-positive-response outcome.
A lack of positive SYN evidence does not mean no packet was received or that a
port is closed. Interrupted Pcap gaps are unknown. Socket outcomes not yet
attempted are distinct from unknown/truncated history. Resolution failures are
shown without claiming a network probe occurred.

UDP and ICMP use the actual existing discovery reports. Silence is not proof of
an open UDP port or an offline host. ICMP has no TCP/UDP port (`port: null`).
Unavailable local probing remains distinct from a reply or no reply.

Detailed TCP history retains at most **50,000 outcomes per run and 30 runs**.
Explicit truncation/unknown states preserve those limits without inventing
negative results. Coverage paging calculates host/port offsets without allocating
the full Cartesian product. Historical/imported scans provide their recorded
positive services only; missing negative evidence stays unknown. Freshness is a
24-hour threshold, based on the recorded task/run timestamp, not a claim of
continuous monitoring. Each new ledger stores its applied central policy snapshot
and revision. Task JSON export does not include this workspace-level ledger;
use encrypted workspace backups to retain it.

## Investigation files

Create a file with explicit hosts, owner, state and review notes. Alternatively,
start from a profile suggestion using its explicitly assigned aliases. Select
**Collect related recorded evidence** to attach related case and alert references.
No causal relationship or attack chain is inferred.

References preserve source ID, host, time, summary and original task ID. Later
alert eviction does not erase the reference snapshot. Collecting a newer
observation of the same case preserves both source/time versions. Cases and available source
scans remain inspectable. Source deletion can make the original evidence
unavailable; the retained summary does not fabricate the missing raw record.
Files retain up to 200 references and 128 history entries. Up to 500 files can be
stored. JSON export contains the review file and reference snapshots, not account
credentials or raw network responses.

## Remediation SLA

Configure severity durations (hours) and escalation interval; preview the resulting
active, overdue and next-day deadlines before enabling. Defaults are critical 4h,
high 24h, medium 72h, low 168h and info 336h. A manual case due date overrides the
severity deadline. Reopened/expired-decision work uses its reopening time; other
work uses first observation time. Accepted risk, false-positive and resolved
cases do not escalate.

The running server checks enabled SLAs approximately every 15 seconds. It emits
an initial breach and up to three escalation levels per case/deadline; deduplication
is independent of alert retention. Old overdue work can enter at its current
escalation level. Delivery still requires an enabled matching webhook subscription
and severity filter. The existing work queue shows effective SLA deadlines without
overwriting manually assigned due dates. The server must remain running.

## Expected-state rules

Select one exact host or one existing asset profile. Declare an allowed TCP port
set, require TLS evidence and/or forbid management ports on assets explicitly
declared internet-facing. Management ports are configurable. Unknown exposure
stays unknown; public IP appearance does not substitute for declared context.

Evaluation uses recorded positive TCP services with linked source scans and
observation times. Cleartext HTTP is positive evidence against a TLS requirement;
a missing certificate alone does not prove a cleartext service. Unknown TLS or
exposure evidence remains explicit. **No observed drift** evaluates the recorded
services only; it never certifies all unobserved ports or current compliance.
Records older than 24 hours are marked stale.

Enabled rules generate `baseline_drift` events through existing alerts/outbox.
Deduplication survives alert eviction. The register is bounded to the first 5,000
results and explicitly reports that limit; narrow enabled selectors/rules when
reaching it. Rules and result tables are searchable and paginated. Findings and
review decisions are not automatically resolved or rewritten.

## Expected inventory reconciliation

Load or paste comma-separated CSV of at most 1 MiB and 10,000 data rows. Required
headers are `external_id,name,address`; optional headers are
`owner,environment,criticality,exposure`. Quoted commas, escaped quotes, quoted
newlines, BOM and CRLF are supported. Context values follow existing profile enums.
Repeat the same external ID with identical context for additional unique aliases.
Addresses are individual IP/DNS hosts, not scan ranges or URLs.

```csv
external_id,name,address,owner,environment,criticality,exposure
example-asset,Example asset,192.0.2.10,Example team,production,critical,internal
example-asset,Example asset,example.invalid,Example team,production,critical,internal
```

Preview shows matching observations and candidate profiles, including unobserved,
unmapped and ambiguous identities. Review all pages before **Import reviewed
rows**. Upsert adds/updates expected entries; replace replaces only expected
inventory. Both preserve raw scans and existing profiles. The import digest binds
the CSV, mode, current inventory, profiles and observed inventory; changed input
or workspace context requires another preview.

Use **Review mapping** to explicitly select an existing profile or create one
from reviewed expected context. Alias conflicts require an explicit profile
merge/split first. Mapping never automatically merges two profiles. Existing
profile context is preserved; newly created profiles receive the imported context.

**Observed outside expected inventory** exposes unmatched observations and missing
owners. Positive TCP/UDP/ICMP evidence can establish an observation; attempted
UDP/ICMP silence alone cannot. Unobserved expected entries do not establish that
an asset is offline or has never been scanned. Observation times and stale flags
remain visible. Registers are searchable and paginated.

## Recovery and APIs

Encrypted workspace backups include assurance configuration, review files,
expected inventory and retained coverage. Restore preserves the **current central
scan policy** so an older backup cannot silently weaken active scope controls.
Restored SLA escalation and expected-state alerts are disabled pending review,
alongside the existing disabled restored automatic jobs.

- `GET /api/assurance`: policy, SLA/deadlines, profiles, investigations,
  correlation suggestions, expected-state results and inventory reconciliation.
- `GET /api/assurance/coverage?task=<id>&host=<filter>&protocol=tcp&port=&offset=0`:
  paged actual endpoint outcomes and ledger provenance; UDP/ICMP also supported.
- `POST /api/assurance/{policy,policy-preview,sla,sla-preview,investigation,
  baseline,baseline-delete,inventory-preview,inventory-import,inventory-link}`.
  Previews do not save state; mutations use the existing transactional store.
- Webhook filters add `sla_breached`, `sla_escalated` and `baseline_drift`.

The existing local origin/session checks apply. `--stdio` configures and evaluates
local data without starting scan, maintenance or delivery workers.

Optional browser verification:

```sh
CUMO_PLAYWRIGHT_MODULE=/absolute/path/to/playwright-core node tests/assurance_browser.cjs
```

The browser uses a temporary synthetic workspace and real compiled stdio APIs.
`CUMO_TEST_BINARY` selects the engine, default `target/debug/cumo`. It starts no
scan or delivery. Rust tests exercise a benign loopback socket separately; no
external assessment targets or ticket destinations are contacted.
