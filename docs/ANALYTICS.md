# Analysis workbench

Open **Operations → Analysis** (`#analysis`). The module uses the current local
workspace state; it does not initiate scans, contact targets or fetch intelligence.
Calculations use the existing embedded HTML/CSS/JavaScript UI and a read-only local
workspace endpoint for saved-observation correlation.

## Views and interactions

- **General analysis:** responding targets, unique TCP/UDP endpoints, open findings,
  distinct CVE identifiers and KEV-referenced observations; severity and service
  distributions; prioritized targets; the latest twelve task observation summaries.
- **Attack surface:** responding port distribution; structured products, vendors,
  operating system hints and technologies; a host × port matrix; a paginated
  register of every observed endpoint. TCP cells open existing port evidence;
  UDP cells open asset discovery evidence.
- **Findings analysis:** evidence classes, review decisions and a paginated finding
  register with severity, CVE/CVSS, KEV references, confidence and evidence inspection.
- **Evidence quality:** scoped saved-observation correlation, followed by explicit
  identity/version denominators, web endpoints,
  screenshot and collection errors, accepted credential observation counts,
  UDP/ICMP records, Nuclei engine errors and assessment-disabled task counts.

Use task scope, recorded-time window, port, review state and severity filters.
The global search selects target context using host text, task names, ports,
structured service/product identities, tags, notes and finding titles/CVEs.
Service bars populate search; port bars set the port filter; severity bars select
open findings of that severity; review bars select a review state. Reset clears
all analysis filters and search. Tab arrows, Home and End support keyboard navigation.

CSV export includes every scoped endpoint and finding, including records beyond
the visible page. It applies the existing spreadsheet formula escaping. It excludes
credential values, usernames, banners and raw response bodies.

## Counting semantics

Targets are keyed by recorded host text. A DNS name and an IP address are not
assumed to identify the same machine. A finding can refer to a target missing from
the asset inventory; it remains visible without being labeled as responding.

Endpoint identity is `(host, transport, port)`. Only recorded TCP services and UDP
probes with `responded` status count as observed endpoints. Unknown, unanswered and
failed UDP probes are collection signals, not open services. For repeated scans,
the newest endpoint record supplies its fingerprint, screenshot and audit counters.
The total is a **historical union**, not an estimate of current availability: absence
from a later scan does not prove removal.

Finding identity includes host, port, the stable finding ID (rule ID fallback for
records lacking one), evidence class and CVE. The newest record supplies triage
state and evidence. Nuclei IDs encode endpoint/path/template/matcher identity, so
separate matches from the same template remain separate. A resolved latest record
is excluded from open counts, while its older task remains available in history.

Record ordering and date windows use task completion time, falling back to creation
time. Endpoint timestamps therefore mean the associated recorded scan time, not
an independently measured per-port observation timestamp. Seven, thirty and ninety
day windows use the browser clock. Task history and UDP/ICMP/task error counts use
the selected task/time window; endpoint and finding charts also apply target search
and port filters. Review/severity filters affect findings, not endpoint inventory.

CVE candidates, built-in exposure observations and Nuclei template matches remain
separate evidence classes. KEV is a reference, not proof of exploitation. The UI
does not invent a composite risk score, confirmed vulnerability or network coverage.

## Validation

```sh
node tests/analysis_contract.cjs
node tests/ui_contract.cjs
CUMO_PLAYWRIGHT_MODULE=/absolute/path/to/playwright-core node tests/ui_browser.cjs
cargo fmt --check
cargo check --locked --offline
cargo build --release --locked --offline
```

The optional browser runner uses an externally provided Playwright installation
and the bundled synthetic sample. It intercepts requests, starts no scans, and
writes screenshots to a fresh temporary directory. It exercises analysis tab
navigation, filters, port/finding drilldowns, CSV download, mobile layouts and
Turkish/dark appearance. Application runtime dependencies are unchanged.


## Saved-observation correlation

Open **Analysis → Evidence quality**. The first panel summarizes the current
selected endpoint scope. Calculate the report to group saved endpoints by port,
compare repeated recorded TLS certificate and SSH host-key fingerprints, inspect
confirmed protocols outside a limited default-port profile, and summarize recorded
accepted audit attempts without usernames or credential values. Expand a group and
open its source link to inspect the existing endpoint evidence. Export the redacted
report as JSON when needed.

Calculation uses the local read-only `/api/native/saved-analysis` endpoint. It
contacts no target and changes no saved task. Workspace/filter changes invalidate
the displayed report; loading and calculation errors are explicit. Scope, display
limits, omitted duplicate history, unmatched selections and same-time source choices
remain visible. DNS/IP aliases and TCP/UDP endpoints remain separate. Equal latest
timestamps keep the first selected source and report ambiguity.

Fingerprint equality does not prove device identity or cloning. Nondefault ports
are inventory context, not a policy violation. Audit counts describe saved accepted
attempts, not unique or currently valid credentials. Unsupported data cannot establish
a clean assessment. The report excludes usernames, credential values and raw errors.


## Protocol metadata follow-ups

JDWP capability advertisements, NDMP filesystem capacity advertisements and SMTP
port context use the existing endpoint protocol evidence view. Open the source
endpoint from the analysis register to inspect their structured fields alongside
prior version/host evidence. A later denied, unsupported or incomplete query keeps
its own unassessed result and does not erase the earlier successful observation.
JDWP flags describe advertised capabilities without executing them. NDMP capacity
fields marked unsupported are absent rather than zero. SMTP ports outside the
limited profile remain inventory context. These informational records do not become
vulnerability findings solely because an advertised capability or alternate port
was observed.


## Recorded states and time-offset advertisements

The existing saved-observation correlation panel now contains six source-linked
sections. **Recorded port states** adds explicitly selected saved UDP unknown,
closed and error observations alongside recorded TCP service/responding UDP states.
Unanswered UDP ports are available in the port filter and global analysis search;
they never increase responding/open endpoint counts. They are historical collection
observations, not present-day availability or securely closed verdicts.

`POST /api/native/saved-analysis` accepts optional `state_endpoints` selectors in
addition to `endpoints`. The combined request retains the shared 10,000-selector
and body-size limits. State-only records are excluded from the responding reverse
index, fingerprint and credential summaries. Source indexes address the combined
selector order; unmatched selections, latest-record ambiguity and omitted history
remain explicit. Existing clients can omit the new field.

**Recorded clock-offset advertisements** summarizes unique supported observed HTTP
Date differences from the original request start. Signed median/minimum/maximum
are descriptive for the selected saved endpoint records. Request timing, network
and caching effects are not resolved; no trusted clock, current drift,
synchronization, device identity or vulnerability verdict is made. Other protocols,
ambiguous/malformed/missing data remain unassessed. Each displayed record links to
its source. Both added sections are included in redacted JSON export and initiate
no scan, credential attempt, clock update or workspace mutation.

Fresh SNMP UDP audit metadata remains attached to its existing UDP discovery
source. Open the source asset's discovery evidence to view typed profile statuses
and bounded metadata records. Accepted-attempt counts contain no username or
community value. Projection omissions and failed/unsupported profile coverage are
explicit; no separate navigation entry is added.
