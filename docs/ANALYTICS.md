# Analysis workbench

Open **Operations → Analysis** (`#analysis`). The module uses the current local
workspace state; it does not initiate scans, contact targets or fetch intelligence.
All calculations run locally with the existing embedded HTML/CSS/JavaScript UI.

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
- **Evidence quality:** explicit identity/version denominators, web endpoints,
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
