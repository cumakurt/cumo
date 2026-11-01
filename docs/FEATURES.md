# Cumo feature coverage

New compiled runtime: all 62 independent checks and 1,096 recovered definitions have typed Rust source. The portable subset is 571 scan phases and 56 exploit phases, including 31 native scan callback ports. The workbench exposes per-phase preflight/typed structures, offline response evaluation and explicit loopback fixture execution using native TCP/OpenSSL. Unsupported phases carry exact reasons; normal discovery does not automatically execute these PoCs.

Validated passive custom-rule import/export/editing and offline evaluation; immutable per-task custom definitions; portable task backups; searchable/paged reference catalog. Application behavior remains Rust, with the existing HTML/CSS/JavaScript UI. See [RULE-WORKBENCH.md](RULE-WORKBENCH.md) and [VALIDATION.md](VALIDATION.md) for usage and exact current test limits.

## Requested and implemented

- Cumo product branding, binary/project naming, AGPL-3.0-only, Cuma KURT developer details and working email/GitHub/LinkedIn links.
- Project `install.sh`: distribution/dependency detection, Rust release build, `/usr/local/bin/cumo` installation and isolated browser/authentication runtime. Running it again replaces the existing prefix installation without deleting workspace data.
- TCP scope/range/CIDR/exclusions, presets including All (1–65535), bounded/lazy pair processing, queue, one-time scheduling, progress, pause/resume/stop and persistence.
- Host liveness before port scanning (default on): ICMP-first, then open TCP connect only; refused/ARP hints do not invent hosts. Unconfirmed addresses skip the port sweep and stay out of inventory. When HTTP(S) is detected, screenshots are taken before fingerprint and further analysis.
- Scan settings with Pcap and Socket discovery. Pcap is the default: a rate-limited IPv4 SYN scan with Low/Normal/High/Very high speed presets (500/2000/5000/10000 packets per second; Normal is default). Socket mode keeps a high number of in-flight TCP connections. If a raw socket cannot be opened, the task records that and continues in Socket mode. Random scan IP shuffles target order. Service identification and web capture run for every task. Vulnerability checks are controlled by a per-task option that defaults to enabled and runs the complete supported rule set together. Credential auditing still follows its separate task switch.
- Multiple local workspaces under `--data-dir`: create, switch and delete from Settings and the sidebar. Tasks, findings, screenshots and per-workspace settings stay isolated. NVD and Nuclei catalogs are shared. Up to eight discovery scans can run concurrently inside one workspace, and workspaces can scan in parallel; Nuclei execution is serialized process-wide.
- HTTP and HTTPS probing on every open selected TCP port; actual JavaScript-rendered Chromium PNG captures, including self-signed HTTPS and nonstandard ports.
- Asset → port workspace with protocol evidence, vendor/product/version/technology observations, TLS details, optional observed neighbor-cache MAC/OUI data, credential results, screenshots, findings, notes and analysis history.
- Port re-analysis, independent credential-only configuration, evidence export and real endpoint/screenshot links. Dashboard counts, severity rows, navigation, filters and reports perform meaningful actions.
- Mandatory evidence checks and a separate Credential auditing / brute force switch. The twelve reference username/password files are the default bundled source when auditing is enabled and no custom pair lists are supplied. Each profile can be edited, replaced from a text file, or restored to the shipped dictionary for the current workspace.
- SMTP STARTTLS/SMTPS, RDP NLA, SSH, FTP/explicit FTPS and implicit FTPS on port 990, HTTP(S) Basic, HTTP(S) form login (`http-form` / `https-form`), MySQL, PostgreSQL, MSSQL, SMB, SNMP, MQTT and VNC credential adapters with explicit inputs, attempt/delay limits, cancellation, strict audit trust and password redaction. Each adapter stops at an authentication result: no SQL, file share, MQTT subscription, SNMP value retention or VNC framebuffer request. Form login uses a configurable relative path and username/password field names; CSRF tokens and multi-step SPA logins are not supported.
- Exposed-service and observed web/TLS/RDP configuration checks, TLS certificate expiry/hostname-mismatch findings, plus unauthenticated presence checks for repository metadata, Docker/Elasticsearch/Druid/Kong/Jira/Spring Boot Admin/Django debug pages, Apache server status, Spring environment/health metadata, phpinfo, `.env`, `.git/HEAD`, and Redis INFO / Memcached stats. Exploit request bodies are not executed.
- CSV inventory, JSON task export/import, a paged PDF assessment and self-contained HTML reports with selectable templates (`technical`, `executive`, `remediation`). Technical includes scope, services, evidence, findings, credential outcomes without passwords, screenshots and the activity log; executive is cover and summary only; remediation focuses on the finding follow-up table. PDF uses the same HTML. Reports contain the selected task data; source downloads are not offered in About Cumo.
- Append/merge scan from task details (`POST /api/tasks/{id}/append`): previous assets and findings are kept; matching `host:port` services and findings for re-assessed endpoints are upserted; new hosts/services/findings are added. This is Cumo append/merge semantics, not a third-party proprietary append-scan or proxy model.
- Network interface selection (Linux `SO_BINDTODEVICE` for socket discovery / service TCP probes when permitted), optional HTTP(S) proxy for curl web probes and Nuclei (screenshots stay direct), printer exclusion (common printer ports + printer-class deep-assessment skip), tolerant Cumo JSON import (version 1 / bare task arrays), and branded HTML/PDF covers (organization, title, blurb, optional PNG logo). Proprietary third-party task binaries and DOCX Word templates remain unsupported.
- Bulk finding triage (`POST /api/findings/bulk`, up to 100 items) with Findings checkboxes, toolbar actions, `not_applicable` status and `j`/`k`/`o`/`r`/`a` keyboard shortcuts.
- Scan-to-scan comparison for completed tasks, with host/service/fingerprint/TLS and finding deltas plus categorized `meaningful_changes` chips for operator drift review. Missing-host claims are suppressed unless scope and completed coverage match. Finding details include persisted observation and triage history across scans.
- Spreadsheet-safe remediation-plan CSV export for selected findings, including evidence, recommendation, review state and asset context.
- Conservative, balanced and custom credential-audit profiles are enforced by Rust. New audits default to three attempts per service with a two-second minimum delay; protocols can be scoped explicitly. Old task backups retain recorded legacy limits through migration.
- Completed task details show an at-a-glance summary derived from saved scan data. In-app completion notices are automatic; browser notifications are opt-in and request permission only after activation.
- Settings offer English/Turkish language and appearance controls. Interface quality checks are maintained in development validation rather than exposed as an application menu.
- Automatic complete-source NVD CVE 2.0 mirroring at normal startup and from the dedicated **NVD catalog** sidebar page (`#nvd`), with official metadata/SHA-256 validation, incremental year replacement, immutable scan snapshots and a live byte/year/CVE progress log. All source CVEs are retained; only supported application/version/platform conditions become Rust detectors. Platform/OS conflicts (including `os_confidence=conflicting`), ambiguous distro package versions and CPE product aliases demote or match candidates without dropping KEV matches. Findings expose CVSS, optional FIRST EPSS score/percentile, candidate confidence (filterable), related same-host/CVE evidence and advisory references. CISA KEV and FIRST EPSS are fetchable triage signals. Observed ecosystem packages with versions can produce bounded OSV package candidates during assessment. See [VULNERABILITY-INTELLIGENCE.md](VULNERABILITY-INTELLIGENCE.md).
- Identity fusion records `os_confidence` and optional `device_class` from existing banners/products (never OUI-as-OS). Optional directed NetBIOS/LLMNR UDP probes stay opt-in; silence remains unknown. After accepted HTTP(S) Basic/form audit, a bounded same-origin authenticated crawl (≤8 paths, depth 1) may capture additional pages for screenshots; cookie names may be recorded, values are not retained.
- Operations center: recurring scan monitors with change alerts, finding work queue, targeted verification, asset profiles, priorities, TLS certificate inventory, encrypted backup/restore and opt-in HTTPS event delivery. Control and assurance: central scan policy, coverage freshness, investigations, remediation SLAs, expected-state drift and CSV inventory reconciliation. See [OPERATIONS.md](OPERATIONS.md) and [ASSURANCE.md](ASSURANCE.md).

## Explicit gaps

- No complete proprietary product/CVE/PoC database, arbitrary exploit editor/runtime or claim that a version/port establishes a confirmed CVE. Scan comparison reports observed deltas; it does not assert that an asset was deleted when scope or coverage differs.
- HTTP(S) form login and authenticated follow-up do not handle CSRF tokens, multi-step SPA flows, captchas or cross-host sessions. RDP auth-only needs compatible FreeRDP; SSH needs the OpenSSH client and a known host key; encrypted authentication needs trusted certificates. SNMP authentication uses UDP on a port TCP discovery already recorded and does not discover UDP-only agents.
- CVE detection coverage depends on the mirrored/current NVD data and the supported CPE conditions and what banners expose. NVD version candidates can be false positives because of vendor backports or inaccurate banners; compound applicability and OS/hardware packages are not inferred from network responses.
- Hardware manufacturer/OS/NTLM details remain unknown when unsupported or unobserved. OUI identifies an interface registrant, not the entire device; when the registrant matches a curated catalog alias, the UI shows that brand mark beside the MAC/OUI facts without claiming a verified device maker.
- Optional FOFA searches and domain-based subdomain enrichment use request-only credentials and stage results for review before a scan. Remote Cumo servers, license/account flows, marketplace services, AI provider/task-center APIs, proxies and original proprietary file formats remain unavailable without their service contracts. Local append/merge scan and Operations recurring monitors are implemented separately and are not those remote marketplace schedules. The interface offers selectable English and Turkish. UDP, ICMP, IPv6, URL scope, OS hints, mDNS/UPnP, Cumo FID and CDN/WAF observations are available with explicit limits in `docs/ADVANCED-DISCOVERY.md`. Pcap mode remains IPv4 TCP SYN discovery, not a full raw-packet capture stack.
- Browser capture cannot bypass application login forms or inaccessible endpoints. Cross-host top-level redirects are blocked. Capture/dependency failures are visible per endpoint.

Credential adapters, automatic product-specific factory defaults, Accounts classification and precise validation limits are documented in [CREDENTIAL-VALIDATION.md](CREDENTIAL-VALIDATION.md). Factory profiles run only when credential auditing is enabled; live interoperability has not been confirmed in the restricted build environment.

## Nuclei web assessment

New tasks select Nuclei by default, independently of the built-in exposure and
credential switches. The Rust bridge runs an external Nuclei engine on discovered
web endpoints, imports scoped/redacted template matches and records live statistics
and partial/failure status. Settings includes executable and template paths,
managed official/public-GitHub community updates, Balanced/Fast speed presets and
bounded runtime options (rate, concurrency, bulk, retries, host-error skip).
Already-captured HTTP(S) targets skip Nuclei httpx re-probing; redirects stay off.
Headless, DAST, OAST and unsigned community templates require explicit settings;
OAST also requires a pinned Interactsh server URL (public Interactsh is not used).
An optional minimum template severity filters noisy info/low matches before execution.
The integration does not enable every Nuclei protocol or arbitrary executable
extensions. See [NUCLEI.md](NUCLEI.md) for the exact feature boundary and validation.

## Additional discovery integration

Independent Rust profiles extend selected protocol discovery with etcd,
Prometheus/exporters, ZooKeeper, OPC-UA, Ignition, RocketMQ and explicitly selected
SAPControl metadata. Existing discovery gains UDP-only host handling, host/link
observation separation, directed ARP, sourced identity evidence, MX/TXT/CNAME DNS
records and offline SAP instance port preparation. See
[ADVANCED-DISCOVERY.md](ADVANCED-DISCOVERY.md) for activation and bounds and
[AUXILIARY-DISCOVERY-PLAN.md](AUXILIARY-DISCOVERY-PLAN.md) for the approved item map,
validation and intentionally deferred work.

## Default discovery configuration

- Default scan-wizard profile: 1,000 frequent TCP ports and 64 popular/critical UDP
  ports, with both transports enabled and visible dependency/conflict locks.
- Required HTTP, HTTPS, RDP and VNC identification on selected reachable TCP
  endpoints, including read-only scans and arbitrary ports; no mutable off switch.
- See [SCAN-PROFILES.md](SCAN-PROFILES.md) for provenance, scope, UI behavior and limits.

## First-party native web engine · M1 and M2

The Checks step offers **Cumo native web scanner**, independently of Nuclei and extended
native checks. This explicit opt-in performs bounded same-origin static GET discovery,
form/query-input-name inventory and reused per-page cookie/security-policy checks.
Fingerprint inspection and technical reports retain redacted, timestamped coverage;
missing coverage never implies successful remediation. JavaScript execution, login
journeys and injection verification are not implemented in this first milestone.
See [webplan.md](../webplan.md) for the complete program and implementation ledger.

M2 adds opt-in origin-root robots/sitemap discovery, scoped path rules, query/pagination
and endpoint-template budgets, policy-aware identifier masking, matched missing-path
controls and bounded HTTP retry/backoff. Versioned coverage reports expose exclusions
and omissions. **Prepare continuation** opens a new task form from a validated safe
checkpoint; it does not automatically scan. Query values/masked paths are not replayed,
and live stop/crash checkpoint streaming remains a later lifecycle milestone.

M6 starts a typed input inventory: each retained surface records whether every input name
is a `query` or `form` placement. Rows are bounded, validated on import and rendered in the
asset report; a row may never name an input absent from the retained surface.

M6 also adds an explicit opt-in query verification ledger (`reflection_checks`, default
off; 1..8 insertion points). For retained GET query inputs it issues bounded native GET
baseline/control/test requests with distinct benign markers and records status, body hash,
length, complete-response state and an evidence hash. Reflection is only `unconfirmed`;
unstable baseline/control is `inconclusive`; `confirmed` is not produced or accepted in
this increment. This is evidence-oriented reflection observation, not XSS, SQL injection or
any vulnerability detection. Probe requests and bytes count against the run and maintenance
budgets, omissions are explicit, and the UI renders escaped EN/TR confidence labels. The
pure rerun API re-evaluates a row from fresh observations. No clear-text bodies or marker
values are retained.

The first M7 detector family is an independent opt-in reflected-markup check
(`markup_checks`, default off; 1..4 insertion points). For eligible GET query inputs it
sends a stable baseline/control pair and two independent benign balanced-element probes,
then confirms only when both exact payloads appear verbatim as HTML element markup in a
conservative context classifier and both responses match the baseline status. Escaped,
attribute/quoted, script/style/raw-text, comment, CDATA and single-marker reflections stay
unconfirmed. A confirmed row means reflected HTML markup only; script execution, XSS and
SQL injection are not established. Confirmed rows become low-severity web findings with a
CWE-79 reference and an explicit non-execution caveat. Payloads and bodies are not retained,
and the disabled default keeps report/config wire output unchanged.

The second M7 family is an independent opt-in SQL error-signature check
(`sql_checks`, default off; 1..4 insertion points). For eligible GET query inputs it sends
a stable baseline/control pair and two independent syntactically inert SQL-metacharacter
probes, then confirms only when both probes share one stable response class and produce
the same bounded database error-class signature while the controls carry none. Echoed
input without a signature, one of two signatures, unstable controls and incomplete or
encoded responses stay unconfirmed. A confirmed row means a stable SQL error-signature
reflection only; injection, exploitation and data access are not established. Confirmed
rows become low-severity web findings with a CWE-89 reference and an explicit
injection-unverified caveat. Payloads, matched text and bodies are not retained.

The execution-backed XSS family is the first opt-in check that proves script execution
rather than markup (`xss_execution_checks`, default off; 1..4 insertion points). Matched
baseline/control pages are fetched through the pinned native transport, then two independent
inert payloads (attribute-break and tag-context) are executed in a freshly launched isolated
Chromium renderer. Each payload only calls a bounded `cumoXss` marker oracle; it reads no
cookie, storage value, DOM text or page data and sends no external request. The renderer may
load only the one scoped same-origin probe URL and bounded same-origin subresources; POST,
workers, popups, downloads, permission prompts, redirects and cross-origin requests are
denied by the existing egress restriction and handler. A reflected row confirms only when
both payloads are verbatim in executable contexts, both markers fire, and the marker-free
control pair is stable and identical; a non-reflected row confirms `dom_executed` only with
the same two-marker and control rules. CSP-blocked, escaped, attribute-only, one-of-two,
unstable, non-200, encoded, truncated, timed-out and renderer-failure cases never confirm.
Confirmed rows become medium-severity CWE-79 findings with an explicit "inert marker, no
data extraction or exploitation" caveat. Payloads, bodies and cookies are never retained.

The first M8 family is an independent opt-in role/object authorization-expectation
check (`authorization_checks`, default off; 1..8 checks). It is valid only with at least
two distinct session references and without a static checkpoint. Operators declare
explicit object expectations: a retained GET path, either `allowed_roles` or
`denied_roles`, and an optional `contains` success marker. Nothing is inferred and no
object id is guessed. Each declared (expectation, role) pair receives at most one bounded
GET through the existing authenticated transport. Classification is strict: a denied
role that receives a login form, 401/403 or a login-page marker is `denied_observed`; a
complete 200 whose body differs from the anonymous/login baseline and carries the
declared success marker is `unexpectedly_allowed`. Identical login/error pages, identical
bodies to the anonymous baseline, redirects and incomplete/encoded responses are never
evidence. A confirmed expectation violation becomes one finding with stable
origin/path/role identity, conservative severity and an explicit unverified-access
caveat (CWE-285 or CWE-862). No body, secret, cookie or session id is retained.

An independent `bfla_checks` opt-in (1..8 expectations) verifies operator-declared BFLA
endpoint/method expectations over GET: one or two allowed roles, one denied role and a
unique marker per role. A violation is confirmed only when an allowed role proved the
endpoint and the denied role received a complete 200 carrying its own marker with a body
different from the anonymous and login/error baselines. Missing allowed-role proof or an
identical login/error page never confirms. Confirmed rows produce a medium CWE-285/639
finding with an explicit "expectation violation, not access proof" caveat. POST
expectations, mass assignment and workflow ordering remain engine-blocked because the
scanner's authenticated transport is GET-only.

Optional BOLA/IDOR object fixtures extend the same expectation model (no parallel model).
Each expectation may declare up to eight objects with a stable operator `object_id` label
(never an inferred id), the `owner_role` and a unique per-role object marker. Validation
bounds and de-duplicates labels and markers, requires an owner marker and a marker for
every declared role, and keeps the path a retained GET surface. The scanner sends the
owner GET first, then at most one bounded GET per declared non-owner role. A non-owner
`unexpectedly_allowed` violation requires **all** of: a complete 200; a body different
from the anonymous baseline and any observed login/error baseline; the role-specific
object marker verbatim; and prior owner proof (a complete 200 carrying the owner marker).
If the owner never proved the object, the non-owner result is `unassessed`, never a
violation. Identical login/error pages and response similarity are never evidence. No
POST, object creation, state change or mass-assignment probe is sent. Object findings are
at most medium severity, include the redacted object label/role/hashes (never the marker
or body) and reference CWE-285 and CWE-639 with an "expectation violation, not proof of
data access" caveat. Mass assignment and workflow-ordering tests remain planned (M8
continuation).

Two SQL differential opt-ins extend the error-signature family: `sql_diff_checks` confirms
only when the same true/false class separation reproduces across two independent rounds
with identical baseline/control, and `sql_timing_checks` confirms only when delay/no-delay
separation reproduces twice within a strict threshold and jitter rule. One slow or one
differing response never confirms; data extraction is not attempted and is not claimed.

Four further M7 families share the same opt-in, GET-only shape and never claim exploitation:
`traversal_checks` (two traversal-shaped probes confirmed only by one stable known
sensitive-file signature in both tests), `template_checks` (both probes must reflect the
evaluated `49` token with no raw echo), `nosql_checks` (one stable NoSQL/XML error-class
signature absent from controls) and `ssrf_checks` (one stable metadata-endpoint fingerprint
after host-shaped query values; no external request is ever sent). Each family has an
independent default-off control and 1..4 limit, an escaped ledger panel, and low-severity
findings with CWE-22/1336/943/918 references and explicit "not verified" caveats. Like the
markup and SQL families, a reflected probe, a single matching test, unstable controls,
login/error pages and incomplete responses never confirm.

Six W4 families close the remaining injection gaps under the same conservative rules.
`command_checks` confirms only when two inert shell-metacharacter probes produce one
stable command-engine output class with one shared body hash and controls do not.
`ldap_checks` and `xpath_checks` use two interleaved rounds and confirm only when the same
stable directory-XPath-class or result-differential signature reproduces twice.
`crlf_checks` confirms only when both percent-encoded CRLF probes inject the same bounded
response header. `xxe_checks` requires an explicit XML endpoint fixture and confirms only
local entity expansion, never external entities, network calls or file reads.
`stored_xss_checks` requires an explicit write/read fixture with an approved one-use
permit and either successful restoration or a disposable declaration; two inert payloads
are written, read back and executed in the isolated browser, and a failed restoration is
never confirmed. Each family is independently default-off with a 1..4 ceiling, has a UI
ledger with EN/TR labels, and produces one low-severity finding (CWE-78/90/643/113/611/79)
that states it is not exploitation proof. Every payload, body, marker and header value is
kept out of the report.

When extended checks are enabled, HTTPS endpoints also receive one bounded ALPN probe
(`native_http2`). It records `h2`/`http/1.1` selection without sending application bytes:
an `h2` selection is `http2_capable_unassessed`, never a claim of working HTTP/2, and no
HTTP/1.1 bytes are written on that socket. HTTP/2 framing and HTTP/3 remain unimplemented.

### Native web API inventory (M3)

- Shared bounded Rust contract parser for OpenAPI 2/3 JSON, GraphQL introspection and a
  conservative SDL subset, WSDL 1.1/2.0 abstract interfaces and OpenRPC 1.x descriptions.
- Offline contract preview in Checks and explicit application to the task; preview/apply
  never queues a task. Stored catalogs contain input names/type/constraint summaries,
  example kinds and enum counts, not example/default/enum/pattern values or server URLs.
- Already-fetched supported contract responses feed the same inventory. Local JSON
  references are bounded and cycle checked; encountered remote refs/XML imports are counted
  without fetching. YAML, composed JSON Schema resolution and full GraphQL SDL are not claimed.
- Extra API GET discovery defaults off. Only complete declared-public OpenAPI GETs with
  no body/required unbound inputs and compatible origin are eligible. Template paths use
  explicit operator paths; existing scope/path/action/robots/template/request budgets apply.
- Reports show not-assessed reasons, each redacted concrete binding and response observations
  separately. Partial template coverage remains partial. POST/mutation/SOAP/RPC invocation,
  role inference and vulnerability verification are not implemented by this milestone.
- Existing ephemeral role/GET import reuses the parser and preserves the full typed catalog
  alongside its explicit role checks. External/unknown servers and required inputs are not
  silently converted into GET paths. Technical HTML/JSON reports, import and restart retain
  the inventory. API-only frontier jobs are not serialized as blind continuation paths.

### Native web browser discovery (M4)

- Opt-in Chromium/CDP discovery follows bounded document states and visible link/button
  interactions, including history and hash routes. Same-origin frame/shadow DOM inputs,
  links and forms are inventoried without submitting forms.
- Browser-wide Fetch interception routes document/script/style/fetch/XHR/worker GETs through
  the same pinned Rust HTTP/TLS transport and interface binding. Browser-supplied cookies,
  authorization and other custom request headers are not forwarded. Non-GET methods and
  out-of-scope targets never reach the target through this mode.
- Child-only Linux seccomp restrictions deny non-UNIX sockets and alternate descriptor/
  io_uring paths, with no direct-browser fallback. Chromium's own sandbox remains enabled;
  discovery also disables Chromium DNS resolution. Screenshot/PDF modes keep their existing
  behavior. Kernel constants cover Linux x86_64/aarch64; runtime validation here is x86_64.
- One discovery browser runs per Cumo process. An independent watchdog checks aggregate
  process-group RSS/CPU, deadline, process count and profile storage, terminates the group
  on limits, and remains active while a scan callback waits. RSS is an observed threshold,
  not a hard cgroup memory ceiling. Normal exits/errors/cancellation remove the private throwaway profile; abrupt crash recovery remains M12.
- Browser mode shares the page/request/depth/query/template/path/robots/time budgets;
  assets count as collected responses. Total body data can be raised to 8 MiB and individual
  resources to 2 MiB. Static mode and existing protocol-workflow limits remain unchanged.
  Bounded retries count attempts/bytes and retain the final response when no retry fits.
- Reports preserve per-state DOM hashes, virtual routes and parameter names, per-event
  source/context/outcome, actual HTTP attempts, context-bound cache replays, omitted work and
  CPU/RSS metrics. Each retained HTTP observation must match a collected page. No raw DOM,
  input values, query values, session headers or response dumps are persisted in workspace evidence.
- Browser state/HTTP evidence survives workspace export/import/restart and technical HTML;
  the EN/TR asset view renders state/event coverage separately from vulnerability findings.
  A response or client state does not prove an authorization/injection flaw.
- WebSocket messages, service-worker offline-cache semantics and browser-recorded login
  replay remain unassessed. Registrations/worker requests and socket attempts are separate events.
  Encoded or ambiguous responses are not executed, CSP is preserved, and large structured
  responses disclose the existing 32 KiB contract-parser boundary. Browser jobs do not
  become static resume checkpoints; live state/session persistence remains M12.

### Web security workspace

- Dedicated **Web security** navigation combines Cumo native web checks/policies, web
  exposure rules, Nuclei HTTP/TLS/headless matches and web-endpoint TLS/advisory candidates.
  Conventional port numbers and titles alone do not classify unrelated protocol findings.
- Source/assessment type/task/severity/status/confidence/search filters, scoped summary
  counts, 50-row pagination and responsive light/dark EN/TR layouts reuse the application
  design and inspection flow. Existing review decisions update the original finding.
- Filtered CSV exports include every matching row across pages, preserve original evidence/
  confidence and use existing formula escaping. No new scan or target request is triggered
  by navigation, filtering or export. Scan preparation still requires the normal review.
- `/api/state` derives `web_finding_contexts` per task. Contexts are not duplicate findings
  or stored workspace/export fields; restart/import recomputes them from existing records,
  rule snapshots and observed web endpoints.

### Dedicated web scan page

- **Web scan** is a separate navigation page (`#web-scan`) with its own v2 launcher, live
  flow, findings explorer, analysis and web-report exports. It is distinct from the
  ordinary network scan form and from the Web security register.
- The launcher accepts an optional **scan name** (at most 120 characters) and one or more
  targets typed one per line, or separated with commas or semicolons. **Load target file**
  reads a local `.txt`/`.csv` file in the browser only: the file is never uploaded or sent
  anywhere, binary/NUL content is rejected, blank lines are trimmed, duplicates are
  removed and the list is capped at 1,000 targets (1 MiB and 1,000 lines per file). A live
  counter shows the parsed target count. The launcher also exposes a scheme (`auto`,
  `http`, `https`), an optional port, an optional **Nuclei** switch and a **scan profile**.
- Profiles are policy presets: `full` enables every detection family that needs no
  operator fixture, `discovery` runs crawl and path discovery only, and `headers`, `xss`,
  `sqli`, `sql_diff`, `sql_timing`, `traversal`, `template`, `nosql`, `ssrf`,
  `xss_execution`, `command`, `ldap`, `xpath` and `crlf` enable their single family. A
  compact policy card shows the selected profile and chips for every enabled family.
  Stored-XSS and XXE fixtures remain separate opt-ins.
- There are **no operator limits** in the launcher: page, request, depth, body and time
  inputs were removed. Scans keep internal safety ceilings and can be stopped at any time.
  Crawling always completes before detection begins; detection consumes the crawl
  inventory.
- **Preview** calls `POST /api/web-scan/prepare` with
  `{name?, targets, scheme, port, nuclei, profile}` and shows the scan name, target count,
  effective targets and ports, profile with enabled families, crawl and path discovery,
  Nuclei state and warnings. Preview never contacts the target. **Start web scan** performs
  the same prepare call and posts the returned `request` unchanged to `POST /api/tasks`;
  backend validation messages are shown as-is and the UI never fabricates a task payload.
- Scope is bound to the prepared target set and origin. The page does not widen the target
  set or reuse an unrelated task's scope. Nuclei is optional and off unless selected; when
  enabled, template matches are recorded with their own source tag.
- Once a web-scan task exists it is selected automatically and can be changed from the
  task picker. Created task ids are remembered per workspace (bounded to the last 50) in
  local storage, so custom names survive reloads without the default `Web scan ·` prefix.
  Workspace changes reset that list from the new workspace's own key.
- The live area polls the existing state endpoint every two seconds only while the page is
  visible and the task is queued, running or paused, and stops on completion, failure,
  cancellation or hidden visibility. It shows a phase timeline (`Queued → Crawling →
  Detection → Completed`) with an active step, elapsed time, a checked/total probes ratio
  bar, discovered HTTP page and request counters where reported, and Cumo/Nuclei finding
  counters. A bounded live feed lists the latest 10 findings, newest first, and opens the
  existing finding inspection. Missing fields show **Not reported yet** instead of a
  fabricated zero. Existing task actions provide pause, resume and stop. Unfinished,
  partial, limited, cancelled, interrupted and failed scans are labelled as partial;
  recorded evidence is never presented as complete coverage.
- The findings explorer reads the selected task's recorded findings across every target in
  the task and with the scan name. The source badge is derived from the recorded finding
  type: `nuclei_template_match` is **Nuclei** and first-party `web_*` types are **Cumo
  engine**. Search, source, severity, review-status and rule/family filters, sortable
  columns and 25-row pagination operate on local records only. Row activation opens the
  existing finding inspection/triage dialog and keeps its review actions. The analysis
  panel groups counts by source, severity and rule/family and lists the highest-severity
  open items; navigation and filtering issue no scan or network write.
- **HTML report** and **PDF report** call `/api/report.html` and `/api/report.pdf` with
  the selected task and `template=web`, keep the workspace header and error handling of
  the existing report flow, use web-scan-specific filenames and label the output as a
  web-scan report. Both languages (EN/TR), escaped dynamic values and the responsive
  light/dark layout (including 900 px and 700 px breakpoints) reuse the existing
  application design.

### Temporary verified sessions (M5 foundation; integration in progress)

- The existing authenticated role tool now collects with Rust, pins the observed address
  and task interface, and verifies HTTPS chain and DNS/IP identity before sending session
  values. Raw Authorization/Cookie roles remain supported; curl is no longer its collector.
- Workspace-owned memory-only sessions accept explicit scoped GET and form/JSON POST
  programs, JSON/header/hidden-input token extraction, cookie rotation, bearer variables
  and required response assertions. HTTP 200 or a login form does not establish success.
- Public references work only with the bound role/origin/path and live observed context.
  Expiry, revoke, Store shutdown/drop, source-task deletion/rerun/stop and backup replacement
  invalidate them. Restart leaves historical references unassessed, never anonymously
  substituted as a successful session. A separately configured anonymous control may run.
- One operation budget covers maintenance and collection; response framing and unknown
  byte reserves are explicit. No automatic redirects, proxy bypass or blind mutation retry.
  Public-only metadata, EN/TR controls and escaped reports reuse the existing role UI.
- Static discovery accepts up to three live references for one explicit URL/TCP port. An
  anonymous baseline and separate role frontiers/API inventories share all configured
  budgets, including identity assertions, explicit refresh and failed-byte reserves.
  Page, API response and finding identities retain role/reference/generation evidence.
  Robots/sitemap metadata remains anonymous. Protected GET declarations require explicit
  API discovery and a live selected role; responses do not prove authorization correctness.
- The wizard loads public session metadata, preserves selected roles and disables conflicts
  without replacing choices or increasing budgets. Missing references never receive an
  anonymous authenticated fallback. Earlier evidence remains dated and explicitly historical.
- The same references work with isolated browser discovery. Every role gets a fresh
  incognito profile, generation-bound states/events/cache and identity checks before
  states, snapshots and cache reuse. Native verified transport collects admitted GETs;
  browser-added credentials and mutation requests are not forwarded.
- Browser state/event/interaction and sampled CPU allowances are shared across anonymous
  and role contexts. The independent watchdog also observes the session's earlier expiry.
  Explicit localStorage/sessionStorage seeds and authoritative cookie projection remain
  in memory; HttpOnly, Secure, SameSite, paths and expiry are preserved. Raw imported
  cookies default to HttpOnly because header values do not establish JavaScript access.
- Refresh invalidates the current browser context before new-generation collection.
  Existing pages retain their exact generation; no old DOM or cache becomes new coverage.
  A fresh renderer restarts at the scoped seed with current variables/cookies when the
  shared state/event/interaction/CPU/HTTP/body/time allowances and original session lifetime
  permit. Unique path/query/template limits remain cumulative. Catch-all controls are
  recollected in the new generation; old control signatures are not reused. Version-3 browser
  context summaries preserve generation/state ranges and cumulative counter validation.
  Optional private `browser_journey` programs add one to six typed navigation/click/fill
  steps and required initial/per-step URL/DOM checkpoints. CSS targets must be unique and
  rendered; bounded same-origin frame/open-shadow locators are supported. Native identity
  checks guard each primitive and checkpoint. Failed, ambiguous, hidden or unsupported
  targets stop later steps without a generic-interaction fallback. Instructions/values stay
  in memory; version-4 public evidence retains only checkpoint/state/generation outcomes.
  Refresh restarts at the initial checkpoint using current variables. All existing limits
  remain cumulative and values are not silently increased. Browser-added credentials,
  browser POSTs and form submissions remain blocked. Browser-recorded login and broader
  mutation-aware replay remain M5 work.
- Session creation also accepts a finite private `browser_login` program with one-use
  exact-path form/declared JSON POST permissions. The native jar, verified transport,
  bounded resource budgets and final protected-GET assertion remain authoritative.
  Browser headers are not forwarded; the native binding supplies POST Origin. Unknown
  fields, workers and mutation retries are blocked.
- An operator-driven live recorder builds that program interactively: start, preview the
  isolated renderer, navigate/fill/click/submit through the same typed primitives and
  one-use permits, then finish. Commands carry the exact sequence the operator observed, so
  duplicate clicks, stale tabs and late replies are rejected. Preview pixels, locators and
  typed values stay in memory; public state shows only step/request/byte counters and the
  recording state. Finish destroys the renderer and proves the protected GET before the
  session becomes ready; a separate explicit replay re-runs the verified program in a fresh
  renderer. Cancel, revoke, task deletion and expiry stop the recording without retrying a
  mutation. Declared login/refresh steps may add bounded custom authentication headers and
  nested typed JSON POST bodies; browser responses can yield declared bearer tokens and
  POST permits accept plain-field multipart bodies. File uploads and general
  mutation-aware journeys remain open.
- Browser execution profiles preserve the default Bounded limits (8 states, 16 interactions,
  64 attempts). Explicit Workflow allows 32 states, 32 interactions and 256 HTTP attempts;
  entered values, 30-second/20-CPU-second/8-MiB/32-page boundaries and origin backoff remain
  unchanged. Allocation reserves known state/interaction/native-assertion needs for later
  roles, then distributes spare allowance. Declared steps in Workflow use their finite
  program bound independently of discovered-link recursion depth. Public scalar minima,
  profile provenance, EN/TR shortages and incompatible-profile keyboard locks are visible
  without exposing private instructions. Low budgets retain explicit partial outcomes.
- Limits and API examples: [DETECTION.md](DETECTION.md#authenticated-browser-discovery).
  This increment does not complete M5.
