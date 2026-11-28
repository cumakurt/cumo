# Cumo

Cumo is a local network inventory, security assessment and web testing workbench for Linux. Its scanner, API, storage, reporting and developer tools are written in Rust. The browser interface is embedded HTML, CSS and JavaScript; there is no frontend build service or Python runtime dependency.

[Türkçe](README.tr.md) · [License](LICENSE) · [Bundled data and provenance](resources/README.md)

Cumo runs as one process for one local user. It binds to loopback and stores workspace data locally. Use it only for systems you are authorized to assess. An observation, version candidate or incomplete check is not proof of a vulnerability or a secure system.

## Interface gallery

The screenshots below use synthetic documentation data (`192.0.2.0/24` fixtures). They are not evidence from a live assessment. Assets live under [docs/readme/](docs/readme/) and can be regenerated with `tools/readme-screenshots.cjs`.

![Operation overview with synthetic assets and findings](docs/readme/overview.png)

![Findings and exposure triage](docs/readme/findings.png)

![Asset inventory](docs/readme/assets.png)

![Web security register](docs/readme/web-security.png)

![Reports and exports](docs/readme/reports.png)

![Turkish overview](docs/readme/overview-tr.png) · ![Dark theme overview](docs/readme/overview-dark.png)

Also captured: [Scan tasks](docs/readme/tasks.png), [Web scan launcher](docs/readme/web-scan.png), [SMB scan](docs/readme/smb-scan.png).

## Install and start

Requirements: Linux, Rust **1.94+**, Cargo, a C linker, OpenSSL development libraries and the system OpenSSL crypto/TLS libraries. The installer checks and can install distribution packages. Chromium is required for web screenshots, browser discovery and PDF generation. Optional features use additional tools described below.

```sh
./install.sh --dry-run
./install.sh
sudo cumo --open
```

The managed installation uses `/usr/local/cumo`. The installer requires root and re-executes itself through sudo, so it can be started from your regular shell. Cumo also runs as root, and `/usr/local/bin/cumo` plus the whole `/usr/local/cumo` tree are owned by `root:root` (`0755` binary, `0750` data directory). A re-run normalizes ownership of an existing installation without touching its contents. `--dry-run` changes nothing and therefore needs no privileges. Updates preserve workspace data. Preview installation changes first:

```sh
./install.sh --no-system-packages --prefix /opt/cumo
```

Build from source:

```sh
cargo build --locked --release --bin cumo
./target/release/cumo --data-dir "$HOME/.local/share/cumo" --open
```

`--offline` also works once Cargo dependencies are cached. No Node package installation is needed to build or run the product.

CLI options:

- `--bind 127.0.0.1`: loopback IPv4 or IPv6 only.
- `--port 8362`: local UI/API port; `0` selects a free port.
- `--data-dir PATH`: workspace root; default `/usr/local/cumo`.
- `--open`: open the browser after startup.
- `--stdio`: newline-delimited JSON API without the HTTP server, scheduler or background feed workers.
- `--update-nvd`: update the NVD mirror.
- `--build-vendor-catalog DIR` / `--check-vendor-catalog DIR`: import or verify metadata from an explicitly supplied vendor directory.
- `--help` / `--version`.

The shared NVD mirror lives under `/usr/local/cumo/nvd`, independently of `--data-dir`. Initial feed download is not a prerequisite for starting a scan: each scan uses an immutable available intelligence snapshot and records missing catalog coverage.

## Navigation and daily work

The interface has 23 destinations, grouped by task:

- **Workspace:** Overview, Tasks, Web Scan, Findings and Assets.
- **Investigate:** SMB Scan, Analysis, Network, Web Security, Web, Screenshots and Accounts.
- **Operate:** Operations, Assurance, Reports and Activity.
- **Reference:** Rules, NVD, Icons, Capabilities and Services.
- **Settings and About** are available from the sidebar footer.

SMB Scan is an independent share scanner with its own stored reports and evidence; it does not create workspace tasks or assets. Web Scan is the web assessment launcher. Web Security reviews web findings; Web lists observed web resources. Analysis includes saved protocol analysis and Active Directory evidence, and every scan type has one place under Workspace: Overview, Scan tasks, Network scan, Web scan, SMB scan and Active Directory scan, with the Overview repeating all four launchers. These views retain access to existing task and asset records. Existing hash routes and the AD route alias remain supported.

Shared typography, spacing, status labels, forms and inspection panels use Cumo's design system and custom circuit symbols. English/Turkish, dark/light/system theme, compact density, a collapsible sidebar and a narrow-screen navigation drawer are available. The command palette opens with Ctrl/Cmd+K. Task scope remains visible; view filters survive in-session back navigation, while saved views and column preferences use browser storage.

Service identities use local SVG protocol graphics on neutral surfaces, with distinct common-service symbols and compact labels for other protocols. Structured product identification retains its catalog logo; port numbers alone never select a brand.

## Normal network scans

Scan tasks starts every scan type: the four-step network wizard, the dedicated Web scan, the standalone SMB scan and the read-only Active Directory assessment. Each capability card keeps its scope and credential fields in the same place, and the full launchers remain available on their own pages.

The four-step wizard configures scope, discovery, assessment and review. A normal scan enables vulnerability assessment, Nuclei and the read-only extended protocol checks by default. Credential auditing, AD follow-up and intrusive advanced workflows require explicit selection. Extended protocol checks add bounded read-only protocol assessment; the mutation, secret-extraction, execution, disruption, fuzzing, exploit and brute-force classes stay explicit opt-ins and remain visible as switches. Service identification is part of discovery and cannot be disabled through obsolete protocol-detection switches.

Targets accept IP addresses, hostnames, ranges, CIDRs and HTTP(S) URLs. URL scheme, explicit port and path remain part of scope. After exclusions, a task permits at most **65,536 target identities** and **65,535 TCP ports**. Hostnames are resolved and pinned; resolved exclusions are enforced. IPv4-mapped IPv6 literals (`::ffff:x.x.x.x`) are canonicalized into the IPv4 interval list so an IPv4 exclusion cannot be bypassed. Link-local IPv6 requires an interface; Cumo does not enumerate an IPv6 subnet implicitly.

The Default profile contains 1,000 TCP ports only; UDP discovery is never enabled by a port profile. UDP probing is a separate explicit opt-in, bounded to 128 selected ports, and only a reply correlated with the sent protocol query is reported as a response. An opaque or unmatched datagram remains an **unverified** observation and never marks a host alive. Other profiles cover web, databases, enterprise/AD, Windows, remote access, storage, virtualization, containers, mail, data and observability services, or custom ports. UDP silence remains **unknown**.

### Liveness before TCP port scanning

With host liveness enabled, Cumo resolves targets, confirms responsive hosts, and then runs ordinary discovery and the full TCP port sweep on confirmed hosts. It races ICMP with up to four selected TCP sample ports; explicit URL ports are respected. The first valid positive cancels the remaining probes and queued pacing waits. Hosts are processed concurrently and unconfirmed hosts receive bounded retries.

A TCP refusal/reset, ARP/neighbor entry or unrelated packet does not mark a host alive. ICMP replies must match source, identifier, sequence and a fresh random nonce; IPv4 checksums are checked. Unspecified, multicast and global broadcast addresses are rejected. See [implementation and validation](tasks/host-liveness-validation.md).

Silence means **unconfirmed**, not offline. ICMP filtering plus a service outside the sampled ports can hide a live host. Disable the liveness gate when every target must receive a full TCP sweep. Proxy/SYN-proxy behavior prevents an absolute zero-false-positive identity guarantee. Explicit advanced UDP/path workflows may inspect resolved targets separately from this TCP gate.

Pcap mode uses IPv4 SYN probes when raw-socket permissions are available. Otherwise Cumo falls back to Socket mode; IPv6 uses sockets. Per-task rate and concurrency can be changed live. Tasks support pause, resume, stop, rerun, target append and scheduling. There are at most eight active tasks per workspace, 200 stored tasks and 16 workspaces. Previously active tasks are restored as interrupted after a restart.

## Dedicated Web Scan

The launcher combines target selection, profile, configuration, start, live progress and result review. It has 22 profiles: Full, Deep, Discovery, Headers, Passive, API, Quick, OWASP, XSS, SQL injection, SQL differential, SQL timing, Traversal, Template, NoSQL, SSRF, Browser XSS execution, Command, LDAP, XPath, CRLF and Redirect.

Both the normal scan wizard and the Web Scan launcher validate every target as it is typed. Only IPv4/IPv6 addresses, domain names and HTTP(S) URLs are accepted in the Web Scan launcher; the normal wizard additionally accepts CIDR, dotted netmasks, IP ranges and IPv4 wildcards. Credentials in URLs, fragments, backslashes, control characters, invalid ports, malformed percent-encoding and wildcard hosts in the Web Scan launcher are rejected inline with the specific reason, and an invalid target disables Preview and Start. The Rust API applies the same rules, so a rejected value never creates a task.

Nuclei is **off by default in the dedicated Web Scan launcher** and can be enabled independently. This differs from the normal scan wizard. Prepared Web Scan tasks enable native web discovery, isolated browser Workflow discovery, path discovery and bounded HTTP evidence retention.

Whole-site mode follows eligible resources throughout the selected origin, starting from its root and supplied paths. A supplied URL path is not an implicit subtree boundary. Cross-origin advertisements never become scan targets automatically. Deep mode runs every implemented family against the supplied paths only, with explicit limits of 256 pages, 8,192 requests, depth eight, 64 MiB and 600 seconds per target; an operator who already knows the URLs to assess does not pay for one whole-site crawl per URL. Quick mode uses explicit limits: 32 pages, 256 requests, depth four, 16 MiB and 120 seconds, with reduced path/query exploration and without timing or browser-execution families.

Whole-site mode removes the bounded crawl's page/request/depth/template/query quotas. It does not promise exhaustive coverage: mandatory process-resource envelopes still bound pages, requests, retained response bytes, advertised surfaces, frontier size and execution lifetime, and reaching one stops the crawl with a partial report marked `limited`; transport, parsing, browser, runtime and storage safeguards also apply, and omissions or partial completion are reported. Generic API web-scanner configuration defaults are more conservative and are not the dedicated launcher's defaults. Bounded static crawl checkpoints can support continuation; browser/whole-site scans do not reuse legacy bounded checkpoints.

Explicit path allow/deny rules apply to both original and canonical comparison paths; percent-encoded aliases cannot widen the configured scope. Request URL bytes are preserved.

The native engine includes passive policies and explicitly configured probes for reflection/markup, SQL errors/differential/timing, traversal, template injection, NoSQL, SSRF, browser XSS, command, LDAP, XPath, XXE, CRLF and redirects. Passive response review covers the usual header and cookie policy, CORS and credential exposure, debug/error pages, version-bearing headers, advertised methods, synchronizer-token inventory, form actions, browsable directory indexes, non-production text artifacts and sensitive binary artifacts (keystore databases, access logs, SQL dumps, archives, key material and configuration backups); each row states its own boundary and never retains body values. Static JavaScript analysis also reads allowlisted GET client calls, interpolated route templates and declared `params` names without executing code. Stored XSS and XXE require explicit disposable-fixture contracts. Authorization, BOLA/BFLA, mass-assignment and workflow checks require verified sessions and declared expectations; Cumo does not invent accounts or permission rules.

OpenAPI 2/3 JSON, a GraphQL subset, WSDL and OpenRPC can supply API inventories. Offline preview does not contact a server. Only explicitly eligible bound GET operations are discovered; advertised operations do not authorize arbitrary mutations.

Browser discovery uses Chromium with pinned native transport and Linux egress restrictions. It can observe dynamic routes, fetches, frames and supported shadow-DOM activity. Missing isolation capabilities are reported as unassessed. Browser support is not a claim of complete arbitrary SPA, CAPTCHA, MFA or federated-login automation.

### Assessment coverage

The Web Scan overview separates task lifecycle from native assessment coverage. A completed task with a limited engine report remains partial; missing reports or responses remain unassessed. The matrix uses recorded family ledgers, showing executed, partial, unassessed, disabled and no-eligible-input states with evaluated/candidate/omitted counts. Zero findings and no eligible inputs do not establish safety. SQL boolean/timing currently share one differential ledger; browser, typed-input, sensitive-discovery and external-engine details remain in their individual reports.

Detailed task API projections include a derived `web_coverage` summary and engine status, assessment time and role in `web_execution`. Summary polling and durable JSON task exports retain their previous schemas. HTML/PDF reports use the same coverage classification and bound family tables to 256 rows with an explicit truncation notice. The development backlog and acceptance criteria are tracked in [the roadmap](tasks/development-roadmap.md).

### Sensitive file, backup and directory discovery

Sensitive discovery is an explicit opt-in (`sensitive_checks`, default off). When enabled on a native web scan it generates a bounded, deterministic corpus of backup suffixes, archive names, configuration/environment files, database dumps, logs, VCS metadata and directory probes under the scan root, the seed directory and configured path prefixes. It sends GET requests only, applies the same scope, exclusions, robots, path policy, redaction, pacing and request/body/time budgets as link discovery, and never follows redirects for classification.

Two nonce soft-404 controls are requested per candidate directory. Responses matching the control signature are recorded as suppressed candidates, clearly separated from findings and never counted as disclosures; genuine files under a catch-all directory can still be reported. Evidence retains only the HTTP status, content type/length, content signature, SHA-256 digest, allow-listed response headers and a bounded redacted text prefix. Full bodies, credentials, tokens and private-key material are never stored or displayed.

The report section is `complete` only when the candidate budget was not exhausted and controls were stable; otherwise it is `partial` with omitted counts, and omitted candidates are unassessed rather than clean. This discovery is diagnostic: a reported path is evidence that the path is exposed, not proof of exploitation, content access or data disclosure.

### Temporary authenticated sessions and recorder

Verified web sessions and the live browser login recorder are implemented. They are available from detection maintenance and observed asset context. A session needs an observed origin, explicit task/root/role scope, a protected GET assertion with a 2xx status and a nonempty identity marker, and a lifetime of 1–1,800 seconds. Up to three distinct role references can participate in native discovery.

Form/JSON login and explicit refresh can extract scoped hidden-field, JSON or header values. Browser login uses a finite declared sequence; the recorder supports preview, control selection, fill, click, navigation, finish, replay and revoke. Mutating POSTs require declared permissions. Discovered writes are not replayed automatically. Private values remain temporary; restarting the process removes live session material while queued references remain visible as unavailable.

This session workflow is separate from classic credential-audit HTTP form login, which supports simpler forms and does not provide generic multi-step/CSRF/SPA login automation.

### Finding inspection and HTTP evidence

A web finding opens its provenance, severity/confidence, page/check context, recommendation and available coverage evidence. **Sent request** and **received response** are displayed separately. Inert escaped text prevents returned HTML from executing. Correlation uses origin and path; it does not by itself prove that a particular exchange caused the finding.

Prepared Web Scan tasks retain at most **64 exchanges**, **1 MiB total**, and **16 KiB per request/response part**. Records distinguish sent bytes, received headers, decoded text and original-wire SHA-256. Credential headers and query/fragment values in retained request targets and URL headers are redacted. Recognized credential assignments in anonymous text are masked; JSON/form fields may be normalized and incomplete structured bodies omitted. Arbitrary personal data and unlabelled secrets are not comprehensively classified. Bodies sent with credential headers (including API keys) are omitted. This applies to newly collected evidence; existing saved evidence is not rewritten. Authenticated, binary, encoded or non-UTF-8 bodies can be omitted; absent/truncated evidence is labeled. External Nuclei output and every Chromium event do not automatically include complete raw exchanges. Older scans cannot reconstruct bodies that were never stored.

## Dedicated SMB scan

The SMB Scan view is a standalone share scanner with guest, username/password, NT hash and Kerberos authentication. It is deliberately separate from the workspace task, asset and finding model: each scan, its report and selected evidence are stored under `<data-dir>/smb-scans` (default `/usr/local/cumo/smb-scans`).

A scan enumerates share advertisements, optionally follows an explicit share list, walks each share breadth-first within a bounded depth and entry budget, and classifies file names and paths for private keys, cloud/DevOps credentials, registry hives, `ntds.dit`, deployment answer files, application configuration, password databases, VPN profiles, backups and database exports. Matched files are downloaded within per-file and per-scan byte limits; content markers are recorded as labels, never as values. Every downloaded file is sealed with AES-256-GCM under a per-installation key, stored with mode `0600`, and verified by a SHA-256 digest of the original bytes; `Prune evidence` applies an age/keep retention policy, and a stopped scan can be resumed: only targets without a recorded result are revisited, while scope, filters and limits are rebuilt from the stored record and re-checked against a configuration fingerprint.

Selected findings can be opened as persistent Operations cases without entering the task, asset or finding model. A case is keyed by host/share/path (files) or host/share/rule (access findings), so re-scanning the same finding updates one case instead of duplicating it. Cases carry severity, owner, decision, SLA deadline and remediation history; deleting or pruning the scan keeps the cases and marks their source as removed. No file content, credential or downloaded evidence is copied into a case. A finished scan can also be scheduled as a recurring Operations monitor: each run starts a fresh scan from the same configuration, compares it with the previous completed run, and opens cases only for new file findings and new share-access findings. Removed files and resolved access findings are reported but never close cases automatically, and an incomplete (truncated) comparison is flagged instead of being treated as deletions. Only guest and Kerberos scans can be scheduled because password and NT hash secrets are never stored.

Sessions negotiate SMB 2.0.2, 2.1 or 3.1.1 with mandatory signature validation, and the negotiated dialect is recorded per host. SMB 3.1.1 agrees the pre-authorization hash (SHA-512) and the signing algorithm (AES-128-CMAC) in the negotiate contexts, derives its signing key from the session key and the pre-authorization transcript, and rejects every reply whose signature does not verify; each signed reply is proof that the transcript matches the server byte for byte. SMB 3.0.x is still not offered because those dialects cannot negotiate their signing algorithm and servers disagree; a server advertising SMB3 remains fully usable over 2.1 (see docs/smb-scan.md). Share access is reviewed from the session's granted rights and, when readable, the share security descriptor together with the NTFS DACL of the share root. Broad grants are reported at full severity only when both layers allow them; a grant seen in only one layer is labelled with its source and rated lower. Inherit-only ACEs and directory create-only defaults for Users are not treated as world-writable exposure. Guest and null sessions are detected from the negotiated session flags. A denied descriptor read is reported as not reviewed rather than clean. Every sensitive-file category can be selected individually, grouped by class (credentials, keys, identity, configuration, data) and driven by presets; all are enabled by default. A severity floor, path/extension exclusions and a download policy (all, secrets only, or detect-only) separate what is reported from what is copied locally, while custom keyword/extension globs add operator-specific matching with an optional bounded content search. Review covers server-side filtering by text, host, share, severity, category and extension, aggregations, per-share detail, HTML/PDF/SARIF reports, JSON/CSV export and per-finding evidence download. PDF reports are rendered from the same HTML document through Chromium; if Chromium is unavailable, HTML and SARIF reports still work and the PDF request returns an explicit error. Passwords and NT hashes stay in memory for one scan and are never written to reports, logs or exports. Kerberos authenticates with the `kinit` ticket named by `KRB5CCNAME` (aes128/aes256), validates the server's AP-REP and signs the session with the negotiated GSS key; NTLM is never offered as a fallback on that path. Limits are 4,096 targets, two concurrent scans, depth 8, 5,000 entries per share and 2,000 findings; a reached limit marks the report truncated rather than complete. See [docs/smb-scan.md](docs/smb-scan.md).

## Reports and exports

The task filter on Reports & exports sets the scope of HTML/PDF assessments, report packs, inventory and remediation CSVs, and task records in the JSON export. The KML map uses the coordinates you enter.

HTML and PDF use a shared report model and professional penetration-test layout: confidential cover, linked contents, executive summary, scope/coverage, severity-ranked findings, remediation and retest guidance. Technical, Executive, Remediation and Web templates serve different audiences. The Web report links findings to a deduplicated HTTP request/response appendix and reports missing historical evidence. The Executive template omits the technical appendix.

PDF is generated from the same HTML through Chromium with A4 print styling. Reports can use organization/title/summary branding and a PNG logo. Examples: [HTML](tasks/design-review/web-assessment.html) and [PDF](tasks/design-review/web-assessment.pdf).

CSV supports inventory/remediation workflows. Version-1 JSON exports support task transfer and import, including compatible bare task arrays; imports do not launch scans. Derived view metadata is rebuilt. Passwords and screenshot bytes are excluded, but captured application responses can contain sensitive application data. Treat exported evidence accordingly. KML uses explicitly supplied coordinates; it performs no implicit geolocation lookup.

## Assessment, intelligence and investigation

- **Built-in rules:** 62 typed exposure checks plus importable passive custom rules. The reference catalog contains 1,522 source records / 1,096 rule objects; catalog size is not the number of executable or successful checks. The Rules and Capabilities views distinguish supported, partial and unassessed behavior. Explicit local PoC fixtures have separate execution contracts.
- **Protocol assessments:** native Rust adapters cover common infrastructure, databases, directory, storage, management, mail and device protocols. A 619-entry reference inventory records bounded implementation bindings and offline workflows. It does not establish full parity with every original script or universal real-device interoperability. Advanced credential, write, secret, execution, disruption, fuzz and exploit classes remain explicit opt-ins.
- **Vulnerability intelligence:** NVD snapshots, CISA KEV, EPSS import/update schedules and OSV package matching. Vendor metadata contains 4,676 applications, 60,012 versions and 94,333 vulnerability records. Version fingerprints cover 69 applications, 18,880 versions and 23,089 path/hash pairs. These are imported facts: a version candidate needs independent application attribution and exact version or corroborating path/hash evidence; no vendor executable checks are run.
- **Detection maintenance:** reassess stored inventory; import CycloneDX/SPDX SBOMs (8 MiB / 5,000 packages); collect bounded packages over pinned-host-key SSH, or trusted HTTPS/Kerberos WinRM with PowerShell. These are explicit operations. Feed schedules support 0–720 hours, normally 24; restored external schedules default to disabled until reviewed.
- **Credential audits:** opt-in SMTP STARTTLS/SMTPS, RDP NLA, SSH, FTP/FTPS, HTTP Basic/simple forms, MySQL, PostgreSQL, MSSQL, SMB, SNMP, MQTT and VNC adapters. Conservative defaults are three attempts / 2,000 ms; balanced is ten / 1,000 ms; custom caps are 100 attempts and a 250 ms minimum delay. Dictionary row identity is retained without passwords. The embedded manufacturer catalog contributes vendor/product/model-scoped defaults only when an observed product identity matches; open ports and OUIs never select a credential. SNMP credential auditing needs an already recorded endpoint and does not discover UDP-only agents by itself.
- **Active Directory:** dedicated discovery or explicit follow-up, literal-IP scope up to 4,096, supplied domain/DC allowlists, RootDSE and read-only directory analysis, plus an optional PingCastle-compatible healthcheck that evaluates the 193-rule catalog from bounded directory evidence and reports every rule that needs evidence outside that scope. Follow-up adds required ports and bypasses liveness gating without copying credentials. Credential-bearing directory operations require verified LDAPS/StartTLS. Analysis retains source/confidence/history with filters and CSV/JSON export.
- **Operations:** monitors, change alerts, cases with owners/priorities/due dates, asset profiles, target verification, TLS certificate tracking, encrypted backups and webhooks. Opening Operations does not scan. Restore does not silently restart external jobs or credentials.
- **Assurance:** literal-IP scope, port/rate/concurrency/time policies, coverage diagnostics, investigations/SLA, baselines, configuration drift and explicitly mapped expected-inventory CSV review. Refused/no-response/error/positive observations remain distinct; missing evidence is not proof of absence.

FOFA can stage targets through an explicitly credentialed HTTPS request. Remote Cumo nodes, general cloud marketplaces and AI-provider integrations are not connected features.

## Storage, access and external tools

Workspace JSON is local and **not encrypted at rest**; encrypted backup is a separate feature. This is a same-user loopback application, not a multi-user hosted service. Mutations and protected dictionary reads use the local session token, with Host/Origin/Fetch-Site checks. Screenshot serving validates referenced safe PNG paths.

Optional dependencies are capability-specific:

- Chromium: web screenshots, browser exploration and PDF. Chromium cannot open Internet sockets directly; screenshots use a pinned, read-only GET broker. Requests stay on the selected host; explicit URL targets also restrict scheme and port. WebSocket, UDP and unsupported child-target requests are blocked. Each capture has a fresh session. Captures allow at most 64 GETs, 8 MiB in total, 2 MiB per response and 15 seconds after name resolution; unsupported or external assets may be absent.
- FreeRDP, Xvfb and X11 tools: RDP captures using a private display. VNC captures read unauthenticated framebuffers without input.
- OpenSSH: pinned-host-key authenticated operations and collection.
- PowerShell: explicitly configured WinRM collection.
- Nuclei: optional external engine, normally managed at `/usr/local/cumo/nuclei/nuclei` with a local template catalog. The updater verifies release checksums and preserves unchanged/newer components and community templates.
- `curl` / `gzip`: intelligence downloads/decompression.

Inventory screenshot TLS tolerance does not establish certificate trust for credential-bearing operations. Available tools, prerequisites and unsupported outcomes are visible in the application.

Assets are the canonical record for a confirmed live target. A host that passes liveness, and every endpoint whose TCP connection is accepted, is written to the task's asset register before analysis, findings or captures reference it, so an address never appears only in findings. Each stored screenshot must be a decodable PNG with a non-zero pixel area; the page status is taken from a GET follow-up when a server rejects HEAD, so the recorded status and the captured image describe the same response.

## Development and verification

All project-owned Python generators, CLI tests and protocol helpers have Rust replacements in [tools/dev](tools/dev/main.rs). The product remains `cumo`; the separate development binary is `cumo-dev`. `cargo run` still starts the product by default.

```sh
cargo build --offline --bin cumo-dev
cargo test --offline --bin cumo-dev
cargo test --offline --bin cumo
cargo clippy --offline --bin cumo-dev -- -D warnings
node tests/ui_contract.cjs
node tests/web_findings_contract.cjs
./target/debug/cumo-dev generate-poc-rules --check
./target/debug/cumo-dev generate-brute-cohort --check
./target/debug/cumo-dev installer-test
./target/debug/cumo-dev process-contract
./target/debug/cumo-dev smoke all --binary ./target/release/cumo
```

`smoke` needs a current compiled product binary and uses stdio without scan workers. Its JSON contracts are inert test data; live session checks use a controlled loopback identity server. The installer tests use private archives and Rust command doubles with no network or sudo.

`node tools/vulnforge-recall.cjs --truth lab/truth/vulns.json --export cumo-export.json` scores one workspace export against an external ground-truth document. It is read-only and offline: a record counts as detected only when the finding names the same path and belongs to a family that can answer that class, so a header-policy observation on an injection path is never counted. Rows are classified as detected, family-ran-no-finding, family-not-run, not-reachable-request-body, not-reachable-authentication or no-comparable-family, which keeps a transport gap distinct from a missing detector.

`./tools/validate.sh` runs offline gates and prints `VALIDATE_OK` / `VALIDATE_FAILED`; `VALIDATE_SKIP_*` selects explicit skips and `VALIDATE_FORCE_FAIL` checks failure propagation. `cumo-dev validate-native` runs the strict batch with per-stage logs and optional exact local fixture groups (`--tls`, `--smb`, `--ssh`, etc.). A failed formatting/lint/test gate stops the batch; a skip is not a passed gate. The runner owns stage process groups and cleans descendants on timeout/interruption.

```sh
./target/debug/cumo-dev validate-native --tls --smb --no-release --logs target/native-validation
./target/debug/cumo-dev build-work-plan --output tasks/native-remaining-work-plan.md
./target/debug/cumo-dev build-behavior-inventory --source /path/to/reviewed-619-scripts
```

The inventory generator reads script metadata, never executes scripts, and rejects a different/missing reference set. Work-plan regeneration preserves manual checks, Unicode notes, retired history and file permissions through atomic replacement. Full browser tests have separate Node test dependencies: install the locked fixture packages with `npm ci --prefix tests/fixtures/web-browser --ignore-scripts`, then run `./tools/test-web-scanner.sh`. Optional protocol fixtures require their actual local tools, private namespaces or daemons; the validation runner does not start system services.

## Source and licensing

Start with [CLI/server](src/main.rs), [API](src/api.rs), [scanner](src/scanner.rs), [web engine](src/web_scanner.rs), [temporary sessions](src/web_sessions.rs), [reports](src/report.rs), [UI](ui/app.js) and [shared design](ui/design.css). [Sample tasks](examples/sample-tasks.json) support offline exploration.

Cumo's original code is AGPL-3.0-only. Imported catalogs, dictionaries, icons and reference data retain their own authorship, licenses and trademark obligations; see [NOTICE](NOTICE), [resource notes](resources/README.md), [dictionary provenance](resources/dictionaries/README.md) and bundled UI attribution. Cumo does not relicense third-party data as its own code.
