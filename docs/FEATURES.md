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
