# Cumo · Attack Surface Mapping

Network discovery, evidence-based service identification, web screenshots and interactive port analysis.

**Developer:** Cuma KURT · [Email](mailto:cumakurt@gmail.com) · [GitHub](https://github.com/cumakurt/cumo) · [LinkedIn](https://www.linkedin.com/in/cuma-kurt-34414917/)

**License:** GNU Affero General Public License, **version 3 only** (`AGPL-3.0-only`). Copyright © 2026 Cuma KURT. See [LICENSE](LICENSE) and [NOTICE](NOTICE). The About screen exposes the full license. Third-party dependencies retain their own licenses.

## Nuclei web assessment

New scans enable Nuclei by default for discovered web applications. The installer
adds a checksum-verified static engine and official templates under
`/usr/local/cumo/nuclei`. Settings supports custom executable/template paths,
public GitHub template repositories, live template updates, rate/deadline controls
and explicit headless/DAST/OAST options. Matches are classified in Findings, with
per-task progress and partial/failure status. See [NUCLEI.md](docs/NUCLEI.md) for
supported protocols, limitations, installation and local validation.

The interface provides grouped navigation, a shared evidence inspector, compact table
density and mobile section selectors. See [interface behavior and validation](docs/INTERFACE.md).

## Automatic Linux installation

Run the installer from the Cumo project directory, as your regular user:

```sh
./install.sh
cumo --open
```

The installer detects `/etc/os-release`, architecture and missing build/browser components. It supports the APT, DNF/YUM, Pacman, Zypper and APK package-manager families and stops on errors instead of reporting a partial installation as success. Package availability depends on the distribution's configured repositories.

It installs Rust if absent, builds with `cargo build --release --locked`, installs the compiled **binary** at `/usr/local/bin/cumo`, and creates the default workspace directory `/usr/local/cumo` owned by the installing user. Running the installer again updates that binary only when its contents change and removes a previous Python runtime under the prefix `lib/cumo` directory. Nuclei engine and official template versions are checked independently: current components are kept without downloading their archives again. Older template catalogs without version metadata undergo one staged update to record their version. Community templates and repository metadata are preserved. Workspace data under `/usr/local/cumo` is not deleted. Restart a running Cumo process to load the update. System packages and installation use sudo; the application runs as the regular user. FreeRDP is used for RDP authentication checks and the OpenSSH client is used for SSH checks. No original application executable or database is needed.

During compilation, the installer displays an explicitly approximate, time-based percentage because Cargo does not provide a total build percentage. It reaches 100% only after Cargo succeeds; build errors remain visible.

```sh
./install.sh --dry-run                  # Preview; changes nothing.
./install.sh --no-system-packages       # Require prerequisites already installed.
./install.sh --prefix /opt/cumo         # Optional alternate installation prefix.
```

Default address: **http://127.0.0.1:8362**. Keep the terminal/engine running while using the interface and waiting for scheduled tasks.

## Manual build

Requirements: Linux, Rust/Cargo 1.94+, C linker, curl, gzip, OpenSSL, Chromium. Screenshots and PDF reports launch Chromium directly. SSH audits use the OpenSSH `ssh` client. RDP audits require `xfreerdp3` or a compatible `xfreerdp` with stdin/authentication-only support.

```sh
cd cumo
cargo build --release --locked
./target/release/cumo --open
```

```sh
cumo --port 8400 --data-dir ./my-workspace
cumo --port 0 --data-dir ./temporary-workspace  # Actual port printed at startup.
cumo --help
```

`--open` uses `xdg-open`. Use the printed `127.0.0.1` address; Host validation intentionally rejects alternate addresses. `CUMO_CHROMIUM` overrides the browser executable. Run Chromium as a normal user; screenshot capture retains Chromium's sandbox and reports startup errors explicitly.

## Operations interface

Use the navigation button in the top bar to collapse the desktop menu to an icon
rail or expand it again. The choice is saved in this browser; mobile navigation
continues to use the drawer.

The overview connects real scan records to hosts, observed TCP services and
severity-ordered findings. Select a scan to scope the overview; open a host, port
or finding to inspect existing evidence. Map connectors show scan membership,
not physical network links. Task rows keep status, recorded time and the next
action together, including on narrow screens. English/Turkish and light/dark/system
appearance remain available in Settings.

The **Analysis** module in Operations provides scoped service/port charts,
prioritized targets, a host × port matrix, product/technology/vendor/OS distributions,
CVE and evidence-class analysis, collection quality and task history. Every endpoint
and finding is accessible through paginated registers and CSV export. See
[ANALYTICS.md](docs/ANALYTICS.md) for controls and historical counting semantics.

**Operations center** adds recurring scan monitors and change alerts, a persistent
finding work queue with expiring decisions and targeted verification, stable asset
profiles, explained priorities, TLS certificate inventory, authenticated encrypted
backup/restore and opt-in HTTPS event delivery for ticket automation. Configure
schedules and subscriptions explicitly; defaults send nothing and start no recurring
scans. See [Operations center](docs/OPERATIONS.md) for workflows, retention,
verification limits and recovery behavior.

**Control and assurance** adds a central native scan policy, actual endpoint
coverage/freshness, correlated investigation files, remediation SLAs, expected-state
drift and reviewed CSV inventory reconciliation. Strict policy is opt-in and
intentionally restricts scanning to native IP checks; see [Assurance](docs/ASSURANCE.md)
for enforcement boundaries, record limits, workflows and APIs.

## Discovery and analysis workflow

1. Create a named scan with IPv4/IPv6 addresses, domains, CIDR, dotted IPv4 netmasks, ranges, IPv4 wildcard/octet ranges and optional exclusions.
2. Choose **All · 1–65535**, Minimal, Web, Database, Enterprise or custom TCP ports. All ports works for multiple targets without materializing every target/port pair in memory.
3. **Vulnerability scan** is enabled by default in each new scan and runs all supported built-in checks and workspace rules together; individual rules cannot be selected. Turn it off to collect assets and service evidence without vulnerability findings. Enable **Credential auditing / brute force** separately when authorized; it is off by default.
4. Follow the queued/host-liveness/discovery/screenshot phases. Pause/resume/stop and one-time scheduled starts are available. Up to eight tasks can run at once in a workspace (and workspaces can run in parallel). By default, hosts are confirmed alive with ICMP first, then open TCP only, before the full port scan; refused/ARP hints do not invent hosts and unconfirmed addresses are skipped. When a web application is found, its screenshot is taken before further analysis. Settings selects Pcap (default) or Socket discovery. Pcap sends SYN probes at the configured packet rate; Socket uses the configured connection concurrency. The rate is kept when Socket is selected and applies again when Pcap is selected. Advanced settings enable random target order. Service and technology identification plus web capture run for every scan. Vulnerability checks are controlled by the per-task option and default to on. Credential auditing remains a separate task option.
5. Open **Assets**, choose a port and use Discovery, Evidence, Vendor & technologies, Credential audit, Web & screenshots, Findings and Analysis history tabs. Accepted credential results also appear in **Accounts**. Run another port analysis, configure a credential-only audit, reload results, export port evidence, or annotate the asset.
6. View captures in **Web finder**. Open the real endpoint or the full PNG directly.
7. Export scoped CSV, JSON or a self-contained HTML report with available screenshots embedded. Print the HTML report in your browser for PDF.

A fresh port analysis creates a separate task and preserves the earlier evidence. Whole-task Run again replaces that task's results after confirmation. Imported JSON never starts a scan. `examples/sample-tasks.json` is an explicitly synthetic offline fixture, not a real assessment.

Use **Connected services** for optional FOFA host/domain enrichment. FOFA credentials are request-only, and returned hosts are staged in the scan form for manual review; the integration never starts a scan itself. The interface language can be changed between English and Turkish under **Settings → Appearance**. See [Connected services](docs/INTEGRATIONS.md) for limits and services that need external API contracts.

The full NVD CVE 2.0 catalog is checked in the background on every normal server launch. On the first successful update Cumo downloads all annual feeds; later launches fetch only changed years after checking official metadata. Open **NVD catalog** in the sidebar (`#nvd`) to press **Update NVD now** and follow actual downloaded bytes/percentage, year/CVE progress, cached/source/detector counts, errors and the live log. English and Turkish controls are provided. Verified data survives failed updates, and running scans retain immutable catalog snapshots. The full mirror is separate from task JSON and is not limited to 20,000 manual ranges. Fetch/import CISA KEV and FIRST EPSS separately for triage priority (not exploit proof). When a scan observes an ecosystem package with a version, bounded OSV lookups can add package candidates. Version/platform matches remain candidates; supported network evidence cannot establish every NVD applicability condition. See [Vulnerability intelligence](docs/VULNERABILITY-INTELLIGENCE.md) for storage, matching and coverage limits.

For a headless update without starting a web server, run `./target/release/cumo --data-dir ./my-workspace --update-nvd`. `--stdio` remains offline unless an update API operation is explicitly requested.

## What is observed

- Every open selected TCP port receives **both HTTP and HTTPS probes**, regardless of port number, using bounded curl HEAD requests. Any HTTP status is retained, including 401/405. Browser capture uses GET, so an interface can render even if HEAD is rejected.
- A sandboxed Chromium worker creates a fresh context for each endpoint, executes the page's JavaScript and captures a 1280×800 PNG. Self-signed/expired certificates are accepted **for inventory/screenshots**, not marked trusted. Top-level redirects to a different hostname are blocked; same-host HTTP/HTTPS/port redirects are allowed. Forms are not automatically submitted.
- Screenshot navigation is bounded to 10 seconds, painting gets 800 ms and image capture 5 seconds; Rust enforces a 22-second per-page worker deadline. Browser/process failures are saved with the endpoint rather than silently replaced by a fake image.
- Accepted supplied HTTP Basic credentials can be used within the same task to capture the authenticated interface. No credentials are transferred between tasks or retained in workspace state or task exports.
- Service identification retains HTTP headers, HTML meta generators/script-path markers/cookie names, SSH identification, SMTP EHLO/STARTTLS, FTP greeting/SYST, RDP X.224 negotiation and TLS certificate/protocol/cipher evidence. Software vendor/product/version are emitted only for supported observed signatures. Cookie values are redacted.
- MAC addresses come only from the existing local neighbor cache. OUI registrants use an existing local Nmap/IEEE database. This identifies a network-interface registrant, not necessarily a device manufacturer. Off-link hosts, unavailable cache entries and unsupported signatures remain Unknown.
- OS labels are explicit banner hints only; they are not verified OS fingerprints. RDP NTLM/OS target information and the proprietary product identification catalog are not reproduced.

## Vulnerability analysis

When the per-task vulnerability scan option is enabled, Cumo runs exposed-service observations plus evidence-based checks for disclosed web versions, missing HSTS in the observed HTTPS response, cookie HttpOnly attributes, negotiated legacy TLS and RDP accepting a non-NLA mode. On services that already answered HTTP or HTTPS, it also sends bounded unauthenticated GET probes for publicly readable repository metadata and unauthenticated management endpoints, including Apache server status and Spring environment metadata. Redis INFO and Memcached stats are sent only on their conventional ports or when the service name already identifies them. Findings include evidence, scope and remediation guidance; Open/Reviewed/Accepted/Resolved decisions persist. Probe hits store the matched marker, not the response body.

These checks are **not a proprietary CVE/PoC catalog** and do not equate an open port or a version string with a confirmed exploitable CVE. Findings are distinct from accepted credentials.

## Compiled Rust rule and PoC workbench

The application's 62 independent checks are typed Rust definitions in `src/builtin_rules.rs`; all run together when vulnerability scanning is enabled. The scan-level option defaults to enabled; individual rules cannot be selected. The shared Rule Workbench lists all 1,522 inventoried records beside the mandatory checks. Of those records, 1,096 are unique structured definitions; many phases remain unsupported or require exploit behavior and are not automatically run against scan targets. The generation tools consume source evidence offline, and `python3 tools/generate_poc_rules.py --check` verifies deterministic output.

The supported subset currently includes **566 scan phases and 56 exploit phases**, including 31 native scan callback translations. These are supported Rust plans/response predicates, not verified exploitable products. Unsupported phases carry explicit reasons (missing native behavior, dynamic variables/expressions, regex, unsupported engines, absent definitions). Every source record remains in the comparison inventory. Compiled ported rule definitions use neutral `cumo-poc-####` IDs and contain no prohibited original brand expression; functional literals requiring that expression are blocked rather than silently changed.

In **Exposure rules → Rust rule runtime**, load the catalog, filter supported phases, select a definition and open its local runner. Execution requires an explicit Run action and a literal `http(s)://127.0.0.1:PORT` or `[::1]` fixture origin. It does not automatically add original PoCs to discovery tasks. Use an inert local test server, not an unrelated local application. The native Rust transport uses TCP/OpenSSL, up to 32 steps, a 15-second overall deadline, bounded same-origin redirects, 128 KiB requests and 1 MiB responses; TLS requires trusted certificates. Response bodies and headers are used in memory for predicates and are omitted from returned traces. Failures and unsupported phases remain distinct from negative matches.

`GET /api/unified-rules` returns one normalized list containing all 62 mandatory checks, workspace passive checks and 1,522 source inventory records. `POST /api/poc-rules/evaluate` evaluates supplied response fixtures without network work; `POST /api/poc-rules/run` executes a supported phase only against an explicit local fixture. `GET /api/poc-rules` exposes actual capabilities and per-phase issues, and `GET /api/poc-rules/{index}` exposes its typed structure. See [RULE-WORKBENCH.md](docs/RULE-WORKBENCH.md) for details and [VALIDATION.md](docs/VALIDATION.md) for the environment-blocked live checks.

## Rule workbench and current reference inventory

Open **Exposure rules** → **Edit custom library** to load or edit version-1 passive rule JSON, evaluate a rule against supplied offline service evidence, and save it for new tasks. Up to 128 custom rules are supported. `resources/custom-rule-example.json` contains two importable examples. Custom rules cannot issue requests or execute Go, shell, JavaScript or original exploit expressions. Task creation snapshots custom definitions, so editing the library does not change the definitions used by a historical task or its rerun. Library replacement is blocked while queued/active tasks exist.

Cumo JSON task backups now include the custom library and each task's immutable custom definitions. Imports merge identical definitions and reject conflicting current-library IDs atomically; imported tasks never run automatically. Older version-1 backups remain accepted. The custom-library export alone is `{ "version": 1, "rules": [...] }`; exporting the combined detection catalog is for inspection and is not a custom-library import.

The **unified rule catalog** shows mandatory checks and all 1,522 recovered source records in one searchable list. The inventory includes 1,096 unique typed definitions, 113 opaque `.poc` files, and Go records. Execution status, unsupported phases and dependencies are explicit; listing a record does not execute it.

See [current analysis](docs/reference/WINDOWS-ANALYSIS.md), [feature comparison table](docs/reference/FEATURE-COMPARISON.html), and [rule/API guide](docs/RULE-WORKBENCH.md). Full original PoC parity has not been achieved; the reports identify every unavailable example and the remaining integration/discovery gaps.

## Credential auditing

The default credential source is the bundled protocol dictionary (`auto` or `bundled`). Those twelve files are byte-for-byte copies of the reference distribution's `golib/*.dict` files and keep original order, including empty passwords. Exposure rules can edit, replace or restore any profile for the current workspace. A saved copy is used by later credential audits; restoring returns the shipped file. Dictionary rows stay in the local workspace and are omitted from task export, reports and the normal workspace view. `auto` uses a custom username and password list only when both are supplied. Select adapters or use detected-service selection. For HTTP Basic, configure the protected relative path (for example `/manager/html`); the default is `/`. Tomcat-identified HTTP Basic uses `tomcat_user_pass.dict`; other HTTP Basic services use `user_pass.dict`.

Implemented adapters: **SMTP STARTTLS/SMTPS, RDP NLA, SSH, FTP/explicit FTPS, HTTP(S) Basic, HTTP(S) form login, MySQL, PostgreSQL, MSSQL, SMB, SNMP, MQTT, and VNC**. HTTP Basic requires an unauthenticated Basic 401 challenge followed by an authenticated 2xx response. HTTP form login GETs the configured relative path, requires a visible username field in a `<form>`, then POSTs username/password field names (defaults `username`/`password`); success is 2xx or a redirect away from the login path. CSRF/SPA/captcha logins are unsupported. SMTP requires an accepted authentication result; plain SMTP password transmission is disabled. RDP uses FreeRDP authentication-only mode and stdin passwords, not a desktop session or password arguments. SSH disables agent/key searching and requires a known host key. MySQL accepts only the native-password or caching-SHA2 fast authentication result and does not send the password in a second round. PostgreSQL accepts cleartext, MD5, or SCRAM-SHA-256 and then closes the session without running SQL. MSSQL accepts a TDS LOGINACK and does not run SQL. SMB accepts an SMB2/NTLMv2 session that is not a guest login, then logs off without opening a share. SNMP sends one SNMPv2c GET for `sysDescr.0` over UDP and treats a matching response as acceptance; a timeout is a rejection so the next community can be tried. MQTT accepts CONNACK success and then disconnects. VNC accepts only classic password authentication and does not request a framebuffer.

- Maximum 100 usernames/passwords, 1–100 attempts per service, stopping at the first accepted set per protocol, and 250–10,000 ms delay between attempts; default 20 attempts and 1,000 ms. A shared audit gate prevents concurrent audit loops within a task.
- Credential attempts have a 10-second hard deadline and honor task pause/stop boundaries. Stop prevents subsequent attempts; in-flight bounded protocol work may take time to drain.
- TLS authentication requires a trusted certificate and SSH requires an existing trusted host key. Configure trust in the runtime environment. Missing dependencies, failed certificate/host-key checks and protocol errors remain visible errors, never accepted results.
- Passwords are sent to helpers through stdin, excluded from serialization/Debug output, and cleared from task memory on completion. Results retain the accepted username and **password-list index**, not the password. A later credential audit requires a newly supplied list; restart does not silently restore credentials or restart scans.

Not implemented: CSRF/SPA form authentication, and the original proprietary PoC runtime and full fingerprint/product database. Implicit FTPS on port 990 is supported when that port is discovered. Exploit phases are never automatically executed during scans. SNMP authentication still uses UDP only after the corresponding TCP service has been recorded; a UDP-only SNMP agent may be discovered as an unknown UDP response but is not credential-audited.

## Storage and limits

`--data-dir` defaults to `/usr/local/cumo`. Multiple workspaces live under `workspaces/<slug>/` with `workspaces.json` listing them. Each workspace keeps its own version-1 `workspace.json` (tasks, evidence, annotations, settings, latest 300 events) and `screenshots/`. NVD mirror data stays at the data-dir root and is shared. JSON task export alone does not embed PNGs; imported image references are cleared and explain that recapture is required. HTML reports embed available images. Successful task deletion/rerun also removes its now-unreferenced screenshots. Older single-file layouts with a root `workspace.json` migrate into `workspaces/default/` on first open.

Pcap mode uses named speed presets (Low/Normal/High/Very high → 500/2000/5000/10000 packets per second). New snapshots are owner-readable/writable on Unix, use synced temporary files and atomic rename, and an OS file lock per workspace prevents concurrent writers. The persistent `.cumo.lock` file is normal; locking releases automatically when the process exits. Storage is not encrypted. Corrupt/unsupported files cause explicit startup failure, not a silent reset.

Up to 65,536 expanded target identities after exclusions and all 65,535 TCP ports per task. Pcap discovery defaults to 2,000 packets/second (100–20,000). Socket discovery defaults to 256 in-flight connections (16–1,024). Service analysis uses 1–32 workers and a 100–5,000 ms connection timeout. Pair indexing is lazy; full-range scans can still take substantial time. IPv4 CIDR `/0`–`/30` excludes network/broadcast addresses; `/31`–`/32` includes all addresses. IPv6 supports `/0`–`/128`. Effective scopes above 65,536 identities are rejected before enumeration. Exclusion CIDRs include network/broadcast addresses and are subtracted before the capacity check. Domain exclusions match identities, not aliases/resolved addresses. Domains use the first resolved IPv4 address. DNS has one bounded worker and a 5-second request deadline. Fingerprint helpers have a 12-second hard deadline. Pcap mode needs permission to open a raw TCP socket (`CAP_NET_RAW` or root). Without it, or when the raw send buffer stays full after the probe rate is reduced, the task logs the failure and continues in Socket mode.

Task limits: 200 stored tasks, 4 MiB JSON HTTP request/import body, 5 MiB per PNG. Very large exports can exceed the import limit. Discovery progress is checkpointed about once per 1,024 endpoints. Service analysis checkpoints every 32 open endpoints, then again after capture results and on completion. Uncheckpointed work may be lost on abrupt termination. After restart active/queued tasks become Interrupted and require explicit action; one-time schedules require the process to remain running.

See [target formats](docs/TARGET-FORMATS.md) and the [local icon catalog](docs/TECHNOLOGY-ICONS.md).

## Local HTTP interface

The engine binds only `127.0.0.1`, checks Host/Origin, uses `X-Cumo-Token` for JSON mutations and a restrictive CSP. Four HTTP workers and bounded queues/timeouts serve the interface. Screenshots are served only when a safe PNG filename is referenced by a workspace task; arbitrary filesystem paths are rejected. This is a same-user local workspace, not a multi-user authenticated service.

Routes: `GET /api/state`, `/api/workspaces`, `/api/export`, `/api/report.html`, `/api/report.pdf`, `/screenshots/{name}`, `/license`; `GET /api/rules`, `/api/rules/export`, `/api/reference-rules`, `/api/reference-inventory`; `POST /api/rules/import`, `/api/rules/validate`; `POST /api/workspaces`, `/api/workspaces/select`, `/api/workspaces/{id}/delete`; `POST /api/tasks`, `/api/tasks/{id}/{pause|resume|stop|rerun|append|delete}`, `/api/asset`, `/api/finding`, `/api/findings/bulk`, `/api/settings`, `/api/import`. Send `X-Cumo-Workspace` (or `?workspace=` for screenshots) to select a workspace; otherwise the catalog `active_id` is used. Report downloads use the selected task ids, optional `template=technical|executive|remediation`, and omit passwords. PDF rendering uses the local Chromium runtime. Append keeps prior assets/findings and upserts matching host:port observations.

`--stdio` runs the validation/storage API without sockets or a scheduler:

```sh
printf '%s\n' '{"method":"GET","path":"/api/state"}' | cumo --stdio --data-dir ./offline-workspace
```

## Verification

```sh
cargo fmt --check
cargo test --offline --bin cumo
cargo clippy --offline --bin cumo -- -D warnings
cargo build --release --locked
node --check ui/app.js
node --check ui/assurance.js
node tests/ui_contract.cjs
node tests/analysis_contract.cjs
python3 tests/installer_update.py
bash -n install.sh
shellcheck install.sh
./install.sh --dry-run
```

The Node contract test uses the system `postcss` package (`node-postcss` on Debian). Live fixtures use loopback only. See [VALIDATION.md](docs/VALIDATION.md) for actual test outcomes and unverified paths, [FEATURES.md](docs/FEATURES.md) for coverage and [REA identification investigation](docs/reference/IDENTIFICATION-ASSESSMENT.md) for shipped-artifact evidence and unknowns.

## Implementation and references

The Rust engine serves embedded semantic HTML/CSS/JavaScript; no frontend build system, CDN or Electron runtime is needed. `src/scanner.rs` coordinates bounded discovery; `fingerprint.rs`, `auth.rs`, `vulnerability.rs` and `web.rs` handle independent analysis stages; `store.rs` and `api.rs` handle persistence/lifecycle. Screenshots and PDF rendering talk to Chromium over its DevTools pipe. `build.rs` tracks source and resource inputs for reproducible compilation.

Primary technical references: [Chrome DevTools Protocol](https://chromedevtools.github.io/devtools-protocol/), [curl options](https://curl.se/docs/manpage.html), [FreeRDP command-line options](https://github.com/FreeRDP/FreeRDP/blob/master/client/common/cmdline.h), [RDP negotiation](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-rdpbcgr/902b090b-9cb3-4efc-92bf-ee13373371e3).

The source distribution used for the original investigation stays separate and unchanged. Cumo never executes or loads that distribution at runtime. Cloud services, extension marketplace, proprietary third-party task binaries, DOCX Word templates and full original feature parity are not implemented. Local HTTP(S) proxy for web/Nuclei probes, Linux network-interface bind, printer exclusion, append/merge scan, branded HTML/PDF covers, Operations recurring monitors and Assurance controls are implemented; see [FEATURES.md](docs/FEATURES.md), [OPERATIONS.md](docs/OPERATIONS.md) and [ASSURANCE.md](docs/ASSURANCE.md). Advanced UDP, ICMP, IPv6, URL scope, OS identity fusion, optional NetBIOS/LLMNR, mDNS/UPnP, Cumo FID and CDN/WAF identification are implemented with the limits in [ADVANCED-DISCOVERY.md](docs/ADVANCED-DISCOVERY.md).

See [credential validation and factory-default profiles](docs/CREDENTIAL-VALIDATION.md) for the automatic opt-in audit behavior, Accounts labels, documented product coverage and live-test limitations.
