# Cumo · Attack Surface Mapping

[Türkçe](README.tr.md)

Local network discovery, evidence-based service identification, web and remote desktop screenshots, vulnerability triage and interactive port analysis — running as a same-user loopback workspace on Linux.

**Developer:** Cuma KURT · [Email](mailto:cumakurt@gmail.com) · [GitHub](https://github.com/cumakurt/cumo) · [LinkedIn](https://www.linkedin.com/in/cuma-kurt-34414917/)

**License:** GNU Affero General Public License, **version 3 only** (`AGPL-3.0-only`). Copyright © 2026 Cuma KURT. See [LICENSE](LICENSE) and [NOTICE](NOTICE). The About screen exposes the full license. Third-party dependencies retain their own licenses.

---

## Contents

1. [What Cumo does](#what-cumo-does)
2. [Quick start](#quick-start)
3. [Requirements](#requirements)
4. [Installation](#installation)
5. [Running and CLI](#running-and-cli)
6. [Typical workflow](#typical-workflow)
7. [Product capabilities](#product-capabilities)
8. [Security and trust model](#security-and-trust-model)
9. [Limits and non-goals](#limits-and-non-goals)
10. [Verification](#verification)
11. [Documentation map](#documentation-map)
12. [Implementation notes](#implementation-notes)

---

## What Cumo does

Cumo maps authorized attack surface from a **local Linux engine** that serves an embedded web UI at `http://127.0.0.1:8362` (default).

| Area | Behavior |
|------|----------|
| Discovery | IPv4/IPv6 targets, CIDR/ranges/wildcards, TCP (Pcap or Socket), optional UDP/ICMP/advanced probes |
| Identification | Banners, HTTP(S) evidence, TLS certs, vendor/product/technology hints |
| Web | Bounded HTTP/HTTPS probes and sandboxed Chromium screenshots |
| Findings | 62 built-in exposure checks, NVD/KEV/EPSS/OSV candidates, optional Nuclei matches |
| Credentials | Opt-in protocol adapters (SSH, RDP, databases, HTTP Basic/form, …) — off by default |
| Operations | Recurring monitors, work queue, encrypted backup, assurance policy |

Cumo is **not** a multi-user SaaS, remote scanner farm, or claim that an open port / version string equals a confirmed exploitable CVE. Findings are inventory and triage signals with explicit confidence.

---

## Quick start

```sh
./install.sh
cumo --open
```

Then open the printed address (normally **http://127.0.0.1:8362**), create a named scan, keep the terminal process running, and review **Assets** / **Findings**.

Already have a toolchain?

```sh
cargo build --release --locked
./target/release/cumo --open
```

Installer preview (no changes):

```sh
./install.sh --dry-run
```

---

## Requirements

| Item | Notes |
|------|--------|
| OS | Linux |
| Build | Rust/Cargo **1.94+**, C linker, OpenSSL, curl, gzip |
| UI / reports | Chromium (`CUMO_CHROMIUM` overrides the executable) |
| SSH audit | OpenSSH `ssh` client |
| RDP audit | `xfreerdp3` or compatible `xfreerdp` with stdin / authentication-only support |
| Pcap discovery | Permission for a raw TCP socket (`CAP_NET_RAW` or root); otherwise Socket mode |

The **Screenshots** menu separates saved evidence into **Web**, **RDP** and **VNC** galleries with task filters, capture errors and full-size/history viewing. Web discovery remains available in the Web view. Desktop images follow the same workspace access checks, deletion and encrypted backup lifecycle as web images. JSON imports retain capture metadata but require a new capture to restore images.

Deep analysis verifies RDP negotiation and VNC greetings on selected open TCP ports, including nonstandard ports. VNC capture supports RFB 3.3/3.7/3.8 servers advertising unauthenticated access and reads the framebuffer without input events. RDP capture uses system FreeRDP in a private authenticated Xvfb server; install `Xvfb`, `xwininfo` and `xwd` alongside FreeRDP. It captures a remotely rendered desktop or login screen when permitted. Servers requiring NLA credentials, unavailable helpers, cancellations and timeouts produce explicit capture errors rather than placeholder images. Capture keeps the selected address, port and interface and does not guess credentials.

Web screenshots and PDF reports launch Chromium directly. Run Chromium as a normal user; capture keeps the sandbox and surfaces startup errors.

---

## Installation

### Automatic Linux install

From the project directory, as your regular user:

```sh
./install.sh
cumo --open
```

The installer:

- Detects `/etc/os-release`, architecture and missing build/browser components
- Supports APT, DNF/YUM, Pacman, Zypper and APK (package availability depends on configured repos)
- Installs Rust if needed, builds with `cargo build --release --locked`
- Installs the binary at `/usr/local/bin/cumo` and default data dir `/usr/local/cumo` (owned by the installing user)
- Stops on errors instead of reporting a partial install as success
- On re-run: updates the binary only when contents change; preserves workspace data; refreshes Nuclei engine/templates when versions change
- Uses sudo for system packages/install paths; the app runs as the regular user

Build progress in the installer is an **approximate time-based** percentage (Cargo has no total %). It reaches 100% only after Cargo succeeds.

```sh
./install.sh --dry-run                  # Preview; changes nothing
./install.sh --no-system-packages       # Prerequisites already installed
./install.sh --prefix /opt/cumo         # Alternate installation prefix
```

### Manual build

```sh
cd cumo
cargo build --release --locked
./target/release/cumo --open
```

---

## Running and CLI

```sh
cumo --open
cumo --port 8400 --data-dir ./my-workspace
cumo --port 0 --data-dir ./temporary-workspace   # Actual port printed at startup
cumo --data-dir ./my-workspace --update-nvd      # Headless NVD mirror update
cumo --help
```

| Flag / behavior | Detail |
|-----------------|--------|
| Bind address | Always `127.0.0.1`; Host validation rejects alternate hosts |
| `--open` | Uses `xdg-open` |
| `--data-dir` | Default `/usr/local/cumo`; workspaces under `workspaces/<slug>/` |
| `--stdio` | Offline JSON API (no sockets/scheduler) for validation |

```sh
printf '%s\n' '{"method":"GET","path":"/api/state"}' | cumo --stdio --data-dir ./offline-workspace
```

Keep the engine process running while using the UI and waiting for scheduled or queued tasks.

---

## Typical workflow

1. **Create a scan** with IPv4/IPv6, domains, CIDR, dotted masks, ranges, wildcards and optional exclusions ([target formats](docs/TARGET-FORMATS.md)).
2. **Choose ports** — All (1–65535), Minimal, Web, Database, Enterprise or custom. Full ranges stay lazy in memory.
3. **Options** — Vulnerability scan defaults **on** (all supported built-in checks together). Credential auditing defaults **off**. Nuclei defaults **on** for discovered web apps.
4. **Run** — Host liveness (ICMP, then open TCP only) → discovery → screenshots for web → identification → findings/Nuclei. Pause / resume / stop and one-time schedules are available. Up to **eight** concurrent tasks per workspace.
5. **Review** — Assets (per-port tabs), Findings triage, Web landscape (server/technology rankings), Screenshots, Accounts (accepted credentials), Operations / Assurance as needed.
6. **Export** — Scoped CSV, JSON, HTML or PDF reports (passwords omitted). Append/merge re-scans keep prior evidence and upsert matching `host:port` observations.

Imported JSON never starts a scan. `examples/sample-tasks.json` is a synthetic offline fixture, not a real assessment.

Interface language: **Settings → Appearance** (English / Turkish). Theme: light / dark / system.

---

## Product capabilities

### Discovery and evidence

- Every open selected TCP port gets bounded **HTTP and HTTPS** probes (any status retained, including 401/405)
- Chromium capture: fresh context, JS executed, 1280×800 PNG; self-signed/expired certs accepted for **inventory only**; cross-host top-level redirects blocked
- Service evidence: HTTP headers/meta/cookies (values redacted), SSH/SMTP/FTP/RDP/TLS observations; MAC/OUI from local neighbor cache when present
- Advanced discovery (UDP, ICMP, NetBIOS/LLMNR, mDNS/UPnP, …): see [ADVANCED-DISCOVERY.md](docs/ADVANCED-DISCOVERY.md)
- Optional: Linux interface bind, HTTP(S) proxy for curl/Nuclei (screenshots stay direct), printer exclusion

- Normal scans can optionally add bounded Active Directory follow-up; results appear in **Analysis → Active Directory**. Fifteen editable TCP port profiles include directory, Windows, storage, virtualization, containers, telemetry and messaging scopes. [AD workflow](docs/ACTIVE-DIRECTORY.md).

### Advanced native discovery

Extended protocol inventories include MongoDB build/status/catalog metadata,
HTTP API advertisements, SNMP engine identity, EtherNet/IP and BACnet device
metadata, Telnet/HTTP NTLM target advertisements, UDP/DTLS CoAP resource lists and
crawler policy directives. Results retain explicit scope and incomplete/denied
outcomes in the existing analysis views. See
[Native protocol checks](docs/NATIVE-PROTOCOL-CHECKS.md) for tested coverage and limits.

Optional scan controls provide readiness preview, adaptive socket timing and bounded
retries, correlated TCP outcome reasons, on-link IPv4/IPv6 neighbor evidence,
observed UDP network paths and SNMPv3/IKEv2/QUIC discovery. Extended protocol checks
add explicit TLS capability negotiation, pinned read-only HTTP diagnostics and
bounded Redis/Memcached metadata access checks. Active identification supports
custom ports and supported services behind TLS; SMTP/IMAP/POP3/FTP checks can
perform explicit TLS upgrades. The read-only check catalog reports per-behavior
migration limits separately from executable native results.
Native SSH algorithm, mail capability, Rsync module, SOCKS5 method and AMQP property
inventories preserve structured evidence in existing asset details and exports.
Daytime, RFC868 Time and correlated STUN discovery add bounded clock/address metadata.
DNS identity, passive MySQL handshake and Erlang node inventories preserve scope;
HTTP inventories retain repeated fields, clock advertisements and parsed authentication
metadata while redacting sensitive values.
OS candidates and conflicting evidence remain estimates. See
[NATIVE-PROTOCOL-CHECKS.md](docs/NATIVE-PROTOCOL-CHECKS.md) for behavior, limits and
actual implementation coverage.

### Vulnerability and intelligence

- **62** typed built-in exposure checks (`src/builtin_rules.rs`) when vulnerability scan is enabled
- NVD CVE 2.0 full mirror (background on launch + **NVD catalog** UI); CISA KEV and FIRST EPSS for triage; bounded OSV package candidates when versioned ecosystem evidence exists
- Version/platform matches remain **candidates** with demotion on platform/distro conflict — not exploit proof
- Nuclei: checksum-verified engine/templates under `/usr/local/cumo/nuclei` via installer; Balanced/Fast presets; safe defaults (no OAST/unsigned/DAST/headless unless enabled). See [NUCLEI.md](docs/NUCLEI.md)
- Rule workbench: custom passive rules, unified catalog (**1,522** inventory records / **1,096** structured PoCs), **571** portable scan + **56** exploit phases for explicit loopback fixtures only — never auto-run as exploits on discovery. See [RULE-WORKBENCH.md](docs/RULE-WORKBENCH.md)

### Credential auditing (authorized use only)

Adapters: SMTP STARTTLS/SMTPS, RDP NLA, SSH, FTP/FTPS, HTTP(S) Basic, HTTP(S) form login, MySQL, PostgreSQL, MSSQL, SMB, SNMP, MQTT, VNC.

- Bundled protocol dictionaries by default; workspace edit/replace/restore
- Hard limits on attempts/delays; passwords via stdin, not stored in exports (username + password-list **index** only)
- Trust required for TLS/SSH host keys; missing deps and protocol errors never become “accepted”
- Details: [CREDENTIAL-VALIDATION.md](docs/CREDENTIAL-VALIDATION.md)

### Operations, assurance and reporting

- Overview, Analysis charts/registers, Operations center (monitors, queue, TLS inventory, encrypted backup, optional webhooks)
- Assurance: central scan policy, coverage, investigations, SLAs, drift, inventory reconciliation ([ASSURANCE.md](docs/ASSURANCE.md), [OPERATIONS.md](docs/OPERATIONS.md))
- HTML/PDF templates: `technical` / `executive` / `remediation`; optional branded cover
- Optional FOFA enrichment stages hosts for review and never starts a scan itself ([INTEGRATIONS.md](docs/INTEGRATIONS.md))

---

## Security and trust model

| Topic | Behavior |
|-------|----------|
| Bind | `127.0.0.1` only |
| Browser CSRF | Host / Origin / `Sec-Fetch-Site` checks |
| Mutations | `X-Cumo-Token` required for JSON POSTs and dictionary content GETs |
| Screenshots / paths | Safe PNG names referenced by a task only |
| Workspace | Same-user local process trust — **not** multi-user authentication |
| Storage | Workspace JSON is not encrypted at rest (encrypted backup feature is separate and opt-in) |

Only scan networks and systems you are **authorized** to assess. Credential auditing and Nuclei can generate noisy or sensitive traffic; keep them scoped.

---

## Limits and non-goals

- Not a full proprietary CVE/PoC product database or automatic exploit runtime
- CSRF / SPA / captcha form logins unsupported
- NVD candidates can false-positive on backports or inaccurate banners
- OS labels are banner hints, not verified fingerprints
- Pcap mode is IPv4 SYN discovery, not a full packet-capture stack
- Cloud marketplace, remote Cumo servers, DOCX Word templates and proprietary third-party task binaries are out of scope

Full coverage and gaps: [FEATURES.md](docs/FEATURES.md).

### Storage and capacity (summary)

- Up to **65,536** expanded target identities and **65,535** TCP ports per task; **200** stored tasks
- Checkpoints during discovery/analysis; abrupt kill may lose uncheckpointed work; restart marks active tasks **Interrupted**
- Defaults and knobs: Pcap rate presets, Socket concurrency 16–1024, analysis workers 1–32 — see body of older detailed notes in [FEATURES.md](docs/FEATURES.md) and source settings validation

---

## Extended inventory options

Extended native checks now include controlled application-directory/backup/userdir discovery, negative controls for traversal and method-policy comparisons, Git metadata, SAP KM root and Trane equipment summaries. All requests stay on the selected peer and use bounded request/body/deadline limits. Destructive methods, repository/file downloads and returned-target crawling remain outside these workflows.

Advanced scan fields expose explicit NRPE check names, allowed same-peer FTP passive data ports, fixed read-only CICS inventory and single-credential NetBus inventory. CICS/NetBus use supplied memory-only audit credentials when requested, never a new dictionary fallback. A NetBus-only password input requires no dummy username and never activates unrelated generic/factory audits. Scope/readiness preview stays secret-free and does not verify credentials. FTP data ports also obey the central allowed-port and printer policy. NFS mountd discovery follows only ports already selected for that task. SQL release/build metadata is consolidated with selected-peer Browser advertisements when available.

Certificate inventory includes serial, signature/key algorithms, key size and complete bounded public extension values. TLS cipher enumeration reports the local provider candidate universe, exact accepted versions/suites and incomplete deadline/cancellation coverage. RDP enumerates security-layer and standard cipher-method selections without logon. IPMI cipher-zero acceptance requires a real minimal OpenSession/RAKP exchange; suite advertisement alone is insufficient. Protocol advertisements and uptime/patch-age indicators do not establish installed patch state or a confirmed vulnerability.

Offline target preparation offers multiple IPv6 prefixes, bounded IPv4 CIDR embedding, built-in or supplied suffix words, XML status/family filters and saved path observations. Preview performs no network activity; explicit Apply adds the candidates to the draft scope.

## Verification

Run the native assessment validation as one batch (Rust, Clippy, UI contracts,
local TLS fixtures, release build and release API persistence checks):

```sh
python3 tools/validate-native.py --tls --ssh --target-dir target/ad-validated
```

Use `--no-release` for a test-only batch. Per-stage logs are saved under the
directory passed with `--logs` (default `target/native-validation`); the current
reconciled gate logs are under `target/native-validation-reconciled/`. The TLS
option selects named local fixtures only; authorized live-lab and locally supplied
archive tests are not enabled by it.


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

Node UI contracts need the system `postcss` package (`node-postcss` on Debian). Live fixtures use loopback only. Outcomes and unverified paths: [VALIDATION.md](docs/VALIDATION.md).

---

## Documentation map

| Document | Topic |
|----------|--------|
| [FEATURES.md](docs/FEATURES.md) | Implemented features and explicit gaps |
| [INTERFACE.md](docs/INTERFACE.md) | UI behavior |
| [NUCLEI.md](docs/NUCLEI.md) | Nuclei integration |
| [VULNERABILITY-INTELLIGENCE.md](docs/VULNERABILITY-INTELLIGENCE.md) | NVD / KEV / EPSS / OSV |
| [RULE-WORKBENCH.md](docs/RULE-WORKBENCH.md) | Rules and PoC workbench |
| [CREDENTIAL-VALIDATION.md](docs/CREDENTIAL-VALIDATION.md) | Credential adapters |
| [OPERATIONS.md](docs/OPERATIONS.md) / [ASSURANCE.md](docs/ASSURANCE.md) | Ops and policy |
| [ADVANCED-DISCOVERY.md](docs/ADVANCED-DISCOVERY.md) | UDP/ICMP/IPv6 and related |
| [TARGET-FORMATS.md](docs/TARGET-FORMATS.md) | Target syntax |
| [ANALYTICS.md](docs/ANALYTICS.md) | Analysis module |
| [SAFE-ATTACK-SURFACE.md](docs/SAFE-ATTACK-SURFACE.md) | Scoped protocol discovery and attack surface map |
| [ACTIVE-DIRECTORY.md](docs/ACTIVE-DIRECTORY.md) | AD discovery, read-only checks and deployment permissions |
| [DETECTION.md](docs/DETECTION.md) | Detection schedules, package inventory, SSH/WinRM and API role checks |
| [INTEGRATIONS.md](docs/INTEGRATIONS.md) | FOFA and connected services |
| [VALIDATION.md](docs/VALIDATION.md) | Test outcomes |
| [TECHNOLOGY-ICONS.md](docs/TECHNOLOGY-ICONS.md) | Icon catalog |
| [README.tr.md](README.tr.md) | This guide in Turkish |

---

## Implementation notes

The Rust engine serves embedded semantic HTML/CSS/JavaScript — no frontend build system, CDN or Electron. Coordination lives in `src/scanner.rs`; analysis stages in `fingerprint.rs`, `auth.rs`, `vulnerability.rs`, `web.rs`; persistence/lifecycle in `store.rs` and `api.rs`. Chromium is driven over the DevTools pipe. `build.rs` tracks inputs for reproducible builds.

Primary references: [Chrome DevTools Protocol](https://chromedevtools.github.io/devtools-protocol/), [curl](https://curl.se/docs/manpage.html), [FreeRDP](https://github.com/FreeRDP/FreeRDP/blob/master/client/common/cmdline.h), [RDP negotiation](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-rdpbcgr/902b090b-9cb3-4efc-92bf-ee13373371e3).

The offline source distribution used during the original investigation stays separate; Cumo never loads or executes it at runtime.

### Additional bounded native inventories

Advanced native checks include read-only PC Worx identification, directed UDP ICA
Browser application/server names, None-only VNC desktop title initialization,
and controlled FrontPage/VMware/JBoss HTTP response comparisons. Names and version
advertisements remain unverified; response differences are qualified risk signals.
TeamSpeak2 guest metadata requires the separate `teamspeak2_guest_inventory`
option with UDP and extended checks. NetBus empty/single-space diagnostics require
`netbus_anonymous_check` with TCP and extended checks. Both default to false and
are available in Advanced discovery; neither changes remote configuration.
See [the delivery ledger](docs/NATIVE-BATCH-200-01.md) for exact scope and validation.

Advanced discovery also supports explicit DNS hostname/PTR candidates, IRC channel
LIST metadata, first-response TFTP filename checks, signed SMB2 share/directory
metadata using one supplied credential pair, and configured certificate/public-key
fingerprint comparisons. All require explicit input and record incomplete coverage.
SMB/IRC sessions and TFTP transfer ports are opt-in; credentials retain the existing
memory-only audit contract. Known-key matching uses your supplied list and does not
prove compromise or fetch a threat feed. See the delivery ledger for exact limits.

Further opt-in inventories include signed SMB file-share sessions and SAMR domain/
user/group advertisements, plus account-scoped OMP/GMP target metadata over verified
TLS. Manager credentials require a custom supplied pair with factory defaults off;
optional public CA roots are scoped to that inventory. Reports → Location map exports
KML from supplied coordinates without network or task creation.

For resuming development, use the [current delivery ledger](docs/NATIVE-BATCH-200-01.md)
and the [complete remaining-work checklist](docs/REMAINING-WORK-PLAN.md). The latter
contains every pending identifier, dependencies, implementation/verification criteria,
and preserved manual progress/owner/blocker notes. Regenerate it with
`python3 tools/build-remaining-work-plan.py` after catalog reconciliation.

Advanced discovery additionally offers opt-in SCMR service inventory
(`smb_service_inventory`), directed PROFINET endpoint mapping (`profinet_cm_lookup`,
selected UDP34964), and controlled legacy ColdFusion/Joomla risk checks
(`http_readonly_vulnerability_checks`). All require extended checks; the HTTP
checks preserve direct-peer/proxy scope and report qualified indicators.
SCMR and manager inventories require one supplied account with the scan form's
**Include factory-default checks** option turned off. Ordinary auditing retains
its previous enabled default. See the delivery ledger for protocol limits.
