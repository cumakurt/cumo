# Cumo · Attack Surface Mapping

[Türkçe özet](README.tr.md)

Local network discovery, evidence-based service identification, web and remote-desktop screenshots, vulnerability triage and interactive port analysis. Cumo runs as a same-user loopback workspace on Linux. The engine and the interface are one process: there is no separate frontend build, CDN or Electron shell.

**Developer:** Cuma KURT · [Email](mailto:cumakurt@gmail.com) · [GitHub](https://github.com/cumakurt/cumo) · [LinkedIn](https://www.linkedin.com/in/cuma-kurt-34414917/)

**License:** GNU Affero General Public License, **version 3 only** (`AGPL-3.0-only`). Copyright © 2026 Cuma KURT. See [LICENSE](LICENSE) and [NOTICE](NOTICE). The About screen shows the full license. Third-party dependencies keep their own licenses.

This document is the product reference: what you can configure, what each screen does, and what a result does and does not prove. Protocol byte limits and per-check honesty rules live in the linked documents. [README.tr.md](README.tr.md) is a shorter Turkish companion.

Cumo is a local assessment workspace. It is not a multi-user SaaS, a remote scanner farm, or a claim that an open port or a version string is a confirmed exploitable CVE. Findings are inventory and triage signals with an explicit confidence.

Only assess networks and systems you are authorized to test. Credential auditing, Nuclei, secret-extraction, disruption, mutation and execution options generate sensitive or noisy traffic. They stay off until you enable them.

---

## Contents

1. [Quick start](#quick-start)
2. [Requirements](#requirements)
3. [Installation](#installation)
4. [Running and CLI](#running-and-cli)
5. [Interface](#interface)
6. [Workspaces](#workspaces)
7. [Creating a scan](#creating-a-scan)
8. [Targets and exclusions](#targets-and-exclusions)
9. [Ports and profiles](#ports-and-profiles)
10. [Discovery, liveness and identification](#discovery-liveness-and-identification)
11. [Web, screenshots and remote desktops](#web-screenshots-and-remote-desktops)
12. [Advanced and native protocol checks](#advanced-and-native-protocol-checks)
13. [Findings, rules and vulnerability intelligence](#findings-rules-and-vulnerability-intelligence)
14. [Nuclei](#nuclei)
15. [Credential auditing](#credential-auditing)
16. [Active Directory](#active-directory)
17. [Detection and package inventory](#detection-and-package-inventory)
18. [Analysis](#analysis)
19. [Operations](#operations)
20. [Control and assurance](#control-and-assurance)
21. [Reports and export](#reports-and-export)
22. [Connected services](#connected-services)
23. [Settings and appearance](#settings-and-appearance)
24. [Security and trust](#security-and-trust)
25. [Limits](#limits)
26. [Storage and capacity](#storage-and-capacity)
27. [Verification](#verification)
28. [Documentation map](#documentation-map)

---

## Quick start

```sh
./install.sh
cumo --open
```

Open the printed address (normally **http://127.0.0.1:8362**), create a named scan, leave the terminal process running, and review **Assets** and **Findings**.

If the toolchain is already installed:

```sh
cargo build --release --locked
./target/release/cumo --open
```

Preview the installer without changing the system:

```sh
./install.sh --dry-run
```

---

## Requirements

| Item | Role |
|------|------|
| Linux | Supported operating system |
| Rust/Cargo **1.94+**, C linker, OpenSSL, curl, gzip | Build and HTTPS feed updates |
| Chromium (`CUMO_CHROMIUM` overrides the executable) | Web screenshots and PDF reports |
| OpenSSH `ssh` | SSH credential checks and authenticated package collection |
| `xfreerdp3` or compatible `xfreerdp` | RDP authentication-only checks and RDP capture |
| `Xvfb`, `xwininfo`, `xwd` | RDP framebuffer capture beside FreeRDP |
| `CAP_NET_RAW` or root | Pcap (raw TCP) discovery; otherwise the task continues in Socket mode |
| PowerShell `pwsh` with WSMan | Optional authenticated Windows package collection |

Run Chromium as a normal user. Capture keeps the sandbox and reports startup errors.

---

## Installation

From the project directory, as your regular user:

```sh
./install.sh
cumo --open
```

The installer:

- Reads `/etc/os-release`, architecture and missing build or browser packages
- Supports APT, DNF/YUM, Pacman, Zypper and APK when those packages exist in the configured repositories
- Installs Rust when needed and builds with `cargo build --release --locked`
- Installs the binary at `/usr/local/bin/cumo` and the default data directory at `/usr/local/cumo`, owned by the installing user
- Stops on errors instead of reporting a partial install as success
- On a later run, replaces the binary only when its contents change, keeps workspace data, and refreshes the Nuclei engine and templates when their versions change
- Uses sudo for system packages and install paths; the application itself runs as the regular user

Installer progress is an approximate time-based percentage. Cargo does not report a total. The bar reaches 100% only after Cargo succeeds.

```sh
./install.sh --dry-run                  # Preview; changes nothing
./install.sh --no-system-packages       # Prerequisites already installed
./install.sh --prefix /opt/cumo         # Alternate installation prefix
```

Manual build:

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
cumo --data-dir ./my-workspace --update-nvd      # Headless NVD mirror update, then exit
cumo --build-vendor-catalog ./vendor-data        # Rebuild the embedded vendor catalog, then exit
cumo --check-vendor-catalog ./vendor-data        # Verify the embedded vendor catalog is current
cumo --help
```

| Flag | Behavior |
|------|----------|
| Bind address | Always `127.0.0.1`. Host validation rejects any other host |
| `--port` | Listen port. Default **8362**. `0` prints the chosen port |
| `--data-dir` | Workspace root. Default `/usr/local/cumo`. Workspaces live under `workspaces/<slug>/` |
| `--open` | Opens the UI with `xdg-open` |
| `--stdio` | One JSON API request on stdin. No listen socket, scheduler or feed worker |
| `--update-nvd` | Refreshes the complete NVD mirror and exits. Cannot be combined with `--stdio` |
| `--build-vendor-catalog DIR` | Reads `Vulnerabilities.db` and `*-acx.json` from DIR with Cumo's own read-only Rust importer, writes `resources/vendor-*.json`, then exits |
| `--check-vendor-catalog DIR` | Rebuilds in memory and verifies the embedded vendor resources are byte-identical; writes nothing |

```sh
printf '%s\n' '{"method":"GET","path":"/api/state"}' | cumo --stdio --data-dir ./offline-workspace
```

Normal startup refreshes the NVD mirror in the background. Keep the process running while the UI is open and while scheduled or queued work is expected. Rebuild and restart to pick up interface changes; refreshing the browser does not update an older binary.

`examples/sample-tasks.json` is a synthetic offline fixture. Importing it does not start a scan.

---

## Interface

The UI is embedded semantic HTML, CSS and JavaScript. Language is English or Turkish. Theme is light, dark or system. Navigation groups stay in this browser. Compact navigation keeps every destination available. Tables share sticky headers, comfortable or compact density, and a Columns control whose visibility is stored in the browser. Exports keep the full schema.

Inspection of assets, ports and findings opens a drawer. Previous and next follow the list you came from. Unsaved notes and tags stay as drafts until you save. On narrow viewports the drawer fills the screen. Analysis, Operations, Assurance and port tabs become a section selector at widths up to 760 px.

Keyboard shortcuts on Findings include `j` / `k` to move, and `o` / `r` / `a` for review actions. A command palette opens with Ctrl/Cmd+K.

| Screen | What it shows |
|--------|----------------|
| **Overview** | Current-work strip (running, paused, queued, failed tasks and overdue cases), severity distribution of open findings, central network map |
| **Scan tasks** | Queue, progress, pause / resume / stop, schedules, rerun, append/merge, task logs, Active Directory entry |
| **Network map** | Recorded hosts. Task groups and lexical IPv4 /24 groups can collapse. Groups are navigation aids, not routes or physical links |
| **Assets** | One host, then one tab per observed port: protocol evidence, vendor, product, version, technologies, TLS, neighbor MAC/OUI when present, credentials, screenshots, findings, notes and tags |
| **Web landscape** | Rankings of discovered HTTP(S) endpoints by server family, technology, scheme and edge identity. This is not the screenshot gallery |
| **Screenshots** | Web, RDP and VNC galleries, task filters, capture errors, full size and history |
| **Findings & exposure** | Triage, confidence and severity filters, bulk review, related evidence, observation timeline |
| **Accounts** | Accepted credential results. Passwords are not shown; the record is username plus dictionary index or factory profile |
| **Reports** | CSV, JSON, HTML and PDF for a selected task, including a location-map KML export from coordinates you supply |
| **Activity log** | Workspace events. Per-task logs are incremental and reset on rerun |
| **Analysis** | Attack-surface charts, relationships, filters, Active Directory results, saved analysis |
| **Operations center** | Monitors, work queue, verification, asset profiles, priorities, TLS inventory, encrypted backup, webhooks |
| **Control and assurance** | Central scan policy, coverage, investigations, SLAs, drift, inventory reconciliation |
| **Exposure rules** | Built-in evidence rules, custom passive rules, reference catalog |
| **NVD catalog** | Mirror progress, KEV, EPSS, detection maintenance |
| **Technology icon catalog** | Curated brand marks for structured product and OUI names |
| **Capabilities** | Readiness and check catalog, including migration limits separate from executable results |
| **Connected services** | FOFA search that stages hosts for a new scan and does not start one |
| **Settings** | Workspaces, discovery defaults, appearance, dictionaries, proxy, Nuclei paths |
| **About Cumo** | License text. Source downloads are not offered here |

The Overview severity bar opens Findings with that severity and open status. Counts are observations, not a calculated risk score. Empty, loading and connection-error states name the next action.

---

## Workspaces

`--data-dir` holds up to **16** workspaces. Create, switch and delete them from Settings and the sidebar. Tasks, findings, screenshots, dictionaries and per-workspace settings stay isolated. The NVD mirror and Nuclei catalog are shared.

Deleting the last workspace is refused. A delete waits until scans, Nuclei, verification jobs and webhook deliveries in that workspace finish. The catalog is updated only after the workspace directory can be moved aside. If the directory cannot be removed, the delete is rolled back and the workspace stays usable.

Up to **eight** discovery tasks can run at once in one workspace. Workspaces can scan in parallel. Nuclei execution is serialized for the whole process.

Workspace JSON is plaintext on disk. Encrypted backup is a separate, opt-in archive.

---

## Creating a scan

**New scan** is a four-step form: scope, ports and discovery, checks, then review and scheduling.

1. Name the task (1–120 characters) and enter targets. A text file can fill the target box.
2. Choose a TCP profile or type ports. UDP, interface, proxy and advanced discovery are optional.
3. Turn checks on or off. Vulnerability scan defaults **on**. Nuclei defaults **on** for discovered web applications. Credential auditing defaults **off**. Active Directory follow-up defaults **off**.
4. Review the declared scope. The summary does not expand CIDR in the browser and does not show secrets. Create the task, or set a one-time schedule.

You can pause, resume and stop a running task. Stop waits for in-flight connections to finish before a rerun or delete of that task. Restarting the process marks tasks that were running, paused or queued as **Interrupted**. Checkpoints are written during discovery and analysis; work since the last checkpoint can be lost if the process is killed.

**Rerun** starts a new pass and clears the task log. **Append/merge** keeps previous assets and findings, upserts matching `host:port` observations, and adds new hosts, services and findings.

A task moves through host liveness (when enabled), discovery, identification, optional credential audit, web and desktop capture, exposure checks, vulnerability candidates and Nuclei. The task detail strip shows those stages from stored phase and evidence. Historical gaps stay **Not recorded**. Disabled checks stay **Disabled**.

When the central assurance policy is enabled, new scans and reruns are checked before they queue. A running scan fails closed when the policy UTC window ends: later probes are not started. In-flight bounded calls may still finish.

---

## Targets and exclusions

One target per line. Supported forms are documented in [TARGET-FORMATS.md](docs/TARGET-FORMATS.md):

- IPv4 and IPv6 addresses
- Hostnames, resolved once per target through the operating-system resolver
- CIDR and dotted IPv4 netmasks
- IP ranges and IPv4 wildcards
- One HTTP(S) URL per line; the URL keeps its scheme, port and path and does not receive unrelated service-identification probes
- Exclusions in the same syntax

After exclusions, a task may contain at most **65,536** target identities and **65,535** TCP ports. A full port range stays lazy in memory.

A hostname that resolves into an excluded address fails the whole task. Revise the name or the exclusion before retrying. Other resolution failures are recorded and that target is skipped. If no target remains, the task fails. Domain exclusions do not resolve aliases.

Offline target preparation can propose candidates from several IPv6 prefixes, a bounded IPv4 CIDR embedding, built-in or supplied suffix words, and XML status or family filters. Preview performs no network I/O. Apply adds the candidates to the draft scope.

Link-local IPv6 requires an explicit interface. IPv6 subnets are never enumerated implicitly.

---

## Ports and profiles

Profiles select TCP ports only. An open port does not identify a protocol. UDP ports are a separate field, default to `53,123,161` when UDP discovery is enabled, and a task may select at most **128** UDP ports including mDNS and UPnP. DNS, NTP, mDNS/DNS-SD and SSDP/UPnP use protocol-shaped requests. Other UDP ports receive a one-byte datagram. A reply is recorded apart from any TCP service. Silence is unknown. mDNS and SSDP advertisements are untrusted, and their addresses and `LOCATION` URLs are not followed.

| Profile | Ports |
|---------|--------|
| All | `1-65535` |
| Minimal | `21,22,80,443,445,3306,3389,8080` |
| Web | `80,443,8000,8080,8081,8443,8888` |
| Database | `1433,1521,3306,5432,6379,9200,27017` |
| Enterprise | `21,22,23,25,53,80,110,135,139,143,389,443,445,465,587,636,1433,1521,1883,2375,3306,3389,5432,5900,6379,8080,8443,9200,27017` |
| Active Directory | `53,88,135,139,389,445,464,593,636,3268,3269,5722,9389` |
| Windows Infrastructure | `88,135,139,389,445,464,593,636,1433,2382,2383,3268,3269,3389,5985,5986,9389,47001` |
| Remote Management | `22,23,135,139,445,3389,5900-5909,5985,5986,10000,16992,16993,47001` |
| Storage and RPC | `111,139,445,548,873,2049,3260,20048` |
| Virtualization | `443,902,903,5900-5909,8006,8007,8080,8443,16509,16514` |
| Containers and APIs | `443,2375,2376,2377,4243,6443,8001,8080,8443,9000,9090,10250,10255` |
| Mail and DNS | `25,53,110,143,465,587,853,993,995,4190` |
| Data and Queues | `1433,1521,1883,2181,2379,2380,3306,4222,5432,5671,5672,6379,8883,9042,9092,9200,9300,11211,15672,27017,28015` |
| Observability | `443,3000,4317,4318,5601,8086,8200,9090,9100,9115,9200,9300,9411,14250,16686` |
| Extended Web | `80,81,443,444,591,8000-8009,8080-8089,8443,8888,9000,9001,9443,10443` |

Custom lists accept commas and ranges. Printer exclusion can skip common printer ports and printer-class deep assessment.

---

## Discovery, liveness and identification

### Modes

| Mode | Behavior |
|------|----------|
| **Pcap** | Default. Rate-limited IPv4 SYN discovery. Presets Low / Normal / High / Very high are 500 / 2000 / 5000 / 10000 packets per second. Normal is the default. Send congestion slows the rate. A missing response is retried once at a lower rate |
| **Socket** | Many in-flight TCP connections. Concurrency is configurable from 16 to 1024. Per-host RTT and variance adjust bounded connect timeouts. A timeout is retried once. Loss slows the shared start rate; recovery stays under the ceiling |
| **Fallback** | If a raw socket cannot be opened, the task records that and continues in Socket mode |

Random scan order is optional. A selected Linux interface uses `SO_BINDTODEVICE` for socket discovery and service TCP probes when the kernel allows it.

Coverage records connection established, connection refused, no response and errors. Pcap records positive SYN-ACK evidence. After every planned send, absence of a positive response is a distinct outcome: it does not prove the port is closed. Correlated SYN-ACK, reset and quoted ICMP errors keep a detailed reason, attempt count and optional RTT. Silence stays unknown. An indirect ICMP rejection does not overwrite a directly observed open connection.

### Host liveness

Host liveness defaults **on**. Correlated ICMP echo and TCP handshakes run concurrently. The first valid echo or completed handshake confirms the host and cancels silent peer probes. TCP probes use up to four selected ports, preferring 80, 443, 22 and 445 and reserving slots for other selected ports. Explicit URL ports are probed directly. This bounded precheck can miss a host whose ICMP is filtered and whose service is outside the four probe ports; turn liveness filtering off when every scoped target must receive the full port sweep. Connection refused, reset, and kernel neighbor or ARP rows are evidence only. They do not create inventory. Silence is unconfirmed, not proven offline. Unconfirmed addresses skip the port sweep and are not added as assets.

The gate uses 32 bounded host workers for the first pass and 16 for retries; network operations retain the configured live rate/concurrency limits. Every unconfirmed address receives a retry, even when other addresses have ARP hints. Neighbor hints can trigger additional retries, never positive confirmation. Linux probe waits are cancellable in 20 ms slices. ICMP checks match the peer address, kernel-selected identifier, sequence and an exact cryptographically random nonce payload; IPv4 checksums are also validated. Unspecified, multicast and broadcast addresses cannot become live unicast targets. Neighbor probes and traceroute run after that gate, and only for confirmed hosts. When liveness is off, every resolved target is eligible for discovery, including neighbor and traceroute when those options are on.

An enabled central policy turns ICMP off inside this gate and the scan continues with the TCP probes. Separately, turning on the ICMP ping option or local-neighbor discovery rejects the whole governed scan, because those paths are outside the port-scoped policy.

### What identification stores

Every open selected TCP port receives bounded HTTP and HTTPS probes. Any status is kept, including 401 and 405. Deep analysis, on by default, then fingerprints the service. Evidence can include banners, headers, meta tags and cookie names. Cookie and secret values are redacted. SSH, SMTP, FTP, RDP and TLS observations are stored when the parser accepts them. A hinted port is not proof of a protocol.

Passive greetings recognized without a second connection include supported SSH, VNC, SMTP, FTP, POP3, IMAP, AMQP and MySQL. MySQL challenge bytes are discarded. With extended checks, an active identifier tries HTTP, Redis-compatible RESP and Memcached, including services behind TLS, on custom ports. It uses at most seven connections inside a three-second budget and stops when a protocol is confirmed. A failed TLS handshake does not prove that encryption is absent.

OS labels are scored family estimates from banners and stack features. Repeating one response does not multiply the score. Contradictory families stay `conflicting`. Scores are not probabilities and are not an exact kernel fingerprint. Optional `device_class` comes from product evidence. An OUI names an interface registrant from the local IEEE registry when a neighbor cache row exists. It does not identify the whole device or the operating system. A curated catalog alias may show a brand mark beside that registrant name.

An HTTP(S) proxy applies to curl probes and Nuclei. Screenshots stay direct. Proxy userinfo is redacted in the UI, state and JSON export.

---

## Web, screenshots and remote desktops

### Web probes and capture

When HTTP or HTTPS is observed, Chromium capture starts for those pages before fingerprint, exposure and credential work continues. A later pass fills remaining pages and may recapture an endpoint after HTTP(S) Basic credentials were accepted. Capture uses a fresh context, executes JavaScript, and saves a 1280×800 PNG. Self-signed and expired certificates are accepted for inventory only. Cross-host top-level redirects are blocked. Capture failures are stored per endpoint. There is no placeholder image. IPv6 targets use socket discovery even when the workspace is set to Pcap.

After an accepted HTTP(S) Basic or form login, a bounded same-origin crawl may capture up to eight additional paths at depth 1. Cookie names may be kept. Cookie values are not.

Web landscape rankings use recorded server and technology evidence. They are not a guaranteed software inventory.

### Remote desktops

Deep analysis checks RDP negotiation and VNC greetings on selected open TCP ports, including nonstandard ports.

- **VNC capture** supports RFB 3.3, 3.7 and 3.8 when the server advertises unauthenticated access. It reads the framebuffer and sends no input events. A None-only desktop title can be initialized when that extended check is enabled.
- **RDP capture** uses system FreeRDP inside a private Xvfb. It can store a remotely rendered desktop or login screen when the server allows it. NLA-only servers, missing helpers, cancellation and timeout produce an explicit capture error.

Capture keeps the address, port and interface you selected. It does not guess credentials. Desktop images follow the same access checks, deletion and encrypted-backup lifecycle as web images. JSON import keeps capture metadata and drops image bytes; run a new capture to restore the PNG.

### Read-only HTTP inventories

Extended checks can collect, on the selected peer only:

- Repeated header fields, clock advertisements and parsed authentication metadata, with sensitive values redacted
- Virtual-host comparisons for names you supply
- Explicit metadata paths; a 401 or 403 HEAD may gate one GET comparison
- Crawler policy directives
- Application-directory, backup and user-directory names, with negative controls for traversal and method policy
- Git metadata, SAP KM root and Trane equipment summaries
- FrontPage, VMware and JBoss response comparisons
- Hadoop and HBase management metadata
- ColdFusion and Joomla qualified indicators when read-only HTTP vulnerability checks are enabled

Requests stay on the selected peer, with bounded size and deadlines. Destructive methods, repository downloads and crawling of returned hosts are outside these workflows. A proxy, when set, still cannot widen the peer.

---

## Advanced and native protocol checks

Open **Ports and discovery → Advanced discovery**. The readiness preview validates scope and reports the effective transport. It does not resolve names, contact targets or create a task. It is also secret-free: it does not verify credentials.

Native checks are Rust. No external script body or third-party scanner binary is loaded for them. Each row has a status such as `observed`, `risk_indicator` or `not_assessed`, plus scope and an honesty note when coverage stopped early. A risk indicator is a qualified signal. It is not proof of exploitability, patch state or compromise. The living per-check list, deadlines and negative controls are in [NATIVE-PROTOCOL-CHECKS.md](docs/NATIVE-PROTOCOL-CHECKS.md).

### Always-available advanced switches

| Option | Effect |
|--------|--------|
| TCP / UDP | Enable or disable each transport. UDP silence is unknown, never an open port |
| ICMP ping | Additional ping evidence. It does not replace the strict liveness gate |
| Host liveness | Correlated ICMP and TCP handshake in parallel. Default on |
| mDNS / UPnP | Opt-in local discovery |
| NetBIOS / LLMNR | Directed unicast queries. Silence stays unknown |
| OS fingerprinting | Coarse family estimate |
| Local neighbor | On-link IPv4/IPv6 neighbor evidence after liveness. Cached rows and ARP reachability alone do not mark a host alive. At most 4096 targets |
| Traceroute | UDP probes to a selected port, at most 32 hops, eight-second budget, stop after three consecutive gaps. Default port 33434, default 16 hops. Intermediate addresses are not added as targets |
| Extended checks | Unlocks the native inventories below |
| Cumo FID | Optional fingerprint identifier |
| CDN / WAF | Edge observations from HTTP evidence |
| Exclude printers | Skip common printer ports and printer-class deep assessment |
| Local broadcast discovery | Opt-in link-layer advertisements. Requires an explicit interface |
| Wake-on-LAN | One MAC, only with local broadcast discovery. Optional IPv4 broadcast address |
| External service queries | One operator-supplied HTTPS URL template with `{ip}`, `{host}` and `{aux}`. The API key is not stored in evidence or exports |

Directed UDP discovery can include DNS, NTP, mDNS, SSDP, SNMPv3 engine identity (no community or user), IKEv1/IKEv2 initial negotiation (no session keys) and QUIC version negotiation. Unmatched replies keep an unverified protocol label.

### Extended inventories that default off

These require **extended checks** plus the named switch or field. Unless noted, they are read-only and stay on the selected peer.

**Directories, files and name services**

- DNS zone diagnostics, explicit hostname and PTR candidates, and an IPv6 DNS scope
- LDAP base object for anonymous metadata
- AFP guest volume names when the server advertises No User Authent
- NFS mount discovery only on ports already selected for the task
- SMB2 share and directory listing, SMB server inventory, SAMR domain/user/group advertisements, SCMR service inventory, and registry inventory. Each signed SMB inventory uses one supplied account and requires factory defaults off
- rsync module lists, Daytime, RFC 868 Time, and correlated STUN address metadata
- Erlang node names, passive MySQL handshake metadata, and SNMP engine identity
- MongoDB build, status and catalog metadata when the service allows the bounded read
- EtherNet/IP and BACnet device metadata, PC Worx identification, PROFINET CM lookup on selected UDP 34964
- CoAP `/.well-known/core` or one custom relative resource, including DTLS on UDP 5684
- ICA Browser application and server names, Gopher menus, IRC channel LIST for names you supply
- TeamSpeak2 guest metadata on UDP when `teamspeak2_guest_inventory` is on
- NRPE check names you supply, without arguments or shell syntax
- Anonymous FTP LIST only toward same-peer passive ports you list. Those ports still obey the central port policy and printer exclusion
- TFTP filename checks you list, on transfer ports you allow
- Known TLS certificate and public-key fingerprints you supply. Matching uses that list only and does not fetch a threat feed
- OMP/GMP target metadata over verified TLS, with one custom account and optional public CA roots scoped to that inventory
- Metasploit `msgrpc` login plus `core.version` only, when `metasploit_info_inventory` is on. No console create, write or read
- CICS inventory and NetBus inventory use one memory-only audit credential when requested. A NetBus-only password needs no dummy username and does not turn on unrelated audits
- NetBus empty and single-space diagnostics when `netbus_anonymous_check` is on. They do not change remote configuration
- Oracle SID plus optional user-existence candidates. Domino NRPC user-existence candidates. No password guesses and no ID file download
- SIP user candidates, Kerberos realm plus user candidates
- Informix instance, database and one optional read-only SELECT. The default query is fixed metadata
- NTP monitor inventory, MMS Identify on otherwise unclassified TCP 102
- SSH algorithm inventory, one explicit username for method advertisement, and one unsigned public-key precheck. No password, shell or command channel
- SOCKS5 method inventory and one operator-specified echo target
- Mail capability inventories and explicit TLS upgrade for SMTP, IMAP, POP3 and FTP
- Redis and Memcached bounded metadata
- NTLM target advertisements on Telnet and HTTP
- PJL status on TCP 9100. Empty display text is read-only. A supplied ready message is set and then restored
- Certificate inventory: serial, signature and key algorithms, key size, and bounded public extension values
- TLS cipher enumeration of the local candidate set versus suites the peer accepts, including incomplete coverage when the deadline or cancellation stops the walk
- RDP security-layer and cipher-method selection without logon
- IPMI cipher-zero only after a minimal OpenSession/RAKP exchange. A suite advertisement alone is not acceptance

**Local broadcast and multicast**

With local broadcast discovery and an interface, Cumo can record bounded advertisements such as WS-Discovery, LLMNR, mDNS, DHCP, NetBIOS, Jenkins, WPAD, OSPF, PIM, IGMP, PPPoE, Networker, Tellstick, PCAnywhere, PC-Duo, Versant and Sybase broadcasts that the selected interface actually receives. IPv6 multicast helpers cover MLD and SLAAC observations. Live spoofing, sniffing and promiscuous-mode tests that need a privileged L2 path stay `not_assessed` when that path is unavailable. A fixture classifier is not a live detection.

### Explicit risk classes

These are separate from extended checks and default **off**. Enable only on systems you may test at that intensity.

| Class | What it allows |
|-------|----------------|
| `http_readonly_vulnerability_checks` | Qualified read-only indicators, including legacy ColdFusion/Joomla signals and IIS WebDAV encoding comparisons. No writes |
| `http_put_probe` | One explicit absolute path, a fixed diagnostic body, then best-effort DELETE |
| `http_mutation_checks` | WordPress REST date-parameter indicator: listing and missing-path controls, then one same-date POST. Incomplete steps stay `not_assessed` |
| `secret_extraction` | MySQL and SQL Server hash inventory, LDAP getpass, SNMP login/config collection, Domino password-field enumeration. Secrets are redacted to `[redacted]` plus counts and algorithm labels. A partial SNMP TFTP body is not stored as a complete configuration hash |
| `execution_checks` | One audit account and one ASCII command, at most 128 bytes |
| `disruption_checks` | Bounded Slowloris (at most four incomplete connections, two-second hold, then a control GET), MS12-020 free-channel class (at most two connections), FTP libopie long-USER (one probe; a normal FTP reply is not a crash), and similar capped diagnostics. A usable HTTP/1.0 or HTTP/1.1 control response is not a Slowloris hit |
| `intrusive_mutation` | DNS update with delete cleanup, HTTP RFI/SQLi indicators, DICOM, print, Puppet CSR and SIP call-spoof class probes that you explicitly arm |
| `fuzz_checks` | Bounded form-length, malformed DNS, DICOM store and PHP_SELF diagnostics |
| `exploit_checks` | Single-probe exploit-class indicators. Remote execution still needs `execution_checks` |
| `brute_force` | Username and password attempts under the credential profile caps, factory defaults off, custom dictionary. Passwords are not written to evidence |

Version banners, uptime and patch-age strings do not establish installed patch level.

---

## Findings, rules and vulnerability intelligence

### Built-in exposure checks

When vulnerability scan is enabled, all **62** typed checks in `src/builtin_rules.rs` run together. They record exposure and configuration observations. They do not send exploit bodies.

Exposed listeners: FTP, Telnet, Docker, RDP, Redis, SSH, SMB, MSSQL, MySQL, PostgreSQL, MongoDB, Elasticsearch, Memcached, VNC, Kubernetes.

Web and TLS posture: version disclosure, missing HSTS, cookie `HttpOnly` / `Secure` / `SameSite`, insecure `SameSite=None`, missing CSP, `X-Content-Type-Options`, Referrer-Policy, Permissions-Policy and framing policy, CORS wildcard, advertised methods, cleartext Basic, cleartext response, ASP.NET version, debug tokens, authentication required, access denied, generator disclosure.

Service posture: RDP without NLA, legacy TLS, expired certificate, expiring certificate, certificate hostname mismatch, legacy SSH identification, SMTP without STARTTLS, cleartext FTP.

Fetched paths and consoles: Git metadata, SVN entries, IDE workspace files, `.DS_Store`, Docker API, Elasticsearch cat, Druid console, Kong status, Jira user picker, Spring Boot Admin, Django debug, unauthenticated Redis, unauthenticated Memcached, Apache server-status, Spring actuator env and health, phpinfo, `.env`, `.git/HEAD`.

### Review

Finding severity is critical, high, medium, low or info. Review status is open, reviewed, accepted, resolved or not applicable. Bulk update accepts up to 100 findings. Each finding keeps an observation and triage history. Related rows on the same host, port and vulnerability stay grouped. The evidence timeline deduplicates repeated copies of the same event and does not invent an attack chain.

Confidence filter buckets include high matches and demoted candidates. Demotion applies when the required platform conflicts with the observed OS family, when the version looks like a distribution package build, or when the match came only from a technology hint that had no vendor. The primary identified product and CPE observations keep their vendor constraint. A demoted candidate remains visible. It is not deleted and it is not proof.

### NVD, KEV, EPSS and OSV

The engine mirrors NVD CVE 2.0 at startup and from **NVD catalog**. Metadata and SHA-256 are checked. Year files replace incrementally. Every source CVE is retained. Only supported application, version and platform conditions become matchers. Each running scan uses an immutable catalog snapshot.

A version match is a **candidate**. Platform and distro conflicts demote it. KEV matches are not dropped for that reason. Findings can show CVSS, CISA KEV, and FIRST EPSS score and percentile. Advisory URLs are ordinary `http` or `https` links.

CISA KEV and FIRST EPSS are fetched as triage feeds. OSV package candidates are produced only when versioned ecosystem evidence exists. Reassessment of saved inventory uses the current catalog and does not claim the host was rechecked.

Manual intelligence import merges records. Two rows that share a CVE and version range but differ in applicability stay distinct. Reimporting the same row is idempotent.

### Vendor version catalog

Cumo embeds a factual vendor application/version catalog built with its own read-only Rust reader. `--build-vendor-catalog DIR` reads the operator-supplied `Vulnerabilities.db` (applications, version ordinals, inclusive vulnerability ranges, severity, CWE, CVE identifiers and fix text) and the exported `*-acx.json` path/hash tables. No SQLite driver, interpreter, executable check, payload or vendor binary is imported, and the build never runs the supplied application.

The import transfers all 4,676 applications and every row keeps an unambiguous match key. What the scanner can name today is narrower: 116 observable product names resolve 90 catalog applications, and all 69 applications that carry a path/hash table resolve by name, so each can reach digest corroboration. Plugin rows are matched by their full display name only, never by a short internal slug. At scan time only applications already named by independent fingerprint evidence are considered. The observed banner version must match a catalog version name exactly; an unknown string is left unknown instead of being mapped to a nearby ordinal. For applications with catalog fingerprints, at most eight selected paths receive one bounded GET each and only the SHA-256 of a complete 200 response is retained. A matching digest corroborates the catalog version table; a mismatch demotes the candidate.

Vendor findings use `finding_type` `vendor_version_candidate` and rule ids of the form `vendor-<application>-<vulnerability>-<port>`. CVSS base scores are computed from the stored vector. Matches are candidates, not executed tests or confirmed vulnerabilities; vendor backports and build-specific fixes still require review. Nearest-match searches are available read-only through `GET /api/vendor-catalog/search?q=` and `GET /api/vendor-catalog/lookup?app=&version=`. Retrospective reassessment includes vendor candidates, and a recorded vendor candidate can be rechecked through the existing finding recheck path. The static investigation and its boundaries are recorded in [research/vendor-catalog-integration.md](research/vendor-catalog-integration.md).

### Rule workbench

Custom passive rules can be edited, imported, exported and evaluated offline. Each task stores an immutable snapshot of the custom rules it will use, including on rerun. New and rerun scans evaluate every validated passive workspace rule.

The workbench catalog is one searchable list: the 62 built-in checks, **1,522** recovered source records, declared dependencies and Rust phase status. Those records describe **1,096** unique typed definitions plus duplicates, opaque containers and unrecovered metadata. The portable subset is **571** scan phases and **56** exploit phases, including 31 native scan callback ports. Explicit loopback fixture execution uses native TCP and OpenSSL. Normal discovery does not run those exploit phases. Unsupported, opaque and exploit phases are marked unavailable for automatic scans and record an exact reason. Offline fixture success is not a live PoC run. See [RULE-WORKBENCH.md](docs/RULE-WORKBENCH.md).

---

## Nuclei

New tasks select Nuclei independently of built-in checks and credential auditing. The Rust bridge runs an external Nuclei engine on discovered web endpoints, imports scoped and redacted matches, and stores live statistics plus partial or failed status.

The installer places a checksum-verified engine and templates under `/usr/local/cumo/nuclei`. Settings hold executable and template paths, official and public-GitHub community updates, and Balanced or Fast presets. Rate, concurrency, bulk size, retries and host-error skip are bounded. Already-captured HTTP(S) targets skip Nuclei httpx re-probing. Redirects stay off.

Headless, DAST, OAST and unsigned community templates require explicit settings. OAST also requires a pinned Interactsh URL. The public Interactsh service is not used. An optional minimum template severity drops info or low matches before execution. The integration does not enable every Nuclei protocol or arbitrary executable extensions.

If a backup or crash recovery finds `nuclei_report.status` of `running`, it becomes `interrupted`. Restore does the same. A restored archive does not resume Nuclei by itself.

Details: [NUCLEI.md](docs/NUCLEI.md).

---

## Credential auditing

Credential auditing is a separate task switch and defaults **off**. Adapters stop at an authentication result. They do not run SQL, open file shares, subscribe to MQTT, retain SNMP values, or request a VNC framebuffer as part of the login check.

| Adapter | Notes |
|---------|--------|
| SMTP STARTTLS and SMTPS | |
| RDP NLA | Needs a compatible FreeRDP client |
| SSH | Needs OpenSSH and a trusted host key. Passwords go to the client on stdin |
| FTP, explicit FTPS, implicit FTPS on port 990 | |
| HTTP(S) Basic | |
| HTTP(S) form | Relative path and distinct username/password field names. CSRF, multi-step SPA and captcha logins are unsupported |
| MySQL, PostgreSQL, MSSQL | |
| SMB, SNMP, MQTT, VNC | SNMP uses UDP on a port TCP discovery already recorded. It does not find UDP-only agents |

Bundled dictionaries, one profile per protocol, are the default when auditing is enabled and you do not supply lists. Profiles: `ftp`, `mqtt`, `mssql`, `mysql`, `postgres`, `rdp`, `smb`, `snmp`, `ssh`, `tomcat`, `generic`, `vnc`. Each workspace can edit a profile, replace it from a text file, or restore the shipped file. Replacement text is at most 256 KiB and 5000 rows. Pairs stay inside that protocol. They are not crossed into a full username/password product.

Safety profiles:

| Profile | Attempts per service | Minimum delay |
|---------|----------------------|---------------|
| Conservative (default for new audits) | 3 | 2000 ms |
| Balanced | 10 | 1000 ms |
| Custom | up to 100 | at least 250 ms |

Delay is always between 250 ms and 10000 ms. At most 100 usernames and 100 passwords. You can limit which protocols run. Factory-default profiles run only when auditing is enabled and the factory switch is on. Sensitive inventories that need one supplied account require factory defaults off.

Missing tools, TLS or host-key trust failures, and protocol errors are errors. They are never stored as accepted. Exports and reports keep the username and the password-list index. Password values are omitted. JSON export does not serialize passwords. Rerun of an imported task that no longer has a password list asks you to supply credentials again.

Details: [CREDENTIAL-VALIDATION.md](docs/CREDENTIAL-VALIDATION.md).

---

## Active Directory

Two entry points:

- **New scan → Checks → Active Directory assessment.** After the normal scan, a read-only follow-up runs. The form adds TCP 88, 389, 445, 636, 3268 and 3269 and disables host-liveness filtering. Targets must be literal IP, CIDR or range, at most **4096** addresses after exclusions. Task credentials are not copied. Nuclei is not part of the follow-up.
- **Scan tasks → Active Directory scan**, or **Discover AD and other services in an IP/subnet.** The safe profile uses socket discovery, at most 16 concurrent connections, at most 100 attempts per second, serial protocol assessment, no ICMP prerequisite, no credential audit and no Nuclei. Screenshots, web body collection and exposure-file probes are skipped. The task does not wait for the initial NVD download.

Anonymous discovery reads RootDSE. If LDAP/389 is unreadable, anonymous Global Catalog 3268 is tried, then verified TLS Global Catalog 3269. Credentialed configuration search still needs verified LDAPS/636 or verified StartTLS/389. AD DS and AD LDS are distinguished. A conventional LDAP port without RootDSE AD DS evidence stays an unconfirmed candidate.

Domain discovery accepts up to eight DNS domains, one literal resolver IP, and a DC IP allowlist. SRV targets outside the allowed suffixes are rejected before address resolution. Resolved DC addresses must match the allowlist. Aliases and LDAP referrals are not followed. You can also enter controller IPs and optional certificate hostnames.

Explicit credentialed assessment uses a directory read account supplied for that run. It is not stored for a queued follow-up.

Results are in **Analysis → Active Directory**: domain, controller, control, status, severity, source report and time window. The default is the latest report per domain controller. **All observations** keeps history. Confirmed misconfigurations, risk indicators and unassessed controls are counted separately. Aggregate reports keep at most **65,536** control rows. Extra controllers stay in the inventory, and `truncated` / `omitted_findings` record the gap. Filtered CSV and JSON include every matching row. A failed, stopped or interrupted source scan finishes the follow-up with an explanation. Rerun and append reset the job. Restore cancels follow-ups that were not completed and sets every detection feed interval to 0 until you turn schedules back on.

Details: [ACTIVE-DIRECTORY.md](docs/ACTIVE-DIRECTORY.md).

---

## Detection and package inventory

**NVD catalog → Detection maintenance** reassesses saved inventory against the current catalog without reconnecting. Review decisions stay. New CVE rows are candidates stamped with the original observation time and the catalog revision.

Schedules for NVD, CISA KEV, FIRST EPSS and Nuclei templates use an interval of 0–720 hours. **0 disables** the schedule. The default while the server is running is 24 hours. `--stdio` does not start those workers. A restored workspace writes an explicit zero interval so a backup cannot resume feeds by omission.

**Software inventory** on a completed endpoint accepts CycloneDX JSON or SPDX 2.x JSON, bounded to 8 MiB and 5000 components (the browser allows files up to 7 MiB). Supported package URLs: npm, PyPI, Maven, Go, crates.io, RubyGems, Packagist and NuGet, plus exact CPE 2.3. Unsupported components are counted.

**Authenticated SSH collection** is a separate action. It needs OpenSSH, a trusted host key and an agent or key. No password list. The remote script reads `/etc/os-release` and `dpkg-query` or `rpm`. An optional flag runs `sshd -T` and keeps only `PermitRootLogin`, `PasswordAuthentication` and `PermitEmptyPasswords`. No other file content, no sudo, no install.

**Authenticated WinRM collection** needs `pwsh`, Kerberos and WinRM over HTTPS with a trusted chain. The script reads uninstall registry metadata, not `Win32_Product`. Optional values are SMB signing and RDP NLA registry settings. Those values are indicators, not proof of effective policy.

**Assess next 8 packages with OSV** queries eight supported records at a time. Debian packages use `Debian:<release>`. Windows registry applications stay inventoried and are marked as having no OSV mapping. Cache keys are ecosystem, name and version, with a 24-hour TTL.

**API role checks** on an observed HTTPS endpoint accept ephemeral Authorization/Cookie headers or verified temporary session references and at most 20 same-origin GET routes. The Rust collector pins the observed address and verifies TLS before sending credentials. OpenAPI 3 or Swagger 2 JSON can preview GET routes. Path parameters are replaced explicitly; redirects are not followed. Plain HTTP is limited to literal loopback. The session panel supports explicit form/JSON login and refresh steps, token/CSRF extraction and required identity assertions. Sessions stay in this workspace’s memory and disappear on restart. See [DETECTION.md](docs/DETECTION.md#temporary-verified-sessions-m5-foundation) for request shapes and limits. Live references can also be selected for explicitly scoped static web discovery; bounded authenticated browser discovery and explicit private journeys are available; browser-recorded login replay remains in progress.

Collection is blocked while scans, verification or template updates run, and while the central external-tool policy is enforced. Runtime is 45 seconds, output 8 MiB, results 5000 packages.

Details: [DETECTION.md](docs/DETECTION.md) and [VULNERABILITY-INTELLIGENCE.md](docs/VULNERABILITY-INTELLIGENCE.md).

---

## Analysis

Analysis reads the current workspace only. Switching workspaces clears AD metadata and scope previews so an older response cannot attach to the new workspace.

Charts and registers cover exposure, intelligence (KEV, CVSS, EPSS, demoted candidates), relationships and saved views. Endpoint identity stays distinct across transports: a TCP finding does not attach to a UDP observation on the same port number. Correlation uses the highest active contribution. Filters for domain, severity and time apply to the counts you see. Unknown rows respect the active severity and time selection.

Saved analysis is scoped to the workspace and time window. Overlapping requests and stale filters are rejected. The API for saved views is read-only with respect to scan execution.

OS candidates that conflict stay estimates. Masked AD account identifiers are local to that report. Missing later evidence is not proof of remediation. Historical reports remain.

A synthetic surface benchmark fixture exists for development (`node tests/surface_benchmark.cjs`). It is not a production latency guarantee.

Details: [ANALYTICS.md](docs/ANALYTICS.md).

---

## Operations

**Operations center** persists in the workspace and does not start scans just by being opened.

| View | Behavior |
|------|----------|
| **Monitors** | Recurring copy of an existing scan, every 15 minutes to 365 days, UTC maintenance windows. Credential auditing is forced off and passwords are not copied. The server checks schedules about every 15 seconds while Cumo is running. Missed runs coalesce to one queued, running or paused task. The 200-task cap surfaces an error |
| **Change alerts** | Service, finding, certificate and scan-failure events between comparable scans. Scope mismatch suppresses missing-service claims. The register keeps 1,000 events and shows the newest 100 |
| **Work queue** | Cases keyed by endpoint, rule, evidence class and finding id. Team, due date, note and external ticket. Decisions: open, reviewed, accepted risk, resolved, false positive. Accepted and false positive need a rationale and an expiry; expiry reopens. 128 timeline entries per case, 30,000 cases |
| **Targeted verification** | One recorded host, port and rule. Built-in exposure checks, passive custom matchers, current intelligence snapshot, or the original Nuclei template. Nuclei verification disables headless, fuzzing, unsigned and out-of-band templates. Results do not auto-change review status. Up to 500 records |
| **Asset profiles** | Durable id, aliases, owner, environment, importance, declared exposure, notes. One alias belongs to one profile. Shared MAC or certificate suggestions are review-only |
| **Priority** | Ordering score only: severity 0–40, KEV +20, critical/important +20/+10, production +10, declared internet exposure +10. Not an exploit probability |
| **Certificates** | Newest recorded certificate per host and port: SHA-256, subject, issuer, validity, name match. Hourly expiry checks emit deduplicated 30-day, 7-day and shorter notices. Inventory handshakes do not establish CA trust. Inspect opens the certificate evidence. Verify requires a linked `tls-cert-*` finding |
| **Encrypted backup** | Passphrase archives of workspace records and referenced PNGs. Snapshots omit the regenerable NVD mirror, external key files and retained credential-audit passwords. The serialized snapshot limit is 64 MiB. Encryption is OpenSSL AES-256-GCM with a fresh salt and nonce and PBKDF2-HMAC-SHA256 at 600,000 iterations. The passphrase is 12–1024 bytes and is not stored. Preview must match the archive digest, and restore requires typing `RESTORE` after scans and operation workers have stopped. Restore disables detection schedules and cancels unfinished AD follow-ups. A failed restore keeps custom dictionaries that were already on disk |
| **Webhooks** | Optional HTTPS delivery. Failures stay visible. They do not stop the scanner |

Details: [OPERATIONS.md](docs/OPERATIONS.md).

---

## Control and assurance

**Control and assurance** defaults to no central restriction, no SLA notifications and no expected-state rules.

| View | Behavior |
|------|----------|
| **Central scan policy** | Allowed and denied targets, allowed TCP and UDP ports, maximum discovery rate and concurrency, UTC hours. Denial wins. Draft check before save. Enabled policy is native IP mode: DNS names, credential auditing, Nuclei, ICMP and the network PoC fixture runner are rejected. Screenshots are skipped with an explicit reason. Queued work waits for the window. A running task fails closed when the window ends |
| **Coverage** | Recorded outcomes for a scan, host substring, port and transport. Pages of 50. The coverage map uses the same records. Resolution failures are shown without claiming a probe ran |
| **Investigations** | Case workflow on top of existing findings |
| **SLAs** | Deadlines for open work. Overview uses the effective deadline |
| **Drift** | Expected-state comparison against later observations |
| **Inventory reconciliation** | CSV inventory compared with recorded assets |

Scan comparison for two completed tasks shows host, service, fingerprint, TLS and finding deltas. Missing-host, service and finding claims are omitted unless scope, assessment configuration and completed coverage match. Certificate evidence appearing or becoming unavailable is included in TLS deltas. Categories page in groups of 25. Changing either side clears stale results. No disappearance is labeled a confirmed closure.

Details: [ASSURANCE.md](docs/ASSURANCE.md).

---

## Reports and export

| Output | Contents |
|--------|----------|
| **CSV inventory** | Scoped task rows |
| **Remediation CSV** | Selected findings with evidence, recommendation, review state and asset context. Spreadsheet formulas are neutralized |
| **JSON export** | Version 1 task document. Passwords and proxy userinfo are omitted. Screenshot files are not embedded. Import is tolerant of version 1 documents and bare task arrays |
| **HTML / PDF** | Templates `technical`, `executive` and `remediation`. Technical includes scope, services, evidence, findings, credential outcomes without passwords, screenshots and activity within the selected task scope (workspace events when no task filter is supplied). Repeated task IDs are counted once. Executive is cover and summary. Remediation is the follow-up table. PDF uses the same HTML via Chromium |
| **Branded cover** | Organization, title, blurb, optional PNG logo |
| **AD exports** | Filtered CSV and JSON, plus full source JSON from a controller |
| **KML** | Location map from coordinates you supply. No network I/O and no new task |

Import never starts a scan. It validates task shape, audit structure, fingerprints, findings and progress. Unsafe HTTP form paths, control characters and invalid profiles are rejected. At most **200** tasks are stored. A task may hold at most 10,000 findings.

JSON import of an audit-enabled task does not keep passwords. Rerun asks for a new list unless a bundled dictionary applies.

---

## Connected services

**Connected services** can query the FOFA Search API, including a domain search such as `domain="example.com"`. Cumo requests at most 100 rows and only the host, IP, port and title fields. The credential is passed to local `curl` on standard input and is not saved in the workspace or logs. The call is HTTPS, 20 seconds, 1 MiB response cap. Selected rows are staged into a new scan form. They do not create or start a task.

Remote Cumo servers, license servers, marketplaces, AI providers and proprietary task-center APIs are not implemented.

Details: [INTEGRATIONS.md](docs/INTEGRATIONS.md).

---

## Settings and appearance

Settings include workspace selection, discovery mode, Pcap rate, socket concurrency, analysis workers (1–32), timeout, deep analysis, random target order, network interface, HTTP(S) proxy, printer exclusion, Nuclei paths and presets, and dictionary edit, replace and restore.

**Appearance** selects English or Turkish and light, dark or system theme. In-app completion notices are automatic. Browser notifications are opt-in and request permission only after you enable them.

The technology icon catalog uses a curated set (Simple Icons and Dashboard Icons). Unknown products and unknown OUI registrants use a generic mark. Icons do not prove product identity. See [TECHNOLOGY-ICONS.md](docs/TECHNOLOGY-ICONS.md).

---

## Security and trust

| Topic | Behavior |
|-------|----------|
| Bind | `127.0.0.1` only |
| Browser CSRF | Host, Origin and `Sec-Fetch-Site` checks |
| Mutations | `X-Cumo-Token` required for JSON POSTs and for dictionary-content GETs |
| Screenshots | Safe PNG names that a task references |
| Workspace trust | Same user on the local machine. There is no multi-user login |
| Storage | Workspace JSON is not encrypted at rest. Encrypted backup is separate |
| Secrets | Passwords, proxy userinfo, hash bytes, community strings and external API keys are kept out of exports and evidence. Errors do not include those values |
| Subprocesses | Collectors run in an isolated process group with an output cap and a deadline. Descendants are stopped when the parent budget ends |
| Policy | An enabled assurance policy rejects DNS targets, credential auditing, Nuclei, ICMP and screenshot capture |

Dictionary documents are the GET paths that require the session token because they contain credential rows. Other local GETs rely on loopback, Host and Origin checks.

---

## Limits

- Not a full proprietary CVE or exploit database, and not an automatic exploit runtime
- CSRF, SPA and captcha form logins are unsupported
- NVD candidates can be wrong on backports or inaccurate banners
- OS labels are hints
- Pcap mode is IPv4 SYN discovery, not a full packet-capture stack
- SNMP auditing does not discover UDP-only agents
- Real AD permissions, Kerberos encryption, LDAP signing, channel binding, full paging, nested groups, SMB 3.1.1-only servers, and WinRM or SSH deployment prerequisites are environment-specific and are not certified by the unit tests
- Cloud marketplaces, remote Cumo servers, DOCX Word templates and proprietary third-party task binaries are out of scope
- No labeled corpus is shipped, so false-positive and false-negative rates are not published as percentages

Coverage gaps are listed in [FEATURES.md](docs/FEATURES.md).

---

## Storage and capacity

| Limit | Value |
|-------|--------|
| Workspaces | 16 |
| Tasks | 200 |
| Targets after exclusions | 65,536 |
| TCP ports | 65,535 |
| Findings per task | 10,000 |
| Expanded AD addresses | 4,096 |
| AD control rows | 65,536 |
| Concurrent scans per workspace | 8 |
| Analysis workers | 1–32 |
| Socket concurrency | 16–1024 |
| Bulk finding updates | 100 |
| Operations cases | 30,000 |
| Verification records | 500 |
| Alert events retained | 1,000 |
| Dictionary file | 256 KiB, 5,000 rows |
| Package import | 8 MiB, 5,000 components |
| Collector runtime | 45 seconds, 8 MiB output |

Checkpoints run during discovery and analysis. An abrupt kill can drop work since the last checkpoint. Restart marks active tasks Interrupted.

---

## Verification

Native assessment batch (Rust, Clippy, UI contracts, local TLS fixtures, release build and release API checks):

```sh
python3 tools/validate-native.py --tls --ssh --target-dir target/ad-validated
```

`--no-release` skips the release build. Logs default to `target/native-validation`. `--tls` selects named local fixtures only.

The complete Web scanner suite (including all browser and authentication fixtures)
runs with `./tools/test-web-scanner.sh`. See [Web scanner test prerequisites and network
isolation](docs/web-scanner-testing.md). These tests require Chromium and Node.js.

Developer checks:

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

Node UI contracts need the system `postcss` package (`node-postcss` on Debian). Some tests are ignored because they need external feed files that are not in the repository. Outcomes: [VALIDATION.md](docs/VALIDATION.md).

---

## Documentation map

| Document | Topic |
|----------|--------|
| [FEATURES.md](docs/FEATURES.md) | Implemented features and explicit gaps |
| [INTERFACE.md](docs/INTERFACE.md) | UI behavior and visual checks |
| [TARGET-FORMATS.md](docs/TARGET-FORMATS.md) | Target syntax |
| [ADVANCED-DISCOVERY.md](docs/ADVANCED-DISCOVERY.md) | UDP, ICMP, IPv6 and related discovery |
| [NATIVE-PROTOCOL-CHECKS.md](docs/NATIVE-PROTOCOL-CHECKS.md) | Per-check behavior, bounds and honesty rules |
| [SAFE-ATTACK-SURFACE.md](docs/SAFE-ATTACK-SURFACE.md) | Scoped protocol discovery |
| [NUCLEI.md](docs/NUCLEI.md) | Nuclei integration |
| [VULNERABILITY-INTELLIGENCE.md](docs/VULNERABILITY-INTELLIGENCE.md) | NVD, KEV, EPSS, OSV |
| [RULE-WORKBENCH.md](docs/RULE-WORKBENCH.md) | Rules and PoC workbench |
| [CREDENTIAL-VALIDATION.md](docs/CREDENTIAL-VALIDATION.md) | Credential adapters |
| [ACTIVE-DIRECTORY.md](docs/ACTIVE-DIRECTORY.md) | AD discovery and permissions |
| [DETECTION.md](docs/DETECTION.md) | Schedules, package inventory, SSH/WinRM, API role checks |
| [ANALYTICS.md](docs/ANALYTICS.md) | Analysis module |
| [OPERATIONS.md](docs/OPERATIONS.md) | Operations center |
| [ASSURANCE.md](docs/ASSURANCE.md) | Policy, coverage, SLAs, drift |
| [INTEGRATIONS.md](docs/INTEGRATIONS.md) | FOFA |
| [TECHNOLOGY-ICONS.md](docs/TECHNOLOGY-ICONS.md) | Icon catalog |
| [VALIDATION.md](docs/VALIDATION.md) | Test outcomes |
| [TASK-LOGS.md](docs/TASK-LOGS.md) | Per-task logs |
| [README.tr.md](README.tr.md) | Shorter Turkish companion |

Implementation coordination lives in `src/scanner.rs`. Persistence and HTTP routing live in `src/store.rs`, `src/engine.rs` and `src/api.rs`. Chromium is driven over the DevTools pipe. `build.rs` tracks inputs for reproducible builds.

Primary references: [Chrome DevTools Protocol](https://chromedevtools.github.io/devtools-protocol/), [curl](https://curl.se/docs/manpage.html), [FreeRDP](https://github.com/FreeRDP/FreeRDP/blob/master/client/common/cmdline.h), [RDP negotiation](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-rdpbcgr/902b090b-9cb3-4efc-92bf-ee13373371e3).

### Web security workspace

Open **Web security** in the main navigation for Cumo and Nuclei web findings in one
register. Source, assessment type, severity, review status, confidence, scan task and search
filters apply together. Review the original finding or export all filtered rows as CSV;
large lists use 50-row pages and mobile layouts show individual records. The view preserves
source evidence and confidence, including policy indicators, template matches and version
candidates. Classification uses explicit web checks and observed HTTP context; a conventional
web port alone does not include unrelated protocol findings. See
[DETECTION.md](docs/DETECTION.md#web-security-workspace).

### Native web scanner development

The scan wizard's Checks step includes an opt-in **Cumo native web scanner**, independent
of Nuclei. The Rust engine adds bounded same-origin HTML/API discovery and per-page passive
assessments (cookie/header policy, catalog exposure markers, framework debug pages,
version-bearing headers, wildcard CORS, advertised methods, cacheable session responses,
exposed sensitive artifacts, unsigned JWTs and OAuth advertisements)
using existing parsers/checks. Optional isolated Chromium discovery executes application
JavaScript through the pinned Rust transport. Injection verification is opt-in per family and
bounded; anonymous confirmed CRLF and open-redirect indicators, plus declared stored-XSS/XXE
fixtures, are the currently implemented verification paths. The detailed design,
implementation ledger and staged competitive-validation program are in
[research/acunetix-25.11-deep-analysis.md](research/acunetix-25.11-deep-analysis.md).

M2 adds optional robots/sitemap discovery, path policies, identifier masking, query and
pagination limits, catch-all controls, bounded HTTP retries and explicit continuation
from finalized scan checkpoints. Coverage counters and skipped work remain visible.

M3 adds bounded OpenAPI 2/3 JSON, GraphQL introspection/SDL subset, WSDL interfaces and
OpenRPC inventories. In **API contracts and discovery**, preview a local contract offline
and explicitly apply its sanitized catalog. Optional eligible GET discovery obeys the
existing scope, path, robots and run budgets; supply concrete paths for templates. Each
operation and concrete binding separates declarations, skipped work and HTTP observations.
Schema annotations and HTTP 200 responses do not establish authorization or vulnerability.

M4 adds **Isolated browser discovery** for client/history/hash routes, fetch/XHR, same-origin
frames, shadow DOM, worker requests and service-worker/WebSocket advertisements. It is off
by default. Linux network restrictions and an independent process watchdog are mandatory;
unavailable isolation stays unassessed. Browser requests share the scan budgets and use
anonymous GETs by default; M5 adds explicitly selected role contexts. Configure total/per-resource limits for larger application bundles;
browser mode supports up to 8 MiB total and 2 MiB per resource. Raw DOM/session/input values
are not retained, and browser states require fresh scans rather than static checkpoints.

M5 session foundations are available in the existing authenticated role tool: temporary
workspace/origin/path-bound sessions, explicit login/refresh, required identity assertions
and native pinned verified transport. **Authenticated static discovery** accepts up to three
live role references for one explicit HTTP(S) URL and TCP port. Each role has its own frontier,
API observations and generation-bound evidence; the anonymous baseline and all roles share
page/request/body/time budgets, including assertions and refresh. Missing references remain
unassessed. Select **Prepare static discovery** in the session panel or load available sessions
in the wizard; preparation performs no target request. Selected references also work with
**Isolated browser discovery**, using fresh per-role incognito profiles, generation-bound
caches and live identity checks. Explicit localStorage/sessionStorage seeds and cookie
projection stay in memory. Browser state/event/interaction/CPU budgets are shared across
contexts. Verified refresh stops the old renderer and restarts from the scoped seed in a
fresh context with current variables/cookies, only within the original cumulative budgets
and session lifetime. Reports retain per-context generations and counters; old DOM/cache
evidence is never relabeled. Optional private `browser_journey` session programs execute
typed navigation/click/fill steps with an initial and per-step URL/DOM checkpoint, including
same-origin frame/open-shadow locators. Refresh replays from the initial checkpoint with
current variables. Only public outcomes reach reports. Browser-recorded login and broader
mutation-aware workflows remain M5 work.
The default **Bounded** browser profile keeps its 8-state/16-interaction/64-request ceilings.
Explicit **Workflow** permits 32 states, 32 interactions and 256 HTTP attempts without
changing entered budgets or the shared time/CPU/body/page limits. Known program needs are
reserved for later roles before spare allowance is distributed. Its declared steps use the
finite program bound; discovered navigation still obeys crawl depth. The wizard shows
declared minima and warns when selected budgets leave steps unassessed.
A separate private `browser_login` creation program supports explicit form or flat-string
JSON POST permissions and mandatory final identity verification. This finite replay is a
prerequisite for the pending live recorder; it does not broaden discovery mutation scope.
Browser-added credentials and discovered mutations are not forwarded.
See [authenticated browser discovery](docs/DETECTION.md#authenticated-browser-discovery).
