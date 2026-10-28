# Advanced discovery and mandatory rules

The Rust scanner keeps TCP, UDP and ICMP evidence separate. IPv4 and IPv6 targets, CIDRs with a 65,536-target effective scope limit, and HTTP(S) URLs with explicit scope are accepted. URL probes retain the selected scheme, port and path; cross-origin browser capture redirects are blocked. IPv6 uses socket discovery, including when the workspace is configured for Pcap.

Before full TCP port scanning, each resolved host runs a **host liveness** gate when `host_liveness` is enabled (API default on; the wizard’s Default port profile starts with it off). Confirmation is strict and ICMP-first: a correlated ICMP echo reply confirms the host immediately; otherwise an open TCP connect to up to four preferred ports (80/443/22/445 when selected) may confirm it. TCP connection refused/reset and ARP neighbor-table hints are recorded as evidence only and never invent a live host on their own. Unconfirmed addresses are skipped for the TCP port sweep. Explicit UDP discovery still runs against resolved in-scope targets; a positively parsed UDP protocol response can produce a UDP-only asset. Silence and unverified datagrams alone do not create assets; attempted UDP evidence remains in Assurance coverage. Silence is `unconfirmed`, never proven offline. The gate runs with bounded parallelism (up to the socket concurrency setting, capped at 256) and short per-probe timeouts so large CIDR scopes stay fast without relaxing confirmation rules.

When HTTP or HTTPS is observed on an open port, browser screenshots are taken **immediately** for those pages (shared process-wide Chromium queue) before fingerprint, exposure and credential work continues. A later gap-fill pass captures any remaining pages and may re-capture endpoints after HTTP(S) Basic credentials were accepted.

UDP ports are capped at 128 per task. DNS, NTP, mDNS/DNS-SD and SSDP/UPnP use protocol-shaped, target-directed requests; other ports receive a one-byte datagram. A reply is recorded separately from a TCP service. Silence is `unknown`, not closed or open. ICMP echo uses the host's unprivileged datagram sockets; missing permissions and silence are reported as unavailable/unknown. mDNS and SSDP advertisements are retained as untrusted evidence and their addresses and `LOCATION` URLs are not followed.

OS labels are explicit banner hints, never a verified operating-system fingerprint. After observation, `fuse_identity` records `os_confidence` (`unverified_hint`, `consistent_hints`, or `conflicting`) and may clear a single OS string when families conflict. A coarse `device_class` (router, switch, camera, printer, server, firewall, phone, nas, …) may be set from product/vendor/service keywords; OUI alone never sets OS. CDN and WAF labels require the documented response headers or challenge markers. Cumo FID v1 is a Cumo-defined hash over normalized, bounded web response features; it is not compatible with a proprietary product fingerprint and does not identify a product or vulnerability. Technology signatures record observed evidence such as WordPress generator/path markers, PHP response headers/cookies, server frameworks, and service banners. Missing signatures remain unknown.

Optional directed NetBIOS (UDP/137 node-status) and LLMNR (UDP/5355 A query) probes are off by default. They are unicast to each resolved IPv4 target only; silence is `unknown` and never invents TCP services or assets.

The per-task vulnerability scan option defaults to enabled. When enabled, all 55 built-in Rust evidence rules and all validated workspace passive rules run together; individual rule selection is unavailable. When disabled, asset discovery and service/technology identification continue without vulnerability findings. The scanner also records every open selected TCP endpoint, probes HTTP and HTTPS where the target scope permits, and runs its service/banner/technology observations during mandatory deep analysis. Credential auditing remains a separate opt-in action; accepted usernames and protocols appear in Accounts, while password values are not retained.

The common Rule Workbench catalog normalizes the 62 mandatory checks and all 1,522 recovered source records. The reference records describe 1,096 unique typed definitions plus duplicate source records and non-portable Go/opaque sources. Their Rust phase statuses and declared dependencies remain visible. Offline fixture support does not mean a phase executed on a scan target. Unsupported phases, opaque records, and exploit phases are not reported as run; no exploit phase is automatically sent during discovery. This means the inventory is unified, but execution parity with all recovered source material is not claimed.

Scan task details expose an optional live task log. It refreshes with workspace state every two seconds and shows task start, discovery, analysis and completion events. The Overview chart summarizes responding targets, open TCP services, findings to review and active tasks.

Validation includes offline DNS/SSDP packet fixtures, target parsing, rule matching, API catalog shape, and UI contracts. Live network checks depend on OS socket permissions and an explicitly authorized test network; they must be verified in such an environment.

## Additional protocol discovery

Extended native checks now include etcd `/version`, Prometheus build information,
Node/Windows exporter info metrics, ZooKeeper four-letter diagnostics, OPC-UA
transport negotiation, Ignition Gateway metadata and JSON RocketMQ cluster
metadata. Automatic applicability uses the selected standard port or an explicit
supported HTTP resource. The **Additional discovery profiles** selector applies
one profile to selected nonstandard TCP ports. Explicit non-root URL paths are
not expanded into other HTTP paths. Proxy-configured scans skip these direct
profiles, consistently with the existing native transport boundary.

The separate **Read SAPControl version, instance and process metadata** option
permits only GetVersionInfo, GetInstanceProperties and GetProcessList. SOAP Faults
are not successful metadata. Component version strings do not establish the
installed SAP application release. **Prepare SAP instance ports** previews a core
instance profile locally; only **Use these ports** changes the form, and normal
scan creation remains a separate action. Conventional port roles are hints.

**DNS record types** accepts MX, TXT and CNAME for an explicit DNS zone and selected
DNS endpoint, over TCP or UDP. Explicit UDP record queries do not depend on a
reply to the initial DNS identity probe. Explicit HTTP URL targets do not invoke
TCP DNS inventory. Replies retain per-type RCODEs; aliases and MX hosts
are not followed. This extends, rather than replaces, existing DNS identity,
SOA/NS, SRV, AXFR and candidate diagnostics.

**Directed ARP discovery on the selected interface** sends one request per
explicit on-link IPv4 target. It requires a selected Ethernet interface and raw
packet socket permission; interface/address information comes from kernel
Netlink in the current namespace. Replies must correlate requested peer IPv4,
local IPv4, local MAC and interface. ARP observations do not enable the TCP sweep.
Cached neighbors remain separate from fresh observations.

Host-scoped and link-scoped checks are saved in `asset.discovery.host_checks`,
not port-zero services. Historical synthetic services migrate on workspace load
and task import. The UI, analysis, graph, CSV, comparison and HTML/PDF source
exclude synthetic endpoints from service counts while preserving their evidence.
Typed `identity_evidence` retains each metadata source alongside compatible
fingerprint fields. Port re-analysis retains these read-only profile settings
without forwarding execution, mutation or credential settings.

Bounds: ordinary metadata responses stay within 32 KiB. Complete exporter metrics
may use up to 1 MiB/32,768 lines; only selected info metric labels are retained.
All profiles reuse pinned endpoints, deadlines and cancellation. RocketMQ supports
JSON remoting only and retains the numeric version without inventing a release
mapping. No keys/znode values, Prometheus config/target dumps, remote peer scans,
OPC-UA sessions or state-changing SAP calls are added.

Implementation tracking and validation: [AUXILIARY-DISCOVERY-PLAN.md](AUXILIARY-DISCOVERY-PLAN.md).

Port profile defaults, selection dependencies and the mandatory HTTP(S)/RDP/VNC
identification invariant are documented in [SCAN-PROFILES.md](SCAN-PROFILES.md).
