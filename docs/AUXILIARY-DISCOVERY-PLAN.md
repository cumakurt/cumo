# Auxiliary discovery implementation

Approved scope: P1–P12 from the operator-reviewed plan, 2026-10-28.
Implementations are independent Rust code; auxiliary Ruby modules are behavioral
references, not runtime dependencies or copied implementations.

## Baseline

The starting worktree already modified README.md, src/comparison.rs,
src/report.rs, tests/ui_contract.cjs and ui/app.js, and contained untracked
docs/REVIEW-2026-10-28.md and test. Preserve these changes. A baseline diff and
test log are held outside the repository under /tmp/cumo-auxiliary-baseline*.

## Completed work items

- **P1 — UDP-only discovery:** `scanner.rs`, `advanced.rs`, `coverage.rs`.
  UDP probes use resolved in-scope targets independently of the TCP/ICMP gate.
  Validated protocol replies can create UDP-only assets. Silent, refused and
  unverified datagrams do not manufacture assets. Attempted UDP evidence remains
  available through Assurance coverage. A real loopback CoAP scan with ICMP
  disabled by policy verifies discovery after the gate fails, followed by a
  no-listener scan and workspace reload.
- **P2 — Host/link evidence and ARP:** `advanced.rs`, `native_arp.rs`,
  `neighbor_discovery.rs`, `import_migrate.rs`, `store.rs`, `api.rs`,
  `comparison.rs`, `report.rs`, `assurance.rs` and the existing UI modules.
  Metadata uses host_checks rather than synthetic port-zero services. Historical
  records migrate on load/import and remain visible without changing service
  counts. Malformed legacy metadata remains intact for the existing validators
  to reject; a regression test prevents silent evidence loss. Directed ARP uses
  kernel on-link/interface data and validates reply
  correlation. A private user/network namespace with a veth pair verifies both
  a mismatched reply and a fresh matching reply, plus cancellation. No host LAN
  interfaces are configured by the test.
- **P3 — Shared parser paths and sourced identity:** `advanced.rs`,
  `native_llmnr_resolve.rs`, `native_netbios.rs`, `native_metadata.rs`,
  `fingerprint.rs`, `identification.rs` and `scanner.rs`.
  Directed name probes retain selected interface/cancellation. LLMNR verifies
  the question, owner, transaction and full framing. Shared endpoint selections
  reuse successful NetBIOS/LLMNR evidence. Hostname/MAC advertisements remain
  sourced host evidence; new product/version metadata projects conservatively
  into compatible fingerprints. Conflicting advertisements remain separately
  inspectable. API/export/import/report and browser fixtures verify retention
  and escaping. Task interface/proxy snapshots remain authoritative.
- **P4 — DNS record inventory:** `native_dns_zone.rs`, `native_udp.rs`,
  `advanced.rs` and the profile coordinator. Explicit MX/TXT/CNAME types use
  typed, correlated TCP/UDP parsing. Tests cover complete RDATA, truncated TXT,
  null MX, aliases and separate success/NXDOMAIN/REFUSED outcomes. A real UDP
  fixture deliberately drops the initial CHAOS identity probe and still answers
  the selected records. An explicit HTTP URL on TCP/53 sends no DNS packets.
  Existing SOA/NS, SRV, AXFR and candidate diagnostics are reused.
- **P5 — etcd:** `native_etcd.rs` verifies server/cluster version fields from
  the version API. JSON duplicate keys and generic/login responses are rejected.
  Custom-port loopback HTTP, explicit HTTPS, access denial and redirect fixtures
  verify transport, projection and absence of peer following. No keys API.
- **P6 — Prometheus/exporters:** `native_prometheus.rs` and the existing HTTP
  transport. Build API envelopes and selected Node/Windows exporter info metrics
  yield bounded identity metadata. Complete metrics responses permit 1 MiB /
  32,768 lines; ordinary API limits stay 32 KiB. Tests include a realistic larger
  metrics response, duplicate labels, malformed samples and discarded labels.
  No config, target, credential or arbitrary metric inventory is added.
- **P7 — ZooKeeper:** `native_zookeeper.rs` performs bounded ruok/envi/stat
  requests with per-command outcomes. Tests cover exact responses, whitelist
  denials, discarded environment paths, custom-port scan integration, repeated
  analysis/upsert and reload. A successful earlier result survives later denial.
- **P8 — OPC-UA:** `native_opcua.rs` performs HEL and validates complete ACK/ERR
  transport frames, lengths, chunk marker and string bounds. Unit and fragmented
  TCP fixtures verify both supported outcomes and malformed replies. No
  SecureChannel, application session, policy audit or product/version inference.
- **P9 — Ignition:** `native_ignition.rs` handles bounded gwinfo key/value and
  StatusPing JSON profiles. Tests require version and state, reject duplicates
  and generic bodies, and retain selected fields only. Advertised peers are inert.
- **P10 — RocketMQ:** `native_rocketmq.rs` independently implements the upstream
  JSON remoting frame and read-only GET_BROKER_CLUSTER_INFO (106), with random
  opaque correlation and typed broker/cluster advertisements. Unit and custom
  TCP fixtures verify framing and correlation. Non-JSON serialization and
  release-name mapping are explicitly unsupported; numeric versions remain
  metadata and never become invented semantic versions.
- **P11 — SAP scope preparation:** `native_sap_ports.rs`, `api.rs`, `ui/app.js`.
  Core instance ports and an optional small static profile are generated offline,
  previewed and explicitly applied to the existing TCP scan form. Tests cover
  ranges, deduplication, invalid input, API immutability and browser preview/apply.
  This is a core port profile, not an exhaustive SAP port catalog or identity test.
- **P12 — SAPControl:** `native_sap_control.rs` and the existing XML/HTTP
  transport. A separate opt-in allows only GetVersionInfo,
  GetInstanceProperties and GetProcessList. Namespace-aware parsing handles
  SOAP Faults, duplicate scalar rejection and component/process metadata.
  Loopback tests inspect the fixed SOAP requests. Component version strings are
  retained without claiming an installed SAP application release.

Shared integration is in `auxiliary_discovery.rs`. Profiles are opt-in through
extended checks and apply by selected standard port or an explicit profile for
custom TCP ports. Selected non-root HTTP URL paths remain exact. Proxy-configured
scans do not use these direct profiles. A port re-analysis preserves only the
relevant read-only profile fields, not execution/mutation/credential settings.
The asset, analysis, surface graph, CSV and HTML/PDF source paths preserve the
same distinction between service endpoints, host evidence and local-link scopes.

## Validation

The starting Rust baseline was 2,023 passed / 46 ignored / 0 failed. New tests add
parser rejection paths, live loopback wire checks, scan orchestration, API/store
round trips, browser workflows and an isolated ARP lab. Final aggregate results
are recorded in `VALIDATION.md`: 2,049 Rust tests passed, 48 ignored, zero
failures; the added ARP and HTTPS environment-dependent tests also passed when
run explicitly. Clippy including tests, changed-file formatting, UI/browser
contracts, release build and both release CLI smokes passed.

The repository-wide `cargo fmt --check` reports pre-existing formatting in
`native_brute.rs` and `native_brute_specs.rs`. Formatting checks against their
original HEAD contents reproduce the failure. These unrelated files are not
modified. All changed/new Rust files use rustfmt with child traversal disabled
and pass the equivalent per-file check.

The existing `target/release` directory is not writable in this environment.
The release build uses `--target-dir target/auxiliary-discovery-build`; smoke
scripts accept that binary through `CUMO_TEST_BINARY`. No installed binary is
replaced.

## Acceptance

For each item, record implementation files, behavior, tests and limitations.
Validate parser rejection paths, cancellation and bounded I/O; task persistence,
import/export, append and re-analysis; consistent asset, analysis, graph and
report displays. Advertised peers never become automatic scan targets. Transport
responses, protocol verification and version advertisements remain distinct.
Silence does not establish availability or removal. Do not treat a port number
or an advertisement as verified product identity or CVE applicability.

Validation uses existing Rust and UI contracts, loopback fixtures, stdio API
smokes, formatting, Clippy and release build. Raw ARP and multicast testing needs
an isolated local-link environment; report unavailable validation explicitly.

## Deferred by the approved plan

No duplicate TCP/SSH/TLS/SMB/LDAP/AD/NFS/SNMP discovery stack. No new exploit,
fuzzing, credential-extraction or administrative workflows. Cloud account
inventory, additional external search providers and a general crawler remain
separate work. Other product-specific auxiliary modules remain candidates,
not implied implemented features.

## Protocol references

These sources informed wire contracts; no auxiliary Ruby source is embedded or
executed by Cumo:

- [OPC Foundation Connection Protocol](https://reference.opcfoundation.org/specs/OPC-10000-6/7.1.2): HEL/ACK/ERR framing.
- [Prometheus HTTP API](https://prometheus.io/docs/prometheus/latest/querying/api/): build information envelope.
- [Prometheus exposition formats](https://prometheus.io/docs/instrumenting/exposition_formats/): selected text metric parsing.
- [ZooKeeper administration](https://zookeeper.apache.org/doc/r3.9.3/zookeeperAdmin.html): four-letter diagnostic command scope.
- [RocketMQ remoting protocol](https://github.com/apache/rocketmq/blob/rocketmq-all-5.3.1/remoting/src/main/java/org/apache/rocketmq/remoting/protocol/RemotingCommand.java) and [request codes](https://github.com/apache/rocketmq/blob/develop/remoting/src/main/java/org/apache/rocketmq/remoting/protocol/RequestCode.java): serialization marker, opaque, response flag and read-only request code.
- [Inductive Automation gateway monitoring discussion](https://forum.inductiveautomation.com/t/gateway-process-guardian/68956): gwinfo and StatusPing endpoint context.
- [SAP startup service documentation](https://help.sap.com/doc/49fbda8b7419101489da97e6ca106291/CURRENT_VERSION/en-US): SAPControl process inventory context. Local auxiliary modules supplied behavioral examples; actual supported SOAP schemas are fixture-tested and do not imply full product/version interoperability.

## Limits and deferred validation

No real production service was scanned during this implementation. Wire,
negative, cancellation, TLS and UI behavior is tested with controlled fixtures.
Real vendor-version interoperability and additional local multicast families
remain unverified; existing broadcast implementations were not rewritten.
Existing provider/cloud/exploit/fuzz/credential-extraction deferrals above remain
unchanged. There are no pending implementation items within P1–P12's documented
bounded profiles.

## Follow-up: Default profile and selection invariants

The approved P1–P12 discovery work is preserved. The subsequent request adds a
Default TCP/UDP profile and a single UI dependency graph, and strengthens existing
HTTP(S)/RDP/VNC identification through a shared mandatory scanner stage. This is
an enhancement of the existing identification feature, not a duplicate subsystem.
Implementation and validation are tracked in [SCAN-PROFILES.md](SCAN-PROFILES.md).
No requested follow-up item is intentionally deferred. Scope/policy boundaries
and the existing exclusions of unauthenticated access guarantees remain intact.
