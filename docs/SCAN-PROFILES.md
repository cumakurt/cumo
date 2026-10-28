# Scan port profiles and required identification

The scan wizard opens with **Default** selected, including its normal **New scan**
entry points. Explicit shortcuts such as Web and single-endpoint credential audits
retain their requested scope.

Default selects 1,000 frequency-ranked TCP port numbers and 64 UDP port numbers.
It enables both TCP and UDP discovery. The wizard initially leaves host-liveness
filtering off for Default so a host that only answers on a less common selected
port is considered. The filter remains an explicit optional choice. Existing API
clients retain `advanced::Options::default()` (TCP enabled, UDP disabled,
host-liveness filtering enabled); the wizard sends the complete effective options.

## Port provenance and limits

The frozen TCP numbers are the top 1,000 entries by descending frequency in the
installed Nmap 7.991 service registry, with ascending port number as a deterministic
tie-breaker. The UDP set combines its top 50 entries with explicit critical ports:

`53,67,68,69,88,111,123,137,138,161,162,389,443,500,520,623,1194,1434,1701,1812,1813,1900,2049,3478,3702,4500,4789,5004,5060,5353,5355,5683,11211,51820`.

Duplicates produce the final 64-port UDP set. The registry SHA-256 used to prepare
these number-only lists was
`6017b72e5e4194b0904ac9a0bd8a1bbfe790a6ee9953da08ed1bf1eaf8307176`.
The profile is stored with the existing presets in `ui/app.js`; no Nmap code,
protocol implementation, registry file or runtime executable dependency is added.
Nmap documents [frequency-ranked port selection](https://nmap.org/book/man-port-specification.html)
and the [registry format](https://nmap.org/book/nmap-services.html). This is a
reproducible historical selection, not a claim of contemporary global prevalence,
Nessus parity or complete service coverage.

The TCP and UDP lists remain separate. UDP continues through the existing bounded
protocol parsers; a generic datagram reply is unverified, and silence is unknown.
The 128-port UDP limit remains enforced. Default merges existing UDP selections
instead of deleting them; its button becomes unavailable when that union exceeds
the limit or the current UDP expression is invalid. Its tooltip explains the
constraint. Other TCP presets retain the UDP selection. Editing either port list
changes the profile to Custom and releases the profile's transport locks. The
operator can then change transports explicitly. Exclusions, printer policy,
explicit URL scope and enforced network policy still determine effective scope.

## Selection dependencies

One dependency graph controls the scan form. Inactive child options are unavailable
until their transport and parent options are enabled. Selecting a child locks its
required selected parents; clearing the child releases those locks. Disabling a
parent never silently clears a selected child or its configured values.

Examples:

- Default locks TCP and UDP on while that profile is active.
- Extended TCP inventories require TCP and extended checks; UDP inventories require
  UDP and extended checks. Neither operation enables credentials or intrusive checks
  automatically.
- SAPControl profile selection enables its corresponding fixed read-only opt-in.
- DNS record types require a configured zone. A selected record inventory locks
  the zone, retaining the zone in preview and enqueue serialization.
- AD follow-up and host-liveness filtering are mutually exclusive. The conflicting
  unchecked choice is disabled. Selecting AD adds required directory ports without
  clearing the existing port list, and locks TCP on.
- Supplied-account service inventories and factory-default credentials are mutually
  exclusive. Selected credential-dependent workflows also lock audit enablement.
  Server-side credential validation remains authoritative.
- The last active discovery method cannot be unchecked until another is selected.

Checked disabled parents and configured locked values are explicitly retained by
`scanFormData`, because ordinary browser FormData drops disabled controls. Readiness
preview and task creation use that same serializer. Locked checked controls and
conflicting choices show their reasons inline; tooltips cover other unavailable
fields. Backend validation still rejects incompatible direct API requests.

## Mandatory service identification

HTTP, HTTPS, RDP and VNC appear as checked, disabled indicators in every normal scan
wizard and in its review. There are no mutable detection flags. The Rust scanner
calls `detect_required_services` in both normal and read-only analysis paths, before
optional protocol assessments. Deep-analysis, vulnerability and extended-check
switches cannot bypass this stage. Required identification also applies when
re-analysis uses the same scanner entry point.

The shared stage tries HTTP and HTTPS on selected TCP endpoints. Explicit URL
targets retain only their requested scheme/path/port. If no web response is found,
port-independent validated greetings or bounded RDP negotiation identify RDP/VNC.
Existing validated incompatible protocol evidence prevents inappropriate desktop
probes. Cancellation and network/interface/proxy restrictions remain effective.
Mandatory identification does not add undeclared ports, scan excluded targets,
require credentials, or bypass policy. An unreachable, filtered or nonresponsive
endpoint cannot be guaranteed to reveal its service. A UDP-only configuration keeps
the identification invariant enabled but has no TCP endpoints on which to execute it.

Evidence uses the existing service fingerprint, web pages and service-detection
models. Read-only observations remain alongside the required evidence. Captures
continue to follow their existing lifecycle and network-policy restrictions; required
identification is not permission to create an authenticated session.

## Validation

`tests/scan_selection_browser.cjs` exercises the real wizard with mocked APIs at
1440px and 390px, in English and Turkish: Default startup, TCP/UDP scope, profile
transitions, dependency locks, conflict release, UDP overflow, mandatory indicators,
locked-value serialization, and preview/enqueue consistency.

`src/scan_selection_tests.rs` uses real isolated loopback peers on arbitrary ports
to verify HTTP/RDP/VNC through the normal identification and read-only analysis
paths, persistence/reload, and cancellation without a connection. Its separately
run TLS fixture verifies automatic HTTPS identification and preservation of an
explicit HTTPS URL path. Parser, scope, report and UI suites cover the reused
downstream components. `tests/scan_selection_cli_smoke.py` verifies the compiled
binary’s 1,064-unit Default preview, persisted options, backend conflict rejection
and rejection of unsupported detection-off fields without launching workers.
