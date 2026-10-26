# Native assessment implementation plan

> Status: historical implementation contract. The single current continuation
> and coverage record is [NATIVE-BATCH-200-01.md](NATIVE-BATCH-200-01.md);
> current catalog counts come from `resources/native-behavior-inventory.json`.

## Delivery contract

Each executable check requires a native request/response implementation, bounded
scope/time/bytes, cancellation, applicability checks, durable evidence and positive,
negative and malformed-response fixtures. A protocol adapter or advisory match does
not establish equivalence with every behavior in a related reference script.

The requested reference inventory has 619 entries. Track all entries individually;
metadata-only inventory entries are never advertised or executed as implemented
checks. Credentials, external services, exploit/state-changing behavior and
platform-specific capabilities require their actual prerequisites and independent
validation. Ordinary scans retain their existing access contract.

## Implementation order

1. Strengthen port-independent passive parsing and bounded active service
   recognition. Retain protocol, transport, product/version, query count and reason;
   preserve selected interfaces, explicit URLs and printer exclusions.
2. Recognize supported services behind TLS and use observed protocol identity for
   checks on custom ports. Stop after protocol confirmation; do not blindly run
   every protocol request on every listener.
3. Expand native protocol capability checks, including STARTTLS and metadata-only
   database negotiation. Test both vulnerable/misconfigured and protected outcomes.
4. Track the complete requested behavior inventory with explicit adapter mappings,
   prerequisites and coverage limits. Keep unfinished behaviors visible as pending,
   never as clean scan results.
5. Expand protocol-specific UDP correlation and OS evidence with explicit unknown
   states. Require live packet validation where raw capabilities are necessary.
6. Add independently validated CVE-specific checks, with version candidates and
   direct verification kept separate. Do not infer a negative CVE result from
   failed requests or a missing product banner.
7. Integrate persisted results into existing Scan, Analysis and export views.
   Validate old records, new imports, cancellation and desktop/mobile rendering.
8. Run formatter, Rust tests, Clippy, UI contracts, loopback fixtures and release
   API smoke tests; record actual coverage and outstanding prerequisites.

## Status

Implementation is in progress. The complete 619-behavior migration is not complete.
The current delivery adds active custom-port/TLS service identification, four
explicit TLS-upgrade adapters, custom-port/TLS datastore assessment, contextual
HTTP cookie/header checks, persisted identification evidence and a complete inert
behavior inventory. Bounded native workflows now implement AMQP/MySQL
properties, DNS identity, Erlang node inventory, SSH2 algorithm enumeration, Rsync
module listing, SOCKS5 method inventory, SMTP/IMAP/POP3 capabilities, Daytime,
RFC868 Time, STUN address/software discovery, five HTTP metadata inventories,
MongoDB build/status/catalog metadata, two Telnet negotiations, four HTTP API
workflows, SNMP engine inventory, EtherNet/IP and BACnet device identity,
UDP/DTLS CoAP resources, crawler policy directives, three mail NTLM inventories,
PPTP control metadata, NAT-PMP external-address advertisements, DICT server
metadata, RTSP/SIP method advertisements, actual TLS ALPN enumeration and ICAP
service OPTIONS metadata, scoped HTML generator advertisements, Mumble metadata
pings, passive disk sensor advertisements, directed KNX descriptions, Memcached
statistics/settings, RPC registrations, X11 setup authorization, selected NTP
variables, general LDAP RootDSE, certificate private-address literals, RDP
pre-authentication target metadata, challenged Quake3 status and two AJP header/method
inventories plus VNC security/VeNCrypt subtype advertisements and Gopher root
menu inventories. A five-dialect SMB2/3 capability, signing and clock matrix and
five additional
HTTP metadata workflows (persistence cookies, favicon fingerprints, auto-format
server status, TRACE reflection and hostless redirect addresses) are also
integrated. Seven Hadoop/HBase management roles now have bounded JMX and legacy
HTML metadata workflows. Cassandra Thrift, single-unit Modbus identification,
NBD option metadata, NDMPv4 metadata and NNTP NTLM target metadata are integrated
as five additional bounded workflows. Fox hello and DRDA EXCSAT add two further
metadata-only adapters. Directed NetBIOS node-status and name-address metadata
add two further workflows with complete correlated response validation.
HNAP, QNAP and iLO XML profiles add three further bounded inventories. An anonymous public virtualization API service-content query adds
one further bounded workflow. GPSD JSON fix advertisements and text-only T3
handshakes add two further workflows. Fixed monitoring-agent system queries and
a complete monitoring-daemon initial snapshot add two more. OpenFlow hello
version sets and JDWP VM version replies add two bounded protocol workflows.
Quake1 control metadata and XML-RPC method introspection add two further workflows.
Same-port HTTPS redirects now receive a separate pinned TLS assessment.
Temporary IRC metadata registration and Verification-only DICOM association
add two further workflows; broader DICOM service enumeration remains partial.
Pinned DNS RD comparisons and extensionless HTTP negotiation signals add two more.
Passive bounded monitoring-cluster XML adds another workflow with selected typed
host/metric advertisements and explicit display omissions.
FINS/TCP adds selected CPU identity/capacity metadata without memory/program or
controller-state operations. Additional passive greeting recognition improves
custom-port routing for existing adapters without adding identification requests.
Sessionless IPMI capability/device identity and AFP status advertisements add
two workflows without authentication or management/file access.
Selected SSH host-key possession verification adds a fingerprint workflow using
standard native crypto and a real local daemon fixture.
Offline RSA ROCA subgroup analysis adds a public-key risk workflow with a fixed
CVE association, without factorization or additional network requests.
SSTP HTTPS-stage discovery, directed Ubiquiti metadata, offline IPv6 format
interpretation and fixed Voldemort metadata-store reads add four workflows.
TNS listener VERSION and directed BJNP identity add two workflows; XDMCP directed
Query adds partial discovery without session or authorization material. Printer
exclusion also applies before UDP scheduling and transport. Legacy SSH1 discovery
adds a risk-indicator workflow requiring a complete checksummed public-key
advertisement, with no session-key or user-authentication operation.
Direct SSLv2 hello exposure, S7 fixed identification lists and selected IPP printer
metadata add three workflows. Their structured evidence is stored and displayed
with existing service assessments. Selected XMPP stream features add one workflow,
including same-socket STARTTLS and separate pre/post-TLS advertisements. Bitcoin
selected-network version metadata adds one workflow without peer or chain requests.
Passive OpenLookup NSON hello metadata adds one workflow without application requests.
Selected MCMP proxy PING and redacted configuration summaries add one workflow,
without backend parameters or management mutations. Fixed JRMP Registry.list adds
partial RMI registry discovery; object/classpath enumeration remains pending.
FTP SYST/STAT includes a bounded anonymous-only control fallback; directory/file
authorization remains partial. At this checkpoint coverage was
213 native workflows, 22 partial entries and 384 pending entries; the reconciled
catalog is now 276 implemented, 38 partial and 305 pending, maintained in
[NATIVE-BATCH-200-01.md](NATIVE-BATCH-200-01.md). Complete reference
CLI compatibility remains unasserted. Exhaustive cipher/service/OS coverage and the pending CVE-specific,
authenticated, external and state-changing workflows remain unfinished.

## Batch validation

Run `python3 tools/validate-native.py --tls --ssh --rmi --smb --webdav --ipp --target-dir target/ad-validated` to
execute the existing Rust suite, Clippy, four UI/analysis contracts, an exact
allowlist of local TLS/DTLS, SSH daemon, Java registry and Samba fixtures, release compilation and API persistence/
catalog smoke checks as one batch. `--no-release` omits the last two stages.
Per-stage logs are retained under `target/native-validation`; any failure stops
the batch. The runner owns each stage process group so timeout, cancellation or
termination does not leave compilers or local fixture descendants running. Linux
process-ownership regressions run after the formatting stage and can also be
run separately with `python3 tests/native_validation_runner_test.py`. Live lab and external archive tests require separate prerequisites
and are never included by the local handshake allowlist. `--ssh` requires local
`sshd` and `ssh-keygen`; omit it where those fixture prerequisites are unavailable.

Previous validated checkpoint: 119 implemented workflows, 19 partial entries and 481
pending entries. The production release and API persistence smoke passed in
`target/native-validation-119-rmi`. Additional decoder boundary fixtures passed
in `target/native-validation-119-boundaries`: 710 ordinary Rust tests, 15 explicit
local TLS/DTLS/SSH/JRMP fixtures, three validation-runner process-ownership tests,
Clippy with warnings denied, formatting and four UI/analysis contracts. The 18
ignored tests include fixtures with separate prerequisites; no live lab or
external vulnerability-service tests were enabled. The added boundary cases
change tests only; production sources and the generated catalog match the
validated release. Full reference compatibility remains unasserted.

SMB target-name/version/time advertisements now have partial coverage through one
explicitly advertised Type-1/Type-2 exchange on an existing negotiated socket.
This does not establish installed OS or complete SMB1 discovery compatibility.
The optional `--smb` fixture requires Linux procfs and local `smbd`; no system
configuration, users, credentials or shares are changed.

Bitcoin peer-address discovery now follows validated version metadata on the
same socket with one getaddr and a bounded v1 ADDR response. Returned addresses
are metadata, never new targets. Completed version evidence survives later failure.

RPCAP selected interface metadata adds one bounded null-profile workflow; device
opening, capture/data channels and credential fallback are never attempted.

Previous validated checkpoint: 121 implemented workflows, 20 partial entries and
478 pending entries. `target/native-validation-121` passed 719 ordinary Rust
tests, 16 explicit local TLS/DTLS/SSH/JRMP/Samba fixtures, three runner lifecycle
regressions, Clippy with warnings denied, formatting, four UI/analysis contracts,
release compilation and release/API persistence/catalog smoke. The 19 ignored
Rust fixtures remain separately gated; only the explicit 16 local fixtures ran.
SMB and RPCAP metadata and Bitcoin peer records use the existing stored service
assessment/analysis path. No application deployment or production restart occurred.

The Samba fixture owns an isolated process group and a Linux parent-death signal,
keeps stdin open through readiness and validates its group ownership. Successful
single-connection teardown permits only exit 0 or its expected group SIGTERM,
rejecting panic/internal-error logs. Its temporary state is removed, and it never
changes system users, credentials, shares or configuration. The shared `prctl`
FFI declaration/call use the C variadic ABI with explicit word-sized arguments.

Authorized lab availability check on 172.16.3.134 TCP 389/445 timed out for both
ports; no application request was sent. Live DC behavior could not be verified.
The SMB metadata path was instead validated against the isolated local Samba
fixture. Complete reference compatibility and the remaining workflows are still
unfinished.

Selected UPnP description trees and directed ASE status metadata add two native
workflows. Descriptor URLs, controls, eventing and player identities are not
followed or retained; unsupported later records preserve completed metadata
with explicit incomplete coverage.

Restricted iSCSI discovery adds partial coverage through two explicit discovery
login stages, one final SendTargets response and best-effort logout. Normal
target authentication, multi-PDU negotiation and all SCSI/LUN operations remain
unassessed. Unknown selected TCP 3260 skips generic application identification
writes and requires a positively decoded native response; observed TLS is kept.

Previous validated checkpoint: 123 implemented workflows, 21 partial entries and
475 pending entries. `target/native-validation-123-iscsi` passed 733 ordinary Rust
tests, 16 explicit local protocol fixtures, three runner lifecycle regressions,
Clippy with warnings denied, formatting, four UI/analysis contracts, release
compilation and release/API smoke. The Samba fixture now checks that its own
child owns the listening socket before connecting, avoiding a readiness match
against an unrelated concurrently bound socket. The initial grouped fixture
failure was not ignored; the corrected complete group passed.

Bounded iSNS portal/node attribute queries are added next. Their source name is
fresh and never registered; source denials remain unassessed. Successful lists
are independent advertisements, never inferred portal-group relationships, and
later failures retain the completed earlier query. Real iSNS server behavior
has not yet been exercised; protocol fixtures use independent loopback peers.

Previous validated checkpoint: 124 implemented bounded workflows, 21 partial
entries and 474 pending entries; full reference parity remains unasserted.
`target/native-validation-124` passed 738 ordinary Rust tests, 16 explicitly
selected local TLS/DTLS/SSH/JRMP/Samba fixtures, three runner lifecycle
regressions, formatting, Clippy with warnings denied, four UI/analysis contracts,
release compilation and release/API smoke. The iSNS fixtures cover segmented
TLVs, correlated headers, independent TCP/UDP portal records, combined node roles,
source denial, earlier-query preservation, 64-record display limits, fragment and
byte limits, malformed padding and cancellation before transport. They do not
establish compatibility with an actual storage appliance.

The release/API persistence smoke also imports mixed discovery-only iSCSI and
iSNS rows, including an unassessed cleanup and a denied later node query. Their
IDs, states and complete structured details survive export and process restart;
an invalid oversized detail still rejects the entire import without mutation.
No scan worker or live storage target was used. Only isolated stdio API test
processes were restarted; no production deployment or application restart occurred.

Directed WS-Discovery adds a bounded native workflow with separate 2005 device
and 2009 generic probes. XML QName-valued types resolve against the namespace
bindings of their own element, including inherited/default/shadowed prefixes.
Only connected unicast peers are queried; printer exclusion remains effective.
Metadata URIs, endpoint identities and scopes are never followed or retained.
Malformed later matches or a failed later profile retain completed observations
with explicit coverage limits. Multicast discovery, proxy mode switching,
Resolve, metadata retrieval and Windows/DC/OS identification remain unassessed.

Previous validated checkpoint: 125 implemented bounded workflows, 21 partial
entries and 473 pending entries. `target/native-validation-125` passed 744 ordinary
Rust tests, 16 explicit local protocol fixtures, three runner lifecycle tests,
Clippy with warnings denied, formatting, four UI/analysis contracts, release
compilation and release/API smoke. Real Windows/WCF/DPWS interoperability remains
unverified; independent loopback peers validated the directed protocol profile.

Selected Subversion resource metadata adds one bounded workflow. A current
successful HEAD/OPTIONS advertisement gates one Depth-0 four-property PROPFIND
on the selected URI. Per-property status and typed validation preserve denials
and unsupported values separately from observations. UUIDs, authors, returned
repository/version URLs and unrequested data are discarded; there is no
repository traversal, file/history retrieval, authentication fallback or write.

Previous validated checkpoint: 126 implemented bounded workflows, 21 partial
entries and 472 pending entries. `target/native-validation-126` passed 749 ordinary
Rust tests, 16 local protocol fixtures, three runner lifecycle regressions,
formatting, Clippy with warnings denied, four UI/analysis contracts, release
compilation and release/API smoke. Selected Subversion properties were tested
with loopback peers, not a real Subversion HTTP server.

TDS NTLM target metadata adds one bounded workflow. A supported explicit
no-inner-TLS pre-login profile gates one neutral credential-free Type-1 in a
TDS 7.4 LOGIN7; Type-2 parsing reuses the existing bounded NTLM decoder. TLS or
federated-authentication requirements stop the flow before LOGIN7. No Type-3,
completed authentication, SQL/batch/RPC, database inventory or returned target is
used. Pre-login observations remain available after later errors. Generic
application identification writes are skipped on an unknown selected TCP 1433.

Previous validated checkpoint: 127 implemented bounded workflows, 21 partial
entries and 471 pending entries. `target/native-validation-127` passed 754 ordinary
Rust tests, 16 explicit local protocol fixtures, three runner lifecycle tests,
Clippy with warnings denied, formatting, four UI/analysis contracts, release
compilation and release/API smoke. TDS fixtures exercised only loopback protocol
peers; actual SQL Server compatibility remains unverified.

Selected WebDAV Depth-1 resource advertisements add one bounded workflow.
Current selected OPTIONS DAV class 1 gates one resourcetype-only query. Only the
selected same-origin resource and its immediate children are retained, with
explicit statuses and incomplete coverage; queries and out-of-scope URIs are
discarded. No returned resource, recursive traversal, content, credential,
write-method execution or effective authorization claim is introduced.

Previous validated checkpoint: 128 implemented bounded workflows, 21 partial
entries and 470 pending entries. `target/native-validation-128` passed 758 ordinary
Rust tests, 17 explicit local fixtures, three runner lifecycle tests, Clippy with
warnings denied, formatting, four UI/analysis contracts, release compilation and
release/API smoke. The new `--webdav` flag adds an isolated non-root Apache DAV
fixture: fresh loopback port, temporary document root/configuration/logs, owned
process group and parent-death signal, with bounded cleanup. Its access log
confirms exactly HEAD, OPTIONS and PROPFIND on the selected collection; no GET,
write or returned-resource operation was sent. Twenty Rust fixtures remain gated;
only the explicit 17 local fixtures ran. No system Apache configuration changed.

Couchbase cluster/node metadata adds one bounded workflow, without bucket/data,
controller, streaming or returned-target requests. Explicit URLs keep their exact
path/query. Only a bare-host validated default-pool advertisement permits the
fixed node stage. A strict shared JSON reader rejects duplicate keys at every
level, excessive nesting/items and trailing input. Completed cluster/node
observations survive later denials or unsupported records, without turning
failures into empty inventories or platform advertisements into OS/CVE proof.

Previous validated checkpoint: 129 implemented bounded workflows, 21 partial
entries and 469 pending entries. Full reference parity is not established and
the 619-behavior migration is unfinished. `target/native-validation-129` passed
764 ordinary Rust tests, 17 explicitly selected local fixtures (including real
isolated Apache DAV), three runner lifecycle regressions, formatting, Clippy with
warnings denied, four UI/analysis contracts, release compilation and release/API
smoke. Twenty Rust fixtures remain gated; only the explicit 17 local fixtures ran.

The release smoke now persists mixed iSCSI, iSNS, Subversion, TDS NTLM, WebDAV and
Couchbase protocol rows plus WS-Discovery UDP records. Observed metadata,
unassessed later stages, selected resource details and profile limitations survive
export and process restart. Oversized TCP details and UDP record values reject
the complete import without mutating the workspace. Those are synthetic persistence
fixtures, separate from actual protocol transport tests. No production service,
application deployment or live external target was used.

The current implementation adds no runtime dependency. Actual Windows/WCF/DPWS,
SQL Server, Subversion HTTP and Couchbase appliance compatibility remains
unverified; loopback protocol peers and the specifically enabled local daemon
fixtures must not be described as complete reference or vulnerable-product parity.

TLS VPN initial-response metadata adds one bounded workflow. A current selected
successful HTTPS HEAD gateway/cookie advertisement gates one neutral CUMO init
POST. Server-attributed version/group and form/widget counts are retained; no
credentials, group guess, device/MAC identity, cookie/token replay, auth-reply,
SSO/host scan or tunnel operation follows. Only a fixed literal legacy DTD can
be discarded as inert text; no external resource/default/entity is loaded.
The minimal CUMO client profile is not complete vendor/client interoperability.

Previous validated checkpoint: 130 implemented bounded workflows, 21 partial
entries and 468 pending entries. `target/native-validation-130` passed 767 ordinary
Rust tests, 18 explicit local protocol fixtures (including a real pinned TLS VPN
initial exchange), three runner lifecycle regressions, formatting, Clippy with
warnings denied, four UI/analysis contracts, release compilation and release/API
smoke. The 21 ignored Rust fixtures remained gated; only the explicit 18 local
fixtures ran. Actual vendor gateway interoperability remains unverified.

CUPS queue-state metadata adds one bounded workflow after supported selected-root
printer inventory. It requests only job-state and job-printer-uri, with a fresh
ID, limit 32 and not-completed selection. Local queue summaries are aggregates;
job IDs, users, names, timestamps, sizes and unknown values are not retained.
Printer exclusion and URI scope remain effective. A supported printer response
also removes the unrelated root XML-RPC request from the pending plan. The shared
flat IPP decoder validates the expected printer/job group kind without duplicating
wire parsing. A separate `--ipp` local scheduler fixture is being validated.

Previous validated checkpoint: 131 implemented bounded workflows, 21 partial
entries and 467 pending entries. `target/native-validation-131` passed 772 ordinary
Rust tests, 19 explicit local protocol fixtures, three runner lifecycle tests,
formatting, Clippy with warnings denied, four UI/analysis contracts, release
compilation and release/API smoke. The real non-root CUPS fixture verifies printer
metadata plus a successful empty visible Get-Jobs result, with exactly two IPP
POSTs and no print/document/job mutation. Its temporary queue is stopped and
non-accepting, state/spool/configuration are separate, and parent death/owned-child
cleanup never signals or reconfigures the system scheduler. Real metadata exposed
a 78-value document-format list; the old 16-value limit was corrected to 128 while
preserving 32 KiB/1024-attribute bounds and an eight-format display limit. Regression
fixtures cover 78/128/129 values. Unsupported IPP metadata now retains HTTP status.

IP-HTTPS-compatible HTTP-layer metadata adds one bounded workflow. It uses only
TLS, the exact selected HTTPS IPHTTPS/IPTLS URI or fixed bare-host candidates with
404/410-only fallback. Persistent unencoded HTTPAPI response framing is separated
from the still-unassessed protocol/tunnel identity. No IPv6, discovery, CONNECT,
proxy, credential, redirect, returned target or certificate-name expansion occurs.
SSTP and IP-HTTPS share the same strict bounded header reader; SSTP behavior remains
covered by its existing offline and real TLS fixtures.

Previous validated checkpoint: 132 implemented bounded workflows, 21 partial
entries and 466 pending entries. `target/native-validation-132` passed 774 ordinary
Rust tests, 20 explicit local protocol fixtures, three runner lifecycle tests,
formatting, Clippy with warnings denied, four UI/analysis contracts, release
compilation and release/API smoke. Its 23 ignored Rust fixtures remain opt-in;
the 20 specifically selected fixtures include the new real pinned IP-HTTPS TLS
exchange. Actual DirectAccess, gateway authorization and IPv6 tunnel operation
remain unverified and are not inferred from HTTP-layer framing.

CORBA naming metadata adds a bounded GIOP 1.0 NameService list(32) workflow with
strict correlated CDR framing in either byte order, single-component name/kind
and binding-type advertisements, explicit limited display and incomplete inventory.
The returned IOR is never followed to another connection, host or port. Only an
explicit BindingIterator type with a supported same-peer IIOP 1.0 profile permits
one same-connection transient iterator destroy; the root key is excluded. Other
profiles and cleanup failures preserve the completed list with an explicit partial
assessment. No binding resolve, recursive traversal, arbitrary application method,
context/binding change, authentication or code loading occurs. This is not full
ORB compatibility or installed-product/OS/vulnerability proof. Protocol design
uses the [OMG Interoperability specification](https://www.omg.org/spec/CORBA/3.4/Interoperability/PDF)
and [Interoperable Naming Service specification](https://www.omg.org/spec/NAM/1.0.1/PDF).

Previous validated checkpoint: 133 implemented bounded workflows, 21 partial
entries and 465 pending entries. `target/native-validation-133` passed 780 ordinary
Rust tests, 20 explicit local protocol fixtures, three runner lifecycle tests,
formatting, Clippy with warnings denied, four UI/analysis contracts, release
compilation and release/API smoke. CORBA fixtures validate both byte orders,
nonzero padding, exact call/cleanup requests, list preservation, off-scope IOR
rejection, display privacy, malformed frames, cancellation and explicit secure
aliases. The release/API fixture also persists VPN-init, CUPS job state, IP-HTTPS
layer-only and CORBA partial results through export and application restart.
Actual third-party ORB interoperability remains unverified.

IAX2 discovery adds an out-of-call POKE/PONG workflow on selected UDP 4569 with
fresh source/timestamp correlation, bounded optional IE framing and one final
same-peer ACK. ACK-only, media, incorrect sequences and malformed replies do not
confirm protocol identity. No product/software version or authentication/call
policy is inferred. All native HTTP request labels now omit query contents,
including generic methods; the exact selected wire URI remains unchanged.

Previous validated checkpoint: 134 implemented bounded workflows, 21 partial
entries and 464 pending entries. `target/native-validation-134` passed 784 ordinary
Rust tests, 20 explicit local protocol fixtures, three runner lifecycle tests,
formatting, Clippy with warnings denied, four UI/analysis contracts, release
compilation and release/API smoke. IAX2 fixtures verify exact POKE/PONG/ACK,
retransmitted PONG framing, optional IE redaction, invalid/ACK-only/media replies,
scope and cancellation. HTTP request-label regression covers all method variants,
including truncation, hostless context and query omission. Actual PBX
interoperability remains unverified.

Directed DNS-SD adds a local-domain legacy-unicast meta-query followed by at most
eight matching advertised service-type PTR queries on the selected UDP peer.
Strict label-preserving DNS framing, fresh echoed IDs/questions, bounded sections,
typed record lengths and exact PTR/SRV/TXT associations prevent unrelated records
from becoming service metadata. Printer-type exclusions apply before follow-up;
completed type observations survive later errors. Instance/target/address/TXT
contents are discarded; only bounded type and SRV parameter/count advertisements
are retained. No multicast, recursion, domain expansion, instance/host lookup or
advertised service connection occurs. Third-party responder compatibility remains
unverified.

Previous validated checkpoint: 135 implemented bounded workflows, 21 partial
entries and 463 pending entries. `target/native-validation-135` passed 789 ordinary
Rust tests, 20 explicit local protocol fixtures, three runner lifecycle tests,
formatting, Clippy with warnings denied, four UI/analysis contracts, release
compilation and release/API smoke. DNS-SD fixtures cover full two-stage exchanges,
raw label boundaries, compressed PTRs, exact RDATA lengths, ignored TTL-zero
records, printer exclusions, partial failure, query limits, cancellation and
private-data redaction. DNS-SD observations also persist through API export/restart.

NRPE adds partial metadata coverage through its fixed built-in version operation.
Default wire v4 and explicit v2 require complete bounded frames and CRC32; modern
and legacy profiles never silently downgrade or retry. Default unclassified TCP
5666 uses TLS; explicit/observed transports remain pinned. Only numeric daemon
version advertisements and typed result codes are retained. Configured plugin
and system/load/process/user command execution/enumeration remains pending;
metadata must not be reported as completing that behavior.

Previous validated checkpoint: 135 implemented bounded workflows, 22 partial
entries and 462 pending entries. `target/native-validation-135-nrpe` passed 794
ordinary Rust tests, 20 explicit local protocol fixtures, three runner lifecycle
tests, formatting, Clippy with warnings denied, four UI/analysis contracts,
release compilation and release/API smoke. Independent Python-generated CRC
vectors and request constants cover NRPE wire v2/v4, full framing, denied output,
no downgrade/retry, cancellation and secure aliases. Actual NRPE daemon
interoperability remains unverified.

PHP release headers add one bounded offline workflow on the existing selected
HEAD response, requiring exact tokens, complete numeric releases and supported
prerelease suffixes. Conflicting/duplicate or unsupported fields remain
unassessed; distribution suffixes are discarded. No legacy logo/credits query,
phpinfo, hash database or runtime execution occurs. Decoded CORBA and NRPE
application responses now carry their actual pinned transport into service
detection; ports and failed/ambiguous rows cannot refine TLS/TCP identity.

Previous validated checkpoint: 136 implemented bounded workflows, 22 partial
entries and 461 pending entries. `target/native-validation-136` passed 798 ordinary
Rust tests, 20 explicit local protocol fixtures, three runner lifecycle tests,
formatting, Clippy with warnings denied, four UI/analysis contracts, release
compilation and release/API smoke. PHP fixtures verify release grammar, packaging
redaction, duplicate/conflict handling and exact selected HEAD/OPTIONS traffic
without extra probes or query leakage. Transport refinement rejects unsupported,
failed, missing and conflicting evidence. No actual PHP runtime fixture ran.

VNC unoffered-None enforcement adds a bounded behavioral risk check after a
supported password-only RFB 3.8 inventory. One fresh pinned connection must
reconfirm the same supported profile before a non-advertised None selector.
Successful SecurityResult plus a bounded quiet/EOF window can yield an explicitly
limited CVE-associated negotiation indicator. Rejections, changed profiles,
truncation, extra challenge-like bytes, cancellation and silence stay separate.
No desktop initialization, framebuffer/clipboard/input access or follow-on
exploitation is performed. This is not verified product/CVE applicability or
proof of usable desktop access.

Previous validated checkpoint: 137 implemented bounded workflows, 22 partial
entries and 460 pending entries. `target/native-validation-137` passed 804 ordinary
Rust tests, 20 explicit local protocol fixtures, three runner lifecycle tests,
formatting, Clippy with warnings denied, four UI/analysis contracts, release
compilation and release/API smoke. VNC fixtures verify the separate capability
and enforcement exchanges, complete rejection, unoffered-None indicator, challenge-
like extra bytes, unsupported/changed profiles, cancellation and the absence of
desktop initialization. The short quiet check restores the shared deadline.
Actual vulnerable-product interoperability remains unverified.

Four ASA historical advisory metadata workflows add individually reviewed vendor
release relations for CVE-2014-2126 through CVE-2014-2129, with no additional
request. Current selected successful TLS HEAD ASA-family attribution and explicit
initial peer version are required; a generic VPN cookie is insufficient.
Canonical integer maintenance/interim components are compared against each
advisory's own historical first-fixed/migration rows. Unknown branches stay
unassessed. Configuration and installed-product/CVE applicability remain separate;
all rows are informational observations or unassessed, never version-only
vulnerability findings. There is no forged cookie, authenticated escalation,
SIP, tunnel, configuration or disruption probe. Historical boundaries are not
current upgrade recommendations. Source facts use the
[vendor advisory](https://sec.cloudapps.cisco.com/security/center/content/CiscoSecurityAdvisory/cisco-sa-20140409-asa).

Previous validated checkpoint: 141 implemented bounded workflows, 22 partial
entries and 456 pending entries. `target/native-validation-141` passed 807 ordinary
Rust tests, 20 explicit local protocol fixtures, three runner lifecycle tests,
formatting, Clippy with warnings denied, four UI/analysis contracts, release
compilation and release/API smoke. ASA fixtures verify every individual boundary
below/at/above, interim integer ordering, canonical release grammar, unknown and
unaffected/migration branches, missing/ambiguous attribution and configuration
separation. The real VPN TLS fixture confirms four offline rows only for the
ASA-family marker and no extra traffic; cookie-only and denied/redirected profiles
do not create advisory rows. Mixed results persist through API export/restart.

Finger adds one bounded null-query inventory with supported English table framing,
at most 128 rows and 16 distinct safe login-name advertisements. Full names,
office/phone/address and terminal/time columns are discarded. Row counts and
unique advertised names remain distinct from actual sessions or complete accounts.
Denied/empty text without a supported table stays unassessed. There is no named
user guess, verbosity, forwarding, user-file or command request. Custom secure
aliases preserve TLS and candidate TCP 79 skips unrelated generic application
queries. Actual daemon interoperability remains unverified.

Previous validated checkpoint: 142 implemented bounded workflows, 22 partial
entries and 455 pending entries. `target/native-validation-142` passed 810 ordinary
Rust tests, 20 explicit local protocol fixtures, three runner lifecycle tests,
formatting, Clippy with warnings denied, four UI/analysis contracts, release
compilation and release/API smoke. Finger fixtures verify the exact null query,
supported headers, bounded distinct name/row counts, private-column redaction,
empty/denied/malformed text, cancellation and secure aliases. No actual Finger
daemon compatibility claim is made.

FTP SYST/STAT now has one bounded anonymous-only fallback only after an initial
SYST 503/530. AUTH TLS is tried first on plaintext control; explicit unsupported
AUTH replies permit only the public anonymous profile. Policy denial or a failed
accepted TLS upgrade stops without plaintext USER/PASS/QUIT. At most one USER
anonymous and one fixed reserved email after 331 can be sent; accepted control
login retries SYST once, reads STAT and attempts QUIT. Complete earlier metadata
survives later failure. Anonymous control outcomes are informational and do not
prove data/directory/file authorization or a vulnerability. FTP directory listing
and writable-file assessment remain explicitly partial; no data endpoint or file
operation is added. Actual daemon interoperability remains unverified.

Previous validated checkpoint: 143 implemented bounded workflows, 22 partial
entries and 454 pending entries. `target/native-validation-143` passed 815 ordinary
Rust tests, 21 explicit local protocol fixtures, three runner lifecycle tests,
formatting, Clippy with warnings denied, four UI/analysis contracts, release
compilation and release/API smoke. The 24 ignored Rust fixtures remain opt-in;
the explicit 21 include real FTP explicit and implicit TLS control exchanges.
Tests confirm no data/file operation, repeated password/account request or
plaintext login/cleanup after a failed accepted TLS upgrade. Original SYST
metadata survives truncated STAT. FTP system coverage is implemented as a bounded
workflow; anonymous directory/file coverage remains partial.

Boundary review tightens three supported parser profiles without adding requests:
Finger rows require aligned terminal/idle columns so footer prose cannot become
a login advertisement; PHP unknown hyphenated prerelease-like suffixes remain
unassessed instead of becoming stable upstream releases; legacy-unicast DNS-SD
rejects compressed SRV targets and zero-length TXT RDATA while accepting the
required one-byte empty TXT string.

Previous validated checkpoint: 143 implemented bounded workflows, 22 partial
entries and 454 pending entries. `target/native-validation-143-boundaries` passed
817 ordinary Rust tests, 21 explicit local protocol fixtures, three runner
lifecycle tests, formatting, Clippy with warnings denied, four UI/analysis
contracts, release compilation and release/API smoke. Boundary regressions cover
aligned/tabbed Finger columns and footer prose, ambiguous PHP prerelease-like
suffixes, and legacy DNS-SD SRV/TXT encodings.

Four saved-observation workflows add an offline port-to-target index, repeated
recorded TLS certificate/SSH host-key fingerprint groups, confirmed protocols on
ports outside a limited default profile, and secret-free audit outcome summaries.
They resolve explicit selectors against the current workspace, keep the newest
selected logical endpoint and expose unmatched/history/display limits. DNS/IP
aliases and TCP/UDP remain distinct. No target request, credential replay or
workspace mutation occurs. Malformed fingerprints and unsupported protocol names
cannot produce identity/port findings. Credential values, usernames, indexes,
dictionary/factory/cookie identifiers and raw errors are excluded.

`POST /api/native/saved-analysis` is a read-only derived-data endpoint. The existing
Analysis evidence-quality view adds scoped calculation, source links, redacted
JSON export, explicit loading/error states and workspace/filter stale-response
rejection. Requests/reports cap scope, groups and references; UTF-8 request bytes
are bounded before sending. Fingerprint equality and nondefault ports remain
inventory context, not device cloning, trust, policy violation or vulnerability.
Access counts describe saved accepted attempts, not unique or current credentials.

Previous validated checkpoint: 147 implemented bounded workflows, 22 partial
entries and 450 pending entries. `target/native-validation-147` passed 821 ordinary
Rust tests, 21 explicit local protocol fixtures, three runner lifecycle tests,
formatting, Clippy with warnings denied, four UI/analysis contracts, the fully
mocked saved-analysis browser fixture, release compilation and release/API smoke.
Browser validation covers four source-linked groups, escaping, keyboard details,
scope/error states and light/dark 1440/390 layouts. No target scan or runtime
dependency was added; local installed browser tooling is test-only.

Final saved-analysis review promotes the correlation panel above collection
signals. Equal maximum timestamps keep the first explicitly selected source and
report ambiguity rather than guessing chronology from a task ID. This affects
only supplied source records; omitted/unselected history is never inferred.


Validated saved-analysis boundary checkpoint: `target/native-validation-147-boundaries`
passed 822 ordinary Rust tests, 21 explicit local protocol fixtures, three runner
lifecycle regressions, formatting, Clippy with warnings denied, four UI contracts,
the fully mocked saved-analysis browser fixture, release compilation and release/API
smoke. The correlation panel is first in evidence quality; equal-time sources expose
ambiguity and retain explicit selection order. No live target scan was performed.

The next bounded workflow interprets directory-index advertisements from the existing
complete selected HTTP 200 HTML response. Equal selected-path title and heading,
balanced listing containers, bounded immediate relative encoded segments and strict
cross-scope/delimiter checks exclude generic link pages, parent/sorting links,
foreign/inert content and unsupported/truncated/customized profiles. Display counts
refer to advertisements, not filesystem contents or authorization. No extra request,
entry follow-up, file download or recursive traversal occurs. Batch validation for
this workflow is recorded separately when complete.


Selected RSS 2.0/Atom feed marker inventory uses the existing complete XML HTTP
response and strict XML parser. It records only bounded title/generator text and
returned direct item/entry element counts. Feed bodies, links, authors/emails,
identifiers, timestamps and extension payloads are discarded. No extra request,
HTML alternate-link follow-up, subscription, crawling or pagination is performed.
This is a selected-response inventory profile, not a full feed validator or
site-wide feed discovery. The next combined batch covers both new HTML/XML flows
and an actual isolated autoindex server with access-log verification.


Selected HTTP error-response inventory adds a header-only 4xx/5xx status class and
bounded query-redacted path from the already collected GET. Expected access/request
errors and server/upstream responses are context, not vulnerabilities or a current
availability verdict. Reason text, headers and bodies are discarded; no retry or
crawl occurs. HTML metadata is parsed once and shared by directory/generator
observation paths. Validation exposed an incorrect local fixture selector prefix;
the runner now selects the actual nested observation test and still rejects any
batch that silently omits a requested fixture. The combined 150 checkpoint is
recorded below after all required stages complete.


Validated checkpoint: 150 implemented bounded workflows, 22 partial entries and
447 pending entries. `target/native-validation-150` passed 832 ordinary Rust tests
(25 separately gated tests ignored), 22 explicitly selected local protocol fixtures,
three runner lifecycle regressions, formatting, Clippy with warnings denied, four
UI/analysis contracts, the fully mocked saved-analysis browser fixture, release
compilation in `target/ad-validated` and release/API persistence smoke. The autoindex
fixture ran against an actual isolated local server and verified exactly one scoped
GET, unchanged file contents and no advertised-file requests. Selected feed/error
HTTP fixtures cover content type, denial, incomplete body and privacy behavior.
No live lab target or production service was scanned or restarted. Full reference
parity remains unverified; all 619 requested flows are not complete.


Three additional bounded workflows extend the current protocol inventories:
JDWP CapabilitiesNew, NDMPv4 filesystem capacity and confirmed SMTP port context.
Both active metadata queries reuse the original pinned session and deadline and
preserve completed version/host results on later failures. JDWP names only defined
flags without executing advertised operations. NDMP honors unsupported capacity
bits, discards physical paths/environment fields and performs no file or backup
operation. SMTP context is offline and requires current greeting/EHLO success;
alternate ports are not vulnerabilities. The Java fixture group now includes a
real non-suspended local application debugger endpoint. Selected wire vectors,
malformed/denied replies, partial preservation and persistence are included in the
combined batch; the final validated checkpoint is recorded after release checks.


Previous validated checkpoint `target/native-validation-153` passed 837 ordinary
Rust tests, 23 local protocol fixtures (including the actual Java JDWP endpoint),
runner/format/Clippy/UI/browser checks, release compilation and release/API smoke.
Final boundary review adds pre-1.4 JDWP applicability without sending CapabilitiesNew,
a positive end-to-end NDMP capacity vector, fully unsupported masked values and
64-record display bounds, and a broken earlier NDMP session that must prevent the
filesystem request while preserving the completed host result.


Validated boundary checkpoint: `target/native-validation-153-boundaries` passed
840 ordinary Rust tests (26 separately gated tests ignored), 23 explicit local
protocol fixtures, three runner lifecycle regressions, formatting, Clippy with
warnings denied, four UI/analysis contracts, the fully mocked saved-analysis
browser fixture, release compilation in `target/ad-validated` and release/API
persistence smoke. Real Java JDWP capability interoperability passed; NDMP
filesystem wire behavior uses independent loopback fixtures rather than an actual
backup daemon. No lab target or production service was scanned/restarted. Coverage
is 153 implemented bounded workflows, 22 partial and 444 pending entries; full
reference parity and completion of all 619 flows remain unasserted.


Two additional bounded workflows inspect existing TLS/HTML observations. Selected
peer finite-field DH metadata includes modulus bits/hash and generator metadata;
a below-2048-bit selected modulus is a size risk indicator, without a discrete-log,
CVE, primality/subgroup or exhaustive-offer claim. Other exchanges/missing temporary
keys retain explicit unassessed finite-field coverage. No extra handshake or weak
cipher/group forcing occurs. OpenSSL references and error-queue scope are owned
and released before returning to existing I/O.

Static HTML form inventory counts closed GET/POST forms and known candidate hidden
field/nonempty-value advertisements. Values, field names, actions/IDs and other
contents are discarded. Presence/absence never establishes protection or a CSRF
vulnerability; no form submission, token replay, script or follow-up request occurs.
Detached/override, nested/unclosed, foreign and oversized profiles remain unassessed.
Both rows use existing endpoint evidence and persistence. The combined batch adds
real TLS 1.2 DHE/ECDHE and TLS 1.3 profiles with post-inspection read continuity and
no client application request, plus full/denied/wrong-MIME/truncated HTML fixtures.


The next delivery unit is explicitly twenty workflows from the 153 baseline;
see `NATIVE-BATCH-20.md`. The first two additions passed the combined 155 batch:
846 ordinary tests, 24 selected local fixtures, runner/format/Clippy/UI/browser,
release compilation and release/API persistence. The remaining eighteen are work
in progress and must not be marked implemented until their real integration and
fixtures exist. The target count is not a substitute for functional coverage.


The twenty-workflow delivery unit in `NATIVE-BATCH-20.md` is now implemented:
selected TLS parameters and static form metadata; five fresh-audit SNMP metadata
profiles; eight selected-response HTTP profiles; fixed MQTT system-topic, TFTP
error-framing and public network RPC profiles; and two saved-analysis workflows.
All remain bounded native profiles with explicit unsupported/partial coverage,
not a claim of full reference parity. Existing analysis/source views and redacted
exports are reused; there is no new navigation item.

SNMP now covers responding selected UDP discovery endpoints as well as the existing
service audit path. Fresh configured authentication is required; no stored community
is replayed for inventory. Transport deduplication prevents testing the same SNMP
UDP endpoint again merely because a TCP service shares its port. The five metadata
profiles reuse the successful connected socket and original deadline, preserve
accepted audit evidence on metadata failure, and retain only bounded redacted UDP
records. Protocol/credential configuration and existing audit safety limits remain
enforced. A SNMP-only selection cannot accidentally become an all-protocol selection.

Saved port-state analysis accepts optional explicit `state_endpoints` selectors;
responding reverse indexes remain separate. Unknown/closed/error UDP records keep
their recorded labels and source links. HTTP time-offset advertisements have signed
descriptive statistics only, with unsupported sources and clock/caching limitations
explicit. No state query, target expansion, clock adjustment or new credential attempt
is initiated by analysis. The latest full 173 batch validation is recorded below
when release/persistence checks finish.


Validated twenty-workflow checkpoint: `target/native-validation-173-agents` passed
866 ordinary Rust tests (30 separately gated tests ignored), 27 explicit local
protocol/service fixtures, three runner lifecycle regressions, formatting, Clippy
with warnings denied, four UI/analysis contracts, the fully mocked six-section
saved-analysis browser fixture, release compilation in `target/ad-validated` and
release/API persistence smoke. The local fixtures include actual isolated Net-SNMP
and Mosquitto agents, plus a controlled MQTT TLS peer. No production daemon or lab
target was modified/scanned. The preceding `173` and `173-boundaries` checkpoints
also passed; the agent checkpoint includes all final source/UI boundary fixes.

Coverage after this batch: 173 implemented bounded workflows, 22 partial entries,
424 pending entries (619 total). This completes the current group of twenty native
workflow profiles, not all 619 entries or full reference-script parity.

Validated second twenty-workflow group: see `docs/NATIVE-BATCH-20-02.md`.
`target/native-validation-193` passed 887 ordinary Rust tests (31 ignored),
28 explicit local fixtures including a private MariaDB server, formatting,
three runner lifecycle tests, Clippy with warnings denied, four UI contracts,
the six-section mocked browser fixture, release build and release API/persistence
smoke checks. Coverage is now 193 implemented bounded workflows, 22 partial and
404 pending (619 total); full reference parity remains unasserted. Subsequent
twenty-workflow work continues without requesting confirmation between groups.

Validated third twenty-workflow group: see `docs/NATIVE-BATCH-20-03.md`.
`target/native-validation-213` passed 933 ordinary Rust tests (31 ignored),
28 explicit owned local service fixtures, formatting, three runner lifecycle
contracts, Clippy, four UI contracts, mocked browser checks, the release build
and release API/persistence smoke checks. Coverage is now 213 implemented bounded
workflows, 22 partial and 384 pending (619 total). Full reference parity remains
unasserted. IT and OT discovery remain in scope per the latest operator direction.

Operator cadence update: subsequent delivery/combined validation groups contain
200 workflows, starting with `docs/NATIVE-BATCH-200-01.md`. The incomplete fourth
20-workflow candidates are included in that group. The reconciled catalog after
the collective gate is 276 implemented, 38 partial and 305 pending; the single
current continuation record is `docs/NATIVE-BATCH-200-01.md`. IT and OT remain
included; no full reference parity or placeholder execution is claimed.
