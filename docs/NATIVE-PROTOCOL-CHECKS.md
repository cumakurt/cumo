# Native discovery and protocol checks

CUMO stores observed behavior and diagnostic limitations separately from confirmed
vulnerabilities. The implementations below are Rust code; no external script
interpreter, imported script bodies or scanner executable are used for them.

## Discovery controls

**New scan → Ports and discovery → Advanced discovery** includes on-link neighbor
resolution, observed network paths and extended native protocol checks. The
readiness preview validates the selected scope and reports the effective transport
without resolving names, contacting targets or creating tasks. Raw IPv4 TCP
capture requires the relevant socket capability; otherwise socket discovery is
reported explicitly. A selected network interface uses the interface-aware socket
transport. Link-local IPv6 addresses require an explicit interface.

Socket discovery estimates RTT/variance per host, changes bounded connect timeouts,
retries a timeout once, reduces the shared start rate on loss and gradually recovers
under the configured ceiling. Packet discovery reduces its rate on send congestion
and retries missing responses once at a lower rate. It does not yet maintain
per-host packet-transport RTT estimates. Pausing/stopping is checked before new
work; in-flight requests have bounded timeouts.

Correlated SYN-ACK, reset and quoted ICMP errors produce detailed TCP reasons.
Coverage retains the existing states for compatibility and adds `detail.state`,
`reason`, `attempts` and optional RTT. Silence remains unknown; an indirect ICMP
rejection does not overwrite a directly observed open connection.

## Protocol and OS evidence

Port-independent greeting recognition handles supported SSH, VNC, SMTP, FTP,
POP3, IMAP, AMQP and MySQL greetings. MySQL challenges/session bytes are discarded.
With deep analysis enabled, extended discovery adds a bounded active identifier
for HTTP, Redis-compatible RESP
and Memcached responses on custom ports, including supported services behind TLS.
It tries at most seven connections within a three-second overall budget, uses
native TLS handshakes with cancellation/deadlines, and stops when a protocol is
confirmed. A known passive greeting needs no further identification connection.
Failed handshakes never prove that encryption is absent. Protected RESP errors
identify a compatible protocol without inventing an exact product/version.

Identification is stored as `fingerprint.service_detection` with protocol,
transport, status, connection-attempt count and redacted evidence. Existing asset
details and exported reports show it. Explicit URL targets retain their scope and
do not receive unrelated service-identification probes. Printer exclusion applies.
Ambiguous greetings and unsupported protocols can remain unknown; this is not an
exhaustive service signature database. Normal deep fingerprint enrichment also
preserves the selected interface.
Standard vulnerability-enabled scans also run applicable existing native FTP,
SSH, LDAP/LDAPS, SMB, RDP, RPC/NFS, VNC, WinRM and TDS negotiation checks. A hinted
port is not proof of a protocol: the response parser must verify it.

OS estimates use independent feature categories and expose scored candidates.
Repeating the same response does not multiply the score. Contradictory stack or
banner families remain conflicting. The scores are not probability percentages;
this is a coarse family estimate, not an exact kernel/version fingerprint database.
Authorized software inventory remains separate evidence.

Directed UDP discovery includes DNS/NTP/mDNS/SSDP and correlated SNMPv3 engine
reports, IKEv1/IKEv2 initial negotiation and QUIC version negotiation on their
selected ports. SNMP engine discovery sends no community/user credentials. IKE
discovery never derives session keys or completes authentication. QUIC responses
must reverse the diagnostic connection identifiers. Unmatched replies retain an
unverified protocol label.

On-link discovery queries native kernel route/neighbor information, then triggers
bounded directed ICMP resolution. Cached neighbor rows are shown as cached and do
not independently confirm a live host. IPv6 subnets are never enumerated implicitly.
Network-path discovery sends at most 32 UDP hop probes to the explicitly selected
port, has an eight-second overall budget, and stops after three consecutive gaps.
ICMP error-queue responses must quote the exact diagnostic payload. Intermediate
routers are observations and are never followed as new scan targets.

## CoAP resource inventory

Selected UDP port 5683 supports correlated core resource discovery. Extended checks
collect Block2 responses and enable DTLS on selected port 5684. The optional
`advanced.coap_resource` defaults to `/.well-known/core`; a custom relative path
requires extended checks. Paths and query components are percent-decoded into
bounded protocol options. Absolute URLs, fragments, malformed encodings and
control characters are rejected. Query values are redacted in persisted evidence.

Collection is limited to 64 sequential requests, 32 KiB of representation data,
48 advertised resources, 64 KiB of application I/O and a three-second overall
transport/handshake deadline. Tokens, message IDs, response options, block offsets,
representation sizes and advertised ETags are checked. Empty acknowledgements and
separate confirmable replies are supported. Incomplete or changing collections
remain unassessed. Resource links are metadata and are never followed or modified.
DTLS uses a connected UDP peer with cancellation and retransmission handling;
certificate trust is not established by this diagnostic handshake. Local tests
include an actual DTLS server, block transitions, malformed replies and cancellation.

## Directed BACnet device inventory

Selected IPv4 UDP port 47808 supports unicast ReadProperty device identification.
Extended checks request nine metadata properties: object identifier, numeric
vendor ID, vendor name, firmware/application versions, model/object names,
description and location. After discovery, subsequent requests pin the concrete
device object and advance the invoke ID. Complete BVLC/NPDU framing, context and
application tags, object/property/invoke correlation and character encodings are
validated. Property errors remain explicit; unknown encodings do not become
unvalidated text. At most nine requests with eight bounded reply candidates each
share the common three-second deadline and 64 KiB application I/O limit. Routed
address fields are consumed as metadata; broadcasts, routing requests and control
or configuration writes are not sent. Numeric vendor IDs are advertisements.

## Extended checks

Extended checks run during deep service analysis when the vulnerability switch and
the extended option are both selected. TLS diagnostics try versions 1.0–1.3 and a
bounded set of cipher profiles.
An accepted handshake is evidence of acceptance; a failed handshake is
`not_assessed`, since local crypto policy and connectivity can prevent assessment.
These inventory handshakes send no credentials and do not validate certificate
trust; certificate findings use their own existing evidence.

Known implicit TLS endpoints also receive bounded ALPN inventory: up to eight
handshakes under a shared three-second deadline, with at most 650 ms per attempt.
The 33 explicit candidate IDs are a maintained subset of the
[IANA registry](https://www.iana.org/assignments/tls-extensiontype-values#alpn-protocol-ids).
Datagram-only IDs and the forbidden TLS `h2c` identifier are not offered. Each
validated selection is removed before the next offer. Actual TLS 1.2 and TLS 1.3
handshakes expose encrypted ALPN selections through the TLS stack. Unselected or
remaining candidates are not negative findings; failures stay unassessed. No
application bytes are sent and certificate trust is not established. STARTTLS
ALPN enumeration and exhaustive registry coverage remain outside this workflow.

HTML generator inventory reuses the existing scoped fingerprint GET without an
additional request. Only complete HTTP 200 UTF-8 `text/html` bodies enter the
metadata lexer; chunked framing is decoded, and incomplete/ambiguous framing is
excluded. Exact generator name/content attributes support mixed case, whitespace,
quoted values and selected named/numeric entities. Comments, raw-text elements,
quoted attribute text and ambiguous/truncated tags are excluded. Encountering
foreign/template content before a generator conservatively ends this limited
lexer. Advertisements retain an explicit UTF-8 display bound and never prove
installed product versions or CVE applicability. Their structured evidence remains
available when later TLS assessments are appended. XHTML and a full browser DOM
parser are outside this metadata workflow.

Native HTTP diagnostics use pinned destinations, the selected interface and bounded
headers/bodies. They never follow redirects or send credentials. Explicit URL targets
retain their exact path. Non-URL web targets can additionally check Git HEAD,
legacy cross-domain policy and robots metadata; discovered paths are never crawled.
Checks include advertised methods, credentialed CORS reflection, HSTS max-age zero,
authentication scheme advertisement and the metadata indicators above. Advertised
write methods are indicators, not proof of unauthorized write access. Content-Length, chunk terminators/trailers and connection-close framing must be
complete before a GET body is analyzed. Conflicting lengths or unsupported transfer
encodings remain unassessed. Robots metadata preserves up to 128 nonempty agent,
allow/disallow and sitemap directives from a complete UTF-8 response, without
following them or claiming access protection. Explicit robots URL targets retain
the selected path/query. Native HTTP diagnostics retain up to 32 distinct result
rows. Raw response bodies are discarded. Native HTTP diagnostics are skipped when an HTTP proxy is
configured because this direct transport does not implement that proxy contract.
Multiple `Set-Cookie` fields are retained separately during the request and reduced
to protection-flag counts; cookie names and values are never persisted by these
checks. Missing flags are contextual risk indicators, not proof of sensitive
session exposure. Header presence inventory is an observation, not policy
validation. The request deadline includes connect/TLS/read stages and cancellation.

SMTP, IMAP, POP3 and FTP checks perform bounded native capability exchanges and,
when advertised, actual STARTTLS/STLS/AUTH TLS handshakes. Positive upgrades retain
the negotiated TLS version/cipher; certificate trust and authentication enforcement
remain separate assessments. Missing capability advertisement is an observation.
Interrupted, truncated or rejected upgrades remain `not_assessed`. These capability
adapters send no login, password, relay delivery, mailbox or file operation. The
separate FTP system inventory can use the bounded anonymous-only control fallback
described below when the initial SYST reply requires login.

Non-URL Redis endpoints on TCP 6379 receive one `INFO server` request within
650 ms and a 32 KiB response limit. Responses require a complete RESP bulk frame
and a server/version section; authentication/permission denials are observations.
Only version and access outcome are retained; paths and session IDs are discarded.

Memcached endpoints on TCP 11211 or identified custom ports receive `stats` and
then `stats settings` on the same pinned connection, preserving confirmed TLS.
Extended discovery supports selected UDP 11211 with separate random request IDs
and complete in-order assembly of up to 32 fragments, accepting out-of-order and
identical duplicates while rejecting conflicts, invalid counts and reserved bits.
Both commands share a maximum three-second deadline and 64 KiB transport budget;
each response is at most 32 KiB and 256 statistics. TCP responses accumulate bounded
blocks with strict CRLF/terminal framing, including split terminators; they are
not read one socket byte at a time. Only typed allowlisted version,
process/clock/architecture/CPU/connection/capacity statistics and selected numeric
or boolean security settings are retained. Paths and other settings are discarded.
A failed or unsupported settings query retains successful statistics with an
explicit assessment outcome. Error text is discarded. Missing versions, duplicate
statistics, invalid numeric values and incomplete responses remain unassessed.

Successful metadata access is a low-severity indicator, not proof of key/value
access, write permissions, effective authentication or a CVE. No datastore
credentials, cache reads/dumps, writes or configuration changes are sent. Returned
ports remain advertisements and are never followed. Unrecognized custom listeners
remain unassessed.

Results appear in existing asset **Discovery** and **Fingerprint** panels, Analysis,
coverage and exported reports. Existing backups receive additive defaulted fields;
new records are validated during import, restore and workspace loading.

### Native capability inventories

SSH2 inventory sends an identification string and KEXINIT only. It retains all ten
advertised algorithm lists, including both traffic directions, compression and
language preferences. Known legacy advertisements are contextual risk indicators;
no password, key authentication, command execution or host-key trust assessment is
performed. Invalid or truncated packets remain unassessed.

SMTP EHLO/HELP, IMAP CAPABILITY and POP3 CAPA preserve complete capability values
and protocol completion markers. FTP SYST/STAT preserves successful responses and
permission-denied status history, with one bounded anonymous-only fallback after
SYST 503/530. Accepted TLS upgrades never fall back to plaintext login. Data and
file operations remain unassessed. Rsync inventory
lists advertised module names/descriptions, requires the daemon's exit marker and
never selects a module. SOCKS5 inventory offers three authentication methods on
separate connections and records accepted, rejected and unassessed methods; it
does not test forwarding or contact another destination.

If SMTP EHLO, IMAP CAPABILITY or POP3 CAPA explicitly advertises NTLM, the
same capability connection can perform one credential-free Type-1/Type-2 exchange.
IMAP PREAUTH connections skip this exchange. Canonical Base64 and the shared NTLM
Type-2 bounds/name/version/time parser are required; denied or malformed exchanges
remain separate unassessed rows while successful capability inventory is retained.
No Type-3, credentials or authenticated mail session is sent. Only an actual AUTH
or SASL capability triggers negotiation; HELP text and descriptions cannot do so.

PPTP inventory sends one Start-Control-Connection-Request, validates the complete
156-byte reply and records the control result plus bounded successful host/vendor,
firmware and capability advertisements. It does not set up calls, send PPP/GRE or
complete authentication. NAT-PMP selected UDP port 5351 receives only an external
address request; response framing, opcode, version, result and epoch are checked.
Failed results discard the address field. The protocol has no transaction ID, so
its address is explicitly an unverified advertisement. Neither returned addresses
nor port mapping operations are followed.

DICT metadata validates the greeting message-ID, sends only SHOW SERVER and
requires both a bounded dot-terminated response and the final success status.
The greeting challenge is discarded. Denials are explicit, and no dictionary
contents or databases are queried. Strict passive greetings support custom ports.
RTSP sends OPTIONS only, validates CSeq and complete bounded response headers,
and retains Public/Allow method advertisements and selected server text. Response
bodies are not requested or analyzed, and no advertised method is executed.

SIP inventory sends one OPTIONS over pinned TCP/TLS or extended UDP port 5060.
Max-Forwards is zero; Call-ID, CSeq, Via branch, From and To must match. Compact
header forms and up to eight provisional/candidate replies are supported. Headers
are limited to 16 KiB, discarded bodies to 8 KiB and the full operation to the
shared three-second/64 KiB budget. Repeated/conflicting body lengths are rejected;
stream bodies must be complete and datagram lengths must match when advertised.
Authentication challenges, contacts and bodies are discarded. Allowed methods,
extensions and server fields are advertisements, not permission proof; no INVITE,
REGISTER, credentials, redirect, authentication or media operation is sent. Implicit
TLS defaults apply only when no contrary plaintext protocol was identified.

ICAP service metadata uses OPTIONS only on `/`, `/avscan`, `/echo`,
`/srv_clamav` and `/url_check`, with a separate pinned connection for each path.
The shared three-second deadline and 64 KiB application byte budget cover all five
requests; individual response headers are limited to 16 KiB. Complete framing,
service-state tags and successful method/encapsulation metadata are required.
Selected service, method and numeric capacity advertisements are stored per path;
missing, rejected and malformed responses retain explicit outcomes. Optional
OPTIONS bodies are discarded. No HTTP content, REQMOD/RESPMOD, credentials or
advertised resource is submitted or followed. Other service paths and TLS upgrade
negotiation remain outside this fixed discovery workflow.

AMQP 0-9-1 inventory validates Connection.Start framing and typed server properties,
including nested capability tables, authentication mechanisms and locales. Field
depth, size and count are bounded. The connection closes before Start-Ok, so no
credentials, virtual-host access, queue/exchange declaration or messaging occurs.
AMQPS uses the same inventory over TLS on the selected endpoint.

These TCP checks share pinned, interface-aware transport with a maximum three-second
deadline, cancellation checks, a 64 KiB total I/O budget and bounded lines/lists.
Confirmed service identity permits supported custom ports; confirmed TLS is
preserved. A different confirmed protocol suppresses unrelated inventories.
Structured `protocol_checks[].details` values persist with the asset and appear in
the existing Fingerprint panel and JSON exports. Imports validate individual values,
list sizes and a combined 64 KiB detail budget per service.

MySQL inventory reads a complete bounded protocol-10 greeting and retains advertised
version, capabilities, status, character-set ID and authentication plugin. Connection
IDs and challenge bytes are discarded. No client authentication, SQL or file request
is sent. Erlang port-mapper inventory sends only NAMES, requires a complete reply and
retains mapper/node ports as metadata without connecting to advertised nodes.

DNS identity inventory sends two nonrecursive CHAOS TXT queries (`id.server` and
`version.bind`), requesting EDNS NSID with the first. TCP framing, UDP transactions,
question class/name, compression, sections and option lengths are validated. Binary
NSID values use hexadecimal; DNS refusal codes remain observations, and failed
subqueries are explicit. TCP assessment supports selected DNS endpoints and custom
ports; UDP follow-up runs only for confirmed DNS on selected port 53 with extended
checks enabled. Names returned by the server are never resolved or followed.

HTTP inventories preserve repeated fields and redact cookies, authentication tokens,
locations and sensitive header names. Long values are explicitly truncated. Repeated
singleton policy fields are excluded from policy decisions and remain unassessed.
Server banners, HTTP Date and parsed authentication schemes/realms/selected parameters
are retained as structured advertisements. Realm text cannot create a false Basic
authentication result. HTTP dates support all three wire formats with calendar and
weekday validation; clock differences include caching and network/request delay.
HEAD metadata is collected before OPTIONS, and the selected request path is retained
with an explicit display bound. A 401 endpoint advertising NTLM/Negotiate may receive
one credential-free Type-1 request on the same selected path. The validated Type-2
reply contributes target names, version and timestamp advertisements; no Type-3 or
authenticated session is sent, and challenge/token bytes are discarded.

MongoDB metadata uses three bounded OP_MSG commands: buildInfo, serverStatus and
authorized listDatabases. Replies require matching transaction IDs, complete BSON
and valid CRC32C when present. Selected build/server statistics and catalog
names/sizes are retained; access denials remain explicit and are not empty catalogs.
No collection/document reads, writes, embedded code or authentication is performed.
Telnet encryption inventory retains explicit ENCRYPT responses per direction;
option support is not active encryption or CVE proof. MS-TNAP inventory requires
advertised NTLM and validates SEND, Type-1 IS and complete Type-2 REPLY framing,
including escaped IAC bytes. It never sends Type-3, passwords or terminal commands.

Container-engine, CouchDB and Riak HTTP APIs use pinned GET requests on their standard
ports or an explicitly selected API URL. Version/components, numeric statistics,
catalog names and selected authentication configuration are schema checked. Admin
names/hashes, unrelated configuration and response bodies are discarded. HTTP 401/403
remain denials, not empty catalogs. CouchDB node-path fallbacks occur only after
404/405/501 on non-URL targets; selected URLs never expand to another path. Failed
or budget-skipped API requests retain their own unassessed check identity.

SNMPv3 USM engine reports require complete BER framing, correlated message/PDU IDs
and supported no-authentication/no-privacy flags. Engine IPv4/IPv6/MAC/text/octet
formats, numeric enterprise ID and boot/time advertisements are retained. Enterprise
IDs do not establish a verified manufacturer. EtherNet/IP TCP/UDP discovery sends
only ListIdentity, validates echoed sender context and complete identity-item bounds,
and retains numeric vendor/type IDs, product/revision/state and reported addresses.
It never registers a CIP session, follows a reported address or performs control I/O.

Daytime and RFC868 Time support TCP and selected UDP ports. Reported clocks are
unverified; 32-bit time-era rollover is explicitly ambiguous. STUN Binding discovery
requires a matching transaction and complete bounded attributes, decodes IPv4/IPv6
mapped addresses and retains advertised software only when present. Returned
addresses are evidence and never become additional targets.

## Additional bounded device metadata

Selected UDP port 64738 supports the legacy Mumble server metadata ping. Extended
checks can fall back to the modern protobuf ping if no complete matching legacy
reply is obtained. At most two requests share the three-second deadline, with at
most 650 ms per wire format and eight bounded candidate replies. Both formats
require the echoed diagnostic transaction value. Legacy replies must be exactly
24 bytes; protobuf replies are limited to 1 KiB, bounded varints and 64 fields.
Duplicate known fields, invalid types and overflow are rejected. Modern replies
require a valid version-v2 field; omitted numeric counters retain their defined
protobuf zero defaults explicitly. Version/user/capacity/bandwidth fields are
advertisements. No voice, login, media or TCP connection is attempted; a matching
UDP reply never marks a corresponding TCP port open.

Disk sensor inventory reads an EOF-terminated banner without sending application
commands. At most 32 complete records and 16 KiB of UTF-8 data are accepted, with
bounded absolute device paths/models, numeric C/F temperatures or known unavailable,
error and sleep statuses. The separator must be one ASCII punctuation byte. Missing
terminators and malformed/incomplete lists remain unassessed. Paths are metadata
and are never opened or followed; readings do not verify physical hardware health.

Directed KNXnet/IP description uses one IPv4 unicast UDP request on selected port
3671 and includes the actual local source address in its HPAI. Complete mandatory
device and service-family blocks are required; malformed, duplicate and truncated
blocks are rejected. Device name, individual address, serial, MAC, multicast and
numeric service-family advertisements are retained without following them. No
broadcast, multicast join, bus telegram, tunnel or control write is performed.
The protocol has no transaction identifier; the selected connected peer and
complete response framing constrain correlation.

Combined UDP discovery and identity results retain at most 64 records. Overflow
reserves one explicit omitted-record count and marks the inventory incomplete,
so larger DNS identity responses remain compatible with report import and reload.

RPC mapper inventories use DUMP only on TCP 111, identified mapper listeners or
selected extended UDP 111. Versions 4, 3 and 2 share a maximum three-second deadline;
fallback requires explicit program/version/procedure unavailability. Access and
protocol rejection, malformed replies and timeouts stop fallback. Fresh transaction
IDs, complete XDR unions/strings/padding and bounded verifier fields are required.
TCP records accept at most 32 fragments and 32 KiB; UDP uses the selected connected
peer and at most eight candidate datagrams per query. At most 128 registrations are
accepted, with numeric programs/versions and advertised ports or universal addresses.
Owner and verifier contents are discarded. Complete empty lists are distinguished
from rejected/incomplete queries. UDP persistence limits remain explicit. No
registration changes, indirect calls, broadcasts or advertised-service connections
are performed; mappings do not prove reachability or vulnerabilities.

X11 identified listeners and selected TCP ports 6000–6009 receive only the
12-byte little-endian 11.0 setup with empty authorization fields. Acceptance
requires the complete bounded setup and nested pixmap/screen/depth/visual lists,
not merely the first success byte. Vendor/release and aggregate screen metadata
are retained; long Latin-1 vendor expansion is explicitly truncated to the report
field limit. Refusal and further-authentication outcomes discard server reason/data.
The connection closes without a core request. Acceptance establishes only this
scanner/source's connection outcome, not a globally open host access list; no
images, input, window requests or configuration changes are performed.

NTP clock discovery validates server mode/version, stratum and echoed originate
value. Receive/transmit timestamps retain exact seconds/fraction wire values and
explicit era ambiguity; synchronization and clock accuracy are not verified.
Extended checks add one system READVAR request for version, processor, system,
refid and stratum after a confirmed time reply. Stratum-zero/KoD replies suppress
the control follow-up. A fresh sequence, selected peer, matching association/opcode,
consistent status, nonoverlapping offsets and a complete terminal fragment are
required. At most 64 candidates, 48 fragments and 16 KiB of payload fit the common
three-second deadline. Quoted commas and padding are parsed; malformed/duplicate
variables, unsupported authentication tails, conflicts, gaps and truncation remain
explicitly unassessed. Errors retain numeric status without variables. No client
or peer lists, amplification probes, credentials or clock/configuration changes
are requested; reported refids are not followed.

General LDAP RootDSE metadata uses one anonymous empty-DN, base-scope search on
selected LDAP/LDAPS or Global Catalog endpoints (389/636/3268/3269) and identified
custom ports. Confirmed plaintext transport overrides port conventions; LDAPS
aliases and unclassified secure default ports use the real pinned TLS transport.
The search has size limit one, a two-second server time limit and 15 selected
operational attributes. No bind or subtree search is sent. The client requires a
matching message ID, a single empty-DN entry, bounded definite BER and a complete
successful SearchResultDone. Rejection, referral, unsupported controls and
incomplete exchanges remain unassessed; partial metadata is discarded after a
failed or referred search. Server diagnostic/matched-DN text and referral URLs
are discarded, and no alternate server or naming context is followed. Selected
UTF-8 values fit 512 bytes each, 128 values per attribute and a 32 KiB display
budget; omissions are counted explicitly. An LDAP RootDSE response alone never
establishes Active Directory identity, effective authorization or a vulnerability.

Certificate private-address metadata is derived from the peer certificate already
collected during native TLS observation. A bounded DER decoder selects exact
subject CN and SAN IP/DNS-literal fields, including BMP CN strings and normalized
IPv4-mapped IPv6. It retains RFC1918/ULA, loopback and link-local literals with field
provenance. Public, documentation, unspecified and multicast addresses are not
classified as private topology. At most 64 observations, 256 SAN entries and a
64 KiB certificate are accepted. Invalid/truncated/unsupported framing is explicitly
unassessed; a complete parse without supported literals does not assess other name
forms. Certificate trust/signatures are not validated by this metadata decoder.
No DNS lookup, AIA/CRL retrieval, returned-address connection or extra handshake is
performed. Results join the existing fingerprint/analysis evidence without a new
menu. A real loopback TLS test verifies the integrated row and absence of extra
connections or application data.

RDP pre-authentication metadata offers TLS, CredSSP and extended CredSSP on the selected
RDP listener, including identified custom ports. X.224 requests use the correct
length indicator; the same constructor is shared by fingerprinting and protocol
assessments. Complete legacy or enhanced confirmations are validated, including
TPKT/X.224 lengths, destination reference, class and selected protocol. Legacy, TLS-only,
rejected, unexpected or unoffered selections never receive an NTLM token.
After compatible selection, the original connection receives a real cancellable
TLS upgrade and one version-six TSRequest with credential-free Type-1. Only complete
bounded TSRequest/NegoData and raw NTLM or exact SPNEGO response wrappers are decoded;
there is no byte-pattern search for embedded target tokens. Error results discard
partial target data. Challenge bytes and tokens are never stored. Advertised names,
version and time do not prove OS, effective NLA policy or CVE applicability. No
Type-3, credentials, public-key binding proof, delegated credentials, MCS/GCC,
input or desktop session is sent. Security-layer selection alone is a risk
indicator rather than a confirmed logon-policy misconfiguration. Healthy RDP
fingerprinting no longer creates an informational “not collected” error.

Selected extended UDP 27960 supports one Quake3 status request with a fresh
32-hex-character challenge and at most eight bounded candidate replies. Matching
challenge, complete server-info pairs and newline-terminated status rows are
required. At most 64 info fields, 256 status rows, 4 KiB of info text and 8 KiB total
are accepted within the shared three-second deadline. Only allowlisted server/map/
version/protocol/capacity/security-flag advertisements and a received-row count are
stored. Names, scores, pings, password fields and other variables are discarded.
Text remains inert UTF-8 or Latin-1. No game session, rcon, master lookup, returned
endpoint or corresponding TCP connection is attempted. A received-row count does
not establish a complete current player inventory.

AJP/1.3 identified listeners and selected TCP 8009 support two independent pinned
connections sharing the three-second deadline: root-path HEAD and OPTIONS. Requests
use the actual local source and selected host/port, zero content length and no
request attributes, connector secret or credentials. Explicit URL targets remain
outside this root-only adapter. Response packets require correct magic/length,
compressed or literal header names, bounded strings and complete ordered
SEND_HEADERS/body-chunk/END_RESPONSE framing; body contents are discarded. At most
32 frames, 64 headers, 8 KiB per packet and 32 KiB of response body are accepted.
Known sensitive headers are redacted with the same rules as HTTP inventory, and
repeated fields preserve wire order. OPTIONS retains at most 32 valid Allow tokens
only after a complete successful response. Denied, incomplete or unsupported
outcomes remain explicit. Returned locations and advertised methods are not
followed or executed; no file attribute, upload, administrative operation or
vulnerability claim is introduced. Positive AJP or RDP inventory evidence can
refine an unknown service name without replacing an already identified protocol.

VNC identified listeners and selected TCP 5900–5909 support complete RFB
version/security-list inventories. Versions 3.3, 3.7 and 3.8 are selected without
exceeding the server offer; legacy 3.5 advertisements negotiate as 3.3. Modern
lists and VeNCrypt subtype lists each accept at most 64 distinct nonzero entries;
legacy security codes and refusal frames are separately validated. Only an
explicitly offered VeNCrypt envelope may be selected, then version 0.2 is negotiated
to obtain its subtype advertisements. No subtype is selected, so TLS/X509/None
labels do not establish negotiated encryption or effective authentication. A
failed/unsupported/truncated VeNCrypt stage retains completed base metadata with
an explicit incomplete-stage assessment. Refusal reason text is discarded, bounded
to 4 KiB. The single selected connection shares the three-second deadline and
cancellation budget. No credentials, challenge response, ClientInit, desktop name,
framebuffer, clipboard or input request is sent. Positive base inventories can
refine an unknown service name; optional subtype errors never become clean policy
or vulnerability results.

## Requested extended library: remaining work

The examined script inventory contains **619** entries, with overlapping categories:
106 vulnerability, 75 credential brute-force, 45 exploit, 33 external-service,
12 denial-of-service and 4 fuzzing entries. These counts describe requested
behaviors; they are not implemented-check counts. The inventory also depends on
protocol-specific transports, credentials, external service contracts, target
roles and complex session state.

**The complete 619-behavior library has not been reimplemented.** No script name is
registered as executable merely because a related protocol adapter exists. Current
implemented behavior is the native discovery, existing evidence/credential engines
and the concrete extended checks documented above. A version-based advisory match
remains a candidate; it does not substitute for a directly verified CVE check.

The complete per-behavior inventory is stored in
`resources/native-behavior-inventory.json` and exposed read-only by
`GET /api/scan/check-catalog`. It contains category/CVE identifiers, prerequisites,
reference digests and explicit implemented/partial/pending adapter mappings. It
contains no script bodies and is not executable. Currently **276** bounded native
workflows are implemented, **38** entries have partial coverage and **305** remain
pending. The workflows cover AMQP/MySQL properties, DNS identity, Erlang nodes,
SSH algorithms, Rsync modules, SOCKS authentication, three mail capability inventories,
Daytime, RFC868 Time, two STUN behaviors, MongoDB metadata/catalogs, two Telnet
negotiations, five HTTP metadata inventories, four HTTP API workflows, SNMP engine
inventory, EtherNet/IP/BACnet identity, CoAP resources, crawler directives,
mail NTLM metadata, PPTP, NAT-PMP, DICT, RTSP/SIP, ALPN and ICAP service metadata.
`native_complete` counts those tested CUMO workflows. `full_parity` remains zero:
complete reference command-line/option compatibility has not been established.
Related protocol functionality never automatically marks a reference behavior
complete. Regenerate
reviewed metadata with `tools/build-behavior-inventory.py --source <script-directory>`.

The next migration stages require a per-check request/result contract, a reviewed
scope/access mode, independent vulnerable/patched response fixtures and then a
Rust adapter with cancellation, byte/time limits and applicability tests. Protocol
families requiring more work include authenticated SMB/RPC management, database and
industrial-protocol checks, CVE-specific active verification, external-service
integrations and state-changing/exploit/fuzzing workflows. No automatic execution
of those unfinished behaviors has been added to ordinary scans.

## Verification

Parser and state-machine fixtures cover truncation, correlation, OS conflict,
repeated evidence, cancellation, policy confinement and additive serialization.
Loopback tests exercise custom-port detection/assessment, HTTP URL scope/redirect
isolation, IPv4 UDP path error correlation and explicit TLS-version negotiation.
An additional fixture performs actual upgrades for all four STARTTLS protocols and
identifies a greeting behind TLS. ALPN fixtures verify actual TLS 1.2/1.3 selections
and absence of client application data. DTLS fixtures exercise real CoAP transport.
Unexpected TLS EOF is an error, preventing truncated encrypted streams from becoming
clean message boundaries. Silent-peer cancellation is tested independently.
Browser tests mock every network
request and check preview behavior, persisted options, evidence escaping and
1440/390 layouts. Raw packet capture additionally needs an environment with
available raw-socket privileges for live validation.

Protocol references for pre-authentication metadata:
[HTTP NTLM headers](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-ntht/7daaf621-94d9-4942-a70a-532e81ba293e),
[NTLM challenge messages](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-nlmp/801a4681-8809-4be9-ab0d-61dcfe762786),
[Telnet NTLM framing](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-tnap/00005f00-6007-4231-a4e8-bc028ca40f10).

## Gopher root menu inventory

`native-gopher-menu` runs on positively identified Gopher endpoints or selected
unknown TCP port 70. It sends one empty selector, requires CRLF-terminated typed
menu records and the final period, and shares the cancellable three-second
transport deadline. Responses are limited to 128 records and 16 KiB. The first
32 resource advertisements and 16 error labels are retained; complete counts and
any display limit remain explicit. Informational labels and extension fields are
discarded. Malformed, oversized or unterminated menus never produce partial
success. An empty complete menu is observed without identifying the service from
that terminator alone.

Labels, selectors and host/port fields are inert advertisements. Error-only menus
do not imply public file access. No advertised host, URL, selector, file, search,
Telnet session or authentication is followed. The adapter preserves already
confirmed TLS transport and does not infer OS, trust, authorization or a CVE.

## SMB2/3 direct-TCP negotiation matrix

`native-smb2-capabilities`, `native-smb2-security-mode` and `native-smb2-time`
share five independent dialect-negotiation connections, offering one dialect each:
2.0.2, 2.1, 3.0, 3.0.2 and 3.1.1. Identified SMB on a custom direct-TCP port or
unknown TCP 445 is eligible. NetBIOS session service on TCP 139 is unsupported.
Each connection uses a fresh client GUID; 3.1.1 includes SHA-512 preauthentication
and AES-128-CCM/GCM capability contexts with a fresh salt. A common cancellable
deadline of at most three seconds bounds the matrix. Each response is limited to
16 KiB, with exact header/message/dialect correlation, body/security-buffer
bounds and offered-context validation. Opaque security blobs, GUIDs and salts
are discarded. Explicit rejections and malformed/timeout outcomes stay visible
per dialect; failures never imply that a dialect is disabled.

Typed capabilities, maximum transfer sizes and signing mode remain advertisements.
Signing enabled without required is reported as negotiation policy, without
claiming effective authenticated access. FILETIME values require a supported
range; zero means unavailable. Uptime is derived only when system time follows
start time. No OS, reboot, patch state or CVE is established by those clocks.
A separately reported advertised NTLM metadata check may follow once on an
accepted socket. No Type-3, credentials, completed authentication, tree connect,
shares, files or writes are sent.
The legacy four-dialect DC/safe-scan paths share the same request builder: client
GUID starts at header offset 76 and cannot overwrite capability bits at offset 72.

## Additional bounded HTTP metadata

The extended HTTP assessment now decodes exact legacy IPv4 `BIGipServer`
persistence-cookie address/port encodings. It discards cookie/pool names and
values, lists unsupported encodings explicitly and never connects to decoded
backends. Protected, route-domain and IPv6 encodings remain unsupported.

Bare-host scans add fixed GETs for `/favicon.ico` and `/server-status?auto`;
explicit URL scans request these resources only when selected by that URL.
Favicon results require complete bounded bytes with matching image MIME and a
recognized ICO/PNG/GIF container signature, including bounded ICO directory
entries. MD5 and SHA-256 are content identifiers only, without a product database,
image decoding or rendering. Status results require typed access and uptime
counters in complete auto-format text; selected metrics/version/MPM values are
retained, while client/request/URL data and unknown fields are discarded.

Bare-host scans also send one credential-free TRACE with a fresh marker and two
HTTP/1.0 GETs without Host (selected path and `/images`). TRACE reflection requires
HTTP 200, `message/http`, the exact request line and one matching diagnostic
header in a complete response. The marker and reflected body are discarded; the
result is a low risk indicator, without credential-exposure or browser-exploit
claims. Hostless redirect assessment retains only a single supported private
IP literal different from the connected peer; mapped IPv6 is normalized. Raw
locations, URL credentials and query strings are discarded. Neither diagnostic
follows redirects, resolves returned names or creates targets. All requests share
the existing four-second cancellable HTTP budget; queued checks that cannot run
are unassessed. Confirmed TLS transport is preserved.

## Hadoop and HBase management metadata

Seven native workflows cover Hadoop NameNode, DataNode, SecondaryNameNode,
JobTracker, TaskTracker, HBase Master and HBase RegionServer. They share the
existing endpoint-pinned cancellable HTTP transport and four-second budget.
Bare-host scans on the role-specific management ports request a fixed JMX `qry`:
50070/9870, 50075/9864, 50090/9868, 50030, 50060, 60010/16010 and 60030/16030.
Explicit URLs on custom ports are eligible only when their selected path is a
supported JMX query, `/jmx`, or one of the fixed legacy role pages. Explicit URLs
never acquire an automatic fallback or sibling-path request.

JMX responses require HTTP 200, JSON MIME, a complete bounded document of at most
32 KiB and at most 64 beans. Object-name property ordering and percent-encoded
query names are supported; additional query parameters, callbacks and operations
are excluded. The expected object must occur exactly once. Bean attribute keys
must be unique, and only role-specific supported string, unsigned counter/port
and boolean attributes are retained. SecondaryNameNode checkpoint delta `-1`
is an explicit unavailable sentinel (no checkpoint has completed), preserving
other valid metadata. Other negative counters remain unsupported. Unknown beans and user/task/configuration/
filesystem details are discarded. Missing role metadata, duplicate objects,
invalid types, oversized or incomplete bodies and denials remain unassessed.
These outcomes never establish product identity or an empty or secure cluster.

Bare-host JMX requests may fall back to the fixed role page after 404/405/501 or a
complete 200 response without supported metadata. A 401/403 denial does not
trigger fallback. Legacy HTML requires HTML MIME, supported visible role headings
and metadata fields. The bounded tokenizer excludes comments, attributes and
script/style and other raw-text containers; unsupported nested foreign/template
content and ambiguous/duplicate fields remain unassessed. Legacy paths are
`/dfshealth.jsp`, `/browseDirectory.jsp`, `/status.jsp`, `/jobtracker.jsp`,
`/tasktracker.jsp`, `/master.jsp` and `/rs-status`. Only selected advertised fields
are retained, rather than complete legacy page, cluster-node or task inventories.

No credentials, JMX invocation, jobs, configuration writes, filesystem/table data,
log contents, returned-resource requests, returned-node connections, redirects or
target creation are performed. Advertised role, version, topology, counters and
clocks do not establish software identity, OS, authorization, cluster health or
CVE applicability. Results use the existing evidence persistence, Analysis and
export paths. Complete reference CLI/output compatibility remains unasserted.

## Additional pinned TCP inventories

All five workflows below share the cancellable native transport deadline (at most
three seconds), selected interface/address and previously identified TLS.
Observed typed rows may refine an unknown service; an existing different
confirmed protocol is preserved. Failures remain unassessed or explicit per-stage
outcomes, never clean security results. Evidence uses existing Analysis, storage
and export paths. No credentials or returned destinations are followed.

### Cassandra Thrift metadata

`native-cassandra-info` runs on identified Cassandra Thrift custom ports or
unknown TCP 9160. An ambiguous Cassandra label on other ports does not trigger
Thrift traffic; native CQL TCP 9042 is not probed with this adapter. One connection
issues only `describe_cluster_name`, `describe_version`, `describe_partitioner`
and `describe_snitch`. Framed strict-binary replies are limited to 8 KiB and
require matching method/sequence, supported response fields and exact termination.
Application-exception messages are discarded; numeric outcomes remain explicit.
A framing/transport failure stops subsequent calls, preserving only completed
fields. The returned version describes the Thrift API, not a verified installed
Cassandra release. No login, CQL, keyspace/row retrieval or configuration write
is performed.

### Modbus device identity

`native-modbus-device-info` runs on identified Modbus custom ports or unknown TCP
502. It uses unit 1 only and function 43/MEI 14, regular identification code 2.
MBAP protocol/transaction/unit fields, PDU lengths, conformity, object order and
continuation IDs are validated. Up to seven strictly increasing pages return
only standard identity objects 0–6; basic vendor/product/revision objects are
required for success. An identification exception is unassessed and discards
partial objects. No unit enumeration, register/coil access, control write, URL
following, device-health, verified identity or CVE claim is performed.

### NBD export metadata

`native-nbd-info` runs on identified NBD custom ports or unknown TCP 10809.
Oldstyle advertisements are received passively with reserved-padding validation.
Fixed-newstyle negotiation performs LIST, metadata-only INFO and ABORT, with
exact option/magic/frame correlation and bounded complete acknowledgements. At
most 16 export names (256 bytes each) plus the default-export metadata query are
supported. LIST failure is distinct from an empty listing, and an empty listing
does not prove no exports exist. INFO denials and a stopped partial metadata
assessment remain explicit beside a completed catalog. Descriptions and error
text are discarded. Advertised sizes/flags do not establish block access.
Non-fixed newstyle and protocol STARTTLS remain explicitly unsupported; an
already identified implicit TLS transport is preserved. No EXPORT_NAME, GO,
transmission, block read/write or device attachment is performed.

### NDMPv4 host/server metadata

`native-ndmp-version` runs on identified NDMP custom ports or unknown TCP 10000.
It requires the NDMPv4 connection-status notification, then CONNECT_OPEN version
4 before CONFIG_GET_HOST_INFO and CONFIG_GET_SERVER_INFO. XDR record assembly
is bounded to eight fragments and 16 KiB, and replies require matching operation
and sequence. Per-operation/header denials discard metadata and remain explicit;
completed host/server fields may survive a separately reported later failure.
Host identifiers, notification reason and error text are discarded. NDMPv3 and
unrecognized notification/session flows remain unassessed. Advertised OS, version
and authentication types never prove installed OS or effective authentication.
Filesystem capacity metadata is assessed separately on this connection. No login,
file-content access, tape, backup, data mover or write operation is performed.

### NNTP NTLM metadata

`native-nntp-ntlm-info` runs on identified NNTP/SNEWS custom ports or unknown TCP
119/433/563. Port 563 defaults to implicit TLS only when transport is not already
identified. It validates the greeting and bounded complete CAPABILITIES response.
Advertised STARTTLS is upgraded on the same socket, with capabilities refreshed;
TLS failure never falls back to plaintext. Advertised SASL NTLM or GENERIC is
supported. One legacy GENERIC attempt is permitted only after explicit 500/501
CAPABILITIES unsupported status. AUTHINFO without available mechanisms does not
trigger an authentication negotiation.

Only a credential-free Type-1 followed by a strictly validated Type-2 yields
metadata. Challenge bytes/tokens are discarded; names/version/time remain
advertisements. No Type-3, credentials, authenticated session, group/article,
post or returned-target request is sent. Local tests include an actual same-socket
TLS exchange and a post-upgrade capability restriction that must stop negotiation.

### Fox hello metadata

`native-fox-info` sends one Fox hello on identified custom ports or selected
unknown TCP 1911/4911. Unknown 4911 and an explicit FOXS identity select TLS; a
previously identified plaintext protocol overrides a port convention. Exact hello
header, a complete closing delimiter, unique typed fields and a version
advertisement are required. At most 128 fields/16 KiB are accepted. Selected
host/application/VM/OS/timezone fields remain advertisements; host identifiers,
VM UUIDs, unknown fields and fatal-error contents are discarded. No retry
downgrades a failed TLS handshake. No login, component enumeration, automation
control, write or returned-address connection is sent.

### DRDA server attributes

`native-drda-info` sends one EXCSAT on identified DRDA custom ports or selected
unknown TCP 50000. An ambiguous DB2 identity is eligible only on port 50000. The
request offers AGENT and SQLAM manager level 7 without entering security or
database negotiation. A complete, unchained, correlated DSS reply and EXCSATRD
with unique bounded attribute codepoints are required. CP037 text is decoded
with control/length checks, and server class/release must be present. Release
strings remain unmodified advertisements rather than inferred DB2/Informix/Derby
product releases. Other code pages, chained/continued DSS and other reply flows
remain unassessed. No ACCSEC, SECCHK, credentials, database selection, SQL, write
or returned-target operation is sent.

### Directed NetBIOS node and address metadata

`native-netbios-status` and `native-netbios-addresses` share one connected IPv4
UDP peer on selected extended UDP 137. NBSTAT uses a fresh transaction and the
canonical wildcard padded with zero bytes. Reply opcode/truncation, transaction,
question/owner/type/class, record counts, complete bounds and the 46-byte
statistics structure are checked. Up to 64 unique names are validated; the first
32 are displayed with explicit omission count. Names/suffixes/flags and MAC are
advertisements, without user, vendor or AD/DC identity inference. An all-zero
MAC is explicitly unavailable.

An active unique supported ASCII name may trigger one name-address query on the
same pinned peer with a new transaction. At most 16 IPv4 address advertisements
are retained. Denials or a failed second stage preserve completed node metadata
and explain why addresses were not assessed; no empty or complete interface
inventory is inferred. Malformed/unrelated packets are bounded candidates and
never prove a protocol response. No broadcast, registration, NetBIOS session,
returned-host query or target creation is performed. IPv6 is unsupported.

The existing directed NetBIOS discovery option reuses the strict node-status
parser without enabling the address follow-up and retains its single-query
time budget. Previously, a short or uncorrelated UDP response could be marked as
responded; it now stays unknown unless a supported correlated response completes.

### Selected device XML profiles

`native-hnap-info`, `native-http-qnap-info` and `native-http-ilo-info` add fixed
bare-host GETs for `/HNAP1`, `/cgi-bin/authLogin.cgi` and `/xmldata?item=all`.
Explicit URL scans select only the matching resource on that exact endpoint.
No login parameters, cookies, credentials, POST, SOAP operation, configuration
change, redirect or returned-resource connection is sent. All requests share
the existing HTTP deadline; unexecuted/unsupported outcomes stay unassessed.

The shared UTF-8 XML subset is bounded to 32 KiB, 512 elements, depth 16, 32
attributes/bindings and bounded names/attribute values. It resolves namespace
identities, requires complete matched elements, rejects duplicate raw/expanded
attributes, and supports basic/numeric character references and CDATA. DTDs,
external/undeclared entities, unsupported encodings and malformed documents are
rejected without filesystem or network resolution. Only expected namespace/root
structures and selected typed metadata yield profile observations.

HNAP requires the expected SOAP namespace, GetDeviceSettings response and model;
action and sub-device URLs are advertisements only. QNAP requires QDocRoot with
model/firmware data and validates selected boolean/port advertisements. iLO
requires RIMP/HSI/MP with model, processor and firmware; up to 16 NICs contribute
selected validated IP/MAC/status advertisements. UUIDs, serial numbers, session
and authentication tokens, unknown fields and raw XML are discarded. None of
these advertisements establishes installed product/OS, effective policy, enabled
service, network reachability or CVE applicability.

Large combined HTTP evidence sets share a bounded per-row display allowance
within the saved detail budget. Omitted values receive an explicit Display limit
marker; empty metadata is never substituted for a truncated inventory. Protocol
assessment status is preserved and complete wire validation is separate from
complete display coverage. Small evidence sets are unchanged.

### Anonymous virtualization service metadata

`native-vmware-version` uses one fixed anonymous RetrieveServiceContent SOAP POST
on `/sdk` (or an explicitly selected `/sdk/`). The public `urn:vim25` API 6.5 wire
profile is used; older/internal API dialects and SOAP faults stay unassessed.
Namespace-correct complete XML and required about name/version/apiVersion/apiType
are validated. Only HostAgent or VirtualCenter API advertisements are supported.
Selected software/API/build/OS/license advertisements are retained; instance UUIDs,
manager/object references and raw XML are discarded. Versions are unverified
advertisements, not installed-product/OS or CVE proof. No login, credentials,
VM/datastore/user inventory, object traversal, configuration write, redirect or
returned-target request is performed. The fixed anonymous read operation is the
only SOAP operation this transport path can construct.

### GPS receiver advertisements and T3 negotiation

`native-gpsd-info` supports identified GPSD custom ports and unknown TCP 2947.
One JSON WATCH subscription requires an explicit enabled-JSON acknowledgement
before accepting a complete mode 2/3 TPV fix. Coordinates, UTC calendar fields
and optional speed are validated. At most 32 bounded lines are read; unrelated
classes, raw reports and device paths are discarded. A disable request is
attempted on both success and failure, with an explicit cleanup outcome; closing
the connection ends this client subscription. Receiver values do not establish
the network target's physical location, fix freshness or accuracy. No receiver
configuration, raw device command, map lookup or returned target is used.

`native-weblogic-t3-info` supports identified T3/T3S custom ports and unknown
TCP 7001–7003. Bare-host extended HTTP assessments on these ports also run the
T3 adapter while retaining the HTTP service identity and observed TLS transport.
Explicit HTTP URL scopes do not add this protocol probe. At most two independent
pinned text handshakes share a cancellable deadline of at most three seconds.
Complete HELO status/header framing is required. If the first offered version is
returned, a distinct second offer checks simple reflection; two reflected offers
leave the installed version unknown. Other supported error statuses are protocol
evidence and their free text is discarded. Version/header values remain
unverified advertisements. No Java object, RMI invocation, login, credential or
configuration operation is sent.

### Monitoring agent and daemon inventories

`native-uptime-agent-info` supports identified Uptime agents on custom ports and
unknown TCP 9998. Two independent pinned connections share one deadline: `ver`
must return a complete EOF-framed typed agent banner before `sysinfo` is sent.
System metadata uses bounded unique key/value records; selected host/OS/count/
CPU/network fields are retained. A second-stage failure preserves the completed
version advertisement with an explicit assessment error. Host IDs, VM UUIDs and
unknown fields are discarded. Only the plaintext Unix/OpenVMS command profile is
supported; quoted Windows dialects remain unassessed. No generic command, remote
execution, process/user listing or configuration operation is available here.

`native-gkrellm-info` supports identified GKrellM custom ports and unknown TCP
19150. One fixed client greeting reads complete setup and initial-update sections
up to explicit end markers. Duplicate sections, unbounded lines, malformed
selected fields, invalid counters/nonfinite load and unit-conversion overflow
are rejected. Locale decimal separators are honored. Up to 16 network and mount
records per group are displayed with explicit omissions; memory, process counts
and uptime use validated units. Unknown plugin records and mount device paths
are discarded. No periodic polling, plugin invocation or command is sent.
Both workflows preserve known TLS and report unverified advertisements without
OS, permission, availability, reachable-interface or CVE assertions. Neither
follows returned names or addresses.

### Control-plane and debugger protocol advertisements

`native-openflow-info` runs on identified OpenFlow custom ports and unknown TCP
6633/6653. One hello advertises wire versions 1–6. The complete bounded peer hello
must use a supported header version and type; modern element lengths, eight-byte
alignment and bitmap structure are checked, with unknown elements and padding
values skipped. Duplicate bitmaps, reserved bit zero and inconsistent highest
versions are rejected. Legacy hellos and modern hellos without a bitmap explicitly
leave the full supported set unknown. Hello transaction IDs are independent;
there is no false request/reply correlation or negotiated operational-state
claim. No feature, role, flow, packet or configuration request is sent.

`native-jdwp-version` runs on identified JDWP custom ports and unknown TCP 5005.
An exact handshake precedes one correlated VirtualMachine.Version command.
Length-prefixed UTF-8 VM/version fields are validated completely; VM descriptions
and bounded asynchronous event payloads are discarded. Up to eight framed
composite notifications may precede the version reply. Numeric command errors
remain explicit and unassessed. No class injection, method call, object/thread
inspection, event registration or explicit suspend/resume/exit/dispose command
is sent. Attaching/detaching a debugger can affect the VM's own debug/startup
lifecycle; this workflow is intended for selected debugger endpoints. Protocol
version advertisements do not establish OS, patch state or code-execution/CVE
exposure. Both adapters preserve previously identified TLS.

### Quake control metadata and XML-RPC introspection

`native-quake1-info` uses one connected UDP peer on selected extended UDP ports
26000–26004. A complete server-info control response requires exact flags,
length/opcode, three bounded strings, a numeric endpoint advertisement, supported
wire version and consistent player counts. Up to 16 player-statistic requests
share the same peer and deadline, with ordinal correlation and exact complete
fields. Partial failures retain completed server evidence and explicit coverage.
Names and player client addresses are discarded. The roster can change between
requests; coverage is not a complete live-player assertion. The protocol has no
server-info transaction nonce and framing does not authenticate identity.
No game connection, rcon, master lookup or returned-endpoint request is sent.

`native-xmlrpc-methods` sends only a fixed `system.listMethods` POST to `/RPC2`
for bare-host extended HTTP scope. Explicit URL scope supports `/`, `/RPC2`,
`/xmlrpc` and `/xmlrpc.php` at exactly the selected path. Complete bounded
non-namespaced response/params/array XML and up to 128 unique method strings are
required, including the introspection method itself. Explicit and implicit XML-RPC
string encodings are supported. DTD/entities, malformed arrays, duplicates,
empty/oversized lists and unsupported profiles remain unassessed. Typed numeric
fault codes are retained; fault text is discarded. Method names are advertisements,
not proof of callable methods or authorization. No returned method, method-help
fan-out, multicall, credential or configuration operation is sent. HTTP framing,
pinned address, cancellation, TLS, resource scope and aggregate evidence budgets
are shared with existing HTTP checks.

### Same-port HTTPS redirect assessment

`native-https-redirect` uses an existing plaintext HEAD response. Only supported
redirect status codes and one unambiguous absolute HTTPS Location matching the
selected host or already pinned IP and the same TCP port qualify. Returned
paths/queries/URLs are discarded. A separate TLS handshake goes to the original
pinned endpoint, with no name resolution, redirect following or HTTP application
request over that connection. It shares the HTTP batch deadline and has an
additional 650 ms cap. The completed handshake or explicit failure/cancellation
is reported separately from the redirect advertisement. Certificate trust and
HTTPS application behavior are not evaluated; existing service identity is
preserved. A local real-TLS fixture verifies that a returned private path/token
is neither requested nor persisted.

### IRC server metadata and DICOM association

`native-irc-info` supports identified IRC/IRCS custom ports and unknown TCP
6660–6669/6697, with implicit TLS on unknown 6697. One temporary nine-character
nickname and fixed USER registration precede recipient/server-correlated welcome
validation. Fixed LUSERS, VERSION and STATS u queries retain selected typed
aggregate counts, version and uptime advertisements. At most eight PING replies
and 128 bounded classic protocol lines are processed. Localized/unsupported
count/uptime replies, denials and interrupted exchanges have explicit coverage;
completed advertisements survive partial failure. Notices, MOTD, source-client
identities and other free text are discarded. QUIT is attempted before closing.
Registration temporarily consumes a client slot. No password/SASL/operator login,
channel join, user listing, chat/CTCP message or returned-target request is sent.

`native-dicom-ping` supports identified DICOM/DICOM-TLS/DICOMS custom ports and
unknown TCP 104, 2345, 2761, 2762, 4242 and 11112. Unknown 2762 uses TLS;
previously identified transport takes precedence. One bounded DICOM UL request
proposes only Verification SOP Class with Implicit VR Little Endian, called AE
ANY-SCP and calling AE CUMO. Complete typed rejection or acceptance structures
require supported mandatory application/presentation/user items, unique known
fields and valid implementation UID/version/max-length advertisements. Reserved
fields and unknown extension payloads are ignored without retention. Accepted
associations attempt A-RELEASE with an explicit cleanup outcome. No C-ECHO/DIMSE,
patient/image/identifier query, storage, retrieval, move, credential or write is
sent. This adds partial `dicom-info` metadata coverage; broader SOP/transfer
syntax enumeration remains pending. A response to these selected AE titles
does not establish universal AE acceptance, authentication policy or medical-data
authorization. Neither adapter treats advertisements as verified OS/product/CVE
evidence. Secure protocol aliases have a shared no-plaintext-fallback wire test.

### DNS recursion replies and HTTP negotiation signals

`native-dns-recursion` runs after correlated DNS discovery on selected extended
UDP 53. Two A/IN queries for reserved example.com share one pinned UDP peer and
deadline: RD unset, then RD set, with distinct fresh transactions. Complete
header/question/resource-record framing, selected address sizes and flags are
validated; returned record contents are discarded. Rcode, RA, AA and answer
counts remain separate advertisements. Refusal, errors, malformed responses and
cancellation remain explicit. A cached/synthetic/local answer cannot establish
an upstream recursive lookup or an open resolver. The selected resolver may
perform its normal upstream lookup; CUMO makes no direct upstream request and
does not snoop the cache, guess names, transfer/update zones or add targets.

`native-http-content-negotiation` uses GET `/index` for bare-host HTTP scope,
with fixed `/home`, `/robots`, `/blog` fallbacks only after 404 responses. An
explicit selected URL uses exactly its supported extensionless resource without
fallbacks. Complete 200/300 responses may retain typed unambiguous Vary negotiate,
selected TCN labels or a validated same-origin Content-Location variant extension.
Raw returned URLs/paths/queries and Alternates values are discarded; those
URL-bearing headers are redacted in generic saved HTTP header inventories too.
No variant is fetched. Signals do not establish a specific server/module,
accessible resource, authorization policy or CVE. The existing four-second HTTP
batch deadline, pinned transport and aggregate display limits apply.

### Passive monitoring-cluster snapshot

`native-ganglia-info` supports identified Ganglia/gmond/gmetad custom ports and
unknown TCP 8649/8651. A single passive EOF-framed snapshot is capped at 32 KiB,
with the shared XML node/depth limits. UTF-8 and explicitly declared ISO-8859-1
are supported. A local restricted internal declaration subset may be discarded:
only inert ELEMENT/ATTLIST declaration text is allowed, without applying defaults
or DTD semantics. Entities, external declarations and unsupported encodings are
rejected without filesystem/network resolution; the general XML parser continues
to reject DTDs. Expected root/source/tree structure and selected typed metrics
are validated, including integer ranges and finite nonnegative numeric values.
Metric units remain advertisements and are not converted into verified units.

Up to 16 host records and 96 selected OS/CPU/memory/disk/load/network metrics are
displayed with explicit omission counts and full parsed snapshot counts. Summary
sections are counted without expanding aggregate host/metric claims. Owner,
contact, geographic location, tags, URLs, unknown metrics and extra data are
discarded. Names and numeric addresses are inert advertisements; no returned host
is resolved, contacted or added to the scan. Snapshot data does not verify OS,
host identity, freshness, availability, metric accuracy or CVE exposure. No
application request, authentication, command, monitoring mutation or data/job
access is sent; known TLS is preserved.

Complete passive greetings now route GPSD, NBD, OpenFlow, NDMPv4, Ganglia, Uptime
agents, selected NNTP greetings and IRC AUTH notices on custom ports into their
existing assessment adapters. Partial/ambiguous/malformed data remains unknown.
NDMP record fragmentation is bounded and validated; parsed raw identifiers are
discarded. This identification adds no network requests and makes no installed
product/version or OS assertion. Known TLS transport remains attached to the
confirmed protocol for subsequent assessments.

### FINS/TCP controller metadata

`native-fins-controller-info` supports identified FINS/FINS-TCP custom ports and
unknown TCP 9600. One automatic logical-node negotiation validates distinct
client/server node advertisements in range 1–254. It then sends only CPU UNIT
DATA READ `05 01` with selector `00`. Complete bounded FINS/TCP framing and
swapped logical routes, command, fresh service ID and end code must match.
Up to three protocol connection-confirmation notifications may precede a reply
without generating any application response. A successful selected reply has
exactly 92 metadata bytes: bounded ASCII model/internal-version strings and raw
area capacity fields. Forty system-use bytes are discarded. Units remain raw
protocol advertisements and are not converted into verified capacities.

Numeric negotiation/frame/controller errors and partial metadata remain explicit;
completed node negotiation survives later failure. Only the TCP selected CPU
profile is supported; UDP and other data selectors remain pending. Temporary
logical-node association ends when the connection closes. No memory/program
read, RUN/STOP, access-right acquisition, routing-table change, clock/configuration
write, credential or returned-target request is sent. Known TLS is preserved.
Advertisements do not establish installed OS, verified firmware, device health,
authorization policy or CVE applicability.

### Sessionless management and filing-service advertisements

`native-ipmi-info` handles selected extended UDP 623 with one pinned sessionless
RMCP/IPMI endpoint. Current-channel authentication capabilities are requested
for the administrator privilege profile without granting or attempting that
privilege. One legacy-format retry is allowed only after explicit C1/CC extended
request rejection. A device-ID query follows only successful capability parsing.
At most three requests share one deadline, with distinct fresh six-bit sequences,
exact supported RMCP/session/address/netfn/command/length checks and both message
checksums. Capability/user-status/version bits, typed BCD firmware, raw device/
manufacturer/product IDs and optional auxiliary bytes remain advertisements.
Reserved capability bits and OEM auxiliary data are not interpreted. Device-ID
errors preserve completed capability facts. There is no session/RAKP, password,
user listing, cipher negotiation, chassis/power, sensor/FRU/SEL contents or write
operation. None/anonymous/user-status bits do not prove a successful login,
default credentials, cipher-zero support, key defaultness or CVE exposure.

`native-afp-server-info` supports identified AFP/AFP-TCP/DSI/AFPS custom ports and
unknown TCP 548. One DSI GetStatus request carries only AFP GetSrvrInfo, with a
fresh request ID. Complete bounded reply framing and a selected modern status
layout are required. Nonoverlapping bounded offsets cover Pascal/MacRoman and
UTF-8 names, unique AFP-version/UAM lists, legacy icon/signature ranges and
selected typed IPv4/IPv6/AppleTalk/DNS/SSH-tunnel endpoint advertisements.
Unknown address payloads, server signatures, icons and unrelated bytes are
discarded. Older status layouts and malformed/denied responses remain unassessed
with numeric DSI errors retained. No DSI session, login, volume/share/file access,
returned-name resolution or returned-target connection occurs. UAM/flag/name/
endpoint advertisements do not prove authentication success, effective policy,
verified machine/product/OS, interface reachability or CVE exposure. Known TLS
and explicit secure aliases are preserved.

### SSH host-key fingerprint and possession verification

`native-ssh-hostkey` runs alongside existing SSH algorithm inventory in bare-host
extended assessments, including identified custom ports and known TLS wrappers.
It uses one additional pinned connection with a shared per-diagnostic deadline
of at most three seconds. The supported profile is X25519/SHA-256 (including its
legacy method-name alias), Ed25519 host keys, AES128-CTR, HMAC-SHA256 and no
compression. Other key/KEX/certificate profiles remain unassessed without
authentication or a fallback profile that sends credentials.

Complete bounded SSH packets, identifications, proposals, host key, public
ephemeral values and signature fields are checked. A wrong speculative server
packet may be discarded according to the negotiated first-packet flag. OpenSSL
performs X25519 and Ed25519; all-zero shared secrets are rejected. The exchange
hash follows the SSH-specific network-byte-order mpint encoding. A verified
signature binds both identifications/proposals, the host key and public ephemeral
values to the shared secret. Only the verified public key, SHA-256 fingerprint,
algorithm/profile and verification outcome are saved. Ephemeral private/shared
secret and transcript buffers are explicitly cleansed, with native crypto handles
released through scoped ownership.

Signature verification proves possession for this observed exchange; it does not
establish endpoint identity, known-hosts trust, product/OS, policy or CVE exposure.
The connection closes before client NEWKEYS, user-authentication service,
username, credential, agent, command, shell, forwarding or file operations.
Independent RFC crypto vectors, malformed/invalid-signature wire fixtures and an
explicit local real-daemon test validate the path. The real-daemon fixture
compares the fingerprint against `ssh-keygen` and is included only with the
validation runner's `--ssh` flag; no external SSH target is contacted.

### Offline RSA ROCA key fingerprint

`native-rsa-roca` inspects the already-observed selected TLS leaf DER forwarded
by native TLS observation. It supports the RSA-encryption SPKI profile, canonical
positive DER integers, odd 512–16384-bit moduli and bounded public exponents.
Other key/transport profiles, including SSH RSA extraction, remain unassessed.
The full selected ROCA subgroup fingerprint uses generator 65537 and all 39
primes through 167. It computes small-field logarithms and checks every shared
exponent congruence using generalized CRT compatibility. Independent residue
membership alone is insufficient and does not produce a positive result.

A matching public modulus yields a high-severity key risk indicator associated
with CVE-2017-15361 and confidence `public_key_fingerprint`; it is not promoted
to a confirmed exploit. Evidence retains modulus size, public exponent and a
public-modulus hash, with no private-key data. A non-match only excludes this
fingerprint. No factorization, private-key recovery/use, generation provenance,
vendor/device/OS identification, trust/ownership or practical attack feasibility
is established, and no extra handshake, lookup or request occurs. Public
mathematical/certificate fixtures originate from the research authors' published
[ROCA test data](https://github.com/crocs-muni/roca/tree/master/roca/tests/data);
an independently generated CRT-inconsistent public integer checks a residue-only
false positive. No private-key fixture was fetched or added. The existing local
TLS fixture also confirms explicit unsupported handling for an EC certificate
without an additional connection or application request.

Native SSH diagnostics distinguish unavailable/failed local crypto profiles from
malformed peer responses; neither outcome establishes a target vulnerability.


### SSTP HTTPS-stage discovery

`native-sstp-discover` adds one pinned TLS-only connection during extended
bare-host HTTPS assessment. Explicit URL scope does not cause an additional VPN
resource request. The fixed standard SSTP URI and method use a fresh correlation
UUID; acceptance requires complete bounded HTTP/1.1 headers with status 200, one
unambiguous protocol stream-length value and no transfer encoding. Generic HTTP
200 responses, redirects and ambiguous lengths remain unassessed.

The stream length is compared as text; no entity body or corresponding allocation
is made. Cookies, challenges, identifiers and redirect locations are discarded.
The connection closes after the HTTP stage, without SSTP control, PPP or user
authentication. This temporarily consumes a server connection slot; full tunnel
operation, certificate trust/CN/EKU and authentication policy remain unassessed.
The local TLS fixture checks five response profiles, fresh identifiers and the
absence of tunnel, authentication, redirect or fallback traffic.

### Directed Ubiquiti discovery

`native-ubiquiti-discovery` handles selected extended UDP 10001 with a directed
v1 request and, only after an unsuccessful profile, one v2 fallback. Separate
connected sockets, one overall deadline and a 650 ms per-profile cap bound the
exchange. Multicast, limited broadcast and unspecified addresses are rejected
before transport setup. Complete header/opcode/body length and TLV boundaries are required,
with at most 128 fields and 8192 reply bytes. Firmware, a model/platform and a
valid unicast hardware-address advertisement are required before reporting a
supported response. The protocol lacks a request nonce or authentication;
same-peer framing does not establish vendor identity or trustworthy firmware.

Selected model, firmware, hostname, uptime and interface advertisements are
retained. The v2 minimum-controller-version field is labeled separately from
software version. At most 16 unique hardware and 16 interface addresses are
shown, with complete parsed counts. Accounts, salts, challenges, SSIDs, serials
and unknown field bodies are discarded. Advertised addresses are never queried.
Broadcast, multicast, adoption, authentication, configuration changes and capture
are not attempted. Unsupported encodings and other profiles remain unassessed.
Local UDP fixtures cover malformed/other-profile replies, fallback, complete TLV
framing, duplicate fields, privacy, truncation, report limits and cancellation.

### Offline IPv6 address-format interpretation

`native-address-info` interprets the selected pinned IPv6 address during extended
TCP analysis without network activity. Supported patterns include compatible,
mapped, translated, 6to4, Teredo, ISATAP, the well-known `64:ff9b::/96` translation
prefix and modified EUI-64 interface IDs. Teredo server/client IPv4 and complemented
UDP-port values are decoded separately; flags remain raw. Compatible `::` and
`::1` are excluded. Unknown network-specific translation prefixes are not guessed.

Embedded addresses remain informational values and never become targets. An
EUI-64-shaped interface ID is explicitly a hardware-address candidate: arbitrary
assignment is possible, so no hardware identity, OUI vendor, OS, tunnel state,
reachability or vulnerability is inferred. Tests cover all supported forms,
combined 6to4/EUI-64 interpretation and unrelated addresses. The interpretation
uses the layouts in RFC 4291, RFC 4380, RFC 5214 and RFC 6052.

### Voldemort native metadata-store assessment

`native-voldemort-info` uses one pinned native v3 connection and two fixed normal
local-routing GETs in the `metadata` namespace: `cluster.xml` and `stores.xml`.
It runs for identified Voldemort/VP3 services and the selected conventional TCP
6666 port when protocol identity is unknown. Existing identified IRC service
identity takes precedence. Observed TLS transport is preserved.

Protocol acceptance, numeric status, one versioned value, bounded vector-clock
framing and complete XML are required. A response has at most 24 KiB, a clock
has at most 64 ordered node entries, and one cancellable session budget covers
both reads. Multiple concurrent metadata versions remain unassessed instead of
selecting an arbitrary configuration. DTD and custom/external entities are
rejected. Error text and vector-clock contents are discarded.

Selected cluster name, node ID/host/socket/admin port and partition counts are
retained. Partition lists have an independent 8192-byte/1024-entry budget per
node and may be empty for an unassigned node. Store name, persistence and routing are displayed separately. At most
64 nodes and 64 stores are parsed and 16 of each displayed with explicit coverage.
Views are counted without expansion. Owners, descriptions, serializer settings
and unknown configuration contents are omitted. A failed later read preserves
completed cluster metadata and reports incomplete coverage. Denial stops further
queries without credential fallback.

No application store is selected and no application data, arbitrary key, write,
delete, repair or admin request is sent. Returned hosts and ports are never
contacted. Metadata visibility does not establish application-store authorization,
OS identity or vulnerability exposure. Original response framing follows the
upstream native v3 request format and vector-clock layout; local fixtures cover
fragmentation, exact fixed requests, denial, conflicting versions, malformed XML,
privacy and partial-result preservation.

### TNS listener VERSION inquiry

`native-oracle-tns-version` runs for identified TNS/Oracle-TNS services, including
custom ports, or selected unknown TCP 1521–1523 listeners. The `Oracle-TCPS`
alias requires TLS; observed TLS is preserved on other ports. One fixed CONNECT
inquiry requests only listener VERSION. One identical retry is permitted after
an explicit empty RESEND packet; TLS renegotiation flags are unsupported and do
not trigger fallback. Frames are bounded to 8192 bytes, descriptors to 16384
bytes, nesting to 16 levels and descriptor nodes to 128.

Complete REFUSE descriptor framing or direct DATA ending with explicit
EOF/end-of-response is required to decode a unique VSNNUM advertisement. Numeric
ERR advertisements are retained separately. Duplicate/nested/non-numeric version
fields, truncated grammar and substring matches inside unknown values are rejected.
A bare ACCEPT reports only a protocol-version advertisement and remains unassessed
for listener release; application negotiation does not begin. Redirect payloads
are discarded and never followed. Raw error messages, aliases, paths and unknown
scalar values are omitted. No database service/SID, account, SQL, login, listener
administration or state-changing command is requested. A listener release is not
assigned as a database-server CPE or used as proof of OS or CVE exposure.

Local factory fixtures verify exact inquiry framing, fragmented REFUSE, explicit
single retry, fragmented DATA, complete descriptor grammar, denial metadata,
redirect blocking and stopping after ACCEPT. The secure-alias fixture also
checks that Oracle-TCPS sends a TLS ClientHello before application bytes.

### Directed BJNP identity

`native-bjnp-identity` supports selected extended UDP 8611 printer and 8612
scanner identity profiles. Each sends one identity-only request with a fresh
16-bit sequence on the original connected peer. Magic, device/response opcode,
sequence, zero-session profile and both outer and nested lengths must match.
Replies are bounded to 4096 bytes and 64 identity fields, with values up to 512
bytes. Up to eight malformed/unrelated replies may be discarded within the
same cancellable deadline; requests are not retried.

Selected IEEE 1284 manufacturer, model, description, firmware and command-set
advertisements are displayed. Known long/short aliases are normalized and
conflicting duplicates rejected. Manufacturer and model are required. Unknown
attributes, serial, owner and location fields are discarded. No print or scan
job, job ownership, session allocation, status polling, broadcast, multicast or
returned-target operation is performed. Identity advertisements do not establish
vendor authenticity, installed OS, firmware trust, authorization or vulnerability.
Unsupported device encodings and other protocol profiles remain unassessed.

Printer exclusion now removes common printer/scanner UDP ports before scheduling
and progress budgeting, including BJNP 8611/8612. A second transport-entry guard
also protects direct callers. If only excluded UDP ports were selected and no
other discovery method is enabled, validation explains the policy conflict.
Tests cover both wire profiles, transaction mismatch, malformed/nested lengths,
ambiguous identities, redaction, cancellation and exclusion without socket setup.

### XDMCP directed Query — partial coverage

The selected extended UDP 177 adapter sends only one version-1 directed Query
with an empty authentication-name list. Expected Willing/Unwilling opcodes and
all big-endian ARRAY8 lengths must be complete. A nonempty selected authentication
name was not offered and is unsupported. Replies are bounded to 2048 bytes and
individual arrays to 512 bytes. Only printable ASCII hostnames up to 256 bytes
are displayed; raw status and unsupported hostname encodings are discarded.

Willing is an advertisement, not a commitment to provide a session or login.
No Request, Manage, session allocation, authorization material/cookie, X display
connection, indirect query, broadcast or returned-target request is attempted.
The query lacks a transaction nonce; pinned-peer framing is not authenticated
identity. Session creation and authentication/authorization mechanism enumeration
remain unassessed, and `xdmcp-discover` is explicitly cataloged as partial.
Local UDP fixtures verify both reply types, complete 16-bit array framing,
unoffered authentication rejection, privacy, cancellation and no follow-up.

### Legacy SSH1 protocol exposure

`native-sshv1` adds a pinned connection to extended bare-host SSH assessment,
including detected custom ports; explicit SSH1/SSHV1 inventory aliases are also
supported. It reads at most 16 identification lines within one common cancellable
session budget. An SSH-2.0 advertisement results in informational evidence without
sending a legacy client identification; this does not prove all policy or
alternate listener behavior. Other unsupported identification profiles remain
unassessed.

Advertised SSH-1.5 or SSH-1.99 receives only a fixed SSH-1.5 client identification.
A high-severity obsolete-protocol risk indicator requires a complete initial
public-key message: packet length up to 16384 bytes, all padding, the protocol's
CRC32, expected message type, canonical bounded public RSA fields and exact body
boundaries. Public RSA modulus advertisements must have 512–16384 bits, matching
wire bit counts, and supported positive odd exponents. Only key sizes and raw
protocol/cipher/authentication masks are displayed. Cookie, key bytes, software
comments and pre-banner text are discarded. CRC32 checks framing, not server
authenticity or key possession.

No session key, encryption, weak-cipher selection, username, authentication,
credential, channel, forwarding or shell data is sent. No specific CVE or CVSS is
assigned. Existing observed TLS wrapping is preserved without plaintext fallback.
The public synthetic fixture uses an independent zlib-derived checksum and
nonzero padding; it exercises framing rather than claiming RSA key possession or
cryptographic validity. Tests cover both legacy identifiers, complete/truncated
packets, checksum/bit-count failures, absence of later client messages, privacy,
cancellation and risk-to-finding propagation. The real local modern SSH daemon
fixture also checks informational SSH-2.0 behavior without user authentication.

### Direct SSLv2 ServerHello exposure

`native-sslv2` adds one direct legacy hello assessment on currently observed
implicit TLS services and successful HTTPS observations. A certificate alone,
cancelled detection, stale HTTPS pages after a failed fetch, STARTTLS-only
metadata or a configured HTTP proxy does not enable this profile. It sends a
version-2 ClientHello with seven selected cipher identifiers, a fresh 32-byte
challenge and no session ID. Complete two/three-byte clear-record framing,
version/session-hit/type, valid bounded X.509 RSA certificate shape, a unique
subset of offered ciphers and a 16–32-byte connection ID are required.

The result is an obsolete-protocol exposure indicator, not completed encryption,
cipher usability, key possession, certificate trust, installed OS or a specific
CVE. SSLv2 lacks SNI: evidence applies to the selected IP/port rather than the
policy of a particular HTTPS virtual host. Explicit error messages remain
unassessed, and silence or modern TLS responses are never reported as a clean
negative result. No master key, client certificate, verify/finished exchange,
weak-cipher encryption or application data is sent. Certificate, challenge and
connection-ID contents are discarded. Local fixtures cover both record headers,
fragmentation, complete certificate/cipher framing, malformed/resumed/unoffered
responses, cancellation, scope checks and no further client messages.

### S7 system-identification lists

`native-s7-info` runs for identified S7/S7COMM/ISO-TSAP services or selected unknown
TCP 102 endpoints. Generic HTTP/datastore identification requests are skipped on
that conventional ISO-on-TCP port; a port number alone never confirms identity.
At most two association profiles select rack 0, slot 2 then slot 1 on the same
pinned endpoint, sharing one cancellable deadline. Fallback stops after a
confirmed class-0 association. The connection temporarily consumes a server slot.

Complete TPKT/COTP lengths and references, setup negotiation and S7 PDU references
must match. COTP segmentation is limited to 16 fragments per PDU, the negotiated
PDU length to 960 bytes and each identity list to 8192 bytes/eight data units.
Only fixed read-only SZL 0x0011 and 0x001C, index 0, are requested; continuations
refer only to the currently requested list. Module records must have the known
28-byte layout and component records the 34-byte layout with unique indices.
Records are decoded by index rather than incidental byte offsets. Module/order
code, basic hardware/firmware and selected system/module/copyright/type names
are retained. Serial, memory-card ID, location, system/project tags and unknown
fields are discarded. Unsupported layouts/encodings remain unassessed.

A later failed response preserves completed advertisements and explicitly reports
incomplete coverage. Numeric setup/list errors are separate from access-policy
claims. No process/data-block/register memory, program content, password, clock,
RUN/STOP/reset, download/upload or controller configuration command is sent.
Metadata is not verified manufacturer, firmware authenticity, installed OS,
process state or vulnerability evidence. Tests exercise exact wire requests,
COTP fragmentation, SZL continuation, slot fallback, denial, partial results,
wrong references, complete record tables, redaction and cancellation through the
native factory. Field interpretation follows the Siemens SZL 0x11/0x1C layouts.

### IPP selected printer inventory

`native-cups-info` performs one CUPS-Get-Printers (0x4002) HTTP(S) POST to the root
resource. The plan is enabled on selected port 631 or a CUPS header candidate,
including custom ports, only for bare hosts or an explicitly selected root URL.
Printer exclusion disables this IPP operation, including on custom ports.
Existing proxy/interface/TLS and explicit URL scope are preserved.

The request has a fresh positive request ID, IPP/1.1 UTF-8 operation attributes,
limit=32 and six selected printer attributes. Complete bounded HTTP framing,
application/ipp type, echoed ID, group/attribute/multiple-value structure and
selected typed values are required. Responses are limited to 32768 bytes, 32
printer groups and 1024 values. At most 16 printers and eight document formats
per displayed printer are shown, with explicit limits. Name/model, numeric
state, accepting-jobs and queued-job-count advertisements remain associated by
an output index. A zero returned count is scoped to the selected limited request;
other printers, filters and permissions remain unassessed.

Raw status text, users, locations, printer/device URIs, credentials and unknown
flat attribute values are discarded. Collections, language-qualified strings
and other unsupported layouts remain unassessed. No Get-Jobs, job/document
content, device connection, print/scan, subscription, administration, credential
fallback, redirect or returned-target request is sent. Tests cover binary wire
lengths, request/response IDs, complete/denied/malformed groups, typed fields,
privacy, display limits, URL scope and disabling the operation by printer policy.

### Selected XMPP stream features

`native-xmpp-info` opens one selected XMPP 1.0 client/server stream, retaining
bounded SASL1 mechanism, compression and selected feature advertisements. Unknown
profiles remain unassessed. Namespace-aware complete XML framing rejects DTD and
external entities. IDs, source addresses, capability fingerprints, redirects and
raw errors are discarded. Server mode uses the reserved diagnostic `cumo.invalid`
source, which does not establish federation identity or domain-routing policy.

An advertised STARTTLS upgrade uses the original pinned socket, then reopens the
same stream and records pre/post-TLS features separately. Explicit failures and
TLS errors preserve completed initial observations without plaintext fallback.
Client ports 5222/5223 and server port 5269 select profiles when identity is unknown;
only valid responses confirm XMPP. Explicit `XMPPS`/`XMPP-CLIENT-TLS` use TLS on
custom ports, and observed TLS is preserved. No SASL, stanza, user, registration,
message, presence, roster or alternate-domain request is sent. Certificate trust,
authentication policy, software identity and vulnerabilities are not inferred.
Loopback fixtures cover fragmentation, namespace/truncation errors, privacy,
cancellation, stream redirects, STARTTLS refusal and real same-socket TLS restart
with different mechanisms before and after TLS, plus implicit TLS.

### Selected Bitcoin version metadata

`native-bitcoin-info` sends one version message using Bitcoin v1 transport with
fresh nonzero nonce, no service claims, no local address and transaction relay
disabled. Complete selected-network magic, padded command, bounded length and
double-SHA256 checksum are required before interpreting metadata. The protocol
version remains numeric; it is not an application release. User agents are
bounded unverified advertisements. Peer addresses and nonce are discarded; time,
height and service flags do not prove clock accuracy, chain validity or features.

Unknown ports 8333, 18333 and 18444 choose mainnet, testnet3 and regtest respectively;
explicit `Bitcoin-mainnet`, `Bitcoin-testnet3` and `Bitcoin-regtest` retain profile
selection on custom ports. Observed TLS is preserved. Testnet4, signet, encrypted
v2 transport and pre-209 framing remain unassessed. No network fallback occurs.
A separately reported same-socket verack/getaddr stage can follow validated
version metadata. No block, inventory, transaction, mempool, wallet or RPC request
is sent. Wire layouts follow the public
[Bitcoin P2P reference](https://developer.bitcoin.org/reference/p2p_networking.html).
Offline tests use a public synthetic frame with an independently generated hash;
loopback tests verify fragmented responses for all three networks, no additional
commands or connections, privacy and rejection of wrong checksums, network,
commands, lengths, nonce, noncanonical strings and unsupported version layouts.

### Passive OpenLookup hello

`native-openlookup-info` accepts one bounded netstring/NSON hello, sends no
application bytes and records selected version, name, numeric ports and timestamp
advertisements. Required hello method, version and both port fields establish
supported greeting shape. Passive identification also recognizes this complete
shape on custom ports. TLS observed by service identification is preserved.

Netstring lengths are canonical decimal with a mandatory comma. NSON containers
have bounded depth, item count and unique keys. Byte strings, UTF-8 text, signed
integers, finite floats, booleans, nulls, arrays and dictionaries are framed;
unknown contents and the returned client address are discarded. Selected text
is bounded and control-free. Returned synchronization/HTTP ports are recorded
without connecting to them. No key/value query, synchronization, lookup, HTTP,
authentication, write or returned-target request is sent. Advertised version and
time do not establish installed software, OS, clock accuracy or vulnerabilities.
The original NSON type definitions were checked against the archived upstream
[Messkit source](https://storage.googleapis.com/google-code-archive-source/v2/code.google.com/messkit/source-archive.zip).

### MCMP management metadata

`native-http-mcmp` is scheduled only after the current selected-root HTTP HEAD
advertises a supported `mod_cluster/` server token. It sends a parameterless
`PING /`: the upstream protocol specifies that this checks the proxy itself.
No backend Host, Port, Scheme or JVMRoute parameter is supplied. Only complete
HTTP 200, unambiguous text/plain and a strict unique `PING-RSP`/`State=OK` body
permit one `DUMP /` on the same selected endpoint profile.

DUMP summarizes bounded recognized balancer, node, alias and context row counts.
Node fields, numeric ports/references and supported protocol labels are validated;
unknown/truncated row shapes remain unassessed, preserving completed PING evidence.
An explicit NOTOK state skips DUMP. Restart IDs, route/domain names, node addresses,
contexts, cookies and raw configuration are discarded. Returned data never causes
new targets or backend requests. No configuration, application state, credential
or mutation operation is sent. Counts describe this selected response, not full
inventory, effective routing, an authorization bypass or a vulnerability. URL path
scope, pinned host/address/TLS and existing shared request budgets remain active.
Wire semantics follow the upstream [MCMP developer reference](https://docs.modcluster.io/developer/).

### Partial RMI registry listing

`native-rmi-registry-list` invokes only the fixed JRMP v2 SingleOp `Registry.list`
method with no arguments. The decoder accepts only a supported String-array class
descriptor/serial UID, bounded primitive return block and prior string references.
It validates modified UTF-8 including supplementary-character surrogate pairs.
Nothing is loaded, deserialized, instantiated or executed through Java. Codebase
annotations and arbitrary serialized objects are rejected; exceptional object
contents are discarded. Complete EOF framing and at most 128 bindings/32 displayed
names prevent incomplete or oversized lists becoming empty successful inventory.
URI-like/control-containing names are omitted. Return UIDs are discarded.

Port 1099 selects this profile for unknown identity; explicit RMI/Java-RMI/registry
aliases work on custom ports, with observed TLS retained and `RMI-TLS` explicit.
No lookup, arbitrary method, bind/rebind/unbind, DGC, callback, HTTP fallback or
returned-endpoint connection is sent. Binding advertisements establish neither
application reachability nor software, OS, authorization or vulnerability proof.
This remains partial `rmi-dumpregistry` coverage because object/interface/classpath
and remote-reference enumeration are unfinished. Tests include an independently
Java-serialized public frame and optional real loopback Java registry. Enable the
latter through `tools/validate-native.py --tls --ssh --rmi`.
Protocol framing follows [JRMP](https://docs.oracle.com/en/java/javase/21/docs/specs/rmi/protocol.html)
and [Java serialization](https://docs.oracle.com/en/java/javase/21/docs/specs/serialization/protocol.html);
the current transport version is verified against upstream transport constants.

### SMB pre-authentication target advertisements

`native-smb-ntlm-info` reuses at most one accepted SMB2/3 negotiation socket across
its existing five-dialect matrix. A bounded complete SPNEGO mechanism advertisement
must explicitly include NTLM before one credential-free Type-1 is sent. Mechanism
OID parsing distinguishes real advertisements from hints or arbitrary embedded
strings. The same deadline, pinned endpoint and observed transport remain active.

The decoder requires a correlated SESSION_SETUP command/message ID, supported
flags/lengths and MORE_PROCESSING_REQUIRED, then validates the SPNEGO response and
NTLM Type-2. Selected NetBIOS/DNS domain/computer names, product version and time
are advertisements. Challenges, GUIDs, temporary session IDs, hint contents and
raw tokens are discarded. Unexpected success/error statuses stop the exchange
without interpreting authorization or retrying on other dialects. Unsupported
metadata preserves completed negotiation rows. No Type-3, username/password,
completed authentication, session binding, tree/share/file or returned-target
request is sent. The partial `smb-os-discovery` mapping does not claim installed OS,
patch state, SMB1 NativeOS/NativeLANManager or authenticated inventory.

Bounded DER/SPNEGO primitives are shared with RDP; existing CredSSP behavior and
fixtures remain applicable. Local tests cover complete/denied/malformed replies,
mechanism hints, correlation, privacy and one attempt across the matrix. An optional
real Samba fixture exercises the same Type-2 decoder without user credentials or
share access, using only loopback, isolated temporary configuration and one
connection. Protocol layouts follow Microsoft's [SESSION_SETUP request](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-smb2/5a3c2c28-d6b0-48ed-b917-a86b2ca4575f)
and [response](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-smb2/0324190f-a31b-4666-9fa9-5c624273a694).

### Bitcoin peer address advertisements

`native-bitcoin-getaddr` completes verack after validated version metadata and
sends one getaddr on that original pinned connection. Version observations remain
available when later discovery fails. A complete checksum-validated v1 ADDR table
requires canonical CompactSize counts, at most 1000 records and exact negotiated
version-dependent record widths. The first 32 records retain associated address,
port, service bits and advertised timestamp; a complete empty table is reported
without implying absent peers or secure policy. Legacy pre-31402 records have no
timestamp. Addresses are observations and never become queued or contacted targets.

At most eight version-gated sendheaders/sendcmpct/feefilter/ping control frames may
precede ADDR. Only a valid eight-byte ping can produce a bounded pong; unknown
commands and unsupported lengths stop before payload allocation. No addrv2 or
encrypted-v2 support is claimed. The peer's version is capped at the offered 70015
for feature gating. The existing cancellation, wire-byte and overall deadline
cover both phases. ADDR has no request ID and may be unsolicited; advertised records
do not prove reachability, clock accuracy or complete inventory. Transaction relay
is disabled and no transaction, block, wallet, RPC or authentication operation is
sent. Offline/loopback fixtures cover old/new layouts, large/empty tables, display
limits, checksum/command/network corruption, bounded controls, no target following
and preservation of completed version evidence. Layouts follow the public
[Bitcoin P2P reference](https://developer.bitcoin.org/reference/p2p_networking.html).

### RPCAP interface metadata without capture

`native-rpcap-info` sends one explicit null authentication profile with empty
credential fields, followed by FINDALLIF only after a supported successful reply.
Protocol 0 supports legacy empty, old two-byte and current eight-byte version
replies; the selected version must be included and byte-order markers/reserved
padding must be valid. Typed errors retain numeric codes and discard raw text.
A later list failure preserves the accepted protocol profile and remains
unassessed. No password fallback or retry is performed.

A complete list has at most 64 interfaces and 64 address records with fixed
128-byte sockaddr fields. Selected UTF-8 name/description/flags, IPv4/IPv6 and
contiguous same-family masks are decoded. First 16 interfaces/eight IPs each
are displayed. Unsupported address families and unassessed masks have explicit
counts; scope IDs, Windows capture identifiers, broadcast/point-to-point fields
and raw errors are discarded. Returned addresses are never contacted. Port 2002
selects this profile for unknown identity; explicit RPCAP aliases work on custom
ports and observed TLS is retained (`RPCAPS` explicitly selects TLS).

There is no device OPEN, STARTCAP, filter, packet/statistics request, data channel,
active-mode listener, callback or capture operation. Metadata does not establish
capture permission, product/OS identity, authorization bypass or vulnerabilities.
Offline/loopback fixtures cover exact two-request wire behavior, version profiles,
large/empty/malformed lists, Unicode/padding/length/type limits, prefix handling,
privacy, errors, cancellation and no credential or capture fallback. Wire layouts
were checked against the upstream [RPCAP protocol definitions](https://github.com/the-tcpdump-group/libpcap/blob/master/rpcap-protocol.h).

### Selected UPnP device-description trees

`native-upnp-info` reads selected HTTP device descriptions with the existing
pinned/cancellable HTTP transport and shared request limits. An explicit recognized
description path is queried exactly, including a user-supplied query; its finding
label omits query contents. For other selected root/XML paths, a current supported
UPnP Server advertisement is required. Explicit URLs never expand to other paths.
Bare-host candidates use `/rootDesc.xml`, then `/description.xml`, then
`/upnp/device.xml`, advancing only on 404/410. Failed attempts remain visible;
redirects and returned URLs never drive requests. Existing SSDP metadata stays
separate: this workflow does not add broadcast discovery or returned LOCATION fetches.

Complete UTF-8 namespace-aware XML requires the device-1-0 namespace, supported
specification version, unique required fields and UUID-shaped UDNs. At most
32 devices, four device levels and 64 service records are validated. First eight
devices/32 service types are displayed with parent associations; malformed later
trees retain completed devices with explicit incomplete coverage. UDNs, serials,
configuration IDs, service IDs, URLBase, icons, presentation/manufacturer/model/
SCPD/control/event URLs and vendor contents are discarded. No SOAP, subscription,
credential, port-mapping or configuration operation is performed. Device/model/
manufacturer/service names remain advertisements, without installed-OS, usable
service, complete-inventory or vulnerability proof. Tests cover exact scoped HTTP
requests, fallback history, XML limits/ambiguity/entities, partial trees and privacy.
Layouts follow the [UPnP Device Architecture](https://upnp.org/specs/arch/UPnP-arch-DeviceArchitecture-v2.0.pdf).

### Directed ASE status metadata

`native-ase-info` sends one `s` status query over connected unicast UDP and accepts
bounded EYE1 server advertisements. Length-prefixed strings include their own
prefix byte, as verified against the upstream producer. Selected UTF-8 server,
game/type/map/version fields and typed port/count/password flags are retained.
A complete bounded unique settings table is required; all setting values and
names are discarded. At most 1024 roster records are framed, with no player
identities or statistics retained. Later roster errors preserve server metadata
with explicit incomplete coverage; advertised and parsed roster counts are not
interpreted as a complete current player list or authentication enforcement.

The reply has no transaction nonce, so connected-peer framing is not authenticated
identity. There is no broadcast, spoofing, master query, game/rcon/credential,
player-specific query, write or returned-port connection. Unsupported TLS profiles,
non-unicast destinations and cancellation stop before a plaintext request. UDP
routing covers selected ports 1258, 2126, 3123, 12444, 13200, 22126, 23196, 27138,
27244, 27777 and 28138; port 26000 retains the existing Quake profile. Tests cover
IPv4/IPv6 loopback wire behavior, wrong-peer rejection, inclusive lengths, malformed
base/settings/roster data, privacy, bounds and cancellation. Framing follows the
upstream [ASE producer](https://github.com/multitheftauto/mtasa-blue/blob/master/Server/mods/deathmatch/logic/ASE.cpp).

### Partial iSCSI discovery-session metadata

`native-iscsi-discovery` opens one new discovery-only session using a fresh
reserved-domain diagnostic initiator name, random-format ISID and task tags.
Only explicit `AuthMethod=None`, supported security/operational stage transitions
and a no-digest profile permit one `SendTargets=All` query. Version, ISID/ITT,
status-sequence, command-window, reserved fields, data lengths and zero padding
are correlated. Redirect/status replies retain numeric status only. Aliases,
private negotiation contents and handles are discarded. Selected ASCII IQN/EUI/
NAA names and explicit host:port,portal-group addresses remain advertisements.
A complete empty result means only that this discovery response had no targets;
it may be filtered and does not prove absent storage or authentication enforcement.

The current profile accepts a single final bounded text response, at most 32
targets/eight addresses each/128 addresses, displaying first 16 targets. Continuations,
CHAP/password and unsupported digest/stage negotiation remain unassessed; no
normal target login or returned-portal request is attempted. Completed profile
observations survive later failures. Once a supported discovery login completes,
best-effort logout closes only this new discovery session; failed cleanup remains
explicit and the transport closes. No SCSI command, LUN/disk discovery, data
transfer, read/write, reservation or task management is sent. There is no OS,
normal-session authorization, usable target or vulnerability proof.

Unknown TCP 3260 selects the profile after skipping generic HTTP/Redis/Memcached
identifier writes. Known iSCSI aliases work on custom ports, observed TLS is
preserved, and `iSCSI-TLS` explicitly requests an outer TLS transport. Port convention
never establishes identity. The `iscsi-info` mapping stays partial because normal
target authentication and multi-PDU negotiation/text are unfinished. Loopback
fixtures cover exact permitted opcodes, shared-socket stages, correlation, target
association, denials, unsupported profiles, bounded data, cancellation and logout
failure while preserving completed metadata. Wire layouts follow
[RFC 7143](https://www.rfc-editor.org/rfc/rfc7143).


### iSNS portal and storage-node advertisements

`native-isns-info` performs at most two Device Attribute Queries on the selected
TCP endpoint: portal IP/port pairs, then storage-node name/type pairs. It uses a
fresh reserved-domain diagnostic IQN, never an existing control-node identity,
and never registers the source. Status errors stop further queries. Source
unknown/unauthorized is not an empty inventory or proof of a vulnerability.

The RFC 4171 reader requires echoed transaction IDs, server-only flags,
sequential zero-based fragment IDs and proper first/last markers. At most eight
PDUs and 16 KiB are reassembled per query, including TLVs split across PDUs.
Four-byte attribute alignment, echoed empty keys, the delimiter and ordered
attribute pairs are validated. At most 64 records are accepted per list; the
first 16 are displayed, with the validated count retained separately.

Portal addresses use typed IPv4-mapped IPv6/IPv6 decoding. The UDP type bit is
0x00010000, not a high-bit OS or service guess; a zero port field explicitly
retains an unspecified canonical protocol/port. Node types preserve combinations
of target, initiator and control advertisements. Names use the same bounded
ASCII IQN/EUI/NAA validation as discovery-only iSCSI. Unicode/stringprep profiles,
unrequested attributes, signed messages and other response shapes remain
unassessed. No portal-group associations are queried or inferred.

Completed first-query metadata survives a later query error. A successful zero
count describes only the result visible to this diagnostic source; discovery
domains and ACLs may hide records. Diagnostic source names and unrequested
private data are not persisted. Returned portals are never connected to or added
to scan scope. There is no registration, notification subscription, callback,
configuration, credential fallback, target login, SCSI or LUN operation.

Known iSNS aliases work on selected custom ports and preserve observed TLS;
`ISNS-TLS` explicitly selects outer TLS. An unknown selected TCP 3205 skips
generic application identification writes and needs a validated native response
to refine protocol identity. Wire behavior is derived from
[RFC 4171](https://www.rfc-editor.org/rfc/rfc4171), with independent loopback
fixtures; real iSNS server compatibility is not yet established.


### Directed WS-Discovery advertisements

`native-wsdd-discover` routes selected UDP 3702 through the existing extended
UDP inventory and printer-exclusion policy. It sends at most two directed,
connected unicast SOAP/UDP probes on separate sockets, using fresh version-4 UUIDs:
a 2005 DPWS device query and a 2009 generic query. Each profile accepts at most
three candidate datagrams under a shared bounded deadline; datagrams are at most
8192 bytes. Replies from other source sockets, unrelated message IDs, malformed
or duplicate headers, unsupported namespaces and signed/header extensions are
not accepted as successful observations.

A complete SOAP 1.2 Envelope/Header/Body, expected Action and matching RelatesTo
are required. Optional AppSequence integers and unique fields are validated.
ProbeMatches can be empty, which describes only the selected visible response.
At most 16 matches are validated per profile and the first four are displayed,
with at most three unique expanded type names each. QName resolution preserves
the Types element's inherited/default/locally shadowed namespace scope. The
shared XML reader retains those immutable namespace contexts with shared ownership;
DTD, external/custom entities, excessive nodes/depth and non-UTF-8 remain rejected.

Endpoint references require one bounded absolute-URI Address. Scoped identifiers,
transport URI contents, endpoint addresses, application sequence identifiers and
peer message IDs are discarded. Only transport/scope URI counts, metadata version
and selected expanded type advertisements are retained. Unsupported later match
records preserve completed matches and explicit incomplete coverage; a failed
later profile preserves the earlier profile. Counts and types establish neither
whole-network inventory nor Windows, DC, installed OS, authorization or CVE status.
There is no multicast/broadcast, proxy fallback, Resolve, HTTP/metadata request,
credential operation or connection to any returned address.

Wire behavior follows the
[2005 specification](https://specs.xmlsoap.org/ws/2005/04/discovery/ws-discovery.pdf)
and [OASIS WS-Discovery 1.1](https://docs.oasis-open.org/ws-dd/discovery/1.1/os/wsdd-discovery-1.1-spec-os.html).
Independent loopback fixtures validate correlation, type namespace scope, partial
preservation, privacy and limits; real Windows/WCF/DPWS interoperability is not
established by those fixtures.


### Selected Subversion resource properties

`native-http-svn-info` is gated by a successful current selected HEAD/OPTIONS
response advertising a valid Subversion repository UUID header, an exact known
Subversion DAV capability URI or a bounded `SVN/` product token. A generic DAV
or version-control advertisement is insufficient. At most one PROPFIND is sent
on the exact user-selected URI, with `Depth: 0` and four named properties:
repository-uuid, version-name, resourcetype and getlastmodified. No allprop query,
returned root, version-resource request, directory traversal, file content,
history, author inventory, credential fallback or write request is used.

A complete bounded XML 207 response requires correct DAV/Subversion namespaces,
one selected resource and an href matching the selected resource path. Absolute
hrefs must also match the selected scheme/host/port. The request query is preserved
on the wire; a returned href may omit it. New property finding labels omit query
contents. Duplicate selected properties and malformed XML/framing remain
unassessed. Per-property statuses determine whether a value can be used; denied
values are discarded. Revisions are bounded integers, collection status requires
an explicit resource-type element, and modification dates use the existing HTTP
date parser. An empty resource type is a non-collection advertisement, not proof
of a file. Unsupported individual values preserve other valid properties.

A successful UUID-shaped repository property is required for an observed result;
its contents are discarded. Resource revision does not establish the youngest
revision of the repository. Authors, roots, version URLs, repository identifiers
and all unrequested properties are discarded. Generic HTTP header inventory also
redacts SVN-prefixed header values so advertised identifiers/opaque URLs do not
leak through the parallel metadata row. Metadata establishes neither effective
repository authorization nor server version, patch state, OS or CVE exposure.

Protocol facts follow the
[Apache Subversion DAV definitions](https://raw.githubusercontent.com/apache/subversion/trunk/subversion/include/svn_dav.h)
and [read-only WebDAV protocol notes](https://svn.apache.org/repos/asf/subversion/trunk/notes/http-and-webdav/webdav-protocol).
Tests use independent loopback HTTP peers; a real Subversion HTTP server has not
yet been exercised.


### TDS NTLM pre-authentication target advertisements

`native-mssql-ntlm-info` adds selected SQL Server/TDS aliases and TCP 1433 to the
extended native inventory. The unknown candidate port skips generic HTTP/Redis/
Memcached identification writes. Port convention does not confirm identity.
Known aliases work on custom ports and preserve observed outer TLS;
`MSSQL-TLS`/`TDS-TLS` explicitly request it, with no plaintext fallback.

One TDS pre-login offers the diagnostic no-inner-TLS profile. Required version/
encryption option framing, first VERSION token, unique fields, exact nonoverlapping
ranges and bounded payloads are required. Only the explicit compatible response
permits a TDS 7.4 LOGIN7 with integrated security. Responses requiring TLS,
unsupported instance selection or federated authentication remain unassessed;
there is no retry with a different profile. This exchange does not establish that
the server lacks TLS support. Wrapped TDS TLS and TDS 8 negotiation are not
implemented by this profile.

LOGIN7 contains no user, password, database, attach-file, client MAC, machine name
or domain. Its neutral 32-byte NTLM Type-1 supplies no client OS Version and only
requests pre-authentication metadata. At most eight packets/16 KiB are accepted
per server message; expected type/status/length and consistent per-message SPID
are validated. PacketID/Window are ignored as specified by MS-TDS. A complete
SSPI token must contain a bounded NTLM Type-2; challenge bytes are never retained.
A complete typed error token can retain only its numeric error advertisement,
with all error/server/procedure text discarded. Earlier pre-login metadata
survives later rejection or malformed authentication response.

No Type-3, successful login claim, SQL batch/query/RPC, database/object inventory,
browser/named-pipe request, credential fallback or returned-target operation is
performed. Advertised NTLM names/version/time do not establish DC identity,
domain membership, installed OS, effective authorization, patch state or CVE
status. Independent loopback fixtures cover packet segmentation, profile refusal,
rejection redaction, malformed responses, bounds and cancellation; a real SQL
Server instance has not yet been exercised.

Protocol fields follow the Microsoft
[LOGIN7](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-tds/773a62b6-ee89-4c02-9e5e-344882630aac)
and [PRELOGIN](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-tds/60f56408-0188-4cd5-8b90-25c6f2423868)
definitions.


### Selected WebDAV resource advertisements

`native-http-webdav-info` uses the existing pinned HTTP transport and shared
budget. Only a successful current OPTIONS on the selected path advertising
exact DAV class `1` can queue one PROPFIND. Class tokens `11`/`class1`, generic
server names and denied OPTIONS do not qualify. Repeated DAV header fields are
read as advertisements; only known class tokens `1`, `2`, `3` are retained.
Compliance advertisements remain available if the property request fails.

The request preserves the selected path/query and uses `Depth: 1` with exactly
one named `resourcetype` property. It does not request all properties, authors,
locks, file contents or recursive traversal. A complete bounded namespace-aware
207 XML response must include the selected resource. At most 64 responses are
processed and 16 selected-scope advertisements are displayed. Absolute hrefs
must match the same scheme/host/port; only the selected resource and immediate
children qualify. Out-of-scope responses are counted and discarded. Encoded
separator/control/percent bytes, dot segments and ambiguous duplicate identities
are unsupported. Normalized scope keys handle trailing slashes and equivalent
percent encodings without requesting any returned resource.

Collection status needs an explicit valid collection property; a non-collection
is not asserted to be a file. Direct resource/property denials remain explicit.
Later malformed/excessive responses retain completed selected-scope metadata
with incomplete coverage. URI query values, unrequested fields and out-of-scope
URIs are discarded. These observations do not prove content access, effective
method permissions, authorization bypass, server/OS identity or vulnerability
status. No redirect, follow-up resource fetch, credentials, PUT/COPY/MOVE/DELETE/
LOCK or other mutation is attempted. New property request labels omit queries.

Protocol behavior follows [RFC 4918](https://www.rfc-editor.org/rfc/rfc4918).
Independent loopback tests validate class gating, exact requests, path scope,
partial preservation, privacy and bounds. An additional ignored Linux fixture
uses a real isolated non-root Apache DAV server. It verifies selected collection
and direct-child metadata, unchanged fixture contents and an exact access log of
HEAD/OPTIONS/PROPFIND only. Temporary configuration and an isolated owned process
group avoid system configuration changes; a parent-death signal and bounded
teardown prevent an orphaned daemon. Enable it with `--webdav` in the batch runner.
This proves the selected Apache profile, not compatibility with every DAV server.


### Couchbase cluster and node advertisements

`native-couchbase-http-info` reads only selected `/pools` and `/pools/default`
metadata. Explicit URLs preserve their exact path/query and never expand to a
second path. Bare hosts may queue `/pools` on selected management ports or after
a current successful Couchbase/Membase Server advertisement. Only a validated
root profile advertising a visible default pool permits the fixed node-stage
path. Returned pool/controller/streaming URIs are never followed.

Status 200, unambiguous JSON MIME and complete typed schemas are required. The
shared metadata JSON reader rejects duplicate keys at every depth, trailing input,
more than 32768 bytes/2048 values or depth 16. Root fields require implementation
and ns_server component version shapes plus unique bounded pool names. Only six
component versions and visible pool/default counts are stored. Cluster UUIDs,
authentication/admin flags, settings and returned resource identifiers are discarded.

The node profile requires an earlier validated cluster profile or a current
Couchbase/Membase Server advertisement. At most 64 nodes are validated and 16
are displayed with associated host/port, version, platform, status and selected
optional uptime/memory/role advertisements. Malformed optional fields and later
nodes retain completed cores with explicit assessment notes. First-record failures
and denied requests never become a zero node count; a valid empty array describes
only the visible selected response. Prior cluster metadata survives a denied node
stage. Component `kernel`, platform and uptime fields are unverified application
advertisements, not OS kernel identity or measured system uptime.

There are no bucket/configuration/data requests, streams, credentials, controller
operations, redirects or returned-target connections. OTP identities, passwords,
cluster IDs and unrequested data are discarded. New metadata request labels omit
query contents; request outcomes preserve both stages. These observations do not
establish effective authorization, installed OS, patch state or CVE applicability.

Protocol fields follow the Couchbase
[cluster information](https://docs.couchbase.com/server/7.6/rest-api/rest-cluster-get.html)
and [cluster details](https://docs.couchbase.com/server/current/rest-api/rest-cluster-details.html)
references. Tests use independent loopback HTTP peers; actual Couchbase server
interoperability remains unverified.


### TLS VPN initial-response metadata

`native-http-vpn-init` requires a successful current selected HTTPS HEAD with a
bounded Cisco ASA server marker or an exact known webvpn cookie name. Cookie
values are never used. Plaintext, redirects, denied HEAD, generic server strings
and lookalike cookie names do not trigger it. At most one config-auth init POST
uses the exact selected path/query, shared pinned transport and existing budget.
The neutral request reports CUMO client version 0.1 and aggregate-auth support;
it supplies no user/password, tunnel-group guess, MAC, workstation, device/OS
identity or third-party client version. Minimal-profile refusals remain unassessed.

Complete bounded UTF-8 unnamespaced XML requires explicit client/peer-phase
attributes, at least one framed authentication block and a server-attributed
version or form. Client/echoed versions are never treated as server versions.
At most 16 auth blocks/forms, 64 widgets and 128 select options are accepted.
Selected server version and SG opaque group/alias advertisements plus form/widget
counts are retained. Other opaque values, field names/defaults/labels, options,
actions, hashes, cookies, session tokens/IDs, banners and host-scan data are
discarded. A complete phase is only a peer advertisement; authentication and
usable VPN access are not inferred.

The exact fixed legacy `config-auth.dtd` declaration can be removed as inert
text before parsing, only in its initial declaration position. It is never
loaded, and its defaults are never applied; arbitrary/external/internal-subset or
repeated declarations remain rejected by the shared XML parser. Required
attributes are explicit. There is no auth-reply, form/action request, cookie replay,
redirect, SSO, host-scan script, CONNECT, tunnel, credential or returned-target
operation. New finding request labels omit query values. Metadata does not prove
vendor/OS identity, effective authorization, patch state or CVE applicability.

Protocol structure follows the
[OpenConnect protocol draft](https://github.com/openconnect/protocol/blob/master/draft-openconnect.xml).
Independent XML and real loopback TLS fixtures verify the selected initial profile;
actual ASA/compatible gateway interoperability remains unverified.


### Selected CUPS job-state aggregates

`native-cups-job-states` can follow a supported selected-root CUPS printer response
only when printer inventory is permitted. Existing printer exclusion and exact
root scope remain effective. The Get-Printers and Get-Jobs rows report independent
outcomes; denial of the second stage does not erase printer metadata. A supported
printer response removes the unrelated queued root XML-RPC request.

One pinned IPP/1.1 Get-Jobs (0x000a) POST uses a fresh positive echoed request ID,
selected-server root URI, limit 32, my-jobs=false and which-jobs=not-completed.
Only job-state and job-printer-uri are requested. The shared bounded decoder
requires operation charset/language and exact expected job groups; printer groups,
wrong IDs, malformed lengths and unsupported encodings are not accepted. Known
state enums 3 through 9 produce aggregate counts. Finished states returned despite
the selection filter are counted explicitly. Unsupported later state fields retain
completed groups with incomplete coverage; a first-state failure never becomes a
zero count. A successful empty response describes only the selected visible result.

Only validated matching-host/port printer/class paths can label queue summaries;
queries and foreign/unsupported URIs are discarded and their groups remain
unscoped. At most 16 queue summaries are displayed. Counts describe response
groups, not unique/all-user jobs or complete queue inventories. Job IDs, names,
users, timestamps, sizes and all unrequested values are discarded. No document,
printer/device connection, credential, print, cancel/hold/release, subscription,
administration, redirect or returned-target operation is used. Error codes and
metadata do not establish effective job/document authorization or vulnerability.

Operation/URI semantics follow the
[CUPS IPP specification](https://openprinting.github.io/cups/doc/spec-ipp.html).
Offline/loopback tests cover correlation, kinds, states, privacy, scope and limits.
An optional `--ipp` fixture uses a separate non-root scheduler, stopped/non-accepting
raw queue, temporary configuration/spool/state and owned child cleanup; it never
reconfigures the system scheduler or submits a job.


### IP-HTTPS-compatible HTTP-layer metadata

`native-iphttps-discover` runs only with extended assessment, a confirmed HTTPS
service and no HTTP proxy. Bare-host scope uses `/IPHTTPS`; only an HTTP 404/410
permits the fixed legacy `/IPTLS` candidate. An explicit HTTPS `/IPHTTPS` or
`/IPTLS` URI preserves its exact selected path/query and has no fallback. Host
identity comes from the selected target, never certificate names or reverse DNS.

At most two cancellable TLS connections share a bounded deadline. A POST contains
the protocol's literal maximum stream Content-Length without any entity body or
corresponding allocation. The shared strict reader accepts only complete HTTP/1.1
headers up to 16 KiB and closes immediately. A compatible-layer observation needs
200, the exact unambiguous Microsoft-HTTPAPI/2.0 marker, no finite/empty content
length, no transfer/content encoding other than identity, no HTML media type,
no explicit connection close, redirect or HTTP authentication headers. These
strict profile checks can leave other valid implementations unassessed.

Even a compatible result does not establish actual IP-HTTPS, DirectAccess/domain
membership, installed Windows/OS identity, usable tunnel, effective authentication,
certificate trust or CVE status. The separate protocol/tunnel assessment remains
explicitly unassessed. No IPv6 packet, neighbor/router discovery, relay, CONNECT,
proxy, user credential, redirect, returned target or plaintext fallback is used.
A diagnostic may briefly consume a server connection slot. Request outcome labels
omit query contents, and server header/cookie contents are discarded.

Header handling is shared with SSTP without changing its stream-length acceptance
rules. Protocol facts follow the Microsoft
[IP-HTTPS connection example](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-iphttps/2762a506-f700-43cd-8798-751de36c2f1c).
Offline and real loopback TLS fixtures verify header profiles, exact requests,
fixed fallback, denial/redirect handling, cancellation and absence of body/tunnel
traffic. Actual DirectAccess/IP-HTTPS gateway interoperability remains unverified.

### CORBA naming advertisements

`native-giop-naming-list` sends one GIOP 1.0 `NameService` `list(32)` request on
the pinned peer, with empty principal and service contexts. It accepts only a
complete, correlated, bounded CDR reply in either byte order. At most 32
single-component binding names/kinds and object/context types are decoded; only
the first 16 safe ASCII pairs fitting the saved schema are displayed. Address-like,
control-containing, non-ASCII and oversized displays are omitted with counts.
Names are shown as JSON pairs to preserve punctuation without implying a path.

A nil iterator reports this context's response-time coverage only. Other IORs
remain incomplete inventory. The IOR type, hosts, opaque keys and profiles are
discarded; no returned endpoint is resolved or connected. Exactly one supported
same-host/address-and-port IIOP 1.0 profile with the explicit BindingIterator type
can receive a same-connection `destroy` for transient cleanup. The root key is
excluded. Unsupported IORs and cleanup failure preserve the completed list with
explicit partial coverage; transient resources may remain until server collection.
No `resolve`, iterator traversal, recursive lookup, arbitrary application method,
naming-context/binding modification, code loading, credential or callback is used.
Exceptions and location forwards remain unassessed and are never followed.

Extended native inventories support explicit GIOP/IIOP/CORBA aliases, secure
GIOPS/IIOPS/IIOP-TLS aliases and unclassified candidate ports 1049, 1050 and 2809.
TLS observations remain pinned; no plaintext fallback occurs. Candidate ports skip
unrelated generic application probes and do not themselves establish identity.
This bounded profile is not full ORB interoperability, software/OS identity or
vulnerability proof. Design references are the
[OMG Interoperability specification](https://www.omg.org/spec/CORBA/3.4/Interoperability/PDF)
and [Interoperable Naming Service specification](https://www.omg.org/spec/NAM/1.0.1/PDF).

### IAX2 out-of-call discovery

Extended discovery on selected UDP 4569 sends one connected unicast 12-byte
destination-zero POKE with fresh source/timestamp values and no information
elements. A complete full IAX-control PONG must echo those values and supported
initial sequence numbers. Optional information elements are bounded and fully
framed, then discarded. A lone ACK, media/mini frame, incorrect transaction,
unsupported sequence or malformed IE leaves discovery unknown. A single same-peer
ACK concludes a validated PONG exchange; acknowledgment failure is separate from
the already-validated observation. No retry or alternate target is attempted.

POKE does not start a telephony call. No NEW, registration, dialing, user/extension
guess, credential, call-token replay, voice/media, transfer, configuration,
broadcast or TCP operation is sent. Protocol reachability does not establish a
product/software version, OS, authentication/call policy or vulnerability. Framing
and monitoring semantics follow [RFC 5456](https://www.rfc-editor.org/rfc/rfc5456.html).
Only controlled loopback peers are verified; actual PBX interoperability remains
unverified.

Native HTTP persisted request labels omit query contents for every method while
retaining the exact URI on the wire. This also applies to generic GET/HEAD/OPTIONS,
TRACE and hostless diagnostics; hostless protocol annotations are preserved.

### Directed DNS-SD type and instance metadata

Extended discovery on selected UDP 5353 uses a connected ephemeral source port
and legacy-unicast DNS-SD query for `_services._dns-sd._udp.local`. A complete
correlated answer can permit at most eight matching advertised local service-type
PTR queries to the same peer under one deadline. Legacy replies must repeat the
ID and question without truncation, cache-flush, unsupported flags/rcode, malformed
known record lengths, excessive sections or trailing bytes. Raw DNS label
boundaries are preserved; punctuation in an instance label cannot become a path,
different service type or expanded lookup name. Compression is bounded and
backward-only; unsupported forms remain unassessed.

Only valid same-type single-instance PTR relationships associate additional SRV
port/priority/weight advertisements and TXT record/string counts. At most eight
unique SRV tuples per type are displayed. TTL-zero and unrelated records do not
become active service metadata. Instance names, SRV targets, addresses and all TXT
contents are discarded. Type follow-up failure preserves earlier observations
with explicit incomplete coverage. A valid empty response describes returned
metadata only and does not establish that no services exist. Printer-type
exclusions apply before follow-up; no printer/application connection is made.

No multicast/broadcast, DNS recursion, new domain, instance/host lookup, advertised
address/port connection, credential or configuration operation is used. Response
counts do not establish open TCP ports, product/OS identity, effective access or
vulnerability. Protocol facts follow [RFC 6763](https://www.rfc-editor.org/rfc/rfc6763.html)
and [RFC 6762 legacy unicast responses](https://www.rfc-editor.org/rfc/rfc6762.html#section-6.7).
Only controlled loopback responders are verified.

### NRPE built-in version metadata

`native-nrpe-version` sends only `_NRPE_CHECK`, the daemon's built-in version query.
It never supplies a configured plugin, argument or shell expression. Default wire
v4 uses a complete bounded length frame, while explicit NRPE-V2-TCP/NRPE-V2-TLS
profiles use the fixed 1036-byte legacy frame. Packet version/type, full body and
CRC32 must validate before a typed result code or narrow numeric version is kept.
Unsupported, denied and non-version output is discarded and remains unassessed.
Random legacy padding is covered by CRC but never interpreted or displayed.

Default unclassified TCP 5666 uses TLS; secure aliases retain TLS on custom ports.
Previously observed transport remains pinned. No profile downgrade, retry,
plaintext or anonymous-cipher fallback is used. A successful numeric response is
an advertisement, not installed product/OS, certificate trust, patch state or
vulnerability proof. Plugin/command enumeration and execution, system/load/user/
process checks and effective command authorization remain pending; catalog
coverage for that broader behavior is explicitly partial.

Wire and built-in operation semantics follow the original
[NRPE protocol structures](https://github.com/NagiosEnterprises/nrpe/blob/master/include/common.h.in)
and [NRPE daemon implementation](https://github.com/NagiosEnterprises/nrpe/blob/master/src/nrpe.c).
Independent Python CRC fixtures and controlled loopback peers cover both profiles;
actual third-party daemon interoperability remains unverified.

### PHP release advertisements

`native-http-php-version` interprets only existing selected HEAD response headers.
Exact PHP release tokens in Server/X-Powered-By need a complete three-component
numeric release, with a supported alpha/beta/RC/pl/dev suffix when present.
Duplicate sources, multiple PHP tokens, conflicting releases or unsupported text
remain unassessed. Distribution build suffixes are discarded instead of being
treated as upstream versions or patch state. The selected URI/query is unchanged
on the wire, while the saved request label omits query contents.

No new request, legacy logo/credits magic query, hash database, phpinfo, arbitrary
path or PHP code execution is added. Headers may be changed by an application or
proxy; a release advertisement is not installed-runtime, distribution-build,
backport, OS, authorization or CVE proof. Absence does not prove PHP is absent or
the endpoint is secure. Header semantics follow the
[PHP expose_php documentation](https://www.php.net/manual/en/ini.core.php#ini.expose-php).
Offline grammar and controlled HTTP peers are verified; no actual runtime fixture
was run for this workflow.

### VNC unoffered security-type enforcement

`native-vnc-unoffered-none` can follow a complete password-only RFB 3.8 capability
inventory. The base row is preserved independently. At most one new connection
shares the inventory deadline and pinned transport. Its exact RFB 3.8 greeting and
fresh security list must again advertise only VNC Authentication before the client
sends the unoffered None selector. Changed/unsupported profiles, advertised None,
malformed replies and cancellation do not send that selector or imply a clean
assessment. No legacy-version or plaintext fallback is attempted.

A complete four-byte successful SecurityResult plus a bounded 100 ms quiet/EOF
check yields a high-severity negotiation risk indicator associated with
CVE-2006-2369. Immediate trailing/challenge-like bytes, truncated or unsupported
results, silence and incomplete denial reasons remain unassessed. A complete
explicit rejection describes only this exchange; it does not establish patch
status or general secure configuration. Delayed nonconforming challenge data can
limit any wire-level indicator. Actual product/version, installed-CVE applicability
and usable desktop access remain unverified.

No VNC challenge response, credentials, ClientInit, shared/exclusive desktop
request, ServerInit/name, framebuffer, clipboard, keyboard/pointer input or
follow-on exploitation is sent. Findings retain the risk-indicator classification,
CVE association and primary references. Design facts follow
[RFC 6143](https://www.rfc-editor.org/rfc/rfc6143.html) and the
[CVE Program record](https://www.cve.org/CVERecord?id=CVE-2006-2369).
Controlled loopback tests verify acceptance/rejection, profile gates, incomplete
or extra data, privacy, cancellation and the two-stage inventory integration.
Actual vulnerable-product interoperability remains unverified.

### ASA historical advisory release relations

Four informational workflows cover CVE-2014-2126 through CVE-2014-2129 using the
vendor's individual historical first-fixed rows. They add no request. A current
selected successful TLS HEAD with an unambiguous exact ASA-family Server marker,
plus an explicitly attributed initial VPN server version, gates the comparisons.
A generic VPN cookie, failed/redirected init, client version or missing/ambiguous
server version cannot establish the required attribution.

Supported parenthesized/dotted maintenance and interim components are canonical
integers. The four individual boundaries differ; the advisory's all-fixes upgrade
recommendation is not substituted for an individual fix. Only reviewed historical
branches can produce a release relation. Unknown/later branches remain unassessed.
Below, at/above, historically unaffected and migration relations describe that
table only. They establish neither installed identity/patches nor current support,
general security or a suitable upgrade target.

Separate applicability fields retain the ASDM/local privilege-zero, actual VPN/
authenticated-user privilege, tunnel authorization/HostScan/certificate exception,
and SIP-inspection/transit/mode prerequisites for the relevant advisory. All rows
are informational observations or unassessed. No version-only vulnerability
finding, forged cookie, authentication bypass, privilege escalation, configuration/
CLI access, SIP, tunnel or disruption request is generated. Use trusted inventory
and current vendor maintenance guidance for remediation decisions. Historical
facts follow the [vendor advisory](https://sec.cloudapps.cisco.com/security/center/content/CiscoSecurityAdvisory/cisco-sa-20140409-asa).
Boundary fixtures and the real selected VPN TLS fixture verify integration and
absence of extra traffic; actual appliance compatibility remains unverified.

### Finger visible login-name advertisements

`native-finger-users` sends a single CRLF-only null query on the pinned endpoint.
A complete EOF-framed response up to 16 KiB must match the supported English
Login/Name/TTY/Idle/When or Login-Time table profile. At most 128 returned rows
and 16 distinct safe ASCII login names are displayed, with separate row/name and
display-omission counts. Full names, terminals, idle/login times, offices, phones,
mail/addresses and other columns are discarded. Non-ASCII private columns can
be discarded without interpreting them. These are unverified advertisements,
not actual sessions or a complete registered-account inventory.

Empty/denied text without a supported table remains unassessed; a complete empty
table describes only the visible response. Silence, malformed profiles and
truncation cannot establish account absence or secure policy. There is no named
user guess, `/W` verbosity, `@host` forwarding, credential, user .plan/.project/file,
command or returned-target request. TCP 79 skips unrelated generic probes;
Finger aliases support custom ports and explicit FINGERS/FINGER-TLS retains TLS.
Protocol facts follow [RFC 1288](https://www.rfc-editor.org/rfc/rfc1288.html).
Only controlled loopback profiles are verified; actual daemon interoperability
remains unverified.

### FTP system inventory and anonymous-only control fallback

`native-ftp-system` preserves bounded SYST/STAT replies, typed status history and
completed stages after a later failure. Only initial SYST 503/530 permits one
anonymous-only control fallback. Plain control first sends AUTH TLS. A 234 reply
requires a successful TLS upgrade before USER; policy or unsupported negotiation
states stop. Explicit unsupported AUTH replies 500/502/504 can continue with the
public anonymous TCP profile, which contains no supplied secret. A failed
accepted upgrade never sends plaintext USER, PASS, STAT or QUIT. Existing implicit
TLS remains pinned on FTPS/custom ports.

At most one USER anonymous is sent; only 331 permits one fixed reserved-domain
diagnostic email as PASS. USER 230 needs no PASS; account requests and denials do
not trigger ACCT, other users or password retries. Accepted fallback retries SYST
once, requests STAT and attempts QUIT. `native-ftp-anonymous-status` separately
retains typed acceptance/denial/cleanup outcomes. A successful anonymous control
login remains informational; directory/file visibility and read/write authorization
are unassessed. Complete prior system metadata survives later negotiation,
truncation, cancellation or cleanup failures.

No data endpoint is requested or connected: no PORT/EPRT/PASV/EPSV, LIST/MLSD,
path, transfer, upload, deletion, SITE/admin or returned-target operation occurs.
System/status strings do not verify installed OS/product, patches or effective
authorization. Broader anonymous-directory/file coverage remains explicitly
partial. Semantics follow [RFC 959](https://www.rfc-editor.org/rfc/rfc959.html)
and [RFC 4217](https://www.rfc-editor.org/rfc/rfc4217.html).
Offline/loopback and real explicit/implicit TLS peers verify control traffic;
actual FTP daemon interoperability remains unverified.

### Offline saved-observation correlations

The existing **Analysis → Evidence quality** view calculates four Rust workflows
from explicitly selected saved source records: `native-saved-reverse-index`,
`native-saved-duplicates`, `native-saved-nondefault-ports` and
`native-saved-credential-summary`. Source links open existing records; a separate
redacted JSON export retains the bounded derived report. No target probe,
credential replay, background scan, DNS lookup or workspace mutation is performed.

The read-only derived-data endpoint `POST /api/native/saved-analysis` accepts
`{"endpoints":[{"task_id":"saved-task-id","host":"192.0.2.1","port":443,"transport":"TCP"}]}`.
Selectors resolve against actual records in the current workspace. Request fields
are strict; no client-supplied fingerprints or credentials are accepted. TCP and
responding UDP sources remain separate. A missing source or unanswered UDP probe
is reported as unmatched rather than a negative network conclusion. Multiple
selected snapshots retain the newest logical host-text/transport/port record.
Equal maximum timestamps preserve the first selected source and increment an
explicit ambiguity count; task IDs are not treated as chronological evidence.
DNS/IP aliases are not assumed to identify one device.

Scope is at most 10,000 endpoints and 2 MiB input; the UI caps UTF-8 request bytes
below that limit. At most 100 port/fingerprint groups, 100 nondefault-port records
and 16 source references per group are returned, with exact totals. The interface
shows the first 20 groups and eight links per row. Unmatched, omitted historical,
ambiguous-time and display-limited records remain explicit. Snapshot time and
refresh controls distinguish this derived result from current live availability.
Workspace, scope and overlapping-request guards reject stale responses.

Duplicate groups require complete recorded TLS SHA-256 certificate hashes or
supported observed SSH host-key SHA-256 fingerprints. Certificate subjects,
issuers and private fields are omitted. Equality does not establish device
identity, cloning, trusted keys/certificates or vulnerability. Nondefault-port
records require a recorded confirmed supported protocol and compare only a
limited built-in profile; this is not an exhaustive service assignment registry,
policy violation or CVE assessment. Credential summaries retain allowlisted audit
protocols and attempt/acceptance/error counts. Usernames, passwords, password
indexes, dictionary/factory/cookie identifiers and raw errors are never emitted;
counts are accepted records, not unique credentials or proof of current access.

Offline fixtures verify history, source/time selection, aliases, TCP/UDP, caps,
hash validation and secret exclusion. Release/API smoke verifies strict scopes,
derived results and unchanged workspace exports. Fully mocked browser tests verify
source links, rendering/escaping, scope/error handling, keyboard interaction,
redacted export controls and light/dark desktop/mobile layouts without target
traffic. Enable `--saved-analysis-browser` on the batch validator with local
Playwright/Chromium when those test prerequisites are available.


### Selected HTML directory advertisements

`native-http-directory-listing` analyzes an already collected, complete HTTP 200
`text/html` response on the selected observation path. It adds no network operation.
The supported conservative autoindex profile requires matching `Index of <path>`
title and heading, balanced markup and a `pre`, `table` or `ul` listing container.
The selected path ends in `/`; the request query is neither stored nor followed.
At most 32 KiB, 2,048 tags, 64 nesting levels and 128 link advertisements are parsed.
Comments are inert; base URLs, executable/raw-text/foreign content, ambiguous
attributes, unclosed markup and internal DTD subsets reject this profile. External
DOCTYPE identifiers are ignored and never loaded.

Only immediate relative URL segments are retained. Parent paths, nested/absolute
URLs, sorting/query/fragment links, decoded delimiters, controls, invalid UTF-8 and
double encoding are excluded. Each segment is at most 160 ASCII encoded bytes;
16 distinct advertisements per file/directory kind are displayed with exact bounded
advertisement totals. Original URL encoding is preserved, without assuming a
filesystem encoding. Dates, sizes, owners, descriptions, footer data and link text
are discarded. A matching empty profile does not prove an empty directory.
Unsupported or absent profiles produce no successful directory assessment.

Names are advertisements, not proof of file existence, effective access, contents,
server product, OS or a vulnerability. There are no follow-up requests, downloads,
recursive/parent traversal or generated guesses. Customized indexes, omitted-end-tag
HTML, localized headings, absolute-link indexes and non-HTML formats are unassessed.
The protocol references describe the general server feature, not a complete grammar
for every configuration: [Apache mod_autoindex](https://httpd.apache.org/docs/2.4/mod/mod_autoindex.html)
and [HTTP autoindex formats](https://nginx.org/en/docs/http/ngx_http_autoindex_module.html).


The optional `--autoindex` batch flag runs an actual isolated single-process local
HTTP autoindex server with its own temporary configuration, selected directory,
encoded filename, subdirectory and access log. It asserts exactly one selected
GET, no follow-up to an advertised file and unchanged fixture file contents. It
never modifies or restarts the system server. The required executable is
`/usr/sbin/nginx`; fixture processes remain in the runner's owned process group.

### Selected RSS and Atom feed advertisements

`native-http-feed` uses an existing complete selected HTTP 200 response with an
unambiguous `application/rss+xml`, `application/atom+xml`, `application/xml` or
`text/xml` content type. It adds no request. The native bounded XML parser rejects
DTD/entities, invalid namespace framing, duplicate attributes, truncation and
responses above 32 KiB, 512 elements or 16 nesting levels.

Supported marker profiles are an unqualified RSS `version="2.0"` root with one
channel, unique scalar title/link/description; or an Atom namespace feed with
unique scalar title/id/updated markers. The Atom title must be plain text; encoded
HTML/XHTML title profiles remain unassessed. Full RSS/Atom schema, author/entry
requirements, IRI/date semantics, uniqueness and signatures are not validated.
Foreign namespaces cannot impersonate core markers. At most 64 direct item/entry
elements are counted, without treating them as valid or distinct publications.
Title and optional unique generator text are at most 256 UTF-8 bytes each.

Descriptions, item contents/titles, authors/emails, links/identifiers, dates,
generator attributes and extension payloads are discarded. No script execution,
external entity/resource fetch, link following, HTML alternate-link discovery,
subscription, crawling, pagination or returned-target lookup occurs. Advertisement
metadata never proves an installed product/version, access policy, OS or CVE.
Unsupported responses yield no successful feed assessment; absence is not a clean
scan result. References: [RSS profile](https://www.rssboard.org/rss-profile) and
[Atom format, RFC 4287](https://www.rfc-editor.org/rfc/rfc4287.html).


### Selected HTTP error status

`native-http-errors` interprets a complete supported response head from the existing
selected GET. Only status codes 400–599, their client/request or server/upstream
class and a bounded selected resource path are retained. The request query, reason
phrase, all response headers and body are discarded. A complete body is unnecessary
for the status observation and is not claimed. Malformed/truncated headers and
conflicting framing cannot produce a successful observation. The selected path is
at most 2 KiB and displayed with the existing UTF-8-safe 380-byte metadata bound.

No additional request, retry, link following, authentication or error-page crawl is
performed. Expected access denial, missing resources, rate limits and transient
upstream failures need context; no finding or vulnerability/identity/current
availability conclusion is inferred from an error status. Errors outside the
selected response are not assessed.


### JDWP VM capabilities

`native-jdwp-capabilities` follows a complete successful Version result with one
VirtualMachine.CapabilitiesNew (command set 1, command 17, ID 2) on the same pinned
connection and original bounded deadline. Advertised JDWP versions before 1.4
do not receive this command and retain an explicit unassessed applicability row.
Exactly 32 boolean bytes are required.
Twenty-one defined flags are named; eleven trailing reserved/future flags remain
uninterpreted even when set. This avoids assigning future protocol semantics from
a guessed version. The adapter still accepts at most eight bounded asynchronous
composite frames before each correlated reply and discards their payloads.

A numeric error, wrong ID, invalid boolean, incomplete reply or cancellation is
reported separately and preserves the completed version row. No capability is
executed: no class redefinition, bytecode retrieval, method invocation, object,
thread, classpath, event registration or explicit VM suspend/resume/exit/dispose.
Flags are advertisements, not effective authorization, installed OS or CVE proof.
Debugger attach/detach can itself affect application startup/debug lifecycle, so
this remains limited to intended debugger endpoints. Existing identified TLS is
preserved. Reference: [JDWP commands](https://docs.oracle.com/en/java/javase/22/docs/specs/jdwp/jdwp-protocol.html).

The `--rmi` batch option now selects both local Java fixtures: JRMP registry and a
JDWP-enabled application using `suspend=n`, loopback and an ephemeral port. The
application exits normally after metadata collection without class/thread/content
inspection. Loopback wire fixtures assert exact metadata commands and reject any
subsequent operation; no new runtime Java dependency is introduced.

### NDMPv4 filesystem capacity advertisements

`native-ndmp-filesystems` sends one CONFIG_GET_FS_INFO (0x105, sequence 4) after
existing host/server requests, using the same pinned NDMPv4 session and deadline.
It validates complete correlated fragmented XDR, at most 64 returned filesystem
records and at most 128 discarded environment pairs (64 per filesystem). The first
16 records expose bounded filesystem type/logical-device/status advertisements and
supported 64-bit byte/inode values. Each defined unsupported-mask bit suppresses
its value instead of manufacturing zero. Unknown mask bits are uninterpreted;
no computed free-space, utilization or capacity consistency claim is made.
Oversized displayed identities are omitted explicitly; capacities retain indexes.

Physical-device paths and every environment name/value are discarded. Header and
command denials remain numeric and separate; malformed/failed later inventory
preserves completed host/server fields. A broken earlier session prevents the
filesystem request. Empty returned arrays describe this response only, not a
complete filesystem inventory. No authentication, file listing/content, mount,
tape, backup/recovery, data mover, write or returned-target operation occurs.
Metadata does not prove availability, effective authorization, OS or a CVE.
NDMPv3/other layouts and authenticated filesystem assessment remain unassessed.
The transport is tested with independent loopback XDR vectors; actual backup-daemon
interop has not been tested. Reference: [upstream NDMPv4 wire definitions](https://github.com/bareos/bareos/blob/master/core/src/ndmp/ndmp4.x).

### Confirmed SMTP port context

`native-smtp-port-context` derives context only from the current successful SMTP
220 greeting and EHLO exchange. It records the selected TCP port, relation to the
limited 25/465/587 profile and the initial TCP/TLS transport. Supplied service names
or port guesses cannot create the row; STARTTLS enforcement is not inferred from
the initial transport. There is no additional connection, request, recipient,
delivery/relay test or credential attempt.

Alternate ports remain informational inventory context, not malware/backdoor,
relay, plaintext credential disclosure, local policy violation or vulnerability.
The profile is deliberately limited, not an exhaustive service registry. References:
[SMTP](https://www.rfc-editor.org/rfc/rfc5321.html),
[submission](https://www.rfc-editor.org/rfc/rfc6409.html) and
[implicit-TLS submission](https://www.rfc-editor.org/rfc/rfc8314.html).


### Selected TLS Diffie–Hellman parameters

`native-tls-dh-params` inspects the already completed observation TLS connection
through OpenSSL's owned peer temporary-key reference. It adds no handshake or
application request and changes no offered ciphers, groups or security level.
Supported DH/DHX exchanges expose modulus bit length, SHA-256 of its canonical
unsigned big-endian encoding, generator bit length, a small generator value when
it fits 64 bits, and an optional provider group name. Public parameters are bounded
to 8,192 bits; no primality/subgroup/order tests run. Keys/bignums are freed and the
OpenSSL error queue is restored before returning to the caller's existing I/O.
Ephemeral public/private keys and shared secrets are never retained.

A selected finite-field modulus below the 2,048-bit review threshold yields a
medium size risk indicator; meeting that threshold does not establish parameter
safety. No export-grade downgrade, discrete-log attack, known-prime/reuse database,
server-offer exhaustion, forward-secrecy, trust or CVE conclusion is attempted.
EC/X25519/X448 context remains `not_assessed` for finite-field DH; provider key bits
are not security-strength bits. Resumption/static exchanges and missing/unsupported
keys do not prove DH absence or a secure configuration. Other observed algorithms
or TLS profiles are not guessed. Existing TLS observation evidence is retained.

The local `--tls` fixture group adds actual TLS 1.2 finite-field DHE, TLS 1.2 ECDHE
and TLS 1.3/X25519 handshakes. It checks typed metadata, subsequent read continuity and
no client application requests. The existing system OpenSSL API is reused without
a new runtime dependency. References: [peer temporary keys](https://docs.openssl.org/3.0/man3/SSL_get_peer_tmp_key/),
[DH parameter semantics](https://docs.openssl.org/3.1/man7/EVP_PKEY-DH/),
[group metadata](https://docs.openssl.org/3.0/man3/EVP_PKEY_get_group_name/) and
[finite-field TLS groups, RFC 7919](https://www.rfc-editor.org/rfc/rfc7919.html).

### Static form CSRF field advertisements

`native-http-form-token-metadata` reuses the existing complete selected HTTP 200
HTML response. It parses at most 32 KiB, 2,048 tags, 32 closed GET/POST forms,
512 inspected controls globally and 128 per form. First 16 form summaries show
method and candidate/nonempty-value counts. Candidate names are limited to known
hidden-field conventions; generic `_token` and visible/disabled inputs are not
counted as those candidates. Controls' effective disabled state, external ownership
and browser submission behavior are not inferred. Detached controls, disabled fieldsets, submitter
method/action overrides, nested/unclosed forms, foreign/template content, ambiguous
attributes and unsupported profiles yield no successful assessment. Comments and
raw script/style/textarea/title content cannot introduce parsed forms.

Token values, field names, form IDs, action URLs and all other field contents are
discarded. There is no submission, token replay, credential, JavaScript execution,
crawl, returned URL or extra request. Static candidate presence cannot verify token
unpredictability, session/origin binding or server validation. Absence does not
prove a vulnerability: same-site cookies, origin/referrer checks, custom headers,
dynamic controls and other defenses are unassessed. These records are informational
and never become CSRF findings based on field presence/absence alone. References:
[HTML forms](https://html.spec.whatwg.org/multipage/forms.html) and
[CSRF defenses](https://cheatsheetseries.owasp.org/cheatsheets/Cross-Site_Request_Forgery_Prevention_Cheat_Sheet.html).


### Fresh-audit SNMP metadata

Five bounded profiles extend an explicitly enabled successful configured SNMPv2c
audit: `native-snmp-sysdescr`, `native-snmp-interfaces`, `native-snmp-processes`,
`native-snmp-software`, and `native-snmp-tcp`. The typed system description reuses
the initial accepted GET rather than repeating it. Four fixed GETBULK requests
query interface description/type/admin/oper columns, host-resources process
name/status, host-resources installed-software name/type, and TCP state/local-port.
The last profile intentionally discards address-bearing row indexes and contacts
no advertised address or port. Software names do not establish Windows identity.

Every reply requires canonical bounded BER, SNMPv2c version, exact configured
community/request ID, no protocol error, complete framing and supported OID/index
and value shapes. Packets cap at 8 KiB/64 bindings; a query asks for eight repetitions,
projects at most 32 distinct returned indexes and displays at most 16 typed rows.
There is no full table walk. Requests share the original successful audit socket
and absolute timeout; metadata adds at most two seconds within that deadline,
uses short cancellation checks and preserves accepted authentication on failure.
Community reflections in text, raw OIDs, addresses, process command lines/paths
and unrelated fields are discarded. No SET, process action, file or returned-target
operation occurs. No stored credential is replayed for inventory.

Responding selected UDP discovery records can enter the existing configured audit
without a TCP service. Metadata is saved in the UDP endpoint's existing advertised
records: an attempt-count summary, per-profile status and at most eight values per
field, bounded by the shared 64-record cap with explicit projection omissions.
Existing discovery records are retained. Usernames, communities, dictionary values
and raw errors are excluded from this projection. A shared TCP/UDP port is not
an excuse for a duplicate SNMP credential attempt. Disabled, excluded or invalid
audit configuration sends no inventory request. Advertisements are not verified OS,
installed patch/software inventory, current socket/process state or vulnerabilities.

References: [SNMP operations](https://www.rfc-editor.org/rfc/rfc3416.html),
[host resources](https://www.rfc-editor.org/rfc/rfc2790.html),
[interfaces](https://www.rfc-editor.org/rfc/rfc2863.html), and the bounded legacy
[TCP-MIB connection table](https://www.rfc-editor.org/rfc/rfc1213.html).

### Selected HTTP context profiles

`native-http-framework-ads` reports only exact allowlisted framework header markers.
`native-http-cakephp-release` accepts explicit attributed numeric CakePHP release
headers or HTML generator tags; it makes no cookie/image/hash/debug-page inference.
Repeated/ambiguous header sources are excluded; unsupported release text remains
unassessed. Neither workflow verifies an installed runtime, patch state or CVE.

`native-http-auth-scope` separates origin and proxy challenge schemes in the
existing response. Realm, nonce, token and other challenge parameters are excluded
from this scope report. Status/challenge presence does not verify enforcement or
produce a protected-site map. There is no credential or authentication exchange.

`native-http-gitweb-projects` requires a selected project-list table and local
project-summary link profile, retaining at most 16 conservative project names.
`native-http-selected-link-map` summarizes at most 32 immediate same-origin paths
from at most 128 anchor advertisements. Queries/fragments, foreign origins,
userinfo, dot/delimiter/double-encoding and unsupported base/foreign/template
contexts are excluded. No advertised link is fetched, resolved, crawled or made
a scan target. Metadata does not prove repository/resource existence or readability;
this is the selected document, not a complete site or repository inventory.

`native-http-jsonp-wrapper` requires an existing complete selected JavaScript
response matching one explicit simple callback/jsonp parameter around strict bounded
duplicate-free JSON object/array data. Only payload root type and byte count are
retained. Callback identifiers, JSON contents and query values are discarded.
No JavaScript executes, and wrapper presence does not establish sensitive disclosure,
cross-origin readability, authentication or a vulnerability.

`native-http-referrer-context` and `native-http-agent-context` each send at most one
fixed diagnostic HEAD after a successful same-resource HEAD whose `Vary` explicitly
advertises Referer or User-Agent respectively. They retain only status relations,
with URI query unchanged on the wire and redacted in saved labels. There is no
redirect, credential, cookie replay or body access. Equal/different statuses are
not causal enforcement, bypass, content equivalence, mobile compatibility or
vulnerability verdicts. Missing/unsupported `Vary` dimensions do not trigger probes.
References: [HTTP authentication](https://www.rfc-editor.org/rfc/rfc9110.html),
[HTTP variation](https://www.rfc-editor.org/rfc/rfc9110.html#name-vary),
[HTML links](https://html.spec.whatwg.org/multipage/links.html), and
[Git web interface](https://git-scm.com/docs/gitweb).

### Fixed MQTT system-topic metadata

`native-mqtt-system-version` uses a pinned MQTT 3.1.1 connection with a fresh unique
client ID, CleanSession=1, no username/password/will and one exact
`$SYS/broker/version` subscription at QoS 0. Complete bounded framing, CONNACK,
SUBACK/UNSUBACK IDs and the returned exact topic are checked. At most four bounded
receive frames per phase are read. A retained matching message can precede SUBACK,
but is not committed as an advertisement until the subscription is accepted.
Other topic payloads are discarded. Unsubscribe and DISCONNECT are attempted on
a valid accepted subscription; failed cleanup relies on connection closure and
compliant clean-session semantics, and the limitation is recorded.

This temporarily allocates an ephemeral session/subscription. There is no wildcard,
persistent session, PUBLISH, retained-message mutation, application-topic query,
credential replay or returned-target operation. Denial/missing version is unassessed,
not an empty version or secure configuration. Broker version text remains an
advertisement. Known TLS is preserved without fallback and refined only from actual
completed adapter evidence. The local TLS fixture validates this transport and the
fixed-topic unsubscribe/disconnect sequence; it is a controlled broker fixture,
not broad real-broker interoperability. Reference: [MQTT 3.1.1](https://docs.oasis-open.org/mqtt/mqtt/v3.1.1/os/mqtt-v3.1.1-os.html).

### Filename-free TFTP error profile

`native-tftp-error-profile` sends one connected selected-peer UDP packet containing
only invalid opcode 65535. Only a bounded complete ERROR/4 response with terminated
printable error framing counts as a compatible advertisement; error text is discarded.
There is no request nonce in this diagnostic. Servers that ignore invalid operations
or reply from another transfer port remain unassessed. No filename, RRQ/WRQ,
option negotiation, DATA/ACK, file read/write, retry or transfer-ID/new-port follow-up
occurs. This does not identify a software version, usable file service, authorization
or vulnerability. Reference: [TFTP, RFC 1350](https://www.rfc-editor.org/rfc/rfc1350.html).

### Fixed public network-information RPC

`native-bitcoin-rpc-info` sends only `getnetworkinfo` with empty parameters and a
fresh JSON request ID on the pinned selected HTTP resource. A limited RPC-port
profile or explicit compatible server header only gates the query; typed bounded
correlated JSON is required for metadata. A denied initial HEAD prevents RPC;
supported initial status 405 permits the fixed POST. Version/protocol/subversion,
optional network-active flag and connection count remain advertisements. Peer/local
addresses, proxies, fees, warnings and raw error text are discarded; command errors
remain numeric. No wallet/key, transaction, mining, node mutation, arbitrary RPC,
credential or returned-target access occurs. Actual node-daemon interoperability
has not been tested; controlled HTTP fixtures assert the fixed method and scope.
Reference: [network information RPC](https://bitcoincore.org/en/doc/28.0.0/rpc/network/getnetworkinfo/).


The optional `--snmp` and `--mqtt` local validation flags add actual isolated
Net-SNMP and Mosquitto foreground agents on ephemeral loopback ports, with private
configuration/log/persistence state and owned process cleanup. No system daemon is
restarted or reconfigured. The SNMP fixture verifies a fresh configured audit,
typed system/interface metadata and valid bounded remaining profile results; it
never claims every platform MIB exists. The MQTT fixture verifies the fixed system
version topic and acknowledged unsubscribe cleanup against the actual broker.
The controlled TLS fixture independently verifies secure MQTT transport.

SNMP GETBULK can naturally pass into another column after a short table. Supported
out-of-column opaque/OID/address syntax is validated for framing and discarded
without erasing earlier in-scope rows; an unsupported in-scope value cannot become
valid metadata. End-only/no-matching-row responses remain unassessed, never an
empty-table proof. Numeric state and address indexes remain separate. The added
fixtures cover small table boundaries, unsupported syntax and secret reflection.

Referer/user-agent diagnostic HEAD requests retain the initial diagnostic Origin
header, so the selected comparison dimension is varied without accidentally
changing that other baseline header. Status relations still do not prove causality
or a security bypass. API/browser regressions cover state-only selectors, unknown
UDP port filtering/search, source indexes, stale-scope rejection, escaping and
six correlation groups across light/dark desktop/mobile layouts.


SQL Server credential audits accept optional `audit.mssql_ca_certificates` public
PEM trust roots (up to eight CA certificates and 64 KiB). They supplement the
system roots for this protocol and audit only; certificate chain and DNS/IP
identity verification remain mandatory. The scan form exposes this field next to
credential settings. Private keys and malformed roots are rejected before task
creation, including disabled audit configurations.

After fresh configured SQL authentication succeeds, the same TLS connection runs
four fixed SELECT queries: eight allowlisted configuration settings, up to sixteen
visible database access advertisements, three session properties, and up to
sixteen table advertisements in the selected `master` database. Only negotiated
TDS 7.4 metadata is decoded; unsupported layouts preserve successful authentication
and report metadata as unassessed. Queries share a two-second/32 KiB budget within
the original audit deadline. Complete per-query errors retain only numeric codes;
malformed framing, extra results, cancellation and exhausted budgets close the
connection and suppress remaining queries. No arbitrary SQL, stored credential
replay, password/hash columns or file operations are supported. A fresh configured
empty-secret acceptance creates a separate qualified risk indicator without an
additional attempt or credential values. These rows use the existing analysis
results view.


The optional `advanced.ldap_search_base` scan field selects one directory object
for an anonymous, size-one, base-scope metadata query after LDAP identification.
It requires TCP and extended checks. Only twelve named text attributes are read;
the returned DN must match the configured spelling case-insensitively. No bind,
subtree, pagination, user/group enumeration, secret attribute or referral is used.
Partial, denied, missing, alternate-DN and unsupported results remain unassessed.

Selected NFS TCP/2049 and known ONC RPC services support bounded fixed-program
NULL identification; complete mapper inventory also adds endpoint-pinned NULL
identification. The first confirmed program stops enumeration. Confirmed rusers
version 2/3 permits one NAMES query with at most 100 parsed entries and sixteen
saved distinct user/terminal/idle projections. Remote hostnames and login times
are discarded. Mapper registrations never create new connections.

IPMI v2 capability advertisements gate up to eight same-socket sessionless cipher
suite pages within the original deadline. Complete packed records and strict
channel/sequence checks are required. Suite-zero advertisement is qualified as a
configuration risk indicator; no session, RAKP, credential, usable-privilege or
authentication-bypass test is performed. Earlier observations survive a failed
cipher-metadata stage.

TLS NPN advertisements are assessed separately from ALPN using one completed
inventory handshake with maximum TLS 1.2 and the default security policy. Lists
are bounded and callback storage lives through SSL cleanup; no application data is
sent. These inventory observations do not establish certificate trust or usable
application access.

HTTP diagnostic chronology adds a bounded analysis row with monotonic client
elapsed measurements of existing complete requests. It adds no requests or load
and is not isolated server latency or benchmark evidence. Separate existing
response adapters report explicitly selected redirect-input correspondence, an
exact OVS agent documentation advertisement, fresh live documented HTTP factory
profile acceptance, and an operator-supplied inert escape-probe tag rendered as
markup. Each preserves its evidence limits: no automatic redirect following,
agent release inference, stored credential replay, payload injection or executable
XSS conclusion occurs. Query values, probe nonces and response snippets are
omitted from these analysis rows.


Selected `.jpg`/`.jpeg` resources have a bounded exact-URI metadata GET with no
image crawling or rendering. Supported complete JPEG segment/scan framing and
little/big-endian TIFF IFD0 expose make/model/software/orientation advertisements;
people, GPS, dates, serials, notes, subdirectories and thumbnails are discarded.
Malformed, unsupported and oversized images remain unassessed.

Explicit DNS zone diagnostics include bounded NSEC and NSEC3 interval metadata.
Four steps per chain share the existing selected-peer deadline, with one exact
NSEC3PARAM query. Canonical-name SHA-1 is capped at 250 additional iterations and
32 salt bytes; no cracking or original-name recovery occurs. Partial metadata and
remaining-stage failures stay distinct; no DNSSEC validation, complete zone claim,
address follow-up or scan target expansion is implied.

`advanced.http_metadata_paths` adds at most eight explicit read-only relative paths
to the scan form. It defaults empty and requires TCP plus extended checks. Paths
receive HEAD; only successful explicitly selected config/settings backup, ZIP or
passwd resources receive one bounded GET. Independent rows show generic response
outcomes, /~name response context, configuration field counts, ZIP directory
metadata and passwd-shaped record counts. Wildcard responses, intended public
files and examples remain possible; these rows do not prove account existence,
filesystem origin, usable credentials, arbitrary access or a vulnerability.
Values, hash fields, people, archive member names/comments/contents and raw bodies
are omitted; no guessing, traversal, extraction, decompression, cracking, login,
redirect following or writing is added.

Aggregated protocol rows retain the existing 64-row/64-KiB storage contract.
Positive evidence receives priority over unassessed outcomes, stronger duplicates
are retained, and omission/data-shape counts are explicit. Per-row display notes
identify truncated metadata. Live findings are evaluated before storage limits.

### Fixed ASP.NET trace endpoint

`native-http-aspnet-trace` issues one bounded GET for the fixed path `/trace.axd`
on a selected web endpoint with extended checks. A row is produced only for a
complete HTTP 200 `text/html` response that contains both case-insensitive
markers `application trace` and `request details` within the inspected body
limit. Body, headers, cookies and session values are discarded. This is a
configuration-exposure observation: intended public documentation, custom error
pages or an unrelated page can contain the same strings, so it proves neither
enabled ASP.NET tracing, an installed framework version, sensitive content,
authorization bypass nor a CVE. No case variant, traversal, query, POST,
credential, redirect follow-up, crawler or repeated request is used.

### Directed DHCP offer metadata

`native-dhcp-offer` sends one connected selected-peer DHCPDISCOVER on an
explicitly selected unicast UDP endpoint with extended checks. A fresh 32-bit
transaction identifier and random client hardware address correlate a single
bounded reply that must carry BOOTP framing, the DHCP magic cookie, a complete
bounded option stream with an end option and a DHCPOFFER or DHCPACK message
type. Only offered address, subnet mask, routers, DNS servers, domain name,
broadcast address, lease time and server identifier are retained; transaction
identifier, client hardware address, client identifier, hostname, vendor class
and relay data are discarded. No DHCPREQUEST, commit, renewal, release, decline,
broadcast, relay, retry or address/route change occurs. Servers that require
source port 68 or ignore unicast DISCOVER remain unassessed; an offer does not
prove reachability, authorization, DHCP security or pool availability.

### TRACE Max-Forwards hop advertisement

`native-http-trace-hop` is separate from the existing `native-http-trace`
credential-free reflection row. It sends at most five bounded TRACE requests to
the fixed root path on the selected pinned web endpoint, one per `Max-Forwards`
budget from 0 through 4, each using a fresh inert marker header and its own
closed connection. An exact request-line plus marker echo counts as a
TRACE-answering entity at that budget; the smallest echoing budget bounds the
forwarding distance. Response content, headers, cookies and authorization data
are discarded. Intermediaries may answer, rewrite, cache or block TRACE
inconsistently, so this is a response-policy advertisement only and never proof
of proxy presence, product identity, topology, trust boundary or a vulnerability.
No budget above four, proxy enumeration, path/header mutation, request body,
credential, redirect or repeated per-budget request is used. When every assessed
budget explicitly rejects TRACE, the row records only that method policy.

### Inert intermediary response-filter observation

`native-http-waf-response-filter` issues exactly two bounded GETs on the same
selected pinned web endpoint: an inert baseline query and an inert angle-bracket
marker query. A row is emitted only for a differing response status, a differing
redirect `Location`, or a differing successful body that also contains one
bounded vendor/interstitial phrase. Only `?cumo_probe` values are used; no
script, SQL, shell, traversal, encoding trick, header injection, POST, credential
or redirect follow-up is sent, and a failed baseline suppresses the marker
request. Bodies, headers and cookies are discarded. Application logic, caching,
CDNs, localization, intended routing and rate limiting can behave identically, so
this does not prove a WAF product, its version, rule coverage, bypassability or a
vulnerability.

### Early ChangeCipherSpec acceptance

`native-ccs-injection` sends one ClientHello followed immediately by a
ChangeCipherSpec before any ServerHello is consumed, on a selected pinned TLS
endpoint. In the same shared deadline it reads at most four bounded records: an
immediate alert is an explicit rejection, a ServerHello followed by a
ChangeCipherSpec is early-CCS acceptance evidence, and a ServerHello without a
following ChangeCipherSpec remains unassessed. Truncated, oversized, empty or
unknown record types are errors. No ClientKeyExchange, Finished, application
data, renegotiation, resumption, heartbeat or second ClientHello is sent, and no
key material, session ID or client random is retained. Acceptance is a
CVE-2014-0224-class precondition, not exploitability, key recovery, traffic
decryption or proof about other virtual hosts.

### Fixed-name resolver cache presence

`native-dns-cache-snoop` sends at most six connected selected-peer UDP A
queries with recursion desired unset for one fixed, compile-time public name
list. Each query uses a fresh 16-bit identifier, one datagram and no retry, and
the shared deadline is divided across the remaining names so a silent name cannot
consume the whole budget. A name counts as cache-present only when the reply
echoes the identifier and question, is not truncated, has RCODE zero and carries
at least one A record owned by the question name; NXDOMAIN, CNAME-only chains,
mismatched identifiers and partial datagrams are not evidence. One bounded row is
retained: cached public names and a count when any matched, otherwise an explicit
unassessed record explaining that resolver hardening, forwarder behaviour,
recursion policy or a cold cache can look identical. No user-supplied name,
dictionary, guessing, zone transfer, recursion request, DNSSEC validation, retry
or address follow-up is used. Positive answers indicate cache presence for those
public names only and do not prove cache sharing with other clients, a
misconfiguration severity, privacy exposure of user data or a vulnerability.

### SMB1 over NetBIOS session service

`native-smb1-negotiate` covers selected TCP/139 with one NetBIOS session request
(type `0x81`, seventeen-bit length) carrying a fixed-dialect `SMB_COM_NEGOTIATE`
offer (`NT LM 0.12`, `LANMAN2.1`, `LANMAN1.0`, `PC NETWORK PROGRAM 1.0`). A
positive session response (`0x82`, zero length) must be followed by a complete
bounded SMB1 negotiate reply with zero status, consistent word/byte counts, a
selected dialect inside the offered list and a valid security-mode byte; a
negative session response (`0x83`) is a typed rejection. Only the selected
dialect from the fixed list, security-mode flags and a fully bounded server time
are retained. Native OS, LAN manager, domain, GUID and security-blob strings are
discarded. A selected dialect is an advertisement, not installed-OS proof, patch
state, signing enforcement on later sessions or a vulnerability, and effective
session/share policy is untested. No session setup, credential, NTLM, tree
connect, file/pipe access, write or returned-target operation occurs. Servers
requiring NetBIOS name resolution, rejecting the fixed list or answering with
down-level reply layouts remain unassessed.

### IKE version discovery

UDP 500 and 4500 receive one IKEv2 SA-init request followed by one IKEv1 Main
Mode SA proposal on the same connected selected-peer socket, within the original
deadline and cancellation policy, with at most two received datagrams and no
retransmission. The IKEv1 proposal carries a fresh initiator cookie and two
KEY_IKE transforms (3DES-CBC and AES-128-CBC with the required key-length
attribute), SHA-1, pre-shared-key authentication, group 2 and a 28800-second
lifetime. A response is accepted only with the exact initiator cookie, major
version 1, identity-protection exchange type 2, clear ISAKMP flags, zero message
ID, a length matching the datagram and a bounded SA payload whose proposals,
transforms and attributes parse completely; port 4500 additionally requires the
four-octet non-ESP marker as framing. Version and numeric protocol/encryption
advertisements are retained; cookies, vendor identifiers and hashes are
discarded. A Notify or informational reply is a typed rejection, not a version
claim, and silence stays unknown. This is compatible-response evidence only:
aggressive mode, other encryption/hash/authentication/group combinations, policy
strength, pre-shared-key or certificate validity, peer identity, NAT-T
negotiation, fragmentation, phase 2 and any key derivation remain unassessed.
