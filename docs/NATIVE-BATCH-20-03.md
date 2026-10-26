# Third twenty-workflow delivery group

> Historical checkpoint. Superseded by the single current continuation record in
> [NATIVE-BATCH-200-01.md](NATIVE-BATCH-200-01.md); counts below are not current.

Baseline: 193 implemented bounded workflows, 22 partial and 404 pending entries.
Target after validation: 213 implemented bounded workflows, 22 partial and 384
pending entries (619 total). Per the latest operator instruction, IT and OT
remain in scope. Coverage is not full reference-script parity. All new statuses
remain pending until the combined validation gate.

1. `banner`: Existing unauthenticated greeting-fragment measurements; no new transport.
2. `fingerprint-strings`: Printable-run measurements and exact allowlisted tokens; arbitrary strings discarded.
3. `ssl-date`: Existing legacy TLS public-random time candidate; never trusted clock/skew evidence.
4. `ajp-auth`: Origin/proxy challenge schemes from the existing completely framed AJP HEAD.
5. `ajp-request`: Successful supported root HEAD gates one root GET with representation shape only.
6. `http-affiliate-id`: Typed bounded Analytics/AdSense identifier-shaped literals from selected HTML.
7. `hartip-info`: Bounded HART-IP v1 session, universal Command 0 and qualified cleanup.
8. `http-grep`: Visible-text email/IP candidate counts; values and snippets discarded.
9. `knx-gateway-discover`: Selected Description peer gates directed Search, without multicast or target follow.
10. `http-wordpress-enum`: Same-origin selected HTML plugin/theme resource-path advertisements only.
11. `ncp-serverinfo`: Unauthenticated NCP slot, fixed 23/17 information query and own-slot destruction.
12. `afp-showmount`: Explicit scan opt-in plus current guest advertisement gates volume-name metadata.
13. `http-waf-fingerprint`: Attributed passive edge-security advertisements; no attack/blocking claim.
14. `servicetags`: Selected UDP discoverer framing and listener-port advertisement; no listener follow.
15. `http-mobileversion-checker`: Current Vary User-Agent gates one fixed same-URI mobile HEAD comparison.
16. `http-wordpress-users`: Explicit selected public author collection, bounded unique slugs only.
17. `iec-identify`: IEC-104 TESTFR compatibility only; no STARTDT or process data.
18. `http-drupal-enum-users`: Explicit selected typed JSON:API user collection, bounded names only.
19. `openwebnet-discovery`: Short admitted command session and fixed gateway dimensions 15/16/23 only.
20. `mcafee-epo-agent`: Applicable selected-root fixed legacy-agent GET and strict numeric XML release.

## Scope and integration

The group combines original native protocol identities with useful IT web
analysis. Unverified ACARS/legacy voice/other industrial/database candidates were
replaced within this group rather than inventing packet grammars, silently
creating game logins or following returned service ports. They remain pending in
the 619-entry catalog for subsequent work; no entire-category completion is
claimed. Existing validated workflows are preserved.

`advanced.afp_guest_inventory` defaults to false and requires extended checks and
TCP discovery. Only an explicit operator opt-in plus a current supported AFP
status/No User Authent advertisement permits the short guest session. AFP version
selection is bounded, credentials are never supplied, guest denial stops reads,
and only volume names/password-flag advertisements are returned. No volume is
opened or mounted and no file/directory/permission query is performed.

HART-IP uses one universal identity command, not tags/process values or control.
OpenWebNet uses only gateway identity dimensions, not object/status/control,
monitoring or authentication responses. IEC-104 uses only TESTFR, not STARTDT or
interrogation. KNX search stays at the already selected Description peer, without
multicast or advertised-endpoint access. NCP uses only its own short connection
slot, a fixed information query and destruction; no NDS/user/volume/file calls.
New candidate ports suppress generic application probes before native checks.
All resource allocation/cleanup and incomplete/denied metadata remain explicit.

Web HTML analyses consume existing complete selected responses. Names, paths and
identifiers are advertisements, not installed/enabled products or vulnerabilities.
Email/IP candidates are only counted; values are discarded. CMS user collections
require explicitly selected URIs and strict complete typed duplicate-free JSON;
no ID guessing, pagination, email/password retention, profile or returned-link
fetch occurs. WordPress author slugs do not establish login names. WAF metadata
is passive, without attack requests or policy-enforcement inference. Mobile HEAD
comparison requires current explicit Vary User-Agent, preserves Origin, redacts
Location/query values and never follows redirects. Existing TLS metadata uses
only the public ServerRandom; its qualified prefix candidate never enters saved
clock-offset correlation or becomes a trusted peer clock. No master-secret API,
additional TLS handshake or TLS application request is introduced.

Primary protocol/metadata references for independent original Rust code:

- [KNX service definitions](https://github.com/calimero-project/calimero-core/tree/master/src/io/calimero/knxnetip/servicetype)
- [IEC protocol provider](https://github.com/mz-automation/lib60870)
- [HART-IP protocol-owner implementation](https://github.com/FieldCommGroup/hipserver)
- [NCP connection frames](https://www.microfocus.com/documentation/open-enterprise-server-developer-documentation/ncp/ncpdocs/connect.htm)
- [NCP server-information fields](https://www.microfocus.com/documentation/open-enterprise-server-developer-documentation/ncp/ncpdocs/fserver.htm)
- [AFP guest authentication](https://developer.apple.com/library/archive/documentation/Networking/Conceptual/AFP/AFPSecurity/AFPSecurity.html)
- [AFP provider protocol documentation](https://netatalk.io/docs/Dev-Docs-Network-Protocols)
- [OpenWebNet protocol-owner documentation](https://developer.legrand.com/local-interoperability/)
- [Public TLS random inspection](https://docs.openssl.org/3.0/man3/SSL_get_client_random/)
- [WordPress public author resources](https://developer.wordpress.org/rest-api/reference/users/)
- [Drupal JSON:API resources](https://www.drupal.org/docs/core-modules-and-themes/core-modules/jsonapi-module)
- [Analytics identifier shape](https://support.google.com/analytics/answer/12270356)
- [AWS challenge-action advertisements](https://docs.aws.amazon.com/waf/latest/developerguide/waf-captcha-and-challenge-actions.html)

Protocol-owner source was inspected only for wire facts. No third-party source,
reference script body or new external runtime dependency is embedded. Tests are
owned local fixtures; no actual OT/production/external device is contacted.

Validation stabilization: one combined local-daemon pass returned no HTTP status
from the private autoindex process while 28 real-service fixtures started in
parallel. Earlier preflight passes succeeded. The single local-service batch now
uses one test thread to reduce ephemeral-port handoff and startup/CPU races;
ordinary Rust tests remain parallel. This changes validation scheduling only and
does not relax protocol/time/byte checks or restart any system service.

## Validated checkpoint

`target/native-validation-213` passed formatting, three runner lifecycle tests,
933 ordinary Rust tests (31 ignored), Clippy with warnings denied, four UI
contracts including scan-option serialization, six-section mocked browser
checks, all 28 explicit local transport/service fixtures in one serialized batch,
release build (target/ad-validated) and release API/persistence smoke checks.
The API fixture round-trips the DNS zone and explicit AFP opt-in without starting
network work, and rejects invalid scope without changing workspace state.
Coverage is 213 implemented bounded workflows, 22 partial and 384 pending
(619 total), full_parity=0. Real local daemon scheduling was stabilized without
changing application scanning behavior. No system service, production endpoint
or external/lab device was modified or scanned. The next group proceeds directly.
