# Active Directory discovery and configuration assessment

Start discovery and explicit credentialed assessments in **Scan tasks → Active Directory scan** (Turkish: **Tarama görevleri → Active Directory taraması**), or enable the AD follow-up option in the normal scan wizard. The standalone AD navigation item has been removed; old `#ad` links open Scan tasks. Results are available in the **Analysis → Active Directory** tab, even when no network scan tasks exist.

## AD results analysis

Filter recorded results by domain, controller, control, status, severity, source report and observation window. Global search matches finding evidence, remediation and controller context. Network scan/task/port/review filters do not constrain this dedicated view. The default uses the latest report per DC in the selected time window; choose **All observations** for history or select an individual source report. Controller-less discovery errors retain their source report. History counts observations, not unique risks. Missing results never imply remediation.

Each finding exposes its source report/time, severity rationale, masked object, evidence, read-only method, impact and remediation. Separate counts distinguish confirmed misconfigurations, risk indicators and unassessed controls. Controller coverage includes identity, services, TLS diagnostics, query completion, entry/page/range counts and RootDSE. Limited reports remain marked. Finding and controller lists each paginate in groups of 25. Filtered CSV/JSON exports include all matching rows across pages; full source JSON remains available from controller details. CSV cells use the existing spreadsheet-formula protection.

The feature uses the existing Rust engine, verified system OpenSSL transport, embedded interface and atomic workspace persistence. No LDAP package, agent, PowerShell, remote command runner or frontend build dependency is required for AD assessment.

RootDSE discovery records the responding endpoint. If LDAP/389 is unreadable, anonymous Global Catalog/3268 is tried; verified TLS Global Catalog/3269 is also available when ordinary RootDSE discovery fails. GC identity discovery never enables credentialed configuration searches: these still require verified LDAPS/636 or verified StartTLS/389. `isSynchronized` and `isGlobalCatalogReady` are retained when explicitly returned. They describe initial synchronization/GC readiness, not continuous replication health or configuration compliance.

## Normal scan option

Open **New scan**, select ports, and enable **Active Directory assessment** in **Checks**. The wizard adds TCP 88/389/445/636/3268/3269 to the visible port scope, enables TCP discovery and disables host-liveness filtering so every selected IP can be considered. The backend requires literal IP/CIDR/range targets with at most 4096 addresses after exclusions. Other independently selected normal-scan checks retain their settings; AD follow-up does not copy task credentials or execute Nuclei.

Once the source scan completes, the existing bounded AD worker performs anonymous discovery/configuration reads on candidates. Results remain in **Analysis → Active Directory**. Detailed credentialed LDAP account/policy checks still use the separate explicit assessment form with an approved directory read account. No credential is retained for a queued or scheduled follow-up. Central enforced policy can block the follow-up and exposes that status.

The **Active Directory** and **Windows Infrastructure** TCP port profiles simplify scope selection. Port selection is not protocol or DC proof; dynamic RPC ports are not added automatically. For immediate discovery while the initial NVD catalog is loading, disable the independent vulnerability-scan option or wait for its readiness status.

Failed/stopped/interrupted source scans now terminate the associated follow-up visibly. Explicit rerun/append resets the AD job regardless of timestamp granularity. Aggregate reports keep at most 65,536 control rows; additional controllers remain inventoried, and `truncated` plus `omitted_findings` explicitly record incomplete control coverage. Historical reports remain available when a new run begins.

## IP/subnet workflow

Use **Discover AD and other services in an IP/subnet**, enter authorized IPs/CIDRs/ranges and exclusions, review the selected ports and confirm authorization. A normal Cumo task runs with the safe profile: socket discovery, at most 16 concurrent discovery connections, at most 100 discovery attempts/second, serial bounded protocol assessment, no ICMP liveness prerequisite, no credential audit and no Nuclei. Every selected IP is considered even when it does not respond to ICMP. The safe profile also bypasses screenshots, web body collection and exposure-file probes. It starts without waiting for the initial NVD download; any version-based enrichment uses the catalog snapshot currently available. Ordinary vulnerability scans retain their catalog readiness gate.

The default port set covers AD and common administration/storage services. Additional ports are configurable. Only the selected ports are discovered; unavailable, filtered or unselected endpoints remain unknown. Each discovery accepts at most 4096 expanded targets after exclusions. Larger scopes are rejected explicitly and must be split into multiple tasks.

After the source task completes, the background worker collects LDAP/LDAPS/global-catalog candidates and hosts with both Kerberos and SMB observations. It assesses batches of up to eight controllers and accumulates every batch in one durable report. Progress, source scan status, failures and policy blocks remain visible. A completed scan with no candidates is not proof that no AD exists. Domain-controller identity requires RootDSE AD DS capability evidence (AD LDS is distinguished separately); a conventional LDAP port remains an unconfirmed candidate.

Other services remain in **Assets** and the existing **Analysis → Attack surface** view. AD results appear in the separate Analysis submenu and contribute domain/DC relationships only when supported by the recorded evidence.

## Explicit domain/DC workflow

For domain-based discovery, enter up to eight explicit DNS domains, a literal authorized DNS resolver IP and an explicit DC IP/network allowlist. Only the specified resolver receives DNS queries. SRV targets outside the allowed domain suffixes are rejected before A/AAAA resolution. Resolved DC IPs must independently match the IP allowlist before connection. DNS aliases and LDAP referrals are never followed.

Alternatively, enter controller IPs and optional expected certificate hostnames. DNS names are normalized case-insensitively, including a trailing DNS root dot, and duplicate controller IPs are assessed once. Discovered domain names populate IP-based reports and remain present when discovery batches are merged. If a certificate hostname is absent, an anonymous RootDSE DNS-hostname hint may be used for the certificate check; the actual TLS connection stays pinned to the approved IP. The hint is recorded as such and does not trigger another DNS connection.

Use the optional credential fields only for an authorized directory read account. Credentials exist only in the current request/process memory; they are not added to tasks, reports or logs. The UI clears them on submission. Simple LDAP bind is allowed only over verified LDAPS or verified StartTLS on TCP/389. StartTLS is attempted when LDAPS cannot supply a verified RootDSE; credentials are never sent before TLS verification. An unsuccessful bind disables further credential binds for that assessment; no password retries, alternate passwords or authentication attacks are performed.

For detailed account/policy checks, open **Scan tasks → Active Directory scan**, enter the discovered DC IP, certificate hostname and IP allowlist, then supply the approved read account. The authorization checkbox remains unchecked until confirmed. Automatic subnet follow-up does not retain or reuse credentials.

## Controls and evidence

- DNS: `_ldap._tcp.dc._msdcs.<domain>` and `_kerberos._tcp.<domain>` SRV plus direct A/AAAA answers, with transaction/question correlation and compression/size guards.
- LDAP: anonymous base-scope RootDSE attributes, naming contexts, domain/forest names and supported capabilities. A reachable LDAP port does not prove AD identity or signing enforcement.
- LDAPS: a TLS connection verified against the system trust store plus optional assessment-local public CA certificates, expected DNS hostname or IP SAN, and certificate validity. Certificate trust, validity, identity mismatch, handshake and TCP failures have separate diagnostics. A failed connection is not automatically called an expired certificate or vulnerability.
- Kerberos: TCP/88 reachability only. Explicit account encryption flags are read through LDAP when authorized. No AS-REQ/TGS-REQ, ticket extraction or encryption-downgrade test is sent. Missing/default encryption flags do not establish effective KDC policy.
- LDAP signing/channel binding: reported as **not assessed** without effective DC policy/audit evidence. RootDSE, open ports and successful TLS do not prove enforcement.
- Password policy: domain minimum length, history and lockout indicators, machine-account quota and the presence of fine-grained password policies. Domain-baseline observations are risk indicators; per-user resultant policy is not inferred.
- Accounts: enabled `DONT_REQ_PREAUTH` flags; non-DC unconstrained delegation; constrained/resource-based delegation presence; SPN-account password-age and `adminCount` indicators; legacy encryption flags.
- Groups: direct members of recognized privileged group SID RIDs. Ranged direct memberships are continued on the same connection, with contiguous offsets and unchanged uSNChanged required. Nested memberships and effective permissions are not inferred; interrupted ranges remain incomplete.
- SMB: SMB2 NEGOTIATE security mode only, without session setup, guest login, share enumeration or file access.

Account/group DNs and names, SPN values and security descriptors remain transient and are replaced by report-local masked object identifiers or aggregate counts. LDAP diagnostic text and raw protocol responses are not logged. Naming contexts and explicit infrastructure identities are retained as assessment context.

Each controller also records directory-search coverage in `checks`: `search_completed`, `search_incomplete` or `not_assessed`. Search completion describes the LDAP response, not policy compliance or guaranteed directory-wide visibility. The additive `coverage` map records entries, pages, response bytes, membership continuation requests, completion and a limit reason for each returned search. Missing credentials and unavailable verified TLS are reported separately. TLS certificate verification failures are distinguished from handshake failures without retaining raw server diagnostics.

Every result includes classification, severity/rationale, domain/controller, masked object, evidence, read-only method, impact and remediation. Classifications are `confirmed_misconfiguration`, `risk_indicator` and `not_assessed`. Search denial, unreadable attributes, incomplete results and budget exhaustion remain explicit unknowns.

## Limits, prerequisites and operation

The application must remain running for queued subnet follow-up. Source scans use the existing task lifecycle; pause/stop controls remain in **Scan tasks**. AD batches use serial pacing, 750 ms socket timeouts, a 90-second overall batch budget, 100 entries per base search, 250 entries per requested subtree page, up to 20 pages/5000 entries and 8 MiB per query, a 15-second query deadline, a two-second server search limit and 256 KiB per message. Direct group membership is bounded to 20,000 members per group and 128 continuation requests per query. Pages and ranges are paced at 250 ms. An unfinished paging cursor causes the connection to close; credentials are not rebound to retry. No mutation, exploit, credential guessing, remote execution, directory replication or filesystem operation is implemented in the AD transport.

TLS credentials require an appropriately trusted enterprise CA and a matching certificate identity. The optional `ca_certificate` field accepts up to eight public PEM CA certificates (64 KiB total), used only in this assessment’s TLS contexts. Private keys, malformed PEM and non-CA certificates are rejected. The system trust store is not changed. The account needs read access to the requested domain/policy/account/group attributes; Domain Admin membership is not required by the implementation. Lack of visibility cannot be distinguished from every form of directory ACL filtering, so empty restricted searches are not proof of absence.

The central enforced scan policy is honored. Direct AD assessment and automatic AD follow-up are blocked while its external/credential-tool restriction is enforced; safe native service discovery remains available. Follow-up reports expose this block rather than bypassing policy.

Known limits: UDP-only Kerberos/DC services, DNS-over-TCP fallback, unbounded LDAP enumeration/referral traversal, credentialed GC-only/custom-port AD configuration follow-up, effective GPO/registry collection, nested ACL/group analysis and negotiated Kerberos encryption are not implemented. The safe service profiler can identify LDAP on a configured custom port, but automatic detailed AD follow-up uses standard controller ports. SMB signing inspection offers SMB 2.0.2/2.1/3.0/3.0.2; a server requiring another dialect remains unassessed. The IP discovery → candidate assessment → persisted report workflow, Global Catalog RootDSE and DNS SRV discovery were validated against an authorized lab DC. Anonymous RootDSE identified its domain/forest and SMB negotiation confirmed signing was required. The lab LDAPS handshake did not complete and its LDAP endpoint rejected StartTLS, so credentialed live checks remain unverified; their query, classification and session behavior are covered by synthetic tests.

## Reports and API

Use **Export source report JSON** from AD analysis controller details. Up to ten reports are retained; active subnet reports are protected from history eviction. Subnet reports can accumulate up to 4096 controllers; they are not limited to the eight-controller batch size. Task CSV/JSON/HTML/PDF exports retain the standard inventory and safe service evidence; the dedicated AD JSON contains the directory-control report.

- `GET /api/ad`: reports and discovery progress.
- `POST /api/ad/discover`: `{authorized, targets, exclusions, ports}`; queues a safe native discovery task.
- `POST /api/ad/assess`: `{authorized, domains, controllers:[{address,hostname}], dns_server, allowed_networks, username, password, ca_certificate}`; runs bounded explicit assessment. Empty credentials permit only anonymous discovery/metadata checks.
- `GET /api/ad/reports/<id>`: one masked AD report.

All mutations use the existing same-user loopback API token/Origin protections. An imported JSON document does not start assessment automatically.

## Validation and protocol references

Run the opt-in lab regression only against an authorized DC:

```sh
CUMO_AD_LAB_TARGET=<authorized-dc-ip> cargo test live_lab_discovery_reaches_a_durable_ad_report -- --ignored --nocapture
```

The test uses an isolated temporary workspace, starts a safe source scan, runs AD follow-up, reopens the persisted report and validates DNS SRV discovery through that DC. It sends no credentials. Normal `cargo test` skips this live test. An additional opt-in local TLS fixture (`cargo test assessment_ca_verifies_dns_and_ip_without_changing_system_trust -- --ignored`) uses openssl and python3 to verify assessment-local CA trust, DNS/IP identities, wrong-name rejection and rejection without the custom CA. Temporary fixture keys are removed after the test.

LDAP referrals are not followed; response frames are consumed through SearchResultDone before reusing the connection. Broken or oversized streams are discarded. Page, entry, byte, time and membership limits remain explicit and later searches cannot consume an earlier search’s unread frames. User account searches include the person category to avoid treating computer subclasses as users.

Rust tests cover mocked SRV targets/resolved addresses, malformed/out-of-scope inputs, RootDSE/account data, denial, missing attributes, timeout/budget exhaustion, one rejected bind without retry, DN/credential redaction, BER framing and SMB correlation. They do not require a live AD server. UI and surface-model contracts cover navigation, rendering, XSS escaping, scope relationships and issue deduplication.

Primary references: [Microsoft RootDSE](https://learn.microsoft.com/en-us/windows/win32/adschema/rootdse), [LDAP signing](https://learn.microsoft.com/en-us/troubleshoot/windows-server/active-directory/enable-ldap-signing-in-windows-server), [LDAP channel binding requirements](https://support.microsoft.com/en-us/servicing/os/windows/2020/02/2020-2023-and-2024-ldap-channel-binding-and-ldap-signing-requirements-for-windows-kb4520412), [Kerberos encryption flags](https://learn.microsoft.com/en-us/windows-server/security/kerberos/detect-remediate-rc4-kerberos), [SMB signing negotiation](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-smb2/3b29f3af-86f9-4962-8cf3-43471cb59363).

Additional protocol references: [Microsoft user query filters](https://learn.microsoft.com/en-us/windows/win32/ad/querying-for-users), [LDAP search response sequencing (RFC 4511)](https://www.rfc-editor.org/rfc/rfc4511.html#section-4.5.2).

Global Catalog references: [Microsoft GC readiness](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-adts/6d38d4f7-d73e-492c-a495-3d8368a2dbfd), [Microsoft Global Catalog placement and query ports](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/plan/planning-global-catalog-server-placement).

Paging and range references: [RFC 2696](https://www.rfc-editor.org/rfc/rfc2696.html), [Microsoft attribute range retrieval](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-adts/e27b48db-6f82-44cd-9038-2e54f790cc1f).
