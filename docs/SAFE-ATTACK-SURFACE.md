# Safe discovery and the Analysis attack surface

Open **Scan tasks**, expand **Safe discovery: preview scope and queue a scan**, enter the authorized target scope and exclusions, choose TCP ports or leave the protocol defaults, and explicitly confirm authorization. **Preview scope** performs validation without network traffic. It shows the expanded count, a bounded target preview, port scope and connection/rate limits. **Queue safe scan** refuses a changed form until it is previewed again.

The task uses the standard native scanner and workspace lifecycle. It accepts IPs, hostnames and CIDRs, at most 4096 targets per task. Hostnames resolve once through the existing resolver; protocol sockets remain pinned to that observed IP. There are no protocol redirects, LDAP referrals, unselected dynamic RPC port connections or inferred subnet targets. A hostname does not imply permission to scan its entire domain. Automatic detailed AD follow-up is available for IP/subnet scopes; hostname scans still retain any observed RootDSE AD/domain evidence.

## Safe profile

Discovery uses socket mode, at most 16 concurrent connections and a shared per-task cadence of at most 100 attempts/second. Native protocol assessment is serial, paced by 250 ms between endpoints, limited to three connections per endpoint, six seconds per negotiation and bounded transient buffers. No credential audit, Nuclei, screenshot/browser capture, HTTP response-body crawl, exposure-file request or external command executor is invoked by this profile. The profile is serialized with the task and preserved through JSON export/import and explicit reruns.

Custom ports use JSON protocol hints, for example `{"2222":"ssh","11433":"mssql","1636":"ldaps"}`. Hints must refer to selected ports. A hint chooses a safe negotiation, not a verified service identity. Unknown ports receive bounded passive banner observation and remain possible services without protocol evidence. Supported hint names are `ftp`, `ssh`, `ldap`, `ldaps`, `wmi`, `nfs`, `nfs_mount`, `smb`, `rdp`, `vnc`, `winrm`, `mssql` and `unknown`.

The profile reads only minimal protocol metadata. Raw banners, HTTP headers, RPC exports, LDAP account records, SQL Browser instance names and response bodies are not persisted. Unsupported checks appear as `not_assessed`; a timeout or permission error is not a vulnerability or a clean bill of health.

## Protocol checks

- FTP: greeting plus FEAT evidence, TLS advertisement and plaintext-transport risk. No USER/PASS, anonymous login or file operation. Implicit FTPS is verified on port 990; arbitrary implicit-FTPS custom ports need a dedicated hint extension and remain unsupported.
- SSH: identification and KEXINIT algorithm advertisement, including advertised host-key algorithms. No user authentication or completed key exchange. Actual host-key fingerprints/trust are unassessed.
- LDAP/LDAPS: complete anonymous RootDSE search, AD capability/domain evidence and verified LDAPS where trust permits. Signing/channel binding enforcement remains unassessed. The separate AD page supports optional authorized LDAPS configuration reads.
- WMI: endpoint-mapper DCE/RPC bind only. This establishes an RPC indicator, not WMI identity. Authenticated WMI inventory/connection verification is explicitly unassessed; no command is sent.
- NFS: NFS NULL, portmapper NFS registration, or mount-daemon EXPORT on an explicitly selected mount-daemon port. Export/client names are discarded; counts and unrestricted-list / explicit wildcard indicators remain. No mount or file operation. No dynamic endpoint is followed outside selected ports.
- SMB: SMB2 negotiate dialect/signing and an independent SMB1 negotiate advertisement. No session setup, guest/anonymous login or share/file access. Guest access remains unassessed. The modern offer includes SMB 2.0.2, 2.1, 3.0 and 3.0.2; SMB 3.1.1-only requirements can leave negotiation unassessed.
- RDP: X.224 security selection and, when offered/selected, a verified TLS handshake only. No CredSSP authentication or desktop session. NLA selection is not treated as proof of enforcement; selection of a non-NLA mode is recorded independently.
- VNC: RFB version and advertised security types. No security type is selected, no authentication is attempted and no framebuffer is requested.
- WinRM: HEAD `/wsman`, transport trust and authentication advertisement. HTTPAPI/Negotiate is a possible WinRM indicator, not proof. No WSMan command or credential is sent. Custom TLS WinRM ports other than the standard HTTPS hints remain unsupported.
- MSSQL: TDS PRELOGIN version/encryption advertisement only. No LOGIN7 or SQL query. Full SQL TLS/certificate enforcement remains unassessed. TDS 8.0/TLS-first servers may require additional protocol support.
- SQL Browser: optional explicit UDP/1434 metadata query, pinned to the scanned IP and interface. Returned instance names are discarded and advertised endpoints are not followed. TCP discovery alone does not imply a UDP result.

TLS failures are retained as unassessed transport/control outcomes. The system enterprise CA trust store must be configured correctly before verified LDAPS/FTPS/HTTPS/RDP evidence can be collected.

## Analysis and evidence

The existing **Attack surface** tab includes a selectable, paginated relationship map alongside the existing matrices/registers. Nodes represent domains, hosts, observed resolved addresses, services and findings. Edges are limited to recorded DNS resolution, host/service observations, AD capability/naming-context evidence and explicit finding references. No relationship is inferred merely from neighboring addresses or familiar ports.

Existing task/time/port/review/severity filters apply first. Additional protocol, verification, domain and IPv4/IPv6 CIDR/address-prefix filters narrow the surface model. Selecting a node reveals evidence, method, verification, TLS state, timestamps and remediation. The map bounds rendering to 18 nodes per column/page; JSON exports the complete filtered model.

The summary reports asset/service counts, high/critical findings, unassessed controls and a disclosed issue-based triage score. Severity weights are critical=10, high=7, medium=4, low=1, info=0. Evidence factors are confirmed configuration=1, version candidate=0.25 and other observed risk=0.5. Points are weight × factor × 10, summed and capped at 100 after correlation by host and underlying rule/CVE. Open ports and unknown controls add no points. This is a prioritization aid, not an exploitation probability. Public-looking IPs do not establish internet reachability; internet exposure is explicitly **not measured**.

CVE matches use the existing immutable local NVD snapshot and remain candidates. The surface JSON carries source freshness/completeness; missing/current-data limitations remain visible. Misconfigurations, risk indicators, version candidates and unknown controls retain distinct evidence classes. The safe profile does not automatically claim a confirmed exploited vulnerability.

Use the surface JSON button, existing Analysis CSV export, or standard task JSON/CSV/HTML/PDF reports. HTML/PDF include the full safe observation metadata. The **Analysis → Active Directory** tab contains masked AD control results and JSON export.

## APIs and tests

`POST /api/surface/preview` and `/api/surface/scan` accept `{authorized,targets,exclusions,ports,auto_ad,config:{port_hints,sql_browser}}`. Preview does not resolve DNS or open sockets. Task creation revalidates the scope and the enforced central policy.

Tests use mocked protocol bytes and offline stores. Run `cargo test --offline --bin cumo`, `cargo clippy --offline --bin cumo -- -D warnings`, `cargo fmt --check`, `node tests/ui_contract.cjs`, `node tests/analysis_contract.cjs` and `node tests/surface_contract.cjs`. Real target/AD environments are not required or contacted by the added tests.

Primary references: [Microsoft TDS PRELOGIN](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-tds/60f56408-0188-4cd5-8b90-25c6f2423868), [SMB signing negotiation](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-smb2/3b29f3af-86f9-4962-8cf3-43471cb59363), [RFB security types](https://datatracker.ietf.org/doc/html/rfc6143), and the AD references in [ACTIVE-DIRECTORY.md](ACTIVE-DIRECTORY.md).

## Explicit authenticated tools

[Detection maintenance](DETECTION.md) adds separately initiated SSH/WinRM package inventory and optional fixed configuration reads. Those tools require endpoint authorization, existing key/Kerberos identity and trust configuration. Their evidence appears in the same Analysis surface. They are not invoked by the safe discovery profile.

## Analysis consistency

The surface model indexes findings by endpoint, keeps TCP findings separate from UDP observations, and correlates active issue scores without letting a resolved sibling hide another affected service. AD domain filtering also uses verified detailed reports. The newest matching AD control observation wins over older report rows, and report-time/severity filters apply before summary counts. Report-local masked object identifiers cannot reliably correlate the same account across separate assessments. Detailed historical reports remain in the AD view.
