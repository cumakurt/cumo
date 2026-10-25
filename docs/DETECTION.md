# Detection maintenance and authenticated evidence

Cumo uses its existing Rust engine, transactional workspace store, task inventory and embedded JavaScript interface. No new package dependencies, separate backend or frontend build system are required. The native safe discovery transports remain separate from these explicitly initiated authenticated tools.

## User workflow

Open **Findings & exposure → NVD**, then **Detection maintenance**. Existing inventory can be reassessed without reconnecting to the original hosts. Review decisions remain intact; newly matched CVEs are candidates with the historical observation time, current catalog revision and reevaluation time. Reassessment does not establish present-day installed state or automatically resolve findings.

Schedules independently update NVD, CISA KEV, FIRST EPSS and Nuclei templates while the normal server is running. Intervals are 0–720 hours; 0 disables a schedule. The default is 24 hours. Status shows attempts, successes, failures and freshness. Updates defer incompatible scan activity, failed schedules wait before retrying, and template execution/update share a catalog lock. Stdio mode does not start scheduled workers.

## Software inventory

Select a completed task's observed endpoint. Import CycloneDX JSON or SPDX 2.x JSON, or expand **Authenticated SSH / WinRM collection**. Import supports versioned package URLs for npm, PyPI, Maven, Go, crates.io, RubyGems, Packagist and NuGet, and exact CPE 2.3 identifiers. Documents are bounded to 8 MiB/5000 components; the browser accepts files up to 7 MiB to leave JSON envelope overhead. Unsupported components are counted rather than guessed.

Authenticated collection is a separate, explicitly authorized action. It never runs automatically as part of safe discovery. It uses only the selected existing endpoint and its previously observed literal/resolved IP; it does not independently resolve another hostname, follow redirects, mount shares or accept user-supplied commands or file paths. Enforced central external-tool policy blocks collection. Concurrent scans, verification and template updates exclude this operation. Runtime is limited to 45 seconds, output to 8 MiB, and results to 5000 packages.

### SSH requirements and fixed reads

The Cumo host needs OpenSSH `ssh`, an existing authorized key/agent identity and a pre-established trusted host key. Select the observed SSH port and enter an explicit username. Password prompts are disabled; no password list is accepted. Host-key checking is mandatory, user SSH configuration/proxy commands/forwarding are disabled, and the connection IP is pinned. For hostname endpoints `HostKeyAlias` retains the original hostname's trust identity. Ensure the corresponding alias is already present in the service account's known-hosts store, including any custom-port trust setup, before collection.

The fixed remote script reads `/etc/os-release`, then uses `dpkg-query` or `rpm` to obtain package names/versions. It does not install an agent or change package state. The optional configuration flag runs `sshd -T` and returns only `PermitRootLogin`, `PasswordAuthentication` and `PermitEmptyPasswords`. No other configuration-file content is returned. Missing commands or insufficient permissions produce unassessed checks. No sudo or privilege escalation is attempted. These daemon defaults are risk indicators: Match clauses and effective authentication policy need separate review.

### WinRM requirements and fixed reads

The Cumo host needs PowerShell `pwsh` with a working WSMan client and Kerberos setup. The Windows target needs an authorized WinRM HTTPS endpoint, trusted certificate chain and appropriate session permissions for the current Cumo process identity. Leave the SSH username field empty. The tool uses `-Authentication Kerberos -UseSSL` and never disables certificate validation. Since the destination is a pinned literal IP, an IP service principal and a certificate IP SAN must be configured; ordinary hostname-only WinRM environments will require that prerequisite and may remain unassessed. Cross-platform WSMan availability depends on the deployed PowerShell environment and is not provisioned by Cumo.

The fixed script reads only uninstall registry metadata (application name/version), without `Win32_Product` queries that may trigger installer repairs. Optional checks read `LanmanServer\Parameters\RequireSecuritySignature` and `RDP-Tcp\UserAuthentication`. Registry evidence is a risk indicator or a verified registry value, not proof of effective GPO/listener enforcement. Missing or denied values remain unassessed. Remote commands are restricted to these compiled scripts; the API accepts no arbitrary command, session token, file path or password.

Package inventory replaces the prior operator inventory for that endpoint while preserving network observations. Source and timestamp are visible. Configuration evidence is saved with the service and shown in **Analysis → Attack surface**, port detail and JSON/HTML/PDF reports. A risk indicator contributes to the disclosed Analysis score; an unreadable value contributes zero.

## Package and CPE evaluation

**Assess next 8 packages with OSV** queries at most eight supported package records per request. Continue to process remaining pages. Windows registry applications and unsupported Linux distributions remain inventoried but are explicitly marked as having no supported OSV mapping. Debian packages use `Debian:<release>`. No conversion from an arbitrary display name into a definitive CVE is performed. OSV caching uses exact ecosystem/name/version keys and a 24-hour TTL.

Bounded NVD Boolean applicability conditions preserve AND/OR/negation rather than flattening compound configuration rules. Exact imported CPEs can supply architecture/companion-platform evidence. Missing evidence is indeterminate and does not imply applicability or safety. CVE version matching remains a candidate; independent exposure rules and verification results retain separate revisions and outcomes.

## Authenticated API and role checks

Select an observed HTTPS endpoint, provide ephemeral role Authorization/Cookie headers, and submit at most 20 concrete same-origin GET routes. OpenAPI 3 / Swagger 2 JSON can preview GET routes and inherited security requirements. Replace path parameters explicitly; redirects are not followed. HTTP is limited to literal loopback development endpoints. No login flow, password spraying or token extraction is performed.

Responses remain bounded and transient. Only status/hash comparisons and minimal result metadata are retained; bodies, session headers and credentials are not logged or persisted. Identical nonempty responses between a permitted and denied role produce only a candidate for manual authorization review, with known login-page markers excluded. The tool does not prove arbitrary business-logic or object-authorization vulnerabilities.

## API and validation

The existing workspace-routed API exposes `GET /api/detection` and POST endpoints `/schedules`, `/reassess`, `/inventory/import`, `/inventory/collect`, `/packages/assess`, `/openapi/preview`, `/web/assess` and `/verify` beneath `/api/detection`.

Collection body: `{authorized:true,task_id,host,port,transport:"ssh"|"winrm",username,configuration:false}`. Endpoint fields must match recorded task inventory. Input and subprocess failures do not echo raw collector output or authentication diagnostics.

Run `cargo fmt --check`, `cargo clippy --offline --bin cumo -- -D warnings`, `cargo test --offline --bin cumo -- --test-threads=1`, `node tests/ui_contract.cjs`, `node tests/analysis_contract.cjs`, and `node tests/surface_contract.cjs`. Protocol/collector fixtures do not connect to real AD or SSH/WinRM targets. Existing tests that exercise local sockets and Chromium need an environment permitting loopback sockets and sandboxed Chromium.

Build for deployment with `cargo build --offline --release --locked` on a machine with cached Rust dependencies; otherwise omit `--offline` during dependency preparation. Follow the existing server startup instructions in the README. Configure enterprise CA trust, DNS resolver/scope and authorized read accounts before live use. Compilation and mock tests do not certify behavior against a particular production directory or PowerShell deployment.
