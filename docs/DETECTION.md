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

Select a finished task’s observed HTTPS endpoint, provide ephemeral role Authorization/Cookie headers or a verified temporary session reference, and submit at most 20 concrete same-origin GET routes. The Rust collector pins the observed IP and selected interface and verifies the TLS chain and DNS/IP identity before sending session values. It does not independently resolve the hostname or bypass a configured proxy. OpenAPI 3 / Swagger 2 JSON can preview GET routes and inherited security requirements. Replace path parameters explicitly; redirects are not followed. HTTP requires both a literal loopback host and a loopback pinned address. Raw roles do not trigger login or credential guessing. A selected session may run only its explicitly configured refresh program when its identity assertion detects an expired login.

Role operations share at most 80 HTTP attempts, 2.5 MiB of response-body/unknown-byte reserve and 90 seconds, including session assertions and refresh. Each response is limited to 32 KiB (larger responses are unassessed); this replaces the old curl collector’s 1 MiB per-response ceiling. Responses remain transient. Hash comparisons occur only in memory; status/outcome and minimal result metadata are retained; bodies, session headers and credentials are not logged or persisted. Identical nonempty responses between a permitted and denied role produce only a candidate for manual authorization review, with known login-page markers excluded. The tool does not prove arbitrary business-logic or object-authorization vulnerabilities.

## API and validation

The existing workspace-routed API exposes `GET /api/detection` and POST endpoints `/schedules`, `/reassess`, `/inventory/import`, `/inventory/collect`, `/packages/assess`, `/openapi/preview`, `/web/assess` and `/verify` beneath `/api/detection`.

Collection body: `{authorized:true,task_id,host,port,transport:"ssh"|"winrm",username,configuration:false}`. Endpoint fields must match recorded task inventory. Input and subprocess failures do not echo raw collector output or authentication diagnostics.

Run `cargo fmt --check`, `cargo clippy --offline --bin cumo -- -D warnings`, `cargo test --offline --bin cumo -- --test-threads=1`, `node tests/ui_contract.cjs`, `node tests/analysis_contract.cjs`, and `node tests/surface_contract.cjs`. Protocol/collector fixtures do not connect to real AD or SSH/WinRM targets. Existing tests that exercise local sockets and Chromium need an environment permitting loopback sockets and sandboxed Chromium.

Build for deployment with `cargo build --offline --release --locked` on a machine with cached Rust dependencies; otherwise omit `--offline` during dependency preparation. Follow the existing server startup instructions in the README. Configure enterprise CA trust, DNS resolver/scope and authorized read accounts before live use. Compilation and mock tests do not certify behavior against a particular production directory or PowerShell deployment.

### Shared contract inventory

OpenAPI preview now uses the native web engine's bounded shared parser and returns both
eligible relative concrete GET routes and the complete bounded typed catalog. GET import
accounts for base paths, local references, inherited/overridden security, required inputs
and unresolved/external server contexts. It does not use schema samples as request values.
The role form keeps only the sanitized catalog, which is retained with the resulting
assessment; other methods stay visible as declarations, without claiming assessment.
The catalog itself does not schedule role checks. Existing explicit route/session behavior
and its transport constraints still apply.

The scan wizard's independent `POST /api/native/web-api/preview` accepts `format`, `path`
and `document` (a string of at most 32 KiB). Formats: `openapi`, `graphql_introspection`,
`graphql_sdl`, `wsdl`, `openrpc`. It returns `{catalog,network_requests:0,task_created:false}`
before acquiring the workspace lock. Apply the returned catalog explicitly through
`advanced.web_scanner.api_catalogs` (up to four catalogs / 128 imported operations).
`api_get_discovery` defaults false, `api_get_paths` accepts up to 16 concrete query-free
paths, and `max_api_operations` defaults 64 (1..128). Unsupported protocol execution and
unbound inputs carry reasons in the report; inventory does not establish access or safety.

### Query verification ledger

`advanced.web_scanner.reflection_checks` defaults false and is only valid with the native
scanner enabled, without session references and without a static continuation checkpoint.
`max_reflection_checks` defaults 2 (1..8). Enabling it requires `max_requests` of at least
`1 + 3 * max_reflection_checks` and `max_bytes` of at least
`32768 * (max_reflection_checks + 1)`. The backend rejects a conflicting configuration
instead of silently weakening the probe.

For each retained GET surface with typed `query` inputs, at most the configured number of
insertion points receive three native `GET` requests: a baseline marker, a control marker
and a unique test marker. All markers are bounded benign values, percent-encoded with a
narrow safe set. The requests reuse the same pinned endpoint, URL subtree, path rules,
robots policy, request/byte/time budgets, cancellation and existing transport. There is no
form submission, method change, request body, custom header, redirect following, new
origin or new DNS resolution. Marker values are never stored.

Every row records the insertion path and name, placement, baseline/control/test status,
body hash and length, the complete-response flag, and an evidence hash. Strict rules apply:

- A missing or incomplete observation is `unassessed`.
- Different baseline/control status or body hash is `inconclusive`; the comparison is
  invalid and no reflection conclusion is drawn.
- A stable baseline/control pair with a test body containing the unique test marker is
  `reflected` with confidence `unconfirmed`.
- Stable baseline/control/test with no marker is `not_reflected` with `unconfirmed`.
- Stable controls but a different test response without the marker is `inconclusive`.

Reflection and response differences never establish XSS, SQL injection, authorization
bypass or any vulnerability. A `confirmed` state has no producer in this increment and is
rejected by report validation. Rows, candidate counts and evidence hashes are bounded;
eligible candidates skipped by limits or cancellation are counted in `omitted`. Probe
requests/bytes are accounted as maintenance counters so report totals stay reconcilable.
The pure re-evaluation API recomputes a row from fresh observations and cannot fabricate
confirmation.

### Reflected HTML markup ledger

`advanced.web_scanner.markup_checks` defaults false and is independent of
`reflection_checks`; there is no shared broad exploit or injection toggle. It is only valid
with the native scanner enabled, without session references and without a static
continuation checkpoint. `max_markup_checks` defaults 2 (1..4). Enabling it requires
`max_requests` of at least `1 + 4 * max_markup_checks` and `max_bytes` of at least
`32768 * (max_markup_checks + 1)`.

For retained GET query inputs (typed `query` placement only; forms, POST, request bodies,
custom headers and action-like names are excluded) at most the configured number of
insertion points receive four native `GET` requests: one baseline marker, one control
marker and two independent probes whose values are balanced elements of the form
`<cumo-probe-<hex>></cumo-probe-<hex>>` with no attributes, scripts or event handlers. The
requests reuse the same pinned endpoint, URL subtree, path rules, robots policy,
request/byte/time budgets, cancellation and transport. Redirects are never followed and no
new origin or DNS lookup is introduced.

A row becomes `reflected_markup` with confidence `confirmed` only when every condition
holds:

- Baseline and control observations are complete and identical in status and body hash.
- Neither control response contains either probe payload.
- Both independent test responses are complete and use the baseline status.
- Each test body contains its exact payload bytes verbatim.
- A conservative scanner classifies every occurrence of the payload in the HTML data
  state as a well-formed balanced element, and rejects payloads inside text inside
  raw-text elements, attribute values, script/style/raw-text elements, HTML comments,
  CDATA sections, declarations and quoted contexts.

Two different payloads must confirm independently. A single reflected payload, an escaped
or attribute/quoted near-miss, a changed status, an unstable control pair or an incomplete
observation stays `reflected`, `not_reflected`, `inconclusive`, `unstable` or `unassessed`;
none of these can become confirmed. A confirmed row means strictly that query input bytes
were reflected as HTML element markup. It never establishes script execution, XSS, SQL
injection, authorization bypass or any other vulnerability; titles and evidence state that
script execution was not verified.

Rows store only status, body hash, length, complete-response/payload-presence flags, a
conservative context label and an evidence hash. Payload values and response bodies are
never serialized. Report validation bounds rows and counters, requires in-scope canonical
paths and valid hashes, recomputes the outcome/confidence mapping from the stored
observations, and rejects forged confirmed rows. Probe requests/bytes are accounted as
maintenance counters. A confirmed row produces one low-severity `web_reflected_markup`
finding with stable origin/path/input identity, a CWE-79 reference and an explicit
script-execution caveat; the web findings workspace classifies it as a Cumo web check.

### SQL error-signature ledger

`advanced.web_scanner.sql_checks` defaults false and is independent of `reflection_checks`
and `markup_checks`; there is no shared broad exploit or injection toggle. It is only valid
with the native scanner enabled, without session references and without a static
continuation checkpoint. `max_sql_checks` defaults 2 (1..4). Enabling it requires
`max_requests` of at least `1 + 4 * max_sql_checks` and `max_bytes` of at least
`32768 * (max_sql_checks + 1)`.

For retained GET query inputs (typed `query` placement only; forms, POST, request bodies,
custom headers and action-like names are excluded) at most the configured number of
insertion points receive four native `GET` requests: one baseline marker, one control
marker and two independent probes of the form `cumo-sql-<hex>'"` and
`cumo-sql-<hex>or1=1--` — inert as query values but syntactically distinctive. Requests
reuse the same pinned endpoint, URL subtree, path rules, robots policy, request/byte/time
budgets, cancellation and transport. No time-based, boolean-blind write, stacked-query or
DDL/DML payload is ever sent. Redirects are never followed and no new origin or DNS lookup
is introduced.

A row becomes `sql_error_signature` with confidence `confirmed` only when every condition
holds:

- Baseline and control observations are complete and identical in status and body hash.
- Neither control response contains either probe payload.
- Both independent test responses are complete and use the baseline status.
- Both test bodies share the same byte-identical body hash, so the two probes produce one
  stable response class rather than two independent echoes.
- Both tests carry the same bounded database error-class signature (for example the
  `SQL syntax`, `unclosed quotation mark`, `sqlite3.OperationalError`, `ORA-`, `PG::`,
  `mysql_fetch`, `ODBC` or managed SQL-client families) while baseline and control carry
  none. Payload echo alone is not evidence: the distinguishing rule is the stable error
  signature absent from the controls.

Any instability, unexplained difference, encoding, truncation or incomplete response keeps
the row `error_signature`, `no_error_signature`, `inconclusive`, `unstable` or
`unassessed`; none of these can become confirmed. A confirmed row means strictly that a
stable SQL error-signature reflection was observed for a query input. It never establishes
injection, exploitation, data access or any other vulnerability; titles and evidence state
that injection was not verified. Severity is low and the reference is CWE-89.

Rows store only status, body hash, length, complete-response/payload-presence flags, a
bounded error-class label and an evidence hash. Payload values, matched text and response
bodies are never serialized. Report validation bounds rows and counters, requires in-scope
canonical paths and valid hashes, recomputes the outcome/confidence mapping from the stored
observations, and rejects forged confirmed rows. Probe requests/bytes are accounted as
maintenance counters. A confirmed row produces one low-severity `web_sql_error_signature`
finding with stable origin/path/input identity, a CWE-89 reference and an explicit
injection-unverified caveat; the web findings workspace classifies it as a Cumo web check.

### Crawl-phase directory discovery

When `discover_paths` is enabled (the Web scan launcher enables it for every profile), the
crawler seeds a bounded built-in corpus of plain ASCII application/admin/API/backup paths
into the same frontier as discovered links. Candidates are joined only to canonical scoped
directory prefixes, and each one passes the existing scope, robots, path policy, depth,
duplicate, request/byte/time and cancellation gates. They are ordinary GET discovery pages:
a hit is inventory, a miss is not evidence of absence, and no candidate contains traversal,
percent-encoding, queries or control characters. Detection families still start only after
this frontier is exhausted; `max_path_probes` is capped at the built-in corpus size.

### SQL differential ledger

Two independent opt-ins extend SQL detection beyond error strings:
`sql_diff_checks` (boolean differential) and `sql_timing_checks` (time-based), each default
off with `max_*_checks` 1..4 and the same anonymous/fresh/budget rules as the other
families. They are independent of `sql_checks` and of each other; there is no shared
exploit toggle.

Each eligible typed GET query input receives an interleaved sequence per round:
**positive A, negative A, baseline, control, positive B, negative B**. Boolean probes are
two logically equivalent true variants and two logically equivalent false variants with
independent hex markers (no stacked query, DDL/DML, comment-only bypass or `sleep`). Timing
probes are two delay-inducing and two no-delay variants measured against matched controls.

- **Boolean confirmation** requires every response complete; baseline and control identical
  in status and body hash; both true-class responses sharing one body hash; both false-class
  responses sharing one body hash; true-class differing from false-class; true-class
  differing from baseline; false-class equal to baseline; and the whole pattern reproduced
  on a **second independent round**. One round, one differing response, an echoed probe
  without class separation, truncation or encoding stays `partial_differential`,
  `echo_without_separation`, `inconclusive` or `unassessed`.
- **Timing confirmation** uses the same interleaving and requires both delay pairs to
  exceed the measured baseline median by a strict documented threshold and both no-delay
  pairs to stay within jitter, reproduced on two rounds. A single slow response is never
  enough, and timing alone is explicitly not exploitation proof. A hard per-candidate time
  ceiling and the global deadline bound the family.

A confirmed row means injection **behavior** was observed. Data extraction, blind
extraction and exploitation are not attempted, and the finding states this. Payloads and
response bodies are never serialized; rows retain statuses, hashes, lengths, completeness,
round-trip timings and an evidence hash. Report validation recomputes outcome/confidence
from the stored rounds and rejects forged confirmed rows.

### Traversal, template-evaluation, NoSQL/XML and SSRF ledgers

Four further M7 families share the same opt-in, GET-only, non-mutating shape as the
markup and SQL ledgers. Each is independent (`traversal_checks`, `template_checks`,
`nosql_checks`, `ssrf_checks`, all default off; `max_*_checks` 1..4), requires enabled
anonymous fresh native discovery without a static checkpoint, and the same
`1 + 4 * n` request / `32768 * (n + 1)` byte minimum. Forms, POST, request bodies, custom
headers, redirects, new origins and DNS lookups are excluded. Probe requests and bytes are
accounted as maintenance counters; skipped candidates are reported as omitted.

Every eligible typed GET query insertion point receives one baseline marker, one control
marker and two independent probes. A row confirms only when baseline and control are
complete, identical in status and body hash, and contain no probe payload, and both tests
are complete and share the baseline status. Payload and response bodies are never
serialized; observations retain statuses, hashes, lengths, completeness and a bounded
label only.

- **Traversal** (`traversal_checks`): probes are `cumo-trav-<hex>/../../…/etc/passwd` and a
  percent-encoded `%2e%2e` variant. Confirmation additionally requires both tests to carry
  the same bounded known sensitive-file signature (passwd-style account lines or
  `win.ini`-style INI section headers) and the same body hash. A 200/404 difference, a path
  echo or a single matching test stays `file_signature` (unconfirmed) or inconclusive. The
  finding is a file-exposure indicator (CWE-22), never proof of file access.
- **Template evaluation** (`template_checks`): probes are `{{1235*'7919'}}` and
  `${1235*'7919'}`. Confirmation requires both tests to contain the evaluated token
  `9779965` as a distinct alphanumeric-boundary token, with no raw probe payload in
  either test, and one shared body hash on the baseline status. The multi-digit result
  keeps a short status code or error number from being mistaken for an evaluation. A reflected raw probe is `expression_observed`
  (unconfirmed). The finding is a template-evaluation indicator (CWE-1336), never proof of
  injection or code execution.
- **NoSQL/XML** (`nosql_checks`): probes are a MongoDB-style `[$ne]=1` value and
  `cumo-nosql-<hex>'"`. Confirmation requires both tests to share one bounded
  document-database/XML error-class signature absent from baseline and control, with one
  shared body hash. Echo alone is never evidence. The finding is an error-disclosure
  indicator (CWE-943), never proof of injection.
- **SSRF** (`ssrf_checks`): probes are `cumo-ssrf-<hex>.example.test` and `127.0.0.1`
  placed **only inside a query value**. No request to an external or internal host is ever
  made from these probes. Confirmation requires both tests to carry the same bounded
  metadata-endpoint fingerprint (AWS instance-metadata, generic instance-metadata or IAM
  credential document paths) absent from baseline and control, with one shared body hash.
  An internal-IP echo, timeout or DNS difference is inconclusive. The finding is an
  indicator (CWE-918), never proof of SSRF, metadata access or credential exposure.

Report validation for all four sections bounds rows and counters, requires in-scope
canonical query-free paths and valid hashes, recomputes the outcome/confidence mapping from
the stored observations, and rejects forged confirmed rows. A confirmed row produces one
low-severity finding with a stable origin/path/input identity, the family CWE reference and
an explicit "not verified" caveat.

### Execution-backed XSS ledger (W1)

`advanced.web_scanner.xss_execution_checks` defaults false and is independent of every
other family. It is only valid with the native scanner enabled, without session references
and without a static continuation checkpoint. `max_xss_execution_checks` defaults 2 (1..4)
and requires `max_requests` of at least `1 + 4 * n` and `max_bytes` of at least
`32768 * (n + 1)`.

For at most the configured number of eligible typed GET query insertion points the scanner
first sends one baseline marker and one control marker through the pinned native transport.
The control pair must be complete, identical in status and body hash, and contain neither
test payload nor any oracle call. Then each of TWO independent payloads is executed in a
freshly launched isolated Chromium renderer:

- attribute-break: `"><img src=x onerror="cumoXss('<hex>')">`
- tag-context: `<img src=x onerror="cumoXss('<hex>')">`

Each payload carries a unique lowercase hex marker. Its only action is to call the inert
`cumoXss` oracle with that marker; it contains no fetch, storage, cookie, DOM-read or
data-exfiltration code. The oracle is registered as a `Runtime.addBinding` and exposed by a
`Page.addScriptToEvaluateOnNewDocument` bootstrap that accepts only a bounded hex marker
and records `securitypolicyviolation`. It never reads cookies, storage values, DOM text or
page data and performs no network I/O. Driver-side run-wide and per-state caps bound oracle
calls; handler-side expectations bound observations to eight per probe.

The execution renderer is created with the existing isolated profile, egress restriction,
watchdog, CPU/RSS caps, watchdog-settle limit, cancellation and teardown. It is navigated to
ONE scoped same-origin GET probe URL. The handler fulfils only document/subresource `GET`
requests for the exact pinned origin through the native transport (bounded to 32 KiB per
response and eight subresources); every other origin, method, worker, popup, download,
permission prompt, redirect and out-of-scope path is denied. No credential, cookie or
browser-added session header is supplied, and no request to an external host is possible.

A row becomes `executed` with confidence `confirmed` only when every condition holds:

- Baseline and control are complete, identical in status and body hash, and marker-free.
- Both test responses are complete `200` responses using the baseline status.
- Each test body contains its exact payload verbatim and the conservative HTML state
  machine classifies it as executable for that payload kind (data state for tag-context;
  data or attribute state for attribute-break).
- The oracle fired for BOTH independent markers, and the scoped document state was reached.

A row becomes `dom_executed` with confidence `confirmed` when the control rules hold, both
test responses are complete `200` and contain no server reflection of the payload, the
scoped document state was reached, and the oracle fired for BOTH unique markers. This
classification relies on the unique marker execution alone; no taint inference is made from
names or script text.

A recorded `securitypolicyviolation` with no oracle call is `blocked_csp` (unconfirmed).
One fired marker is `partial_execution`; executable reflection without an oracle call is
`reflected_unexecuted`; escaped, attribute-only and comment/raw-text reflections are
`not_reflected` or `reflected`; unstable controls are `unstable`; non-200, truncated,
encoded, timed-out-oracle, renderer-failure and incomplete observations are unassessed or
inconclusive. None of these can become confirmed.

Rows store only the path, input name, placement, outcome, confidence, a recomputable
context label, baseline/control hashes, the two test observations (status, hash, length,
completeness, payload-presence, context, oracle/CSP flags), oracle/CSP observation counts
and an evidence hash. Payloads, response bodies, cookies and session values are never
serialized. Report validation bounds rows and counters, requires unique in-scope canonical
query-free `(path, name)` pairs and valid hashes, recomputes outcome/confidence and the
evidence hash from the stored observations, and rejects forged confirmed rows. Probe and
renderer requests/bytes are accounted as maintenance counters so the report byte equation
stays exact. A confirmed row produces one medium-severity `web_xss_execution` finding with
stable origin/path/input identity, CWE-79, and evidence stating that execution was observed
in an isolated browser with an inert marker and that no data extraction or exploitation
payload was used.

### Remaining injection families (W4)

Six further families share the ledger shape above: an independent default-off flag, a
1..4 ceiling, an escaped UI ledger, strict report recomputation and forged-row rejection,
and one low-severity finding with the family CWE reference and an explicit "not
exploitation proof" caveat. Payloads, bodies, markers and injected header values are never
serialized. With every flag off, the wire behaviour and the serialized report are
byte-identical to the previous release.

- **Command injection** (`command_checks`, 1..4, `max_command_checks`): two independent
  inert probes of the form `cumo-cmd-<hex>(` (an unbalanced subshell open that cannot
  execute, pipeline, redirect or read anything) are sent as GET query values. A row is
  confirmed only when baseline and control are complete, identical in status and body hash
  and carry neither probe nor signature; both tests are complete on the baseline status,
  byte-identical to each other (one shared body hash, so an echo of the differing hex
  cannot masquerade as a differential) and carry the same bounded command-engine output
  class (`shell_syntax`, `shell_not_found`, `windows_shell`, `powershell`). Echo alone,
  one of two signatures, a signature already in controls, a status change, instability,
  encoding or truncation never confirms. Finding: CWE-78.
- **LDAP injection** (`ldap_checks`, 1..4): two filter-shaped probes
  (`cumo-ldap-<hex>)(|(objectClass=*` and `cumo-ldap-<hex>*)(uid=*))(|(uid=*`) are sent
  in two interleaved rounds of **probe A, probe B, baseline, control**. A round passes only
  when all four observations are complete, baseline and control match and carry no probe
  or directory error, both probes share the baseline status and one body, and they carry
  the same bounded directory-error class (`java_ldap`, `open_ldap`, `dotnet_directory`,
  `python_ldap`, `protocol_error`, `invalid_syntax`). Confirmation requires the same
  directory-error class on **both** rounds; one round, a differing probe response, an
  echoed probe, a signature in controls, instability or encoding never confirms.
  A stable body shared by both probes and different from the controls (a result
  differential) is recorded as an observation but never confirms: a generic
  input-validation or WAF rejection page produces exactly that shape, so treating it as
  evidence would create systematic false positives. Finding: CWE-90.
- **XPath injection** (`xpath_checks`, 1..4): the same two-round interleaved shape with
  predicate-shaped probes (`cumo-xpath-<hex>' or '1'='1` and
  `cumo-xpath-<hex>') or ('1'='1`). A round passes only on one bounded XPath class
  (`java_xpath`, `dotnet_xpath`, `libxml_xpath`, `syntax`, `evaluation`) shared by both
  probes. Confirmation requires the same error class on both rounds; a stable result
  differential is recorded but never confirms, because a generic rejection page can
  produce it without any XPath evaluation. Finding: CWE-643.
- **XXE (XML endpoint fixture)** (`xxe_checks`, 1..4 fixtures, `max_xxe_checks`): requires
  at least one operator-declared `xxe_fixtures` entry with a canonical query-free `path`, a
  multipart `part` name and an `.xml` filename; declaring fixtures without the flag is
  rejected. The fixture is the permit and the runtime enforces exactly four writes per
  fixture, one per probe, never retried. Two identical plain-XML controls are followed by
  two XML documents that each declare a **local, non-network** entity holding a unique
  `cumo-xxe-<hex>` token and an outer entity that references it. A row is confirmed only
  when the controls are complete, identical and unexpanded, and both documents are
  complete on the baseline status, are not a raw echo, and contain their expanded token
  while the raw `<!ENTITY` declaration and outer reference are absent. No `SYSTEM`,
  `PUBLIC`, external, parameter, network or file entity is ever sent, and no file-read,
  SSRF or disclosure claim is made. Because the shared native HTTP client permits only
  form, JSON and canonical multipart bodies, the XML document travels as the single
  `text/xml` part of a canonical multipart request containing no other part. Finding:
  CWE-611.
- **CRLF/header injection** (`crlf_checks`, 1..4): two independent payloads
  (`cumo-crlf-<hex>` followed by a raw CRLF and one fixed `Cumo-Injected:` header) are
  percent-encoded into GET query values. A row is confirmed only when baseline and control
  are complete, identical and carry neither probe nor the injected header, both tests are
  complete on the baseline status, and both responses carry the fixed bounded
  `cumo-injected` header with a `cumo-crlf-` value. Body echo of the CRLF payload, one of
  two injections, a header already present in controls, a status change or an encoded body
  never confirms. Finding: CWE-113.
- **Stored XSS** (`stored_xss_checks`, 1..4 fixtures, `max_stored_xss_checks`): stored
  payloads mutate application state, so nothing is inferred from a discovered form.
  Operators declare `stored_xss_fixtures`: a canonical query-free `read_path`, an approved
  `permit` (canonical write `path`, `form` or `json` encoding and explicit bounded fields
  with exactly one `null` dynamic field), the `payload_field` that receives the payload,
  and either `disposable: true` or one to four explicit restoration steps (GET without a
  body, or POST with fixed fields). Declaring fixtures without the flag, both disposition
  forms at once, an undeclared or fixed payload field, or an invalid step is rejected.
  Each fixture receives two approved writes (one per independent inert payload), each sent
  exactly once with no retry, followed by a read-back GET. The payloads are
  `<img src=x onerror="cumoXss('<marker>')">` and an attribute-breaking variant; each only
  invokes the existing inert oracle and carries a unique hex marker. The read-back page is
  executed once per payload in the isolated Chromium renderer described above. A row is
  confirmed only when baseline and control are complete, identical and marker-free; both
  writes completed exactly once on a 2xx/3xx status; BOTH read-back pages contain their own
  marker verbatim; the oracle fired for BOTH independent markers; and restoration
  succeeded or the fixture is disposable. A failed, cancelled or unrun restoration is
  `restoration_required` (unconfirmed) even when both markers executed. One marker, one
  oracle, an unchanged page, a second write attempt, unstable controls and incomplete
  observations never confirm. Finding: CWE-79, low severity, with an explicit
  "not exploitation proof" caveat.

All six families require enabled anonymous fresh native discovery (no session references,
no static checkpoint). Enabling one requires `max_requests` of at least `1 + 4 * n` for
command, CRLF and XXE (four documents per fixture), `1 + 8 * n` for LDAP and XPath (two
rounds of four probes), or `1 + 8 * n + restoration steps` for stored XSS (two control
GETs, two writes, two read-backs, two renderer documents and the declared restoration),
and `max_bytes` covering `32768 * (n + 1)` (plus restoration steps). Probe requests and
bytes are maintenance counters, so `Report::validate` byte/counter reconciliation stays
exact.

### BFLA endpoint/method ledger

`bfla_checks` is an independent default-off opt-in (`max_bfla_checks` 1..8) that requires
at least two live session references, enabled native discovery and no static checkpoint.
Each operator expectation declares one retained canonical query-free GET path, one or two
allowed roles, exactly one denied role and a unique success marker per role. Nothing is
inferred and no endpoint or marker is guessed.

For each declared role the scanner sends at most one bounded GET through the existing
authenticated transport, with the same pinned endpoint, scope, robots, path policy, shared
budget, cancellation and identity assertion. A row is `unexpectedly_allowed` with
confidence `confirmed` only when: an allowed role proved the endpoint with its own marker;
the denied role received a complete 200 whose body carries that role's own marker; and the
body differs from both the anonymous baseline and any observed login/error baseline. A
missing allowed-role proof, identical login/error pages, redirects to login, incomplete or
encoded responses, and a missing marker stay `unassessed`/`inconclusive`/

`denied_observed`. Response similarity alone is never evidence.

A confirmed row becomes one medium-severity `web_bfla_expectation` finding with a stable
origin/path/role identity and CWE-285/CWE-639 references, stating it is an expectation
violation for a declared role/method and not proof of data access, privilege escalation or
BFLA. Markers, bodies, secrets, cookies and session ids are never retained. POST
expectations are rejected in this increment because the scanner's authenticated transport
is GET-only; mass assignment and workflow ordering remain engine-blocked and documented in
`web2plan.md`.

### Role/object authorization-expectation ledger

`advanced.web_scanner.authorization_checks` defaults false. It is only valid with the
native scanner enabled, without a static continuation checkpoint, and with at least two
distinct session references selected. `max_authorization_checks` defaults 2 (1..8) and
bounds the number of (expectation, role) GET probes. Up to eight operator-declared
expectations may be supplied in `authorization_expectations`; each names one retained GET
path, either `allowed_roles` or `denied_roles` (exactly one non-empty list), and an
optional `contains` success marker. Nothing is inferred and no object id is guessed: the
path must be an observed retained GET surface for the selected origin.

For each declared (expectation, role) pair the scanner sends at most one bounded GET
through the existing authenticated transport (`web_sessions::CrawlAccess`) with the
role's live reference. Requests reuse the pinned endpoint, URL subtree, path rules,
robots policy, shared request/byte/time budgets, cancellation and identity assertion. No
POST, no mutation, no new origin and no DNS lookup is introduced. Probe requests/bytes
are accounted as maintenance counters so report totals stay reconcilable.

Classification is strict and conservative:

- A declared `denied_roles` role whose response is a login/password form, HTTP 401/403 or
  a retained login-page marker is `denied_observed` (as declared).
- A declared `denied_roles` role whose complete 200 body differs from the anonymous/login
  baseline **and** carries the declared `contains` success marker is `unexpectedly_allowed`
  — an authorization-expectation violation.
- **Identical login/error pages cannot establish unauthorized access.** Identical bodies to
  the anonymous baseline, redirects to login and incomplete/encoded responses are
  `inconclusive` or `unassessed`, never `unexpectedly_allowed`. Response similarity alone is
  never evidence.
- Missing the declared success marker keeps `unassessed`, not a violation.
- A declared `allowed_roles` role whose response is a complete 200 carrying the success
  marker is `allowed_observed`; a denial (401/403 or login form) is `unexpectedly_denied`.

**BOLA/IDOR object fixtures (M8 continuation).** The same expectation may declare up to
eight `objects`; this adds no parallel model. Each fixture names a stable operator
`object_id` label (bounded ASCII, never an inferred identifier), the `owner_role` that
legitimately owns the object (a selected role and never a `denied_roles` member) and a
`markers` map giving every probed role its own bounded, globally unique object marker. When
a `contains` success marker is also declared, every object marker must appear in it;
otherwise the per-role marker field is authoritative. Object labels and markers are
validated for bounds and uniqueness across the configuration, and at most eight fixtures
are allowed.

For each fixture the scanner sends the owner-role GET first and then at most one bounded
GET per declared non-owner role through the same authenticated transport. An owner marker
proves only that the owner-role request returned this object; it is not evidence about any
other role. For a non-owner role, `unexpectedly_allowed` (an expectation violation) is
recorded **only when all of the following hold**:

- the response is a complete 2xx (encoded/truncated bodies stay `unassessed`);
- the body differs from the anonymous baseline **and** from any observed login/error
  baseline (identical pages are `inconclusive`);
- the body contains that role's unique object marker verbatim;
- the owner-role request for the same object already returned a complete 200 containing
  the owner marker.

If the owner never proved the object exists, every non-owner observation is `unassessed`,
never a violation. A login page, 401/403, redirect, identical login/error page, incomplete
or encoded body or a missing marker yields `denied_observed`, `inconclusive` or
`unassessed` under the rules above. Response similarity is never evidence. No POST, no
object creation, no state change and no mass-assignment probe is sent; mass assignment and
workflow-ordering tests remain planned.

Object rows store the operator object label, role, status, body hash, length, flags, the
anonymous and login/error baseline hashes, the owner-proof flag and an evidence hash. The
marker, body and secrets are never serialized. A confirmed object violation produces one
medium-severity `web_authorization_expectation` finding whose evidence includes the stable
object label, role and evidence hash, with CWE-285 and CWE-639 references and an explicit
"expectation violation, not proof of data access" caveat.

Rows store only status, body hash, length, complete/encoded flags, login-form and
success-marker presence flags, an optional baseline hash and an evidence hash. No body,
secret, cookie or session id is ever serialized. Report validation bounds rows and
counters, requires in-scope canonical query-free paths and valid hashes, recomputes the
outcome/confidence mapping from the stored observations and rejects forged violation rows.
A confirmed `unexpectedly_allowed` row produces one medium-severity
`web_authorization_expectation` finding with stable origin/path/role identity, a CWE-285
reference and an explicit unverified-access caveat; `unexpectedly_denied` produces one
low-severity finding with a CWE-862 reference. Evidence states it is an expectation
violation for a declared role/object, not proof of data access, privilege escalation or
BOLA/IDOR. Mass assignment and workflow-ordering tests remain planned (M8 continuation).


### HTTP/2 transport capability

`native_http2` performs one bounded read-only ALPN probe per HTTPS endpoint when extended
checks are enabled: it offers `h2` and `http/1.1`, records the selection and closes without
sending application bytes. Plaintext endpoints are `not_applicable`; a failed or cancelled
handshake is `unassessed` and never a capability claim. An `h2` selection is reported as
`http2_capable_unassessed` and no HTTP/1.1 bytes are ever written on that socket; HTTP/2
request framing, HPACK, streams and HTTP/3 are not implemented, so actual HTTP/2 service
behavior remains unassessed. The observation is an `info` row with the negotiated label and
counters only. See [HTTP2.md](HTTP2.md).

### Isolated native browser configuration

Enable the native scanner, then **Isolated browser discovery** in Checks. The task's
`advanced.web_scanner.browser` uses these defaults:

```json
{"enabled":false,"max_states":4,"max_interactions":4,"max_events":128,"settle_ms":300,
 "max_resource_bytes":262144,"max_memory_mib":1536,"max_cpu_seconds":10}
```

Limits: 1..8 states, 0..16 interactions, 16..256 retained events, 100..1500 ms quiet
interval, 32 KiB..2 MiB resources, 256..2048 MiB aggregate RSS and 1..20 aggregate CPU
seconds. The ordinary scan's `max_seconds` still bounds the entire run. Browser mode
allows `max_bytes` up to 8 MiB; its default remains 256 KiB. Large bundles require explicit
larger budgets. A zero query-variant budget excludes automatic query-bearing resource
requests; an explicitly selected seed query keeps its original scope permission.

The Linux filter permits browser IPC while all application HTTP is collected by Rust;
Chromium cannot bypass interface/proxy/scope controls with its own Internet socket.
Unsupported configured proxy transport remains unassessed. The profile is private and
removed, and no existing user profile is opened. RSS/profile thresholds are monitored;
they are not a complete host containment or a hard cgroup memory guarantee. Kernel
network filtering supplements Chromium's own sandbox and is required, with no fallback.

Each browser state records source, HTTP location, optional virtual hash route, parameter
names and bounded DOM hash. HTTP events distinguish network collection from context-bound
same-run cache replay and advertisements. Anonymous mode is the default; explicit live
role references use the authenticated integration below. Service-worker registration/requests and
WebSocket attempts do not establish protocol/message or offline-cache assessment.
Native policy indicators still use the existing passive parsers and finding identities.

Static checkpoints and browser mode are incompatible: prepare a fresh browser task.
The UI preserves selected values and disables conflicting choices. In particular, reduce
the body budget to at most 1024 KiB before disabling browser mode. Browser snapshots are
bounded observations, not complete journey replay, and cannot restore a prior process/profile/session.

## Temporary verified sessions (M5 foundation)

In the existing **Authenticated API and role checks** panel, expand **Verified temporary
sessions**. Select the observed endpoint and scheme, a public role label, exact allowed
path root, lifetime, existing headers or an explicit login program, and a required identity
assertion. **Create and verify session** performs only the configured steps and assertion.
A ready reference can be explicitly added to the existing role selection; it creates no task
and sends no collection request until the assessment is started. **Refresh and verify** is
unavailable without a refresh program. **Revoke** remains available during remote work.

Programs, assertion markers, cookie values, token variables, request bodies, headers and
CA input stay in Store-owned memory. Only references and public role/scope/state/expiry,
assertion timestamps, generation and request/byte metadata leave that runtime. Secret form
fields clear when creation is submitted. Historical role reports can retain a reference;
after restart it is missing and the role is `not_tested`. The separately requested anonymous
control is independent and can still issue a GET. Session lifetime is a monotonic bound on
use, not a promise of physical memory zeroization or live-session crash recovery.

Limits: 12 live sessions per workspace, 1–1800 seconds, a 128 KiB creation envelope, eight
login steps and eight refresh steps (12 combined), 16 string fields and three selected
headers per step, eight extractions per step and 16 token variables / 32 KiB total tokens.
Each create/refresh operation shares 16 attempts, 512 KiB response/unknown reserve and
30 seconds. Request bodies are at most 8 KiB and the entire request is at most 16 KiB;
responses reuse the native 32 KiB body / 16 KiB header parser. HTTP 429/503 stops subsequent
attempts in the operation. Failed collection reserves its full bounded response allowance.
Programs never blindly retry a POST or automatically follow a redirect.

The bounded cookie jar applies path matching, default paths, Secure, Max-Age/Expires,
rotation and prefix constraints. Domain is deliberately restricted to the exact selected
host; it never authorizes another hostname or port. Quoted cookie values and unsupported
syntax fail explicitly. It is not a full browser cookie/partition/storage implementation.
See [RFC 6265](https://www.rfc-editor.org/rfc/rfc6265.html) for cookie semantics and
[RFC 9110](https://www.rfc-editor.org/rfc/rfc9110.html) for HTTP credentials and redirects.

Session API:

- `GET /api/native/web-sessions` returns public metadata for this workspace.
- `POST /api/native/web-sessions/create` accepts the example below. The role can instead
  contain existing `authorization` and/or `cookie`, with no login program.
- `POST /api/native/web-sessions/refresh` and `/revoke` accept only `{ "id": "<reference>" }`.
- `/api/detection/web/assess` roles can contain `{ "name": "operator", "session_id": "<reference>" }`
  instead of headers. Session scope and current observations are checked for every call.

```json
{
  "task_id": "<observed-task-id>", "host": "app.example.test", "port": 443,
  "scheme": "https", "root": "/app", "ttl_seconds": 300,
  "role": { "name": "operator" }, "ca_pem": "",
  "assertion": { "path": "/app/me", "status": 200, "contains": "<identity-marker>", "absent": ["signed-out"] },
  "login": [
    { "path": "/app/sign-in", "method": "GET", "status": 200,
      "extract": [{ "variable": "csrf", "from": { "source": "hidden", "name": "csrf" } }] },
    { "path": "/app/sign-in", "method": "POST", "encoding": "form", "status": 302,
      "fields": { "username": { "source": "literal", "value": "<operator-user>" },
                  "password": { "source": "literal", "value": "<operator-password>" },
                  "csrf": { "source": "variable", "name": "csrf" } } }
  ],
  "refresh": []
}
```

Step encodings are `none` (GET), `form` and `json` (POST); JSON fields are strings, not
arbitrary nested objects. Extractions also support `{ "source":"json", "pointer":"/access_token" }`
and `{ "source":"header", "name":"X-CSRF-Token" }`. A program-level
`authorization_variable` adds `Bearer <extracted value>` after extraction. Explicit step
headers support `authorization`, `x-csrf-token` and `x-xsrf-token` with the same literal or
variable sources. Paths are concrete, query-free and subject to the conservative path
parser; no field/URL is inferred. MFA, CAPTCHA, complex federation and unsupported request
shapes require an existing operator session or remain unassessed.

### Authenticated static discovery

In the session panel, **Prepare static discovery** opens a fresh wizard with the selected
public reference and its exact URL/TCP port. Preparation creates no task and contacts no
target. Alternatively, expand **Authenticated static discovery** in the wizard and
**Load available sessions**. At most three distinct ready roles/references can be selected.
Other-workspace, wrong-origin/subtree, unavailable and conflicting choices are disabled.
Budgets stay as entered; the form shows the required minimum rather than raising them.
UDP and saved continuation conflict with live references. Browser execution is a separate
opt-in and shares the same references and exact target scope.

The task configuration stores references only, for example:

```json
{"advanced":{"web_scanner":{"enabled":true,"sessions":[{"id":"<reference>","role":"operator"}]}}}
```

Use one explicit HTTP(S) URL and exactly its TCP port. The runtime checks the source
observation plus the scan's actual pinned host/IP/interface/port/scheme and the intersection
of path scopes; a fresh task ID does not transfer ownership of the original observation.
Path exclusions also apply to explicitly configured assertion/refresh paths before I/O.
HTTPS collection verifies the session's trust policy. Plaintext remains literal loopback only.

One anonymous baseline and all selected roles share the configured page/request/body/time
allowance, including assertions, refresh, discarded bodies and failed-request byte reserves.
Per-context quotas reserve room for the remaining roles; a pause does not reset deadlines.
An origin-level 429/503 backoff also defers subsequent roles, including when the response
comes from a private assertion or refresh rather than a retained page.
Metadata GETs for robots/sitemaps remain anonymous; discovered role pages and optional
protected API GETs use live identity assertions. A denial or password form triggers another
identity assertion without refresh before retaining the response, so access denial is not
confused with session loss. There is no automatic replay of the original login program.

Each role has a separate frontier, templates and API inventory. Version-5 reports contain
public session state, assertion time, generation range and maintenance counters; pages and
API response bindings retain the exact generation, and findings include the reference/role.
No response-body dumps, credentials or token variables enter saved evidence. Static response
bodies remain limited to 32 KiB. Browser collections use their explicit up-to-2-MiB resource
allowance without broadening ordinary native protocol limits. Encoded bodies remain
unassessed and charged to the allowance; they are not decoded or executed.

With n roles, m enabled metadata sources (robots and sitemap) and c controls (2 when
catch-all checks are enabled), minimum pages are `(1+n)*(m+c+1)` and minimum HTTP attempts
are `m+c+1+n*(m+2*c+2)`. These reserve basic collection; refresh, extra continuity assertions
and remaining routes may still exhaust the budget and produce explicit gaps.

Expiry, revocation, changed source observations or restart leave a role unavailable rather
than substituting an anonymous response. A separately configured anonymous baseline remains
clearly separate. If an update produces no authenticated page, earlier role evidence retains
its original assessment time and counters with an explicit historical/unassessed label.
Whole-crawl history and atomic live restoration remain M12 work.

### Authenticated browser discovery

Select live session references and explicitly enable **Isolated browser discovery** in the
wizard. UDP and static continuation remain unavailable. With no selected references the
browser remains anonymous. Discovery still forwards GETs only; credentials come from the
selected verified native session, never browser-added headers. Login/refresh mutations run
only through the session's already declared maintenance program, not discovered forms.

Every anonymous/role context launches a fresh incognito browser/profile. Local/session
storage, cookies, frontier and GET cache are not shared between roles or restored from disk.
Native identity assertions precede each state, each HTTP collection and each cache reuse;
another assertion precedes DOM inventory. Browser version-3 state/event evidence retains
role/reference/generation linkage validated against the parent version-5 report and HTTP
pages, and includes per-context generation/state ranges and CPU/interaction/memory summaries.
Imports reject mismatched generations, state offsets or cumulative counters. Earlier scoped
version-2 reports remain readable; anonymous version-1 reports keep their existing defaults.
Reports and technical HTML omit runtime storage, cookie and token values.

The registry's cookie jar is projected through CDP before document execution and before
fulfilling collected/cached GETs, including assertion-time rotations/deletions. HttpOnly,
Secure, SameSite, path and bounded lifetime are preserved. Cookies supplied only as a raw
Cookie header default to HttpOnly in the browser: their original JavaScript visibility is
unknown. Observed Set-Cookie attributes can establish the corresponding visibility. Cached
role responses do not reapply old Set-Cookie headers. Browser-added cookies never replace
native session credentials. Unsupported cookie grammars remain unassessed.

The optional creation/program field `browser_storage` initializes exact-origin storage:

```json
{"browser_storage":[
  {"area":"local","key":"access_token","value":{"source":"variable","name":"token"}},
  {"area":"session","key":"client_context","value":{"source":"literal","value":"<operator-provided value>"}}
]}
```

Variable sources must be extracted by an explicit login step; refresh may update the same
variable. Limits: 16 unique area/key pairs, keys up to 256 bytes, control-free string values
up to 8 KiB each and 32 KiB combined after resolution. Only `local` and `session` areas are
supported. These fields are runtime inputs, not scan configuration, public session metadata
or exports. The form clears its private program after submission. If required storage
cannot be initialized (for example, a sandboxed opaque origin), the document stays
unassessed rather than accepting a DOM with missing state.

Browser states, interactions, retained events and sampled CPU allowances are shared across
all contexts. Each reserves at least one state, 16 events and one CPU second. Minimum HTTP
attempts for browser mode are `m+c+1+n*(m+2*c+4)`, adding before/after-state assertions to the
static formula above. Minimums cover admission only: bundles, additional states, cache
assertions and refresh can still exhaust the allowance. Settings stay as entered and the
wizard displays minimums without silently increasing budgets. Per-role memory/profile
thresholds apply to separate sequential processes; the independent watchdog uses the
shared run deadline capped by the session's earlier monotonic expiry.

On verified refresh, generation changes invalidate and destroy the current renderer, client
state and cache before new-generation collection. Earlier HTTP evidence retains its original
generation; the interrupted DOM stays unassessed and cannot schedule further actions. With
remaining shared allowances and a live source/session, a fresh process/profile restarts at
the scoped seed with current token variables, cookies and storage seeds. It does not replay
old actions or reset requests, bytes, state/event/interaction/CPU counters, unique path/query/
template limits, the absolute deadline or the session's original monotonic expiry. Pending
frontier admissions are retained. If enabled, new catch-all controls are collected in the new
generation before restarting; old signatures cannot suppress new-generation evidence.

Each browser context has a visible generation, state range, outcome and resource summary.
If a boundary prevents restart, the reason is retained and an otherwise ready session can
still be selected for a later scan. Source changes, expiry and revoke stop the renderer
without retry or an anonymous authenticated fallback. Optional explicit private journeys
replay their checkpoints from the beginning; a seed restart does not resume an arbitrary
workflow. MFA/CAPTCHA and unsupported federation still require operator-established state.

### Explicit private browser journeys

The session tool's memory-only JSON accepts `browser_journey`. It is attached to that
runtime reference and runs only when the reference is selected with browser discovery.
Static discovery and ordinary role checks ignore it. An initial checkpoint and every step's
checkpoint require an exact scoped physical path and one unique rendered DOM element.
An optional `fragment` matches a `#/...` route; query values are not checkpoint assertions.
Optional `contains` text and fill values use a `literal` or a variable extracted by login.

For example, add this object in the existing session program editor:

```json
{
  "browser_journey": {
    "initial": {
      "path": "/app/",
      "element": {"selector": "#ready"},
      "contains": {"source": "literal", "value": "Ready"}
    },
    "steps": [
      {
        "action": {
          "type": "fill",
          "element": {"selector": "#search"},
          "value": {"source": "literal", "value": "search text"}
        },
        "expect": {"path": "/app/", "element": {"selector": "#search-ready"}}
      },
      {
        "action": {"type": "click", "element": {"selector": "#show-results"}},
        "expect": {
          "path": "/app/results",
          "element": {"selector": "h1"},
          "contains": {"source": "literal", "value": "Results"}
        }
      }
    ]
  }
}
```

`navigate` takes a scoped `path`; `click` takes an `element`; `fill` takes an `element`
and `value`. A locator can add `frames` (up to two same-origin frame selectors) followed by
`shadow` (up to four open-shadow host selectors). Each selector, including the final
`selector`, is bounded to 256 bytes and must match exactly one rendered element. Hidden,
ambiguous, cross-origin and unsupported targets fail without executing later steps.
Fill supports text/search/email/URL/tel/number/password inputs and textareas, including
multiline values; readonly/disabled fields are rejected. Submit/reset buttons are rejected.

A program has one to six steps. Values are limited to 8 KiB each and 32 KiB in aggregate
after resolution. Reserve an initial state plus one state per action, and account for
native identity assertions before/after primitives, HTTP resources and optional refresh.
The default Bounded profile permits at most eight states, 16 interactions and 64 requests;
explicit Workflow raises these ceilings to 32 states, 32 interactions and 256 requests.
Limits apply across anonymous discovery and selected roles. The same 30-second, 20-CPU-second,
8-MiB, 32-page and origin-backoff boundaries remain in force. These limits can leave later
steps unassessed, especially with multiple or refreshed journeys; configuration values are
not silently raised. Scope/path/robots conflicts stop initialization; no automatic generic
interaction fallback substitutes for a failed explicit program.

### Workflow execution profile and shared allowance

Select **Workflow** under **Browser execution profile**, then enter the required budgets.
For API clients, the profile belongs to scan configuration, separate from private session
programs. For example:

```json
{
  "enabled": true,
  "max_pages": 32,
  "max_requests": 256,
  "max_seconds": 30,
  "max_bytes": 8388608,
  "browser": {
    "enabled": true,
    "profile": "workflow",
    "max_states": 32,
    "max_interactions": 32,
    "max_events": 256,
    "max_cpu_seconds": 20
  }
}
```

This is the `advanced.web_scanner` object, not the session tool's memory-only JSON.
Workflow requires enabled browser/native discovery. Bounded remains the default; its
profile tag is omitted from serialized legacy configurations/reports. Workflow reports
retain explicit profile provenance, and removing it from oversized evidence invalidates
that evidence. Earlier profile-less reports/configuration retain the Bounded defaults.
The broader attempt allowance reaches only this explicit discovery profile; ordinary
session operations, static/protocol collectors and their body/attempt ceilings are unchanged.

In Workflow mode, each selected program reserves one initial state plus its declared actions,
its click/fill interaction count, and its known native assertion/request lower bound for the
remaining roles. Spare allowance is distributed fairly; unused quota is reclaimed from
actual counters after each context. If the total cannot cover known minima, bounded partial
work remains allowed and reports its unassessed checkpoints. Missing/unavailable references
remain unavailable and never become anonymous authenticated coverage. Metadata failure stops
private roles; separate anonymous discovery can still run.

The native request lower bound is six attempts for initial collection/checkpoint checks,
six per declared action/checkpoint and at least one additional cache/collection identity
check per navigation, plus the existing metadata/control allowances. New document bodies,
scripts/frames, denials, retries and refresh can cost more. Public session metadata includes
only `browser_journey_steps`, `browser_journey_interactions` and
`browser_journey_min_requests`; selectors/values remain private. The wizard shows the known
lower bound and shortages without changing any entered number. Admission minima remain
separate from complete-program estimates; a configured maximum does not guarantee completion.

Workflow's explicitly declared steps use the one-to-six-step program bound instead of
consuming discovered-link recursion depth. Generic discovery still obeys `max_depth`;
all declared paths and every request still obey exact origin/subtree/path/robots policy.
The same configured state/interaction/event/HTTP/body/time/CPU counters apply through refresh.
The UI disables Bounded selection while entered values exceed its ceilings and requires
choosing Bounded before disabling browser discovery. Keyboard navigation observes the same
locks; profile changes do not overwrite budgets or selected references.

Verified refresh destroys the old renderer and replays from the initial checkpoint in a
fresh context with newly resolved variables/storage. Earlier matched checkpoints keep their
original generation; interrupted steps stay unassessed. They do not carry forward as a
completed prefix of the new run. Native identity checks guard command dispatch and
checkpoint acceptance, while expiry/source guards remain active during busy execution.

Public session metadata adds only the journey scalar counts above. Browser version-4 reports add
public per-context runs with sequential checkpoint indices, state references, generation,
outcome and fixed reasons. Imports validate these links and reject cross-generation or
reused state evidence. Selectors, expected text, filled values and private instructions are
absent from workspace/export/technical HTML. Restart does not restore the runtime program.
EN/TR browser coverage shows checkpoint outcomes separately from vulnerability findings.

Checkpoint matching establishes a live URL/DOM observation, not authorization correctness,
server-side business-state transition or a confirmed vulnerability. Browser-supplied
headers and non-GET requests remain blocked; this option does not authorize arbitrary
JavaScript, discovered form submission or browser mutations. Explicit native login/refresh
programs remain the credential/maintenance path. Browser-recorded login and broader
mutation-aware replay remain M5 work.


### Explicit isolated browser login (M5 foundation)

Session creation accepts an optional private `browser_login` program. It runs after
explicit native `login` steps and before the mandatory protected-GET assertion. It
uses a fresh isolated Chromium process and the pinned verified native transport;
ordinary browser discovery and `browser_journey` remain GET-only. This finite program
is a dependency for live recording, not an interactive recorder.

```json
{
  "browser_login": {
    "start": "/app/login",
    "steps": [
      {
        "type": "fill",
        "element": {"selector": "#identity"},
        "value": {"source": "literal", "value": "OPERATOR_VALUE_PLACEHOLDER"}
      },
      {
        "type": "submit",
        "element": {"selector": "#login"},
        "permit": {
          "path": "/app/login",
          "encoding": "form",
          "fields": {"identity": null, "csrf": null}
        },
        "extract": [
          {"variable": "access", "from": {"source": "header", "name": "X-Access-Token"}}
        ]
      }
    ]
  }
}
```

Use one to eight explicit `navigate`, `fill`, `click` or `submit` steps. Locators use
unique rendered CSS selectors with the existing bounded same-origin frame/open-shadow
traversal. Fill values are literals or variables explicitly extracted by preceding
native login or browser-login steps. Definitions, selectors, values, response bodies and
recordings are not stored or exported. Session metadata exposes only
`browser_login_steps`.

A `submit` step may declare at most eight `extract` entries. Each entry names a
runtime variable and selects it from the collected POST response only: a response
header (`header`, except `Set-Cookie` and `Location`), a JSON pointer into the body
(`json`) or exactly one matching `hidden` input (`hidden`). Extraction never applies to
`navigate`, `fill`, `click`, GET responses or browser-supplied request headers, and is
never inferred; omitting `extract` extracts nothing. Values are bounded by the same
per-value, pointer, name and total 16-variable/32-KiB limits as native login extraction,
and missing, duplicate, ambiguous, oversized or non-string results fail the operation
without coercion and stop later steps. Extracted values live only in private runtime
memory, are usable by later fill values and the session's `authorization_variable` as
`Bearer <value>` exactly like native-login extractions, and are never serialized,
logged or exported.

Every submit, or click issuing a POST, needs its own one-use `permit`: an exact scoped
path, `form` or `json` encoding, and exactly one of `fields` or `body`. `fields`
declares a flat set of required fields; `body` declares a nested JSON shape and is
only accepted with `json` encoding. A null leaf accepts its current string value (for
example, a freshly rendered CSRF field); a string leaf requires that exact value.
Object members and array positions follow the declaration exactly. Values are never
inferred and the submitted shape must match exactly: unknown, absent or extra keys,
changed leaf kinds, changed array lengths and non-string leaves are rejected, and
numbers or booleans are never coerced to strings. Ambiguous MIME types, invalid
encoding, declaring both or neither form, and bodies over 8 KiB are rejected before
I/O. `multipart/form-data` permits accept the same flat `fields` declaration but only
plain named fields: the submitted boundary must be one bounded token, no part may carry a
filename or extra part headers, duplicates are rejected, and the canonical body is
re-serialized with that boundary. Files, non-string JSON values and per-part content types
are explicitly unsupported. Form submitter method/action changes must satisfy the same
origin, path and POST restrictions.

```json
{
  "path": "/app/login",
  "encoding": "json",
  "body": {
    "username": null,
    "password": null,
    "profile": {"locale": "en"},
    "roles": []
  }
}
```

A permit is consumed before validation/dispatch and cannot authorize worker requests,
redirected POST resubmission or a second attempt. Mutations are never automatically
retried. A missing declared POST stops later steps. Redirected GETs require independent
scope checks. Native cookies rotate into Chromium before fulfillment; browser-supplied
Cookie, Authorization and custom headers are not forwarded. POST Origin is derived from
the observed binding and independently validated by the native HTTP layer. Declared native
login/refresh step headers may add bounded authentication-relevant fields such as a custom
CSRF header or `referer`; transport, framing, cookie and origin headers stay reserved and
browser-supplied headers are never forwarded. Multipart bodies remain unsupported; use
the existing explicit native login program when those are required.

Creation allows at most 64 attempts and 2.5 MiB including existing maintenance, with
512-KiB GET resources, 32-KiB POST responses, a 30-second operation deadline, earlier
session expiry, eight steps, 32-KiB resolved fill values and a 10-CPU-second/1536-MiB
renderer watchdog. Cancellation, revocation and changed source observations stop the
operation. HTTP 200 or a successful DOM action cannot establish identity: the renderer
is destroyed before the existing explicit protected-GET status/body/no-login-form
assertion decides whether the session is ready. Browser login runs only at initial
creation; refresh uses the separate explicit native program and never starts a nested
renderer inside discovery.


## Web security workspace

**Web security** in the main navigation presents existing Cumo and Nuclei web findings with
source and assessment type. It includes explicit HTTP native checks, native web policy
indicators and HTTP matcher rules (including the task's custom snapshots). Nuclei's Cumo
integration accepts HTTP, TLS and headless matches only. TLS and software advisory candidates
require an observed HTTP endpoint on the same task/host/port; a title or port 80/443 alone
never pulls unrelated SSH/LDAP/network findings into this view.

Source buttons combine with task, severity, review status, assessment type, confidence and
search filters. Summary counts describe the current filters. Records stay separate across
scan tasks; they are not merged into a stronger finding because two engines report them.
Each row opens the original finding/asset inspection, and saving a review uses the existing
record ID and history. Template matches and version/policy indicators retain their original
confidence. Earlier source scans and dates remain visible.

Lists render 50 rows at a time. **Export filtered findings** exports all matching pages,
including original rule IDs, confidence, evidence and recommendations, using CSV formula
escaping. Navigation/filtering/export performs no target I/O. **New web scan** prepares the
existing wizard with native web checks enabled and respects the saved Nuclei default;
creating a task remains an explicit wizard action.

The backend adds derived `web_finding_contexts` to each `/api/state` task: finding ID, exact
host/port, source (`cumo` or `nuclei`) and assessment category. No schema migration or second
finding store is introduced. Workspace files and task exports keep the original model;
contexts are recomputed after import/restart and never change severity, confidence or triage.
