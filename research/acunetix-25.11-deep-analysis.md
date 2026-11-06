# Acunetix 25.11 deep artifact analysis and the Cumo gap transfer

This report accompanies the shipped-artifact investigation in
[acunetix-25.11-methods.md](acunetix-25.11-methods.md) and the profile transfer in
[cumo-web-profile-transfer.md](cumo-web-profile-transfer.md). It records what the supplied
installer actually contains, how the shipped components are organized, what the vulnerability
catalog stores, which performance and detection designs are visible, and which of those gaps
were independently implemented in Cumo in this change.

Nothing here was obtained by executing the installer, the scanner, or any vendor script. The
installer was unpacked as data with `innoextract`; the catalog and assemblies were inspected
read-only. Vendor payloads, scripts, signature corpus and tuner rules were not imported.

## 1. Artifact identity

| Item | Value |
|------|-------|
| Installer | `acunetix_25.11.251107123.exe`, PE32 i386, 8 sections |
| SHA-256 | `b6502100b154497a39ec800df73fe67490ed62ad6958da470a4c36c641b74a9c` |
| Installer format | Inno Setup |
| Product version file | `25.11.251107123` |
| Main native scanner | `app/25.11.251107123/wvsc.exe`, SHA-256 `6d88fa28e1c8dae77660feab4756c8c4cd8bdb1114e3bcc1acaf1ca37a6716d0` |
| Platform service | `app/25.11.251107123/opsrv.exe`, SHA-256 `d16f62b7cada905288307b48a3137e13ada6ea3ca9b8100501b26ce6b19240fb` |
| API hub | `apihub/Invicti.ApiHub.Host.dll`, SHA-256 `05d5e43218ab652dafa6b8b242c9d11bde19f95c3d4e57f598efe7e81e7ce025` |
| Security catalog | `code$GetDataDir/shared/security/security_251107103.bin`, SHA-256 `f99f506558bc7fd761c302c0eb3161300274c8307ca58a348a8a4dfc822ed823` |
| Catalog metadata | `published=2025-11-07T10:11:02Z`, `release=25.11.7`, `scripts=9618872.0` |

REA artifact identity evidence: `ev_30037bf79751b424b256bb9a163fe0aab061117b430931db01184f81c961c956`.
Catalog schema evidence: `ev_729d0d3452e5c4130212d6223de4280fb6b20b1bb1140a475031491da80f09a7`.
Managed API hub evidence: `ev_eb62e913c5140618a179f0287d5580e8f5533e86a9ede5036d840420a05aaed2`.
Installer layout (8 segments, image base `0x400000`, `.text` 62,464 bytes, stub-sized for a
self-extracting Inno Setup package): `ev_884e38a841500460d7f9f1cac0d465eaadf95ffa89205be84c388de2d9aa41de`.

## 2. Technology and architecture

The installer is not a single scanner binary; it is a multi-process product with four distinct
technology layers.

| Layer | Component | Observed technology |
|-------|-----------|--------------------|
| Native scan engine | `wvsc.exe` (~19.8 MB) | MSVC C++, libuv, OpenSSL, PCRE2, Intel TBB, bundled SQLite amalgamation (WAL, thread-safe, `MAX_WORKER_THREADS=8`), HTTP/1.1 + HTTP/2 with ALPN |
| Platform/control plane | `opsrv.exe` (~23.8 MB) | PyInstaller bundle of CPython 3.13, Starlette/FastAPI-style ASGI, GraphQL (`graphql-core`/`gql`), RQ + Redis, PostgreSQL 17.6, gevent, psycopg2, SQLAlchemy, Sentry SDK, boto3 |
| API hub | `apihub/` (201 MB, 483 files) | .NET 8.0.10 (ASP.NET Core), HotChocolate GraphQL, AWS/Azure SDKs, AutoMapper, Flurl |
| Client-side and integration runtime | `chromium/` (588 MB), `node.exe` v20.18.2, `ax.node`, `vue-ui/`, `ui/`, `zerodisco/`, `data/acusensor/` | Chromium 141.0.7390.122, V8/N-API addon, Angular and Vue consoles, sensor packages for Node, .NET, PHP and JAR |

Splitting responsibilities this way has visible consequences. The native engine is the only
component that speaks to targets. The platform service schedules scans, stores state, serves
the UI/GraphQL API and distributes work to workers and agents. The API hub reconstructs and
imports API descriptions from clouds, gateways and agents. Chromium executes client-side code
and DOM analysis, driven by the native engine rather than by the control plane.

Both `ui/` (Angular bundles) and `vue-ui/` are shipped, which matches a product in the middle of
a console migration rather than a single frontend.

## 3. Vulnerability database structure

The catalog is a plain, unencrypted SQLite database inside the installer. It is opened by
`wvsc.exe` in read-only fashion with fixed prepared statements (visible as literal SQL in the
binary).

```
meta       (key TEXT PK, value TEXT)
vuln       (vuln TEXT PK COLLATE NOCASE, path, app_id, score REAL, data -> chunk)
tech       (tech TEXT PK, type COLLATE NOCASE, data -> chunk, signs -> chunk)
tech2vuln  (tech -> tech.tech, vuln -> vuln.vuln, cond -> chunk)
fp         (tech -> tech.tech, path, hash, data -> chunk)
chunk      (chunk INTEGER PK AUTOINCREMENT, type INT, data BLOB, size INT)
profile    (name TEXT PK, data TEXT)
file       (name TEXT PK, data -> chunk)
scan_tuner (id TEXT PK, ord INT UNIQUE, data -> chunk)
```

14 indexes cover `vuln.app_id`, `vuln.path`, `tech.type`, `tech2vuln.tech`, `fp.tech`,
`fp.path`, `fp.path+hash` and the rest. Primary keys are text identifiers (`tech`, `vuln`)
plus an integer chunk pointer, so the hot read path is key lookup or index range scan, not a
full table scan.

Observed contents:

| Record class | Count | Notes |
|--------------|-------|-------|
| `vuln` | 23,643 | 10,011 carry an `app_id` (application-specific checks); the rest are generic |
| `tech` | 4,721 | 4,440 WordPress plugins; 102 JavaScript libraries; web servers, CMS, frameworks, DBs |
| `tech2vuln` | 22,368 | technology → vulnerability edges with a condition chunk |
| `fp` | 692 rows / 103 paths / 65 technologies / 692 hashes | path + 64-hex digest of file content |
| `chunk` | 50,983 | 11 typed payload classes |
| `profile` | 16 | selector lists, not budgets |
| `scan_tuner` | 4 | per-application XML settings blobs |

### Chunk typing and compression

Selected `chunk.data` values are Brotli-compressed; `chunk.size` is the decoded length for
those samples and selected chunks decompressed to exactly that length. This is not a universal
property of every chunk: type-6 chunks 50883–50885 each have 16,384 stored bytes and a declared
size of 16,384, and direct Brotli decoding fails for all three. Their encoding and contents
remain unknown. Types separate vulnerability metadata,
technology metadata, conditions, fingerprints, script bodies and tuner XML, which lets the
loader decompress only the class it needs for a given operation.

Notable type sizes: 23,643 vulnerability chunks (21.9 MB decoded / 10.7 MB compressed),
4,721 technology chunks, 22,368 condition chunks, 101 type-6 payloads (their contents are not
established), 65 type-7 chunks (5.4 MB declared), 76 type-10 chunks and 4 type-11 tuner blobs.

### Conditional applicability model

`tech2vuln.cond` points at a decompressed condition chunk. Decoding selected rows shows nested
length-delimited records carrying version-shaped strings, for example
`wordpress 0.70 → 0.70`, `drupal 4.5.0 → 4.5.7`. The `VulnType` and `Technology` protobuf
definitions recovered from `wvsc.exe` explain the format:

- `Technology` has `id`, `name`, `description`, `type`, `link`, `tags`, `versions`,
  `versioning` (`custom`/`semver`/`calver`/`date`) and `branches`.
- `TechnologyCorelation` holds repeated `VersionRange` records with exactly four bounds:
  `startExcluding`, `startIncluding`, `endExcluding`, `endIncluding`.
- `Fingerprint` → `VersionNode` → `VersionFingerprint{path, sha256}`, so a version can be
  proven by hashing a known file at a known path instead of trusting a banner.
- `SignatureMatch{in: body|header, expression}` supports regex signatures against body or
  header.
- `VulnType` carries `vt_id`, `app_id`, `severity`, `cvss_score`, `details_template`,
  `impact`, `description`, `recommendation`, `long_description`, `cvss2/3/4`, tags and refs.

This is the design worth copying conceptually: findings are not free text. A vulnerability
record is data, is keyed, has a severity and CVSS representation, and is only reported when a
technology/version condition resolves. An unknown version must not silently satisfy a range.

### Fingerprint corpus shape

Only 103 distinct paths are fingerprinted, and the distribution is heavily skewed toward
release/version files: `/CHANGELOG.md` (304 rows), `/CONTRIBUTORS.md` (131), `/README.md` (38),
`/core/CHANGELOG.txt` (22), `/DEPRECATED.md` (18), `/robots.txt` (16), `/favicon.ico` (15),
plus library and bundle files. In other words the fingerprint database is not a general file
crawler; it intentionally targets a small set of high-signal documents and bundles where a
hash or a banner yields both product and version.

### Profiles are selectors, not budgets

Sixteen profiles exist. The largest are `owasp-top-10` (871 includes), `pci-checks` (860),
`Medium_High_Risk_Alerts` (810), `High_Risk_Alerts` (621), `sans-top-25` (613). `Crawl`
declares six include entries; `SQL_Injection` 40; `XSS` 69; `Weak_Passwords` 19;
`continuous_full` has no includes and `continuous_quick` has 5 includes with 57 excludes.
`Default` is only `# Default Profile`.

Nothing in these rows states concurrency, rate, retry or timeout policy. Any claim that
Acunetix "scans at N requests/second by default" cannot be supported from the catalog.

### Per-application tuners

Four tuners are shipped: `dvwa`, `crapi`, `juiceshop`, `owaspbenchmark`. Each is an XML
document with a fingerprint probe list and a settings patch, for example:

```
<ScanTunerFingerprint>
  <probe request="GET /login"><match in="body" regex="&lt;title&gt;crAPI&lt;/title&gt;"/></probe>
</ScanTunerFingerprint>
<Settings><ScanOptions><ExcludedPaths>…</ExcludedPaths>
  <Login kind="automatic"><LoginCredentials>…</LoginCredentials></Login>
</ScanOptions></Settings>
```

The DVWA tuner sets `security=low` as a cookie and logs in with `admin/password`; the Juice
Shop tuner registers custom routes and excludes `/rest/user/change-password`; the OWASP
Benchmark tuner raises crawler/parameter limits and excludes categories the benchmark does not
score. These are fixture-specific benchmark adapters. They are not general scanning policy and
must not be generalized into product behavior or copied into a third-party scanner.

## 4. Performance and concurrency design

`wvsc.exe` exposes its HTTP policy as a printed configuration block:

```
WVS/12.0
HttpConnections
  BlockReservedIps, UserAgent, JobsPerMinute, ConcurrentRequests, RetryCount,
  SizeLimit (bytes), Timeout (seconds), AbortAfterNetworkErrors,
  AbortAfterIdenticalResp
```

The effective design visible in strings and RTTI:

- **Explicit request budget**: `JobsPerMinute` plus `ConcurrentRequests` bounds the request
  loop; both are read from settings rather than being a single "speed" number.
- **Connection pool per host/protocol**: the pool logs `inUse`, socket, connected flag, host,
  protocol and job; it refuses work when the concurrent-HTTP limit for that host/protocol is
  hit, and it supports HTTP/2 with a recorded fallback to HTTP/1.1 per host.
- **Rate limiting**: a dedicated `HttpRateLimiter` performs `doRateLimiting` before dispatch.
- **Retry and dead-target control**: `RetryCount`, `AbortScanOnNetworkErrors` with a counted
  threshold, and `AbortScanOnRepeatedIdenticalResponses` with response/file counts.
- **DNS cache** in the libuv worker (`DnsCache`, `resolve` futures) so host resolution is not
  repeated per request.
- **Per-connection TLS work**: ALPN advertisement (H2 and HTTP/1.1), TLS 1.3 suites, session
  reuse, on-the-fly CA for the interception proxy, and client certificates per host.
- **Worker model**: one libuv worker with `UV_THREADPOOL_SIZE`; the bundled SQLite is compiled
  `THREADSAFE=1`, `MAX_WORKER_THREADS=8`, WAL with `WAL_AUTOCHECKPOINT=1000`.
- **Scanning-mode thresholds** (`ScanningMode`): `MinimumValuesCount`, `MediumValuesCount`,
  `MaximumValuesCount` (the benchmark tuner raises these to 3,000 / 10,000 / 32,000), plus
  hard guards `IgnoreIfValCountGreaterThan`, `MaximumSchemeCount`, `MaximumInputCount`,
  `MaximumVariationCount`, `MaximumIdenticalGroups`. That is input-space explosion control:
  the crawler may find many parameters, but the verifier refuses to enumerate beyond a
  budget.
- **Crawler budgets**: `DirectoryLimit`, `FileLimit`, `MaximumNumberOfPathSchemes`,
  `MaximumNumberOfPagesToCrawl`, `MaximumNumberOfSitemapFiles`, `LinkDepth`, `DirDepth`,
  `Parse404`, `UseAdvancedFileSignatures`.
- **Browser budgets**: `EnableWebKit`, `MaxSessions`, `SessionTimeout`,
  `DynamicSessionTimeout`, `SingleTabMode`, `AdBlocker`, `HttpCache`, `FetchExternalURLs`,
  and a watchdog that logs "chromium process exceeding memory limit".

The architectural lesson is the separation of four limits: crawl breadth, parameter
enumeration, per-host in-flight requests, and process memory. A scanner that only has one
"maximum requests" number will either stall on large applications or overload small ones.

### Where Cumo stands on the same axis

| Concern | Acunetix (observed) | Cumo (current source) |
|---------|---------------------|------------------------|
| Global rate | `JobsPerMinute` + `HttpRateLimiter` | `scan_runtime::live` pacing: `operations_per_second` (1..=10000) plus a `concurrency` permit pool, acquired per operation |
| Per-host in-flight cap | explicit (`concurrent-http limit hit`) | none; the global permit pool is the only bound |
| Connection reuse | per host/protocol pool, HTTP/2 with recorded HTTP/1.1 fallback | one connection per request, `Connection: close`; HTTP/2 exists only as an ALPN capability probe |
| Crawl parallelism | worker pool fed by the scheduler | `prefetch` batches up to `min(pacing.concurrency, 64)` page GETs, but only for whole-site anonymous scans |
| Per-request timeout | `Timeout` setting, retry count | workflow fetches clamp the budget to 350 ms and do not retry transport errors blindly |
| Input-space guards | five explicit thresholds | per-family `max_*_checks` caps (1..4/8) plus `max_query_variants` and `max_template_variants` |
| Memory guards | `chromium process exceeding memory limit`, `MemoryLimit` | browser RSS/CPU/state/event budgets with a watchdog |

The honest conclusion is that Cumo's pacing model is correct but its transport is
connection-per-request, so a fast target pays a TCP/TLS handshake per probe. Closing that gap
requires, in order: (1) a bounded per-host connection pool with explicit idle expiry and
`Connection: close` fallback on any framing doubt, (2) HTTP/2 multiplexing only after a
successful negotiation on the same pinned peer, (3) a per-host in-flight cap layered under the
existing global permit pool. Each step changes the transport trust boundary, so none of them
was attempted here without a dedicated fixture suite.

## 5. Advanced detection pipeline

The catalog's `checks.json` (chunk 4, type 9, 243,576 decoded bytes, SHA-256
`b63f2e29a43cdaee5368c9c7d2695611c0a27d51ddf79816f8939a9ed5d8c4b2`) declares detection
stages rather than a flat list:

| Scope | Leaves | Meaning |
|-------|--------|---------|
| `Scripts` | 397 | per-file / per-folder / per-scheme / per-server / post-crawl / post-scan scripts |
| `target` | 307 | target-specific checks |
| `httpdata` | 85 | passive HTTP response analysis |
| `location` | 66 | location-scoped checks |
| `RPA` | 31 | runtime passive analysis (browser-observed) |
| `input_group` | 8 | typed input decoding (query, JSON, cookies, fields) |
| `deepscan` | 6 | DOM XSS, prototype pollution, client-side template injection, JS library audit |
| `api_operation` | 1 | sensitive information exposure in API operations |
| `llm` | 1 | LLM-related checks |
| `Crawler` | 4 | sitemap, robots, hashbang/Ajax, directory discovery |

This ordering matters: discovery first produces URLs and typed inputs; passive analysis runs on
observed responses; verification runs per location/scheme/input; and post-crawl/post-scan
stages run only after the frontier drains. `deepscan` is explicitly a separate client-side
phase with browser execution.

Native evidence of the comparison machinery comes from `ax.node` (see the earlier report):
`DetectionPatternType` distinguishes status equality/inequality, header inclusion/exclusion and
body inclusion/exclusion; the adapter reads status, redirect state, redirect location and
content type; and a separate `getUrlFinder` registration exposes full/partial URL search. This
corroborates that response classification and URL discovery are separate typed interfaces, not
string matching inside the scheduler.

Additional families declared by the catalog and visible as names in the native binary or
check hierarchy include: `Open_Redir`, `Host_Header_Attack`, `HTTP_Parameter_Pollution`,
`prototype_pollution` (JSON and query variants), `Javascript_Libraries_Audit`,
`JWT_Header_Audit`, `JWT_JSON_Response_Audit`, `JWT_Cookie_Audit`, `GraphQL` audit and
unauthorized-mutation checks, stored XSS/SQLi/LFI/traversal/code-execution post-scan passes,
blind XSS, `Subdomain_Takeover`, `VirtualHost_Audit`, `Possible_Sensitive_Files` /
`Possible_Sensitive_Directories`, and WAF/SSL test tasks (`SslTaskRunner`, `SslTestTask`).
Catch-all/missing-page handling appears as a separate `C404Check` state machine with
first-invalid/second-invalid transitions.

## 6. Cumo comparison

Cumo's native web engine already implements: bounded same-origin discovery (HTML, robots,
sitemap, path probes, static JavaScript literal routes, optional Chromium and session
contexts), typed input inventory, and independent verification families for reflection,
markup, SQL error, SQL boolean differential, SQL timing, traversal, template, NoSQL, SSRF,
browser XSS execution, stored XSS fixtures, command, CRLF, LDAP, XPath, XXE fixtures, plus
passive header/cookie policy, HTTP exposure rules, modern-response metadata (unsigned JWT,
anonymous credential fields, database error markers, OAuth advertisement), authorization and
BFLA role expectations, and contract inventories (OpenAPI, GraphQL, WSDL, OpenRPC).

| Acunetix capability | Cumo before this change | Decision |
|---------------------|-------------------------|----------|
| Open redirect verification | absent | **implemented now** |
| Cacheable session/state responses | absent | **implemented now** (passive) |
| Debug/error page exposure | absent | **implemented now** (passive) |
| Version-bearing response headers | partial | **implemented now** (passive inventory) |
| CORS wildcard misconfiguration | absent | **implemented now** (passive) |
| Advertised dangerous methods | absent | **implemented now** (passive) |
| CSRF token-field inventory | absent | **implemented now** (passive observation) |
| Sensitive file exposure | catalog markers only | **implemented now** (path + format gate) |
| Host-header attack checks | absent | gap; needs controlled Host/absolute-URI probes and cache-poisoning limits |
| HTTP parameter pollution | absent | gap; needs duplicate-parameter baselines |
| Prototype pollution (query/JSON) | absent | gap; needs JSON body mutation scope |
| JS library audit | version hints only | partial; no CVE mapping for client libraries |
| JWT audit | unsigned `alg=none` metadata only | partial by design; no token replay |
| GraphQL audit | introspection/SDL inventory | partial; no unauthorized-mutation execution |
| Stored XSS/SQLi/LFI post-scan passes | stored XSS fixtures only | partial; stored SQLi/LFI require declared write/readback |
| Blind/out-of-band XSS and SSRF | absent | intentional; no external callback infrastructure |
| Subdomain takeover / virtual host audit | subdomain suggestions only | gap; both need explicit authorization semantics |
| Sensitive file/directory discovery | catalog exposure rules | partial; corpus differs |
| WAF and SSL test tasks | TLS inventory and WAF advertisement checks | partial |
| ClamAV / Windows Defender malware scan | absent | intentional; out of scope for a network assessor |
| LLM/AI endpoint checks | absent | intentional; requires explicit fixtures |
| Automatic login and per-application tuners | explicit session/role references | intentional; no account creation, no benchmark tuning |
| Multi-worker coordinator + agents | single-user loopback process | architectural difference, not a defect |
| Version-range applicability with four bounds | NVD CPE ranges with three-valued logic | present in different form |

Cumo should not attempt to reproduce the benchmark tuners, the script corpus, the agent
distribution model or the malware scanner. Those are product-shape decisions, not missing
detection logic.

## 7. Transfer implemented in this change

### Open-redirect detection family

New module `src/web_scanner/redirect.rs` with loopback tests
`src/web_scanner/redirect_tests.rs`.

Design constraints, matching the existing CRLF detector:

- Only GET query insertion points whose parameter name is redirect-shaped
  (`url`, `uri`, `redirect`, `redirect_uri`, `next`, `return`, `returnUrl`, `dest`, `goto`,
  `continue`, `callback`, `forward`, …), case- and separator-folded.
- Two independent probes per candidate: an absolute `https://cumo-<token>.invalid/` and a
  scheme-relative `//cumo-<token>.invalid/`. `.invalid` is reserved, so no real host can be
  contacted even if the value leaks.
- A matched baseline/control pair must be complete and byte-identical; a redirect already
  present in the controls, an unstable pair, a status change or an incomplete body prevents
  confirmation.
- Confirmation requires both probes to return a 3xx whose `Location` host equals exactly the
  reserved probe host with the expected per-candidate token.
- Only the bounded hexadecimal token is retained. The `Location` value, query payload and
  response body are discarded; no redirect is followed and no destination is contacted.
- Findings are `web_open_redirect` with `verified_redirect_target` confidence, severity `low`,
  and explicit evidence text that victim impact and authentication bypass are not established.

Wiring: `Config::redirect_checks` / `max_redirect_checks`, `Detector::Redirect` in the
detector order, report envelope `Report::redirect` with its own counters and validation,
`web_open_redirect` finding projection and source classification, `redirect` single-family
launcher profile, participation in the `full` and `owasp` presets, and the UI profile option
and family label. The family stays anonymous, fresh-scan only, and each run is bounded to four
insertion points by the shared query-verifier validation.

### Cacheable session responses

The catalog declares a runtime passive family `RPA/Cacheable_Sensitive_Page.js`, and the native
HTTP policy block exposes cache settings (`EnableCache`) without treating cacheability as a
finding. Cumo's passive response evaluation now covers the specific, checkable half of that
idea:

- Scope: complete anonymous 2xx responses only; incomplete, encoded and ambiguous observations
  are skipped, and authenticated responses are excluded because a shared cache cannot serve
  another identity a private response.
- Trigger: at least one `Set-Cookie` header plus an explicit shared-cache directive —
  `Cache-Control: public` or a positive `max-age` — and no `no-store` or `private`.
- Output: `cacheable-session-response`, severity `medium`, status `risk_indicator`, evidence
  that cookie and header values were discarded and that actual intermediary behaviour was not
  tested.
- Absence of `Cache-Control`, `max-age=0`, `no-store` and `private` never report. Heuristic
  freshness (no explicit directive) is deliberately not interpreted.

One unit test (`cacheable_session_responses_require_an_explicit_shared_cache_directive`)
covers the positive case, four negative directives, the no-cookie case and the
incomplete/authenticated gates. `src/web_scanner/modern.rs` now has 16 tests.

### Passive response observations

The catalog's `httpdata` (85 leaves) and `RPA` (31 leaves) scopes are passive: they read a
response the engine already fetched. Cumo had three passive evaluators (cookie/header policy,
catalog exposure rules, modern-response metadata). This change adds a fourth module,
`src/web_scanner/passive.rs`, that runs on every eligible collected response with **no
additional requests**:

| Observation | Trigger | Status / severity | Boundary kept in the evidence text |
|-------------|---------|-------------------|-------------------------------------|
| `debug-error-exposure` | Two markers of a known framework debug page (Spring Whitelabel, ASP.NET stack trace, Python traceback, Django, Laravel Whoops, Rails, PHP fatal error, Java/Node stack frames) on a `text/html`/`text/plain` body | risk indicator / medium | Requires both markers, so a documentation page naming a framework cannot match; JSON envelopes are left to the existing database-exception observation; no code execution, credential or debug-interface claim |
| `server-version-disclosure` | `Server`, `X-Powered-By`, `X-AspNet-Version` or `X-Generator` containing a version-shaped token | observed / info | Version values are discarded; inventory is not proof the advertised version is current, accurate or vulnerable |
| `cors-wildcard` | `Access-Control-Allow-Origin: *` on a JSON response, or together with `Access-Control-Allow-Credentials: true` | risk indicator / low or medium | The credentialed pair is rejected by browsers, so it is a misconfiguration signal; no cross-origin read is attempted |
| `advertised-dangerous-methods` | `Allow`/`Access-Control-Allow-Methods` on a 4xx/5xx response listing `PUT`, `DELETE`, `PATCH`, `TRACE` or `CONNECT` | observed / info | The header is advisory; no listed method is sent and enablement or authorization is not established |
| `form-token-absence` | A page renders one or more POST/PUT/PATCH/DELETE forms and at least one has no field matching a synchronizer-token name (`csrf`, `csrf_token`, `xsrf`, `_token`, `authenticity_token`, `__RequestVerificationToken`, …) | observed / info | Counts only; cookie-only protection, SameSite policy, origin checks and framework middleware are unassessed, so it is not a CSRF finding |
| `sensitive-file-exposure` | A narrow path allowlist (`.env`, `.git/config`, `.svn/entries`, `.htpasswd`, `.aws/credentials`, `id_rsa`/`id_dsa`/`id_ecdsa`/`id_ed25519`, `wp-config.php.bak` and similar, `docker-compose.yml`) **plus** at least one structural marker of that artifact's real format | risk indicator / medium or high | HTML bodies are rejected for every artifact except key files, so an SPA that answers 200 everywhere cannot match; values are discarded and credential validity is not tested |

Two of these observations overlap existing root-response rules but are not duplicates:
`builtin_rules` already has `web-cors-wildcard` (`Access-Control-Allow-Origin: *`) and
`web-methods-advertised` (`Allow` tokens) plus a `VersionHeader` matcher, yet all three are
evaluated only against the single base-URL response. The passive module evaluates **every
collected page**, distinguishes wildcard-plus-credentials from a JSON-only wildcard, restricts
method advertisement to error responses, and adds `X-AspNet-Version`/`X-Generator` to version
inventory. Nothing was removed from the existing rules.

`sensitive-file-exposure` complements the existing discovery corpus: `/.git/config`, `/.env`,
`/.svn/entries`, `/.hg/requires`, `/wp-config.php` and `/server-status` were already probed, but
a 200 was only an untyped page. The new gate turns that response into a typed finding, and the
corpus gained `/.env.production`, `/.htpasswd`, `/.aws/credentials`, `/id_rsa`,
`/wp-config.php.bak` and `/docker-compose.yml`.

Findings from this module reach the web register as `web_policy_indicator` rows; the sensitive
artifact case is classified as `web_exposure_indicator` with `observed_sensitive_artifact`
confidence so a high-severity disclosure is not labelled a generic policy observation.

Tests: ten unit tests in `passive.rs` (both-marker gating, no retained values, version shape,
CORS pairs, advisory methods, path+format gating across SPA/decoy/authenticated/incomplete cases,
shared `ResultRow` bounds, and form-token folding/counting) plus one loopback integration test
in `passive_tests.rs` that crawls a fixture serving `/.env`, a framework error page and two POST
forms (one with, one without a token field). It asserts the three checks, the high-severity
finding, and that the report never carries the fixture secrets or token value.

## 8. Remaining gaps and what each needs

Follow-up: the passive response pass now also inventories successful nonempty responses
without a declared content type and flags statically rendered GET password forms. It reports
credentialed `null` CORS and a specific CORS origin on explicitly shared-cacheable responses
without `Vary: Origin` as indicators. These are independent observations of collected responses;
no form is submitted, no cross-origin access or cache retrieval is tested, and script or
submitter overrides are not resolved. The response collector retains no header values in these
rows. A loopback fixture exercises their report/finding projection; the informational missing
content type remains a page observation rather than a vulnerability finding.

1. **Typed CORS preflight comparison**: the passive check cannot distinguish a wildcard that
   is safe for public data from one that guards identity-scoped JSON. A controlled `OPTIONS`
   comparison (already supported by the transport) plus a declared expectation would close it.
2. **Cacheable sensitive JSON/API payloads**: the new check keys on `Set-Cookie`. Extending it
   to `Vary`/`Surrogate-Control` and to `Authorization`-bearing responses needs an explicit
   model of which responses are identity-scoped.
3. **Host-header attack**: safe only with a fixed synthetic `Host` and an absolute-URI request
   to the same pinned peer, plus a check that the response is not cached and that no
   third-party origin is contacted. Needs a new request mode in the pinned transport.
4. **Parameter pollution**: needs duplicate-name construction and a baseline that proves the
   server actually consumes the second value; without that, differences are not interpretable.
5. **Prototype pollution**: requires JSON request bodies, which Cumo currently refuses outside
   declared fixtures. Should be an explicit fixture family, not a default crawl behavior.
6. **Client-side library CVE mapping**: Cumo extracts jQuery/Bootstrap/etc. versions during
   fingerprinting. Mapping them to advisories would need a maintained client-library advisory
   feed with explicit version semantics; it must not reuse the Acunetix corpus.
7. **Stored SQLi/LFI**: the stored-XSS ledger already models declared write/readback and
   restoration. Extending it needs a per-family signature with the same confirm/reject rules.
8. **Out-of-band detection**: requires operator-provided callback infrastructure and should
   remain off by default; Cumo currently and deliberately reports no external callback claim.

## 9. Validation performed

- `cargo check --offline` passed.
- `cargo clippy --offline --bin cumo -- -D warnings` passed.
- `cargo test --offline --bin cumo passive -- --test-threads=1`: 21 tests (20 unit tests plus
  the loopback integration fixture).
- `cargo test --offline --bin cumo redirect -- --test-threads=1`: 44 tests (10 unit tests for
  parameter folding, payload construction, `Location` parsing, ledger validation and
  round-tripping; 4 loopback fixtures incl. the CWE-601 finding projection; plus the
  pre-existing redirect-related regression tests).
- `cargo test --offline --bin cumo redirect_tests -- --test-threads=1`: 4 loopback tests
  (both variants confirmed, one variant/no redirect unconfirmed, non-redirect parameters not
  probed, confirmed row becomes a low-severity `web_open_redirect` finding).
- `cargo test --offline --bin cumo web_scan_ -- --test-threads=1`: 16 tests covering profile
  catalog, family mapping, launcher ceilings and rule catalog.
- `cargo test --offline --bin cumo web_scanner -- --test-threads=1`: 596 tests.
- `cargo test --offline --bin cumo -- --test-threads=1`: 2,784 passed, 0 failed, 82 ignored
  (environment-gated loopback/workspace tests).
- `cargo test --offline --bin cumo web_findings -- --test-threads=1`: 5 tests (source
  classification includes the new finding type).
- `cargo build --release --offline --locked` passed.
- `node tests/ui_contract.cjs`: 154 UI contract checks; `node --check ui/app.js` passed.
- `git diff --check` passed.
- `rustfmt --check` passes for the two new files. Repository-wide `cargo fmt --check` still
  reports formatting in uncommitted working-tree code this change did not write
  (`src/api.rs` rule-catalog test, `src/web_scanner/engine.rs` `verify_phase` block, module
  list in `src/web_scanner.rs`); those edits were left untouched to avoid unrelated
  reformatting noise.

No Acunetix runtime scan, controlled comparison against a live Acunetix install or detection
benchmark was performed, so no relative speed or accuracy claim is made.

## 10. Boundaries

Installer contents prove what is shipped, not what executes during a scan. Catalog record
counts are not executed checks. Recovered protobuf text and literal SQL prove the storage
format and read statements; they do not prove the complete native scheduler. Tuner contents are
vendor test-fixture configuration and were read only to understand the model, then discarded.
Cumo's new detector is an independent implementation of the generic technique, checked against
local loopback fixtures, and makes no claim of parity with the vendor engine.

Local analysis artifacts under `/tmp/cumo-acunetix-analysis` are third-party observations and
are not vendored. `security-schema.pb` / `security-schema.txt` are derived from the supplied
binary; `redirect.rs`, `redirect_tests.rs` and this document are original Cumo work.
