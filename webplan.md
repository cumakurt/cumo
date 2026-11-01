# Cumo native web vulnerability scanner plan

Status: M1–M4 implemented; M5 in progress (verified sessions, authenticated static/browser discovery, refresh restart, explicit private browser journeys with scoped GET collection, an operator-driven live login recorder with explicit verified replay, declared custom authentication headers, nested typed JSON POST bodies, browser-response token extraction, plain-field multipart POST permits and restore-gated replay; journey mutation replay remains pending); M6 is in progress (typed insertion inventory, query encoders and the verification ledger implemented); M7 implemented for reflected markup, SQL, traversal, template, NoSQL/XML and SSRF families; M8 in progress (role/object expectations and BOLA/IDOR implemented; mass assignment and workflow ordering pending); M9 in progress (postMessage and storage observations implemented; DOM source/sink execution proof pending); M10 implemented (product evidence deduplication and applicability); M11 in progress (cache/intermediary diagnostics and HTTP/2 ALPN capability implemented; HTTP/2 framing, HTTP/3 and advanced profiles pending); M12 in progress (SARIF, finding recheck/remediation comparison and a CI quality-gate runner implemented); M13 in progress (pinned fixture corpus and offline comparison harness implemented; no competitor run performed).
Owner: Cumo native Rust scanner. External engine dependency: none; Nuclei remains an
independent optional integration. Plan baseline: commit e35c88f, 2026-10-28.

## 1. Objective and definition of completion

Build a first-party, evidence-oriented DAST engine able to evaluate modern web
applications and APIs, with a long-term competitive target comparable to Acunetix.
“All modern techniques” is an evolving research program, not a defensible completeness
claim. A feature is implemented only when its discovery, execution, negative controls,
result persistence, UI/reporting, cancellation and regression fixtures pass. Product
parity must be demonstrated on a reproducible corpus, never inferred from check count.

Competitive dimensions are reachable application coverage, authenticated workflow
coverage, verified detection quality, low false-positive rate, request efficiency,
operator control, evidence quality and repeatable remediation verification. Published
vendor capabilities are a benchmark description, not independently measured results.

## 2. Existing architecture and the actual gap

- `src/scanner.rs` already resolves and pins selected endpoints, discovers HTTP(S),
  captures pages, fingerprints services, runs native assessments and creates findings.
  HTTP/HTTPS/RDP/VNC identification is mandatory and remains independent of this engine.
- `src/native_http.rs` already implements bounded HTTP framing, TLS/plain transport,
  ambiguity detection, complete-response parsing and fixed workflow requests.
  `src/native_wire.rs` and `src/net_policy.rs` enforce deadlines, cancellation,
  interface binding, endpoint selection and central network policy.
- `src/native_http_workflows.rs` has tested cookie attributes, HSTS/CSP and other
  security policies, CORS diagnostics and bounded read-only workflows. Reuse those
  analyzers; do not create a parallel definition of cookie or header correctness.
- `src/native_html.rs` already parses bounded tags/attributes and advertisements;
  reuse its tokenizer primitives and extend them for a typed surface inventory.
- Numerous `native_http_*` adapters cover specific products and protocol behaviors.
  Existing version candidates remain distinct from verified vulnerabilities.
- `src/web_assessment.rs` supports explicit concrete GET routes, OpenAPI imports and
  ephemeral role headers, but is not a general crawler or robust stateful auth engine.
- `src/chromium.rs` and web capture have browser isolation and scope controls, but
  screenshots alone are not SPA discovery, taint tracking or JavaScript execution proof.
- Fingerprints, findings, exports, import validation and UI native-check panels already
  exist. Preserve their compatibility and triage instead of creating a second finding list.

The main missing layer is an application graph and deterministic scheduler joining
these components: URLs, API operations, parameters, forms, client routes, authentication
states, response contexts, check applicability, verification controls and coverage gaps.

## 3. Intended components and data flow

1. Validate a versioned scan configuration and snapshot it with existing task options.
2. Derive exact HTTP(S) origins from observed selected services; pin their resolved IPs.
3. Apply scope, exclusions, allowed methods, authentication role and resource budgets.
4. Discover a bounded frontier, then canonicalize and classify every candidate before I/O.
5. Build an application graph with source attribution for links, forms, scripts and APIs.
6. Run applicable reusable checks and separately authorized active check families.
7. Verify candidates with matched controls; preserve inconclusive and blocked outcomes.
8. Normalize observations into typed reports and stable findings with per-location keys.
9. Persist bounded redacted evidence and display it in Assets, Findings and Reports.
10. Recheck selected findings and compare equivalent coverage without discarding triage.

Initial module layout: `src/web_scanner.rs` for public configuration/report/orchestration,
`src/web_scanner/scope.rs`, `surface.rs`, `checks.rs` and isolated tests. Split transport,
frontier, browser, auth, detectors and evidence modules as concrete stages require them.
Existing transport/parsers remain authoritative; no shell-built requests or Nuclei calls.

Public internal contracts:

- Config: enablement, limits, scope mode and explicit active-family choices; strict serde.
- Page: redacted location, method, status, media type, depth, discovery source, size/hash.
- Input: name, source (query/form/JSON/path/header), type and value-presence metadata.
- Surface: HTML/form/API/GraphQL/WebSocket/browser advertisement, origin and confidence.
- Check: stable rule ID, location, outcome, severity, evidence summary, prerequisites.
- Coverage: attempted/succeeded/skipped requests, frontier truncation, blocked candidates,
  unsupported techniques, cancellation and budget/deadline stop reason.
- Finding: stable origin + route + input + rule identity, evidence confidence, remediation,
  CWE/WSTG/ASVS mapping where appropriate, verification and triage history.

Response bodies, cookies, bearer tokens and form values are ephemeral. M1 durable
locations omit query values; query/form parameter names, body hashes and typed summaries
replace response dumps. Path segments remain visible as observed routes and can contain
application identifiers; policy-aware path/identifier redaction is an explicit M2 task.
Do not claim universal secret detection from URL syntax.

## 4. Scope, transport and execution invariants

- Same-origin is the initial default: exact scheme, host and port. No wildcard sibling
  host, alternate port, upgrade/downgrade or redirect expansion without explicit scope.
- A URL seed restricts application crawling to its selected path subtree.
  Network/IP seeds may explore the observed origin root within the configured limits.
  M2 metadata switches explicitly allow origin-root robots/sitemap lookups and same-origin
  sitemap indexes outside that subtree; application locations and all path policies remain bounded.
- Reject authority/userinfo tricks, network-path references, encoded separators/traversal,
  control characters and ambiguous paths. Normalize fragments and dot segments before
  deduplication; reject unsupported encodings conservatively rather than guess.
- DNS resolves once through existing scope logic. Discovered links never trigger a new
  resolution. Every connection still passes native network policy and interface binding.
- Redirects are observed and queued only after independent scope validation. Never
  automatically follow an HTTP client redirect; never forward credentials across origins.
- GET/HEAD discovery only initially. Do not submit forms or follow logout/delete/payment
  action links by default. GET itself cannot be guaranteed side-effect-free; disclose the
  discovery mode in the UI and provide future allow/deny patterns.
- Count failed requests against budgets. Bound pages, candidates, depth, query variants,
  bytes per response, total bytes, elapsed time and concurrent connections independently.
- Respect cancellation before each request and between parser/check stages. Distinguish
  completed bounded coverage, limit reached, cancelled, unsupported and transport failure.
- Proxy limitations must be explicit; do not silently bypass a configured proxy through
  native direct sockets. First milestone reports proxy-mode unassessed if unavailable.
- No background callback infrastructure, credential attempts, fuzz bursts, file writes,
  out-of-scope asset expansion or mutation follows merely from enabling discovery.

## 5. Modern attack-surface and detection program

### A. HTTP application and deployment surface

Discover HTML routes, forms, query parameters, cookie policies, redirects, canonical links,
robots/sitemaps, static assets, service-worker advertisements and explicit API descriptions.
Assess header/cookie semantics through existing analyzers, cache controls, HTTPS posture,
error disclosures and exposed artifacts. Distinguish missing defense-in-depth from a
proven vulnerability. Apply soft-404 and SPA catch-all controls to exposure candidates.

### B. JavaScript and browser applications

Add isolated CDP instrumentation for navigation, fetch/XHR, history routing, frames,
WebSocket handshakes, shadow DOM and service workers. Model application states rather
than treating identical DOM hashes as complete coverage. Bound interactions, recursion,
network events and browser CPU/memory. Discover client routes and parameters first;
DOM-XSS requires isolated browser execution evidence, not an identifier or reflection.
Static JavaScript endpoint hints remain advertisements until a scoped response validates them.

### C. API protocols and schemas

Extend existing OpenAPI 2/3 import with concrete parameter examples, JSON Schema constraints,
body encodings, security declarations and operation coverage. Add GraphQL SDL/introspection
imports, operation selection, variables and bounded schema traversal; identify excessive
exposure separately from merely enabling introspection. Later cover SOAP/WSDL, XML,
JSON-RPC, gRPC-Web and selected WebSocket message contracts. Preserve POST/mutation opt-ins.
Never invent parameter values for destructive operations or follow remote schema references.

### D. Authentication and sessions

Consolidate existing ephemeral API roles with browser-recorded login journeys, cookie jars,
bearer/API-key injection, CSRF-token extraction/refresh and session-expiry detection.
Support multiple roles, explicit authenticated success assertions and replayable workflows.
OAuth/OIDC/SAML discovery is separate from testing token/redirect semantics. MFA/CAPTCHA
steps require operator participation or dedicated fixture bypasses; no universal automation
claim. Credentials must not reach logs, exports, body snapshots or cross-origin requests.

### E. Authorization and business logic

Use operator-defined role/object expectations for horizontal/vertical authorization, object
ownership and workflow ordering. Response similarity alone is insufficient proof of data
access. BOLA/IDOR and mass-assignment checks need explicit object fixtures and permitted
mutation scope. Add state restoration and idempotency requirements to workflow tests.
Business-logic completeness is not achievable with generic payloads alone.

### F. Injection families

Develop separate detectors for SQL/NoSQL, reflected/stored/DOM XSS, template/expression
injection, OS-command injection, LDAP/XPath, XML/XXE, traversal/file inclusion and SSRF.
Each needs typed input placement, encoder chains, matched baseline/control/test requests,
positive and negative fixtures, reflection-context discrimination and independent recheck.
Start with nonmutating differential observations. Timing-only signals require repeated
controls and jitter statistics; errors or payload reflection alone are not confirmation.
Stored payloads and state-changing probes stay behind explicit active-family permissions.

### G. Browser and cross-origin policies

Reuse CORS policy diagnostics and add controlled origin comparisons, preflight semantics,
credential dependence and browser feasibility. Add CSP bypass evidence, clickjacking
render checks, postMessage origin/shape verification, storage exposure, mixed content,
prototype-pollution source/sink chains and trusted-types observations. Avoid labeling
wildcard public resources, inline script text or CSP absence as confirmed exploitation.

### H. HTTP intermediaries and protocol behavior

Model cache keys, Vary behavior, authorization boundaries, host-header handling, redirect
validation, request normalization and security-relevant duplicate header behavior. Add
HTTP/2 and HTTP/3 coverage as distinct transports after preserving policy and replay.
Request desynchronization, cache poisoning and exhaustion tests need an isolated active
profile with hard caps and recovery checks; exclude them from ordinary read-only crawling.

### I. Cloud, identity and emerging application patterns

Discover scoped object-store links, signed URL use, metadata-endpoint references,
serverless/API-gateway patterns and multi-tenant boundaries without scanning advertised
cloud accounts. Assess file-upload workflows with approved inert fixtures and cleanup.
LLM/chat/RAG endpoints are input surfaces; prompt-injection, tool permissions and data
boundary tests require application-specific expected behavior and fixtures. No generic
“LLM vulnerable” finding based solely on endpoint names or model advertisements.

### J. Dependency and software exposure

Reuse FID, native product/version parsing, NVD/OSV and package evidence. Browser assets,
source maps and lockfiles can provide bounded package metadata, but version matches remain
applicability candidates. Do not duplicate an existing product check under a new engine ID.
Keep opaque/minified bundles and missing source maps explicitly inconclusive.

## 6. Milestones, dependencies and acceptance gates

### M1 — Native engine foundation and bounded HTML discovery (implemented)

- Strict Config and Report; backward-compatible optional fingerprint report.
- Same-origin/path scope resolver, bounded frontier and retained coverage limitations.
- Reuse native complete-response HTTP framing and native HTML tag/attribute primitives.
- Inventory links, GET query parameter names, forms/field names and script/API hints.
  Do not submit forms, fetch external resources or execute JavaScript.
- Reuse existing passive cookie/header policy checks per crawled page.
- Integrate with standard scanner independently of Nuclei, with explicit UI enablement.
- Normalize findings with location identities; preserve triage; show report/evidence in
  asset inspection and standalone exports; validate reports on import/reload.
- Gate: real loopback crawl, hostile links, path/query redaction, ambiguous/malformed
  responses, cancellation, budgets, findings, persistence and browser serialization tests.

### M2 — Coverage controls and discovery quality (implemented)

Robots/sitemap parsing, path deny/allow rules, policy-aware path/identifier redaction,
query-variant budgets, endpoint templates,
soft-404 controls, bounded pagination, retries/backoff and resumable frontiers.
Finalized bounded runs provide continuations; live stop/crash streaming remains M12. Gate:
cyclic/infinite fixture graphs terminate with exact coverage/omission counts.

### M3 — API inventory and declarative operation coverage (implemented)

Unify existing OpenAPI GET assessment with the new graph; add schema examples, GraphQL,
SOAP and JSON-RPC inventories. Gate: import/resolve boundaries, deterministic operations,
no remote-reference fetching, and unsupported methods explicitly unassessed.

### M4 — Browser discovery (implemented)

Instrument existing isolated Chromium/CDP runtime. Gate: React/Vue/Angular fixtures with
client-only navigation, fetch/XHR, WebSocket and service-worker cases; all out-of-scope
requests blocked and each observed route attributed to its discovery event.

M4 implementation uses a distinct discovery mode on the existing Chromium/CDP driver.
Application HTTP is fulfilled by the pinned Rust transport, while a child-only Linux
filter disallows direct Internet/packet sockets and alternate descriptor/io_uring paths.
The filter uses only fixed stack buffers between fork and exec. Chromium's own sandbox
remains enabled, DNS resolution is disabled in the renderer runtime, and unsupported
isolation is unassessed without an unrestricted fallback.

Browser-wide Fetch interception covers dedicated/service workers as well as frames;
per-worker Fetch commands are not assumed to exist. Native Network events distinguish
fetch/XHR when available; the low-level shared class is explicitly reported as Fetch/XHR
when event ordering leaves the initiator unknown. Main document/frame/shadow forms and
links, history/hash routes, worker requests, registrations and socket attempts have
separate event attribution.
Normal returns, errors, cancellation and resource stops kill the process group and remove
the private profile. Abrupt process/host crash recovery remains M12.

States, interactions, events, HTTP attempts, response bodies, elapsed time, aggregate
CPU/RSS, subprocess count and profile storage are bounded. The independent watchdog
remains active while a caller waits (including pause/window callbacks), enforces the
shared deadline, and serializes one discovery renderer per Cumo process. RSS/profile
thresholds are observational guards, not hard cgroup memory or complete host containment.

The dedicated browser resource path supports up to 2 MiB per response and 8 MiB total
without broadening the existing static/protocol workflow ceilings. Failed requests,
transient retries, discarded bytes, cache replays, truncation and parser limits remain
visible. Browser states are fresh-run evidence; they are not static checkpoints or
persisted authenticated sessions.

References: [CDP Fetch](https://chromedevtools.github.io/devtools-protocol/tot/Fetch/),
[Target](https://chromedevtools.github.io/devtools-protocol/tot/Target/),
[Page frame/fragment metadata](https://chromedevtools.github.io/devtools-protocol/tot/Page/),
[Network](https://chromedevtools.github.io/devtools-protocol/tot/Network/) and the
[Linux seccomp documentation](https://docs.kernel.org/userspace-api/seccomp_filter.html).
Chromium's [browser agent](https://raw.githubusercontent.com/chromium/chromium/main/content/browser/devtools/browser_devtools_agent_host.cc)
and [dedicated-worker agent](https://raw.githubusercontent.com/chromium/chromium/main/content/browser/devtools/dedicated_worker_devtools_agent_host.cc)
expose different protocol domains; this implementation uses their public CDP interfaces,
without copying scanner or Chromium implementation code.

### M5 — Authentication and state machines

Shared ephemeral sessions, role scopes, token refresh, login assertions and journey replay.
Gate: login/expiry/CSRF/cross-origin/leak fixtures and restart behavior with no persisted
secrets. Build on existing web_assessment rather than creating unrelated credentials.

M5 session foundation implemented (2026-10-29); M5 is not complete:

- Reused `web_assessment::Role`, route expectations and comparisons. Its collector now
  uses the native complete HTTP parser and observed/pinned address instead of curl/DNS.
  The task's interface, exact host/port, proxy policy and TLS identity remain bound.
- Added a Store-owned, bounded in-memory registry. Only public session references and
  metadata are serializable. Programs, headers, cookie jars, token variables, assertions
  and bodies are runtime values. Restart does not restore them; missing references
  remain `not_tested`, independently of the explicitly separate anonymous control.
- Implemented exact-origin/path GET and explicit form/JSON POST login/refresh programs,
  hidden-input/JSON-pointer/header extraction, cookie rotation, bearer variables and
  success assertions. HTTP 200 alone, wrong markers and password forms cannot establish
  a ready session. Unsupported grammars, ambiguous tokens and failed identity checks
  remain unassessed. No path, field, credential or privilege is guessed.
- Implemented verified TLS with system roots or explicit public CA material before any
  session header/body is sent. Literal-loopback HTTP is the sole plaintext exception.
  Scope, current observations, expiry and revocation are checked before subsequent I/O.
  No redirect is automatically followed or proxy bypassed. Response framing completion,
  rather than a peer's connection close, determines a bounded HTTP response.
- Shared bounded operation counters cover login, refresh, identity assertions, collection
  and failed-response reserves. Origin throttling stops later attempts; mutation steps
  are not blindly retried. Revocation does not wait for an in-flight runtime mutex.
  Store shutdown/drop, source-task delete/rerun/stop and backup replacement revoke values.
- Added EN/TR desktop/mobile session controls to the existing role tool: create/assert,
  reference selection, refresh and concurrent revoke. Secret form inputs clear on submit;
  unavailable actions are disabled; public metadata is escaped. Raw roles remain usable.

M5 authenticated static discovery implemented (2026-10-29); M5 is still not complete:

- Fresh scan configuration accepts at most three unique public role/session references,
  one explicit HTTP(S) URL and its exact TCP port. Runtime access checks the original
  source observation plus the actual new task's pinned origin/IP/interface/subtree;
  source ownership is not transferred to the new task. Maintenance path-policy conflicts
  stop before private I/O without destroying the original ready session.
- Anonymous baseline and role contexts share absolute time, requests, pages, actual body
  bytes and unknown-byte reserves, including assertions, refresh and discarded responses.
  Fair per-context quotas leave room for later roles. Pauses never renew deadlines.
  Origin-level 429/503 backoff carries across contexts, including private maintenance.
  Origin metadata remains anonymous; no failed session falls back to anonymous coverage.
- Separate per-role frontiers/templates/API catalogs avoid cross-role reuse. Version-5
  page, API-response and finding identities include role/reference/generation. Refresh
  changes subsequent identities without relabeling earlier pages. Direct role routes stay
  query-free; crawler GETs require separate canonical query admission and cookie matching
  against the physical path. Retained evidence omits query values and private runtime data.
- Protected GET declarations can be discovered only with an explicitly selected live role
  and existing API GET opt-in; unknown security, required unbound inputs, mutation methods
  and invalid paths remain excluded. Responses are observations, not authorization proof.
  Denials and password forms require a second identity assertion without refresh before
  collection is accepted, distinguishing legitimate account pages from expired login pages.
- Static collection stays at 32 KiB. The HTTP session transport has a separate explicit
  up-to-2-MiB allowance, verified with a large pinned TLS fixture, without broadening normal
  native protocol ceilings. Encoded anonymous baseline bytes and unreadable authenticated
  response reserves share the allowance; neither becomes decoded-body analysis.
- EN/TR wizard controls load public workspace sessions or prepare a scan from the role
  panel without creating tasks/probing targets. Selected roles and budgets are preserved;
  browser/UDP/resume conflicts are disabled. Fresh references persist through task export,
  while runtime credentials do not. Missing references remain unavailable after restart.
- Earlier role evidence is explicitly historical/unassessed if a later attempt produces no
  authenticated page, with original assessment time/counters and latest-attempt limitations.
  This is bounded evidence retention, not the full crawl history/atomic persistence of M12.

M5 authenticated browser integration implemented (2026-10-29); M5 remains in progress:

- Connected selected references to isolated Chromium through the same pinned verified
  transport. Explicit resource bounds reach 2 MiB without changing other native ceilings.
  Anonymous discovery remains the default and all discovered non-GET requests/browser-added
  credentials remain blocked. Explicit maintenance is still a separate declared program.
- Each context has a fresh incognito profile, frontier, client storage and generation-bound
  GET cache. Browser version-3 states/events include generation and scoped digest evidence;
  parent version-5 validation links events to the exact retained HTTP page and rejects
  cross-role/context substitution. Existing anonymous formats keep zero/empty defaults.
- Identity assertions precede states, collections, cached reuse and DOM inventory. Changed
  source observations/revocation stop busy renderers. Absolute watchdog deadlines also use
  the earlier session expiry; pauses cannot create a new lifetime. Refresh invalidates the
  current renderer before any new-generation collection or old cached/DOM reuse.
- Added runtime-only explicit localStorage/sessionStorage seeds, including login-extracted
  variables. Cookie projection preserves observed HttpOnly/Secure/SameSite/path/expiry;
  imported raw cookie headers conservatively become HttpOnly. Native jar rotations/deletions
  synchronize before fulfillment; cached headers cannot roll client cookies backward.
- Shared browser states, interactions, events and sampled CPU quotas extend the existing
  joint page/request/body/deadline accounting. UI shows minima while preserving values,
  supports session+browser selection and retains UDP/resume conflicts. Preparation is offline.
- Fixed reentrant CDP reply loss exposed by cookie synchronization: completed outer command
  replies are bounded and retained by ID until their caller resumes. Passive response checks
  now describe authenticated contexts accurately instead of claiming no credentials were used.
- Added real Chromium gates for multiple roles, storage/cookie separation and rotation,
  100-KiB assets, cache reuse vs server expiry, refresh before new collection, busy-renderer
  revoke/source changes, denied storage initialization and no-secret export/import/reload/
  technical HTML. EN/TR UI and compiled stdio coverage accompany the integration; exact
  executed results are recorded in `docs/VALIDATION.md`.

Remaining M5 implementation and gates:

- Explicit mutation-aware replay is gated: every mutating step must declare
  `replay:"idempotent"` before the recorded `browser_login` program may be replayed
  (next ledger entry). Broader mutation-aware journey replay beyond that gate still needs
  explicit restoration semantics. Keep credentials, selectors, recordings and inputs
  runtime-only; do not infer login fields/privileges or forward arbitrary
  browser-added credentials/POSTs. Manually declared browser navigation is not this recorder.
- Investigate the intermittent repeated-refresh fixture failure seen while independent
  browser test processes overlapped. Its isolated rerun and final serial 92-test web suite
  passed without weakening assertions; public-report diagnostics were added. The first
  failure's cause remains unproven, so do not treat serial success as resource-pressure
  certification. See the explicit journey validation record.
- Extend real-framework authenticated journey, parser ambiguity and teardown fixtures to
  these explicit replay behaviors. Existing bounded
  state/cache tests are not evidence that arbitrary journeys or federation are supported.
- Broaden cookie/authentication interoperability only with explicit positive/negative fixtures.
  MFA/CAPTCHA and unsupported federation require operator-established state, not blind attempts.

### M6 — Input engine and candidate verification

Status: in progress (2026-10-30). Typed insertion points, syntax-aware query encoders, the
baseline/control/evidence verification ledger, conservative confidence states and the pure
rerun API are implemented for non-mutating GET query inputs. Confirmed detection, injection
families and differential detectors remain planned.

Typed insertion points, syntax-aware encoders, baseline/control cache, evidence hashes,
confidence states and rerun API. Gate: benign reflection never becomes confirmed XSS;
random response variation never becomes confirmed SQL injection or authorization bypass.

### M7 — Injection detector increments

Ship one family at a time (reflected context, SQL differential, traversal, template,
NoSQL/XML and scoped SSRF), each with a visible applicability/verification ledger. Gate:
positive, near-miss and negative fixtures; no shared broad exploit toggle; hard budgets.

### M8 — Authorization and workflow testing

Role/object matrices and bounded operation sequences with explicit expectations. Gate:
identical login/error pages cannot establish unauthorized object access; mutations require
approved test data and restoration results.

### M9 — Client-side verification

DOM source/sink instrumentation, postMessage, CORS browser feasibility and storage policies.
Gate: actual browser event/execution evidence, CSP/encoding negatives, per-role isolation.

### M10 — Artifact, dependency and cloud-context adapters

Unify existing HTTP inventories and package evidence with deduplication and applicability.
Gate: catch-all false positives, fabricated banners, sensitive document redaction and no
follow-up into advertised external infrastructure.

### M11 — Advanced HTTP and active protocol profiles

HTTP/2/3, cache/intermediary diagnostics and isolated advanced profiles. Gate: protocol
correctness fixtures, explicit resource ceilings, no production-default disruptive probes.

### M12 — Scale, retest and operational integration

Per-origin/global fairness, queue resume, partial reports, scheduled scans, finding retest,
CI quality gates, JSON/SARIF exports and remediation comparison. Gate: crash/restart,
parallel workspaces, stable finding identity and monotonic triage/event history.

### M13 — Competitive validation and release qualification

Publish a pinned fixture corpus and authorized application benchmark covering OWASP Juice
Shop/WebGoat/crAPI and purpose-built positive/negative modern-web fixtures. Compare equal
credentials, scope, budgets and test data with licensed competitor runs when available.
Measure route/input recall, per-family precision/recall, verified false positives, duration,
request/byte counts, authenticated depth and recovery. No parity release claim before
reproducible results; missing protocols and business-logic expectations stay visible.

## 7. Storage, API and UI integration details

M1 stores bounded per-service reports in Fingerprint, preserving old files through serde
optional defaults. Validate report size, enums, origin/location relationships, field names,
check rows and progress counters before save/import. Unknown versions must not be executed.
Do not use the 64-row native protocol ledger as an unbounded crawl database.

Advanced options snapshot the engine Config. UI has independent native-engine enablement,
page/depth/request ceilings and clear GET-only scope text; disabling Nuclei does not disable
this engine. Disabling vulnerability assessment disables this assessment engine without
altering mandatory web service identification. Review shows the effective configuration.

Assets show origin coverage, discovered surface and per-location checks with escaped text.
Findings reuse the existing review lifecycle. JSON/backup retain the typed report; HTML
reports include it with escaping. CSV findings keep stable evidence and location identity.
No report may call an interrupted, capped or unsupported assessment “clean”.

## 8. Test strategy and release discipline

- Unit: canonicalization, encoded attacks, authorities/ports, relative references,
  finite frontier, HTML raw-text/comment handling, forms and schema classification.
- Real loopback: TCP/TLS framing, redirects, loops, truncation, compressed/unsupported
  bodies, duplicate headers, request/byte/deadline limits and cancellation.
- Detector fixtures: positive + negative + near-miss + noisy baseline for every family.
- Integration: scanner lifecycle, Nuclei-off operation, scope/proxy policy, persistence,
  imports, export escaping and preservation of existing triage.
- Browser: EN/TR, desktop/mobile, dependencies, report rendering and task serialization.
- Regression: complete Rust suite, existing native HTTP/parser tests, UI contracts,
  Clippy with warnings denied, changed-file rustfmt and release/CLI checks as appropriate.
- Tests must never contact public target applications or create out-of-scope requests.

Do not introduce a new dependency until the concrete parser/browser/transport requirement
cannot reasonably reuse the current implementation. Broader HTML5/URL parsing and HTTP/2/3
may justify audited dependencies later; conservative M1 parsing is explicitly limited.

## 9. Sources consulted

- OWASP WSTG current methodology and test families:
  https://wstg.owasp.org/latest/2-Introduction/
  https://owasp.github.io/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/
- Vendor-documented crawler/browser capabilities:
  https://www.acunetix.com/vulnerability-scanner/javascript-html5-security/
- Vendor-documented authenticated API support:
  https://www.acunetix.com/support/docs/scanning-authenticated-apis/

Vendor references describe a target capability set; they do not validate Cumo coverage.

## 10. Implementation ledger · 2026-10-29

### M1 implemented

- `src/web_scanner.rs`: strict bounded Config/Report, timestamped origin coverage,
  deterministic request/page/depth/body/time/candidate limits, cancellation and explicit
  unsupported/incomplete states. No request is made when disabled or proxy mode is unavailable.
- `src/web_scanner/scope.rs`: exact origin and URL-seed subtree validation, canonical
  relative resolution, encoded/ambiguous path rejection and action/query navigation guards.
- `src/web_scanner/surface.rs`: conservative bounded HTML extraction, scoped link and
  form/input-name inventory, raw-text/comment suppression and script/WebSocket hints.
- Existing `native_http` complete-response/TLS parsing and `native_html` primitives are
  reused. Existing `native_http_workflows` cookie/header checks are exposed through a
  passive adapter; they are enhanced by per-page coverage rather than duplicated.
- Encoded/ambiguous bodies are explicitly unassessed, without an invented empty-body hash.
  OpenAPI/GraphQL advertisements do not imply operation scanning or vulnerability proof.
- `advanced.rs`, `model.rs`, `surface_api.rs`: additive validated configuration, TCP and
  assessment dependencies, explicit exclusion from the separate safe-scan profile.
- `fingerprint.rs`, `identification.rs`: bounded optional report storage and strict
  import/reload validation, including supported version and scoped redacted locations.
- `scanner.rs`: engine execution on observed web schemes when enabled, independent of
  Nuclei and extended native checks. Required service identification remains unchanged.
- Per-location findings reuse existing policy normalization. Origin/path/rule keys keep
  different locations and review histories separate. Identical legacy seed observations
  are not duplicated. Missing native-web coverage cannot automatically resolve an old
  finding; coverage-aware negative retesting remains M6/M12 work.
- Earlier reports omitted by an update of a surviving service are retained with their original timestamp and
  an explicit historical/unassessed label. Stopped tasks reject late writes through the
  existing task lifecycle; streaming partial-result persistence is deferred to M2/M12.
- `ui/app.js`, `ui/style.css`: explicit opt-in in Checks, dependency locks, limits,
  review/serialization, EN/TR labels, escaped per-origin/page/surface report and safe
  port re-analysis settings. The engine starts off for backward-compatible scan scope.
- `report.rs`: typed reports join escaped technical HTML exports. JSON/backup retain
  them through the existing serialization path; API import/reload round trips are tested.

### M1 validation

- `src/web_scanner/tests.rs`: 11 ordinary tests plus one separately enabled real TLS
  fixture, covering scope attacks, bounded crawl/loops, ignored forms/scripts, value
  omission, unsupported encodings, API hints, configuration, location identities,
  historical evidence, API create/export/import, malformed-import rejection and reload.
- Existing scanner append-triage and endpoint-retirement regressions also verify that absent native-web results
  do not falsely resolve an open finding.
- `tests/native_web_scanner_browser.cjs`: Nuclei-off preview/enqueue parity, dependency
  preservation, EN/TR, 1440/390 layouts including expanded report evidence, escaped
  hostile data and safe re-analysis options. All browser target/API traffic is mocked.
- `tests/native_web_scanner_cli_smoke.py`: compiled-binary strict config/limit checks,
  unsupported JavaScript flag rejection and restart persistence without scan workers.
- Final full-suite/build results are recorded in `docs/VALIDATION.md` after execution.

### M2 implemented · 2026-10-29

- `engine.rs` separates execution from configuration/report validation; `frontier.rs`
  owns deterministic admission, duplicate/query/template/depth limits and checkpoints.
  `policy.rs` handles path-prefix allow/deny rules and identifier/credential-key redaction.
  `discovery.rs` reuses the existing bounded namespace-aware XML parser for sitemap
  URL sets/indexes and implements bounded crawler policy selection/matching.
- Robots policy selects/merges Cumo groups or wildcard fallback, uses longest matches
  with Allow ties, and supports ASCII `*`/`$` rules. Unsupported encoded rules, malformed
  content, inaccessible policies and redirects stop application navigation. 404/410
  indicate an absent policy. This is deliberately narrower than full RFC 9309 behavior;
  cross-origin redirect following is excluded by Cumo scope, not treated as permission.
  See [RFC 9309](https://www.rfc-editor.org/rfc/rfc9309.html).
- Sitemap URL sets/indexes accept bounded explicit `loc` entries, reuse XML entity and
  namespace validation, reject DTD/ambiguous documents, deduplicate cycles and fetch at
  most four metadata documents per run. Application locations remain in the selected
  subtree; advertised hosts are never resolved or contacted. See the
  [sitemap protocol](https://www.sitemaps.org/protocol.html).
- Origin-root metadata reads are explicit opt-ins. Every request obeys path rules;
  excluded paths win. Enabling robots while excluding `/robots.txt` is a config error,
  not an implicit bypass. No metadata flag automatically broadens application scope.
- `rel=next/prev` HTML links join the same bounded frontier. Discovered query navigation
  starts off at zero; when enabled, per-path/parameter-set and endpoint-template caps
  bound variants. Sensitive/action-like parameters and unsupported values are not
  followed. Explicit query seeds preserve M1 behavior; values never enter reports.
- Default evidence masking removes numeric/opaque identifier segments and values after
  sensitive path keys. Operators can add keys and explicitly change ordinary identifier
  masking. Query values are always omitted. Redacted paths use identity hashes to keep
  distinct findings/locations apart; template counts remain visible without raw values.
- Soft-404 calibration uses two scoped missing-path GETs. Only equal complete nonempty
  HTTP-200 HTML signatures can mark a secondary page as a catch-all candidate. Such
  pages are retained with evidence but do not generate policy findings or expand links.
  Different/unstable controls do not prove anything about route existence or exploitation.
- HTTP 429/502/503/504 can use 0–2 configured retries. Every attempt counts against the
  original request/body/time budgets. Integer Retry-After up to two seconds is honored;
  unsupported/excessive values are not shortened. Final 429/503 defers remaining work.
  Transport/parser errors are not blindly retried because the current native adapter
  does not expose a trustworthy transient error classification.
- Version-2 reports add exact per-run candidate/admission/rejection/duplicate/limit,
  retry/failure/catch-all and continuation counters. Imported counters must reconcile
  with candidate outcomes and retained evidence. Scalar bounds are checked before
  arithmetic, including malicious `usize::MAX` byte/counter inputs. Version-1 reports
  remain readable and do not display invented historical M2 coverage.
- Finalized reports can retain a bounded continuation checkpoint. It stores safe
  query-free pending paths, seen-URL hashes, redacted templates and counts, and a strict
  origin/subtree/policy identity. Query-bearing/masked pending paths are omitted with
  counts; omissions carry into later runs so continuation cannot silently erase gaps.
- Config/preview/enqueue reject changed origins, query-bearing resume URLs, policy changes
  and malformed checkpoints before target resolution or TCP discovery. Continuations
  refresh selected origin-root metadata and controls under fresh per-run budgets and
  preserve global frontier deduplication. They are explicit new tasks, not auto-launched.
- The UI adds discovery/privacy/path/query/retry/budget controls, effective review details,
  EN/TR coverage display and **Prepare continuation**. That action fills a normal task
  form on one HTTP(S) origin/port, disables Nuclei for the prepared continuation and sends
  no request until preview/enqueue. Port re-analysis copies policy settings but clears an
  old continuation cursor, so re-analysis does not unexpectedly replay a resume operation.

### M2 validation

- `m2_tests.rs` covers robots group/rule semantics, hostile XML, recursive/cyclic/capped
  sitemaps, exact query/pagination offer counters, numeric path limits, identifier policy,
  matched/mismatched missing controls, Retry-After handling, private/scoped continuation,
  inherited omissions, old-report compatibility, API persistence and malformed/overflow
  rejection. All network peers are isolated loopback fixtures.
- Existing M1 tests remain in the targeted suite, including the separately enabled real
  pinned HTTPS fixture. Final aggregate: 2,079 Rust tests passed (50 ignored); all 28 targeted web tests,
  including real TLS, passed. Clippy, changed-file formatting, browser/contracts,
  release build and compiled-binary CLI checks passed; details are in `docs/VALIDATION.md`.
- Browser scenarios cover EN/TR, 1440/390, expanded policy/report layouts, parameter
  serialization, exact-origin continuation preparation without auto-queue, and report XSS
  escaping. Stdio smoke checks the compiled binary without launching scan workers.

### M3 implemented · 2026-10-29

Implemented a shared bounded contract model for OpenAPI 2/3 JSON, GraphQL introspection
and a documented SDL subset, WSDL 1.1/2.0 interfaces, and OpenRPC descriptions of JSON-RPC.
Reuse the OpenAPI parser for the existing ephemeral role/GET tool. Local references are
bounded/cycle-checked; remote references/imports are counted without fetching. Examples,
defaults and enums retain only type/presence/count metadata, never their values.

Passive contract inventory creates no extra requests. Additional GET discovery is an
explicit opt-in: only scoped concrete public OpenAPI GETs without required inputs can be
scheduled automatically; template paths need explicit matching concrete GET paths. Schema
servers and callbacks cannot expand scope. Existing crawler/path/robots/privacy/budget
checks stay authoritative. All other methods and protocol execution remain not assessed.
Track declarations, scheduling and actual observed responses separately; do not equate a
schema annotation or a successful GET with authenticated access or vulnerability proof.

M3 implementation details and acceptance evidence:

- `src/web_scanner/contracts/` is the common parser/model; `inventory.rs` records bounded
  documents, declarations and redacted concrete bindings. No auxiliary or third-party
  scanner source was copied and no dependency was added.
- New `POST /api/native/web-api/preview` parses at most 32 KiB offline, without acquiring
  the workspace lock. UI preview and explicit Apply are separate; neither creates a task.
  Up to four sanitized catalogs / 128 imported operations are persisted, not raw source
  documents. The existing role preview retains its prior 8 MiB envelope ceiling.
- Native request bodies use their existing 32 KiB framing ceiling. API inventory defaults
  to 64 operations (maximum 128), 16 documents and 1,024 summarized inputs per report.
  Each document retains at most 64 operations / 256 inputs, with omission counters.
  API JSON parsing uses bounded collections sufficient for 200 paths / 256 GraphQL types;
  existing native protocol-metadata parser limits remain unchanged.
- OpenAPI inventory includes methods, local refs, base/server path context, inherited
  security and input schemas. QUERY and `additionalOperations` in 3.2 remain declarations,
  never extra execution. Unknown/composed schemas and unresolved server variables are
  incomplete. Server origins are compared through canonical hashes, not contacted.
- GraphQL root fields/arguments/types, WSDL abstract interface operations and OpenRPC
  methods remain inventory only. No introspection/discovery query, POST, mutation,
  subscription, SOAP invocation, JSON-RPC notification/batch or remote import is sent.
  SDL extensions/directive definitions and full schema composition remain unsupported.
- Template paths bind only explicit query-free `api_get_paths`. Optional schema examples,
  defaults and enum members are never synthesized as values. Scope/path/action/robots/
  template/depth/byte/request/time limits remain authoritative.
- Reports distinguish not-assessed reasons, queued work and actual HTTP responses, with
  each concrete binding retained separately. Partial binding coverage cannot overwrite a
  prior observation or become full coverage. An observed API response requires a matching
  retained HTTP page during import/reload validation. No new vulnerability rule is inferred.
- Source and operation paths use the existing privacy policy. Raw matching paths exist
  only in the bounded run; explicitly supplied task configuration remains operator input.
  API-only pending jobs are excluded from continuation checkpoints because replaying them
  without the original contract/eligibility context would lose that boundary. They remain
  counted as omitted work; fresh scans can reapply a catalog. M12 may add typed API snapshots.
- The old role tool now uses this parser for eligible relative GET import and retains its
  complete typed catalog alongside explicit role checks. Its existing ephemeral session,
  transport and policy restrictions remain; no new login/session engine is claimed.
- New Rust fixtures exercise all five formats, Unicode SDL, ambiguous/duplicate/cyclic/
  remote refs, schema privacy, budgets, same-origin boundaries, conflicting declarations,
  robots, partial bindings, HTTP evidence integrity, offline workspace-lock independence,
  strict collection limits, and task export/import/restart/technical-report consistency.
- Browser contracts exercise EN/TR and desktop/mobile offline preview/apply, explicit GET
  configuration/review, escaped declaration/observation rendering and existing continuation.
  The compiled stdio test retains sanitized API config across restart without scan workers.
  Exact final commands/counts are recorded in `docs/VALIDATION.md`.

Parsing follows bounded subsets of [OpenAPI 3.2](https://spec.openapis.org/oas/v3.2.0.html),
[GraphQL introspection](https://graphql.org/learn/introspection/),
[WSDL 1.1](https://www.w3.org/TR/2001/NOTE-wsdl-20010315),
[WSDL 2.0](https://www.w3.org/TR/wsdl20/) and [OpenRPC](https://spec.open-rpc.org/).
JSON-RPC is transport agnostic; its [base specification](https://www.jsonrpc.org/specification)
does not establish an application-wide method inventory. This implementation consumes
explicit OpenRPC descriptions instead of guessing a universal discovery endpoint.

### M4 implemented · 2026-10-29

- Completed: isolated browser mode on `chromium.rs`, a cancellable bounded CDP event driver,
  immutable kernel egress restriction, independent watchdog, a native resource transport,
  engine graph/projection and strict report v4 validation. Default browser mode is off.
- Completed: client/history/hash navigation, bounded visible non-form link/button actions,
  native fetch/XHR attribution (with an explicit unknown shared class), same-origin
  frame/shadow inventories, worker HTTP, service-worker
  registration and WebSocket events. Browser-wide interception is required because worker
  targets do not all expose the page's Fetch domain. Browser headers and mutation methods
  are never forwarded; all actual HTTP passes existing scope/interface/robots/path/budget
  policy. Failed scope/profile/protocol/runtime paths do not permit direct browser I/O.
- Completed: canonical private locations and separate hash-route parameter names, DOM hashes
  instead of dumps, explicit cache replay vs network attempts, retry/byte/candidate budgets,
  omitted states/events, CPU/RSS metrics and HTTP evidence linkage. Secret marker values
  are absent from reports/exports/HTML; explicit operator target/config input is separate.
- Completed: EN/TR desktop/mobile controls, review, source/outcome labels and state/event
  evidence. A static checkpoint disables browser selection; a body budget above 1 MiB
  locks browser mode until the budget is reduced. Values are not silently overwritten.
- Completed runtime fixtures: React **19.3.1**, Vue **3.5.44**, Angular **22.2.3**, with
  real locally bundled application code (223,874 / 64,877 / 973,347 bytes). Worker fetches
  are actually collected, and out-of-scope canary listeners receive no connection. Local
  fixtures also cover CSP, encoded/ambiguous bodies, redirects, robots/path policy, event
  floods, CPU/memory/deadline stops, cancellation/profile deletion, retry exhaustion,
  large-API parser limits, hash routes, malformed imports and workspace/HTML round trips.
- Completed kernel/driver fixtures: Internet socket denial with AF_UNIX preserved, inherited
  restrictions after exec, rejected filter setup without fallback, independent deadline
  while the owner waits, sparse-file/profile bounds, real JavaScript/CDP and old screenshot/PDF
  behavior. Tests here run on Linux x86_64; aarch64 constants have no hardware certification.
- Test-only pinned dependencies are under `tests/fixtures/web-browser`; runtime Cargo
  dependencies and lockfile are unchanged. Reproduce real framework fixtures with:

```sh
npm ci --prefix tests/fixtures/web-browser --ignore-scripts
node tools/build-web-browser-fixtures.cjs /tmp/cumo-web-framework-fixtures
CUMO_WEB_FRAMEWORK_FIXTURES=/tmp/cumo-web-framework-fixtures cargo test --offline --bin cumo web_scanner -- --include-ignored --test-threads=1
cargo test --offline --bin cumo chromium:: -- --include-ignored --test-threads=1
```

- Deferred: authenticated login/session replay and forwarded credentials (M5), DOM exploit
  execution proof and message/storage semantics (M9), advanced transports/profiles (M11),
  and atomic live browser/session restoration after stop/crash (M12). M4 inventories those
  advertisements but does not claim their vulnerability coverage. Encoded response decoding
  and full modern contract grammars remain unsupported; the 32 KiB API parser bound is
  explicit even when a larger HTTP resource is collected. No external schema host is fetched.
- Deferred validation: commercial-scanner recall/throughput comparisons remain M13.
  Framework/canary fixtures are isolated; no public application or competitor was scanned.
  Final build/test counts and release/CLI results are recorded in `docs/VALIDATION.md`.

### M5 in progress · 2026-10-29 · Session foundation

Completed in this increment: `web_sessions` runtime/model/jar/program/API modules,
Store lifecycle ownership, native verified credential transport, existing role-tool
integration, public-only report validation, EN/TR controls and controlled HTTP/TLS/UI/CLI
fixtures. Runtime Cargo dependencies and `Cargo.lock` are unchanged.

The static integration increment adds authenticated discovery through `web_scanner::authentication`,
`web_sessions::crawl` and native transport allowance/accounting. It implements fresh-task
reference admission, shared budgets, isolated static contexts, generation-aware response/API/
finding evidence, protected GET eligibility, history retention and EN/TR wizard integration.
Controlled HTTP/TLS, workspace/export/import, UI and compiled stdio fixtures cover the new
behavior; exact executed checks are recorded in `docs/VALIDATION.md`.

The browser integration increment connects the same references/accounting to fresh isolated
renderers and runtime client storage/cookie projection. Scoped browser evidence, shared
state/interaction/event/CPU budgets, live cache assertions and no-secret persistence gates
are implemented.

The refresh restart increment adds a coordinator that destroys the old renderer and starts
a fresh process/profile at the scoped seed with current variables, cookies and storage.
State/event/interaction/CPU/HTTP/body/time allowances, unique path/query/template limits
and original session expiry remain cumulative. Pending admissions survive; caches/DOM and
catch-all baselines do not cross generations. Version-3 context summaries retain generation,
state offsets and counters; imports validate them without changing earlier evidence. An
expired/revoked source, origin backoff or exhausted budget leaves explicit unassessed work.
The previous renderer cannot schedule actions after a refresh during DOM acceptance.
Controlled Chromium gates cover cache/non-cache refresh, budget exhaustion, repeated refresh,
catch-all rebaselining and refresh during snapshots. Real React/Vue/Angular fixtures cover
hydration, client routing, cookie/storage replacement and denied cross-origin/mutation
requests across refresh. A paused fresh renderer retains the original TTL and cannot accept
a post-expiry DOM. Exact validation results are recorded in `docs/VALIDATION.md`.

The explicit private journey increment adds runtime-only `browser_journey` inputs to existing
session creation, with one to six typed navigation/click/fill actions and initial/per-step
URL/DOM checkpoints. Unique rendered CSS targets support bounded same-origin frames/open
shadow roots. Native identity checks precede/complete primitives and checkpoint acceptance.
Scope/robots conflicts, ambiguous/hidden/unsupported targets and shared limits stop work
without generic-interaction substitution. Input values resolve from literals/login variables;
their aggregate bound is checked before execution. Browser mutations remain blocked.
Fresh contexts replay from checkpoint zero with current variables, retaining old-generation
prefix evidence separately. Browser version-4 outcomes validate checkpoint/state/context
linkage without serializing private instructions. Session JSON, public counts and EN/TR
coverage reuse existing interfaces; controlled DOM/framework/import/UI gates accompany them.

The multi-role allowance increment adds explicit Bounded/Workflow profiles. Bounded retains
8-state/16-interaction/64-attempt ceilings and default serialization; Workflow permits
32/32/256 with unchanged 30-second/20-CPU-second/8-MiB/32-page boundaries. A runtime allowance
plan reserves declared state/interaction/native-request needs for later roles, distributes
spare quota and reclaims unused allowance from actual counters. Public scalar counts and
EN/TR shortages expose requirements without private instructions or coerced inputs. Profile
caps/keyboard locks and profile-tagged oversized evidence are validated. Declared Workflow
steps use their program bound independently of discovered recursion depth. Gates cover
unequal 6/1/5-step roles at exact 16-state/91-request/12-interaction totals, shorter partial
budgets, and fresh-generation replay retaining 14 states without old evidence relabeling.
Executed validation results are recorded in `docs/VALIDATION.md`.

M5 remains in progress: operator-driven browser login recording with explicit verified
replay is implemented and gated, while general mutation-aware replay and the remaining
general mutation-aware replay gap needs its own lifecycle gate. URL/DOM
checkpoint matching is not server-side transition, authorization or vulnerability proof.

### M6 in progress · Typed insertion inventory · 2026-10-30

- Added `src/web_scanner/checks.rs` with `Placement` (query/form) and `Insertion`
  (`name` + `placement`). A shared `inventory` helper derives the bounded, deduplicated
  input-name list and its typed rows from one observed surface, so a typed row can never
  name an input the retained surface does not contain.
- `Surface` gained an additive, optional `insertions` list populated at every surface
  creation site (page query references, page-job queries, HTML forms including their action
  query names, and isolated-browser forms). Static script/websocket and API
  advertisements keep an empty list because they are not executed.
- Report validation rejects more than 64 rows, unsorted/duplicate rows, invalid names and
  any row whose name is absent from the retained `inputs`. Older reports without the field
  remain readable; no version bump or counter change was needed.
- The existing asset report renders placement labels (`name (query)` / `name (form)`) with
  the established escaping and EN/TR strings. No request, probe, finding or confidence
  state is added by this increment; it is an inventory only.
- Validation: full ordinary Rust suite (2,150 passed, 0 failed, 119 ignored), new unit and
  loopback regression tests, Clippy with warnings denied, rustfmt and the 77-view UI
  contract. See `docs/VALIDATION.md`.

### M6 in progress · Query verification ledger · 2026-10-30

- Added `reflection_checks` (default false) and `max_reflection_checks` (default 2, 1..8) to
  `advanced.web_scanner`. Both are omitted from serialized configuration at their defaults,
  so disabled wire output and report shape remain unchanged. Enabling requires the native
  scanner, anonymous fresh discovery (no sessions/checkpoint) and at least
  `1 + 3 * max_reflection_checks` requests plus `32768 * (max_reflection_checks + 1)` bytes.
- Added `src/web_scanner/verification.rs`: a narrow percent-encoder, unique per-candidate
  benign markers, a pure baseline/control/test `evaluate`, bounded `Verification` rows and
  a pure `Row::reassess` rerun API. Reflection is only `unconfirmed`; unstable controls and
  unexplained differences are `inconclusive`; missing/encoded observations are `unassessed`.
  `Confidence::Confirmed` has no producer and report validation rejects it.
- `engine.rs` runs at most the configured number of candidates after native discovery. Each
  candidate issues one baseline, control and test GET through the existing complete-response
  transport with the same pinned endpoint, scope, path/robots policy, deadline, cancellation
  and request/byte budgets. No redirect is followed; no form/body/header/method/origin/DNS
  change occurs. Probe requests and bytes increment maintenance and unknown-byte counters;
  skipped candidates are counted in `omitted`.
- `Report` gained an additive optional `verification` section (serde default, no version
  bump). Validation bounds rows/names/hashes/counts, enforces the outcome/confidence mapping
  and keeps byte/counter reconciliation exact. Older reports remain readable and byte output
  is unchanged when the option is disabled.
- UI adds a dependency-locked opt-in checkbox and 1..8 limit, ignores it for sessions or a
  static checkpoint, and renders escaped EN/TR outcome/confidence rows and evidence hashes.
  `docs/DETECTION.md` and `docs/FEATURES.md` document limits and non-confirmation rules; no
  XSS/SQLi detection is claimed.
- Validation: new encoder/ledger unit tests and deterministic loopback fixtures (reflection
  stays unconfirmed, identical responses are not reflected, unstable variation is
  inconclusive, budget/cancellation omissions, encoded bodies unassessed). See the final
  task report for exact commands and results.

### M7 started · Reflected HTML markup family · 2026-10-30

- Added an independent `markup_checks` opt-in (default false) and `max_markup_checks`
  (default 2, 1..4). It shares no broad exploit toggles with `reflection_checks` and
  requires enabled anonymous fresh native discovery with
  `1 + 4 * max_markup_checks` requests and `32768 * (max_markup_checks + 1)` bytes.
- Added `src/web_scanner/markup.rs`. Each eligible typed GET query insertion point gets a
  matched baseline/control pair and two independent probe values of the form
  `<cumo-probe-<hex>></cumo-probe-<hex>>` with no attributes, scripts or event handlers.
  A row is `confirmed` only when both control observations are complete and identical,
  neither contains a probe payload, both tests are complete with the baseline status and
  exact payload bytes, and a conservative HTML scanner places every occurrence as
  balanced element markup. Escaped, attribute/quoted, script/style/raw-text, comment,
  CDATA, unstable, incomplete and single-marker cases stay unconfirmed or inconclusive.
- `Report` gained an additive optional `markup` section with no version bump. Validation
  bounds rows/counters, requires in-scope canonical paths and hashes, recomputes the
  outcome/confidence mapping from stored observations and rejects forged confirmed rows.
  Maintenance counters reconcile with the exact byte totals; markup and verification
  sections may independently justify maintenance traffic.
- A confirmed row means reflected HTML element markup only. Titles, evidence, limitations,
  docs and UI state that script execution was not verified and make no XSS, SQL injection
  or other vulnerability claim. Payloads and response bodies are never serialized.
- Confirmed rows become low-severity `web_reflected_markup` findings with stable
  origin/path/input identity, a CWE-79 reference and no payload/body evidence. The web
  findings workspace classifies them as Cumo web checks; existing triage/history keying by
  `rule_id` is preserved.
- UI adds a dependency-locked default-off control, a 1..4 limit, resume/session locks,
  escaped EN/TR ledger rows and finding visibility. `docs/DETECTION.md` and
  `docs/FEATURES.md` document the exact rule, budgets and non-XSS caveat.
- Validation: focused unit tests for the encoder/classifier/ledger plus deterministic
  loopback fixtures (raw markup confirmed, escaped and attribute near-misses, missing
  marker, unstable controls, one-of-two confirmation, budget/cancellation omissions,
  forged import rejection, disabled parity and finding identity/triage). See the final
  task report for exact commands and results.



Added a dedicated main-navigation register for existing first-party and Nuclei web findings,
using a derived `/api/state` context projection rather than duplicating persistent findings.
Explicit web checks, rule matcher semantics/snapshots and observed HTTP context determine
membership; bare port numbers/title keywords do not. Source/type/task/severity/status/
confidence/search filters, mobile records, pagination, escaped CSV and original-ID triage
reuse the current UI and review flow. Engine matches remain independent observations.
This supplies the requested consolidated interface alongside M5 and future M12 reporting;
it does not mark unfinished engine/replay milestones complete. Validation is recorded in
`docs/VALIDATION.md`.

### M5 in progress · Mutation-aware replay gating · 2026-10-30

- `browser_login` program steps accept a `replay` field (`undeclared` default,
  `idempotent`). Only a `Submit`, or a `Click` carrying a permit, may declare it;
  non-mutating steps reject it. `Program::replayable()` is true only when every mutating
  step is explicitly declared idempotent.
- Explicit replay is refused with a fixed message before the runtime lock and before any
  request is sent. Creation-time execution and the live recorder are unchanged; programs
  without the declaration remain create-only. Public metadata is unaffected.
- Validation: new deterministic tests cover default refusal, declared replay, partial
  declaration refusal and malformed declarations, plus a real isolated-Chromium gate
  verifying a declared-idempotent replay in a fresh renderer. Exact executed results are
  recorded in `docs/VALIDATION.md`.

### M12 started · Finding recheck and remediation comparison · 2026-10-30

- `Finding::record_recheck` appends a bounded history event (hashes/counters only, 64-event
  cap) without rewriting `status` or the original evidence: a passing recheck cannot erase
  prior proof, and triage stays monotonic across every lifecycle state. A fixed
  `recheck` history action is accepted on import.
- `POST /api/finding/recheck` re-evaluates one recorded finding against its recorded
  location using the existing verification transport and `scan_policy::check`. It refuses a
  missing finding, a missing observation and an in-flight verification; every completed
  attempt appends a new event, so a repeated request is idempotent-safe and never drops
  earlier evidence. Transport failure becomes `inconclusive` with a bounded error class.
  No scan is started, no new target is contacted and no credential is used.
- `GET /api/tasks/remediation?baseline=&current=` returns a deterministic remediation view.
  `classify_remediation` and `classify_finding_history` are pure (no clock) and label each
  finding `new`/`persistent`/`changed`/`remediated`; a different scope never claims a
  removal. The remediation CSV/report chapter gains an escaped `Recheck` column.
- Validation: 20 comparison tests, 7 recheck tests, 6 remediation tests, 47 API tests and
  the full ordinary Rust suite (2,239 passed, zero failed). Exact executed results are
  recorded in `docs/VALIDATION.md`.

### M12 started · SARIF export · 2026-10-30

- `src/sarif.rs` builds a deterministic SARIF 2.1.0 document from workspace findings with
  stable task/finding ordering, conservative severity mapping, deduplicated rule
  descriptors and bounded/redacted text fields. Secrets, passwords, tokens, cookies and
  control characters never appear.
- `GET /api/export/sarif` exports all tasks; `GET /api/export/sarif/{task_id}` scopes to one
  task or returns a clear error. The route is read-only and never starts a scan or network
  request. Existing `/api/export` output, models and backup formats are unchanged.
- Validation: 9 unit tests (ordering, severity, rule dedup, redaction, bounds, scoping) and
  the existing API export tests. Exact executed results are recorded in `docs/VALIDATION.md`.

### M7 started · Traversal, template, NoSQL/XML and SSRF families · 2026-10-31

- Four independent opt-ins (`traversal_checks`, `template_checks`, `nosql_checks`,
  `ssrf_checks`, default off; `max_*_checks` 1..4) with the same anonymous/fresh/budget
  rules and the same non-mutating GET query probe loop as the markup/SQL families.
- Confirmation rules: traversal needs one stable known sensitive-file signature in both
  independent tests with one body hash; template needs the evaluated `49` token in both
  tests with no raw probe echo; NoSQL/XML needs one stable bounded error-class signature
  absent from controls; SSRF needs one stable bounded metadata-endpoint fingerprint while
  never sending any external request. Echo, a single matching test, unstable controls,
  login/error pages and incomplete/encoded responses never confirm.
- Each family has an additive, strictly validated `Report` section that recomputes
  outcome/confidence from stored observations and rejects forged confirmed rows. Confirmed
  rows become one low-severity finding with a stable origin/path/input identity and a
  CWE-22/1336/943/918 reference plus an explicit "not verified" caveat. Payloads, matched
  text and response bodies are never serialized.
- UI: independent default-off controls, 1..4 limits, dependency locks and escaped EN/TR
  ledger panels for each family. Validation: 263 web-scanner tests including deterministic
  loopback fixtures for every confirmation and negative condition, Clippy with warnings
  denied, rustfmt, JavaScript syntax and the 77-view UI contract. Exact executed results
  are recorded in `docs/VALIDATION.md`.

### M7 started · SQL error-signature family · 2026-10-30

- Independent `sql_checks` opt-in (default false) and `max_sql_checks` (default 2, 1..4)
  with no shared broad exploit toggle and the same anonymous/fresh/budget rules as the
  markup family. Traversal, template, NoSQL/XML and SSRF families are recorded in the next
  ledger entry.
- For eligible typed GET query insertion points the engine sends a matched baseline/control
  pair and two syntactically inert SQL-metacharacter probes through the existing pinned
  transport, scope, robots, path, budget, cancellation and maintenance counters. No
  time-based, boolean-blind write, stacked-query or DDL/DML payload is ever sent.
- Confirmation requires complete identical baseline/control without any probe payload,
  two complete tests on the baseline status whose bodies are byte-identical to each other
  and that share one bounded database error-class signature absent from the controls.
  Echoed input, a single signature, unstable controls and incomplete/encoded responses
  stay unconfirmed or inconclusive. Payload echo alone is never evidence.
- A confirmed row means a stable SQL error-signature reflection for a query input, not
  injection or data access. Confirmed rows become low-severity `web_sql_error_signature`
  findings with CWE-89 and an explicit injection-unverified caveat. Payloads, matched text
  and response bodies are never serialized.
- Validation: full ordinary Rust suite, the real `web_scanner` suite with rebuilt framework
  fixtures (163 passed), deterministic loopback fixtures for the confirmation conditions
  and their negatives, Clippy with warnings denied, rustfmt, JavaScript syntax and the
  77-view UI contract. Exact executed results are recorded in `docs/VALIDATION.md`.

### M10 implemented · Product evidence deduplication and applicability · 2026-10-30

- `identification::dedup_product_evidence` merges duplicate claims that share one canonical
  (vendor, product, version, source-family) tuple, keeping the strongest evidence class and
  a bounded contributing-source list. Different versions are never merged, a missing version
  is never invented, and version candidates stay distinct from exposure observations and
  applicability/`exact_version` records.
- Conflicting versions across independent sources produce two records with
  `version_status=conflicting`, `confidence=inconclusive` and no resolved version. A
  catch-all/soft-404 claim never opens a product record on its own. A product claim from
  only `Server`/`X-Powered-By` stays `observed_negotiation` with low confidence and is not
  verified.
- Policy-aware credential-key/identifier redaction masks sensitive path segments in the
  deduplicated inventory; document bodies and secret values are never retained. Advertised
  external hosts/URLs remain evidence strings and are never contacted or added to targets.
- `Fingerprint.product_inventory` is additive (`serde` default, skipped when empty), so old
  workspace files load unchanged. Validation bounds the new field.
- Validation: 22 identification tests, 12 fingerprint tests, 1 check-catalog test and the
  full ordinary Rust suite (2,252 passed, zero failed). Exact executed results are recorded
  in `docs/VALIDATION.md`.

### M11 started · HTTP/2 ALPN capability · 2026-10-31

- `src/native_http2.rs` performs one bounded read-only ALPN probe per HTTPS endpoint when
  extended checks are enabled: offers `h2`/`http/1.1`, records the selection and closes
  without sending application bytes. Plaintext is `not_applicable`; failure/cancellation is
  `unassessed`; an `h2` selection is `http2_capable_unassessed`. HTTP/1.1 framing is
  never permitted on an `h2`-negotiated or unassessed socket, and the guard is recorded in
  the observation.
- The `info` observation (`native-http2-alpn`) carries only the negotiated label and
  counters. HTTP/2 request framing, HPACK, streams and HTTP/3 are not implemented;
  `docs/HTTP2.md` states that `unassessed` is not support and that no silent downgrade is
  allowed.
- Validation: 6 native_http2 tests including a real openssl/python TLS fixture
  (h2-negotiated fixture classifies `http2_capable_unassessed` with no application bytes;
  h1-only fixture classifies `http1`), plus the scanner/web-scanner suites. Exact executed
  results are recorded in `docs/VALIDATION.md`.

### M11 started · Cache and intermediary diagnostics · 2026-10-30

- `native_http_workflows` gained four bounded read-only analyzers: cache-key shape from
  `Vary` plus cache/validator headers, an authorization-boundary indicator for `Vary: *`
  or missing `Vary` while shared-cache admissible, an inconclusive row for ambiguous
  security-relevant response headers (never a value pick), and host-header handling that
  compares one pinned-peer `Host:` request against the default host only when the operator
  declared virtual hosts.
- All rows are conservative `risk_indicator`/`info` observations with labels, counters and
  12-hex body-hash prefixes only; no bodies, cookies or header values are retained. No new
  request method, body, origin or DNS lookup is introduced, and the existing cookie/header/
  CORS analyzers are byte-identical.
- Production wiring passes `advanced.http_virtual_hosts` to the extended workflows. The
  HTTP/2, HTTP/3 and isolated advanced-profile halves of M11 remain planned.
- Validation: 15 workflow tests (cache-key shapes, boundary indicators, ambiguous headers,
  host-header with/without virtual hosts and identical/distinct bodies, bounded rows and
  secret absence) plus the unchanged passive-adapter tests. Exact executed results are
  recorded in `docs/VALIDATION.md`.

### M12 started · CI quality gate runner · 2026-10-30

- `tools/validate.sh` is a deterministic, offline validation runner (`set -euo pipefail`)
  with one summary line per step and a final `VALIDATE_OK`/`VALIDATE_FAILED`. Steps:
  changed-file rustfmt, clippy with warnings denied, the ordinary Rust suite, `node --check`
  over `ui/*.js` and `tests/*.cjs`, the 77-view UI contract, the fixture-gated real web
  scanner suite and `tools/generate_poc_rules.py --check`. Every step is skippable with
  `VALIDATE_SKIP_*`; `VALIDATE_FORCE_FAIL=<step>` injects a failure for contract tests.
- `tests/validation_runner.cjs` asserts the exit/summary contract, the skip/force-fail
  behaviour and offline self-containment (no curl/wget/npm-install and no reads outside the
  repository). `docs/CI.md` documents the step list, env flags, fixture-gated stage, the
  offline guarantee and a vendor-agnostic CI snippet. The runner executes no live scan and
  contacts no external host. Playwright browser suites and ignored Rust fixtures remain
  outside the runner and are documented as such.

### M13 started · Pinned fixture corpus · 2026-10-30

- `tests/fixtures/web-corpus/` holds 24 synthetic, local-only cases (12 topics × positive/
  negative) across six WSTG families: reflected markup, SQL error signature, cookie policy,
  security headers, CORS configuration, CSP presence, client storage exposure, postMessage
  origin handling, source-map advertisement, service-worker advertisement, robots/sitemap
  advertisement and a soft-404/catch-all case. `manifest.json` records a stable id, family,
  topic, polarity, expected observation and file list. All hosts are `.test`, with no
  credentials, no vendor branding and no real application code.
- `tools/build-web-corpus-fixtures.cjs` derives a hashed `corpus.json` into a caller-chosen
  output directory, offline and refusing to write outside it.
  `tests/web_corpus_manifest.cjs` validates schema, file existence, SHA-256 integrity,
  positive/negative coverage per claimed family, the absence of credential-like markers and
  the builder's offline self-containment. `docs/COMPETITIVE.md` documents the layout and
  states explicitly that no competitor run has been performed, no public application
  (Juice Shop/WebGoat/crAPI included) has been scanned, route/input recall and per-family
  precision/recall have not been measured, and no parity or completeness claim is made.
- The competitor-comparison half of M13 remains unavailable: no licensed competitor is
  available and scanning public applications is out of scope for this project.

### M8 started · Role/object authorization expectations · 2026-10-30

- Independent `authorization_checks` opt-in (default false) and `max_authorization_checks`
  (default 2, 1..8) with an explicit operator-declared expectation list: a scoped
  query-free path, `allowed_roles`/`denied_roles` among the selected session roles and an
  optional success marker. Nothing is inferred and no object id is guessed; the path must
  be a retained GET surface for the selected origin. Valid only with at least two live
  session references and no static checkpoint.
- Each (expectation, role) pair sends at most one bounded GET through the existing
  authenticated transport with the pinned endpoint, scope, robots, path policy, budgets and
  cancellation. No POST, mutation, new origin or DNS lookup.
- Classification is strict: a declared-denied role meeting a login form, 401/403 or a
  retained login-page marker is `denied_observed`. A complete 200 whose body differs from
  the anonymous/login baseline AND matches the declared success marker is
  `unexpectedly_allowed` (an expectation violation). Response similarity alone is never
  evidence: identical login/error pages, identical bodies to the anonymous baseline,
  redirects to login and incomplete/encoded responses stay `inconclusive`/`unassessed`.
  A missing success marker stays `unassessed`, never a violation.
- A violation becomes one `web_authorization_expectation` finding with a stable
  origin/path/role identity, `unexpectedly_allowed` at medium severity (CWE-285) and
  `unexpectedly_denied` at low severity (CWE-862), each stating it is an expectation
  violation for a declared role/object and not proof of data access or privilege
  escalation. No body, secret, cookie or session id is retained. BOLA/IDOR, mass assignment
  and workflow-ordering tests remain planned for the M8 continuation.
- Validation: 14 unit tests, 8 deterministic loopback integration tests, full ordinary Rust
  suite (2,285 passed, zero failed), Clippy with warnings denied, rustfmt, JavaScript syntax
  and the 77-view UI contract. Exact executed results are recorded in `docs/VALIDATION.md`.

### M9 started · postMessage and client-storage observations · 2026-10-30

- The inert isolated-browser instrumentation now records `message` events: the observed
  `event.origin` shape (`same-origin`, `opaque`, `cross-origin-<host>`) as runtime origin-check
  evidence, and only a structural shape of `event.data` (kind and bounded top-level key
  names). Values are never transmitted or retained. Workers are covered with the same inert
  binding; a CDP failure yields an explicit `unsupported`/`unassessed` row rather than a guess.
- After each state the driver enumerates `localStorage`/`sessionStorage` **key names only**
  (bounded to 16 per area with an omitted counter). Credential-style key names are masked to
  `[credential]` and no value is ever read.
- `browser::Report` gained additive `postmessage` and `storage` sections (serde default,
  skipped when empty, so the disabled path is byte-identical) with hash-recomputed
  validation that rejects forged or out-of-bounds rows. There is no confirmed vulnerability
  state: a handler that accepted a message without an observed origin check is an
  `unconfirmed` indicator, and a present storage key is an `unconfirmed` storage-exposure
  indicator only.
- The Bridge now delivers those rows into the retained browser report. Validation: 16
  chromium tests, 7 browser tests and the full ordinary Rust suite (2,285 passed).
  Exact executed results are recorded in `docs/VALIDATION.md`.

### M13 started · Acunetix/Invicti capability comparison · 2026-10-31

- Reviewed the publicly documented capabilities of Acunetix (now Invicti Web + API):
  DeepScan/SPA crawling, Login Sequence Recorder, authenticated API scanning, AcuSensor
  IAST, AcuMonitor out-of-band verification, scan profiles, integrations and reporting.
- `docs/ACUNETIX-COMPARISON.md` maps each documented capability to Cumo's implemented,
  partial or absent state with module evidence, and groups the gaps into P1 (exploit-based
  XSS/DOM proof, SQL differential and non-error families, BFLA/mass assignment, stored XSS,
  command/LDAP/XPath/XXE/CRLF, report packs), P2 (out-of-band callback infrastructure,
  IAST/agent sensor, native issue-tracker/CI/WAF integrations, Postman/WADL/gRPC import,
  shadow-API discovery) and P3 (SAST/SCA/secrets/IaC/container, SaaS/distributed/SSO,
  agentic/AI pentesting, reputation feeds).
- This is a documentation review only. No competitor product was executed, no measured
  recall/precision/speed is reported, and vendor marketing figures are explicitly marked as
  unverified. No parity or completeness claim is made.

### M13 started · Offline comparison harness · 2026-10-30

- `tools/compare-scanners.cjs` computes the M13 measurement dimensions (per-family
  agreement, and recall/precision only when every row declares `expected`) from two
  operator-supplied report files. It refuses to run without real input, never invents a
  metric, and never contacts a network or invokes a scanner binary.
- `tests/compare_scanners.cjs` asserts the contract: agreement/recall only with declared
  expectations, explicit refusals for missing or malformed input, deterministic offline
  output, and no network or scanner invocation. `docs/COMPETITIVE.md` documents the row
  schema and lists exactly what a real competitor run would still require.
- The harness stays idle until a licensed competitor installation and an authorized target
  exist. No comparison has been run and none is claimed. Closing that gap requires a
  licensed Acunetix (or other competitor) installation the operator may execute plus an
  authorized target under equal credentials, scope, budgets and test data — none of which
  this environment provides.

### Remaining milestones and concrete limitations

M5 is in progress; M6 is in progress; M7 has begun (markup and SQL error-signature);
M8–M9 in progress (first increments implemented); M10 implemented; M11 in progress (HTTP/2-3 remaining); M12 in progress (SARIF, recheck, remediation comparison, CI runner); M13 in progress (fixture corpus published; competitor comparison unavailable);
M12 in progress (SARIF, recheck, remediation comparison). Explicit login/refresh and role-tool sessions
exist, including bounded authenticated static/browser discovery and an operator-driven
live login recorder with verified replay and declared token/header/body interoperability;
injection detector families beyond reflected markup, authorization workflows,
client-side execution proof, advanced protocol semantics and competitive benchmarks still
require the remaining session and control infrastructure. Typed query/form insertion
inventory and a conservative baseline/control/test ledger exist. The only confirmed state
in the engine is reflected HTML element markup on a GET query input, which is an HTML
injection indicator and not script-execution proof; no other confirmed vulnerability state
is produced.

M1 established static GET discovery; M2 added metadata/query controls; M3 added API
inventory and M4 adds optional isolated JavaScript execution. This is not an Acunetix-equivalent
scanner. Generic discovery does not submit forms or verify injections,
follow action-like discovered links, decode compressed bodies, fetch external hosts/schema
references or bypass a configured proxy. HTML/URL and robots parsing remain conservative.
Identifier masking is policy/shape-based, not universal secret or PII recognition.

Continuations operate on checkpoints from finalized bounded runs. Saving a live frontier
on every page, user stop or process crash is deferred to M12 because it requires atomic
workspace streaming and late-write lifecycle coordination; stopped tasks still reject late
writes. Changing discovery/privacy policy requires a fresh scan. Query/masked candidates
cannot be reconstructed from stored evidence. Counter/candidate limits can end continuation
and report that work as omitted, without claiming complete application coverage.

Unauthenticated TLS observation reuses the existing inventory transport; no certificate
trust or authenticated-access conclusion follows. The scheduler retains existing catalog
readiness requirements. No competitor-parity, vulnerability-recall or production-throughput
measurements have been performed. Those remain M13 acceptance gates.

### M5 in progress · Explicit isolated browser login dependency

Added a private finite `browser_login` program to session creation, reusing typed
locator/input primitives and the existing isolated Chromium driver. Explicit form or
flat-string JSON POST permissions validate exact paths, field sets and optional fixed
values. Permission windows are one-use, worker requests are excluded and ambiguous
mutation outcomes are never retried. The native transport remains the authority for
TLS, address/interface pinning, exact-origin cookies, budgets and cancellation. A final
protected native GET still determines session readiness after renderer teardown.

This supplies the transport/replay prerequisite for the live recorder below; it does
**not** complete general mutation-aware journey replay. Declared login/refresh steps can
carry bounded custom authentication headers, browser-login submit steps can extract
declared bearer tokens, and POST permits accept nested typed JSON or plain-field
multipart bodies (next entries). Ordinary discovery and read-only journeys do
not gain POST authority. M5 remains in progress; M6–M13 retain their existing scope.
See `docs/DETECTION.md` for the admitted schema and `docs/VALIDATION.md` for executed gates.

### M5 in progress · Live browser login recorder · 2026-10-30

- Implemented `web_sessions::recording` as a workspace-owned bounded command queue. Session
  start creates a normal private entry in `preparing` state and one isolated renderer thread
  runs the existing recorder engine; HTTP endpoints exchange only public counters plus the
  command sequence the operator observed.
- `POST /api/native/web-sessions/record/{start,view,command,finish,replay,cancel}` reuse the
  existing observed-binding, exact path scope, one-use POST permit, native pinned transport,
  identity assertion and detection-availability gates. The detection busy gate is checked
  but not held for the operator lifetime; the driver still serializes renderers.
- Commands require the exact sequence last returned to the operator, so duplicate clicks,
  stale tabs and late replies cannot apply twice. At most eight steps; finish requires a
  settled non-empty recording, stops the command stream, destroys the renderer and proves
  identity with the protected native GET before the entry becomes ready.
- Preview pixels and control locators exist only in the runtime handle. `view` returns them
  while the recording is active and drops them on finish, cancel or failure. Public state is
  limited to id, state, reason, step/sequence/request/byte counters and no instructions.
- Cancellation is idempotent and does not wait for the runtime lock; revoke, revoke-all and
  task revocation cancel attached recordings; expiry is rechecked during operator waits; a
  failed recording drops its runtime. A verified program is replayed only by an explicit
  request in a fresh renderer; replay failure never falls back to an anonymous session.

### M5 in progress · Declared authentication headers and typed JSON bodies · 2026-10-30

- Native login/refresh steps may declare additional bounded authentication headers. Field
  names must be lowercase HTTP tokens; transport, framing, cookie, origin, user-agent and
  content-encoding names stay reserved. Values keep the existing literal/variable and size
  rules, and declared headers reach only their own step at the exact observed origin.
- Browser login POST permits accept either the existing flat `fields` map or a nested typed
  `body` declaration for `json` encoding. Leaves are a current dynamic string or an exact
  fixed string; objects, arrays and their order follow the declaration exactly. Unknown or
  missing keys, changed leaf kinds, changed array lengths and non-string leaves are rejected
  without coercion. Leaf/depth/field/body bounds match the flat form, duplicate keys are
  rejected in both the declaration and the submitted JSON, and canonical output is
  deterministic. Form permits and existing flat JSON permits keep their previous behavior;
  every fix also rejects a previously accepted undeclared-key substitution.
- The recorder UI validator and `docs/DETECTION.md` describe the same mutually exclusive
  `fields`/`body` contract. No dependency was added and no runtime credentials or program
  values became workspace data.
- Validation: 10 permit tests, 20 ordinary session tests, the real isolated-Chromium recorder
  gates, Clippy with warnings denied, changed-file rustfmt, JavaScript syntax and the 77-view
  UI contract pass. See `docs/VALIDATION.md`.

### M5 in progress · Browser token extraction and multipart permits · 2026-10-30

- A browser-login `submit` step may declare `extract` entries using the existing
  header/JSON-pointer/hidden sources. Extraction runs on the collected native POST response
  only, reuses the native login extraction helper and bounds, stops later steps on a missing,
  ambiguous or oversized value, and stores results only in the runtime variable set.
  Extracted variables feed later fills and the existing `authorization_variable` bearer path;
  GET responses and browser-added request headers are never read. Public metadata is unchanged.
- Browser login POST permits accept `multipart/form-data` with the existing flat `fields`
  declaration. The submitted content type must carry exactly one bounded boundary; parts
  must be plain named fields with no filename, no extra part headers and no duplicates.
  Values match the declaration exactly and the canonical body is re-serialized with the
  validated boundary. The native transport accepts only that canonical content type; files,
  per-part content types and binary/multipart decoding remain unsupported.
- Validation: 11 permit tests, 46 session tests including all ignored real fixtures, new
  deterministic extraction tests and two real isolated-Chromium gates (declared bearer
  extraction end-to-end; multipart field login end-to-end), Clippy with warnings denied,
  changed-file rustfmt and JavaScript syntax. See `docs/VALIDATION.md`.

Next M5 implementation gates remain concrete: broader mutation replay still needs
explicit idempotency/restoration semantics before a committed step may be replayed. File
uploads remain unsupported by design and require declared cleanup semantics.

### M8 started · Role/object authorization expectations over GET · 2026-10-31

- Implemented `web_scanner::authorization` as a conservative expectation ledger. Operators
  declare explicit object expectations (retained GET path, exactly one of `allowed_roles`
  or `denied_roles`, optional `contains` success marker) in the existing config surface
  (`authorization_expectations`, at most 8). Nothing is inferred and no object id is
  guessed; the path must be an observed retained GET surface for the selected origin.
  Roles must be among the selected session roles. Default-off `authorization_checks` with
  `max_authorization_checks` (1..8) is valid only with at least two distinct session
  references and without a static checkpoint. Disabled runs serialize/behave exactly as
  before.
- Each declared (expectation, role) pair receives at most one bounded GET through the
  existing authenticated transport (`web_sessions::CrawlAccess`) with the role's live
  reference. Requests reuse the pinned endpoint, scope, robots, path policy, shared
  budgets, cancellation and identity assertion. No POST, no mutation, no new origin, no
  DNS. Probe requests/bytes are accounted as maintenance counters.
- Classification is strict and conservative. A denied role receiving a login/password
  form, HTTP 401/403 or a retained login-page marker is `denied_observed`. A complete 200
  whose body differs from the anonymous/login baseline and carries the declared success
  marker is `unexpectedly_allowed`. Identical login/error pages, identical bodies to the
  anonymous baseline, redirects to login and incomplete/encoded responses are
  `inconclusive`/`unassessed`, never `unexpectedly_allowed`. Missing the declared success
  marker keeps `unassessed`, not a violation. Response similarity alone is never evidence.
- `Report` gains an additive optional `authorization` section (serde default, no version
  bump) with strict validation: bounds, unique (path,role) rows, in-scope canonical paths,
  hash format, outcome recomputation from stored observations and rejection of forged
  violation rows. A confirmed `unexpectedly_allowed` becomes one medium-severity
  `web_authorization_expectation` finding with stable origin+path+role identity and a
  CWE-285 reference; `unexpectedly_denied` becomes one low-severity finding with CWE-862.
  Evidence states it is an expectation violation for a declared role/object, not proof of
  data access or privilege escalation. No body, secret, cookie or session id is retained.
- UI: default-off control, 1..8 limit, expectations JSON editor, dependency locks for
  resume and session requirements, escaped EN/TR ledger rows and finding visibility. The
  77-view contract is preserved.
- Validation: 22 deterministic loopback fixture tests (login page `denied_observed`;
  anonymous-baseline match `inconclusive`; marker + distinct body `unexpectedly_allowed`
  + one finding; missing marker `unassessed`; budget omissions; forged-violation import
  rejection; disabled-run wire parity; finding identity/triage), Clippy with warnings
  denied, changed-file rustfmt, JavaScript syntax and the 77-view UI contract pass.
  BOLA/IDOR, mass assignment and workflow-ordering tests remain planned (M8
  continuation).

### M8 continued · BOLA/IDOR object fixtures over GET · 2026-10-31

- Extended the existing `web_scanner::authorization` expectation model (no parallel model)
  with an optional `objects` list (at most 8). Each fixture carries a stable operator
  `object_id` label (bounded ASCII, never an inferred id), the `owner_role` and a bounded
  per-role `markers` map. Validation requires the owner and every declared role to have a
  unique marker, keeps the owner out of `denied_roles`, rejects non-selected roles,
  invalid/duplicate labels or markers and enforces global label/marker uniqueness. When
  `contains` is declared every object marker must appear in it; otherwise the per-role
  marker is authoritative.
- Evaluation is owner-proof first. The owner-role GET runs first, then at most one bounded
  GET per declared non-owner role through the existing authenticated transport (pinned
  endpoint, scope, robots, path policy, shared budgets, cancellation and identity
  assertion). A non-owner `unexpectedly_allowed` violation requires ALL of: complete 2xx;
  body different from the anonymous baseline and from any observed login/error baseline;
  the role-specific object marker verbatim; and a prior owner-request complete 200 carrying
  the owner marker. If the owner never proved the object, the non-owner result is
  `unassessed`. Login pages, 401/403, redirects, identical login/error pages,
  incomplete/encoded bodies and missing markers stay `denied_observed`/`inconclusive`/
  `unassessed`. Response similarity is never evidence. No POST, object creation, state
  change or mass-assignment probe is sent.
- `Row` keeps object rows self-describing (`object_id`, `login_baseline_hash`,
  `owner_proven`) and report validation recomputes object outcomes and evidence hashes,
  rejecting forged owner proof, invented labels and dropped markers. Markers, bodies and
  secrets are never serialized. Probe requests/bytes remain maintenance counters.
- Findings reuse `web_authorization_expectation`; object violations are medium severity,
  include the redacted object label, role and evidence hash (never the marker or body) and
  reference CWE-285 plus CWE-639 with an "expectation violation, not proof of data access"
  caveat. The UI expectations editor documents the object fields, the review shows only
  object labels, and the authorization ledger renders the object label and owner proof.
  EN/TR strings and the 77-view contract are preserved.
- Validation: 13 new deterministic loopback/unit tests (owner marker proven + non-owner
  marker -> one CWE-639 finding; owner never proven -> `unassessed`; login page ->
  `denied_observed`; missing marker -> `unassessed`; identical anonymous page carrying the
  marker -> `inconclusive`; ambiguous/missing/duplicate marker declarations rejected;
  budget and cancellation omissions; forged object-violation import rejected; disabled-run
  wire parity; finding identity/triage and no-marker leak), Clippy with warnings denied,
  changed-file rustfmt, JavaScript syntax and the 77-view UI contract pass. Mass assignment
  and workflow-ordering tests remain planned (M8 continuation).
