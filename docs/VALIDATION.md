## Web scan v2 · limitsiz, profilli, çoklu hedef · 2026-11-01

Scope: the v2 Web scan launcher, UI, profiles and crawl-phase directory discovery. No live
scan was run in tests; no external host was contacted.

- `POST /api/web-scan/prepare` v2 accepts `name`, `targets` (1..1000 unique, typed or
  client-parsed from a local `.txt`/`.csv` file), scheme, optional port and 16 profiles;
  the old `limits` field is rejected. The builder always sets internal ceilings (10,000
  pages / 200,000 requests / depth 32 / 1 GiB / 86,400 s); engine and report validation
  ceilings were raised without changing defaults or normal-scan behavior.
- Profiles map to explicit family sets (`full`, `discovery`, `headers`, `xss`, `sqli`,
  `sql_diff`, `sql_timing`, `traversal`, `template`, `nosql`, `ssrf`, `xss_execution`,
  `command`, `ldap`, `xpath`, `crlf`) and raise each selected family's insertion cap to the
  engine maximum. `full` excludes the deliberately opt-in timing and fixture-only families.
- The crawl phase now includes bounded directory/path discovery from a plain-ASCII corpus
  (150+ candidates, no traversal/encoding tricks), seeded into the same scope/robots/path/
  depth/duplicate/budget-gated frontier. A load-bearing loopback test proves an unlinked
  `/app/admin` is discovered and that no `cumo-` detection probe starts before the crawl
  frontier is exhausted.
- The UI offers name, multi-target import, profile selection, no limit fields, a
  `Queued → Crawling → Detection → Completed` timeline, progress, Cumo/Nuclei counters,
  a bounded live findings feed, the existing explorer/analysis and HTML/PDF export via
  `template=web`.
- Full ordinary Rust suite: **2,629 passed, zero failed, 138 ignored** (112.59 seconds).
  Real `web_scanner` suite with framework/Chromium fixtures: **526 passed, zero failed**.
  Session selection with real fixtures: **55 passed**. Clippy with warnings denied passed;
  UI contracts **124 views**; compare-scanners, corpus-manifest and validation-runner
  contracts passed; `tools/validate.sh` → `VALIDATE_OK`.
- Playwright browser suites remain unexecuted (no Playwright module installed).

## Dedicated web scan launcher, live explorer and web report template · 2026-11-01

Scope: a dedicated Web scan page and a `web` report template. No live scan was run in the
tests; no external host was contacted.

- `POST /api/web-scan/prepare` is a pure payload builder handled before the workspace lock:
  it normalises an IPv4/IPv6/domain/URL target, applies scheme/port precedence (an explicit
  port 443 with `auto` on a bare host selects HTTPS), validates limits against the native
  web scanner bounds and returns the exact `POST /api/tasks` body with only the web engine
  enabled and Nuclei optional. It performs no DNS, socket, task creation or workspace
  mutation; the derived body passes the same endpoint validation as a normal task.
- The Web scan page offers the launcher (target, scheme, optional port, optional Nuclei,
  limits), a bounded 2-second live poll while the task runs (status/phase/probes/pages,
  Cumo and Nuclei finding counters, pause/resume/stop), a findings explorer with search,
  source/severity/status/rule filters, sorting, pagination, existing inspection/triage and
  an analysis summary, and HTML/PDF export via `template=web`.
- Cumo and Nuclei findings are tagged separately in the UI and in the report (`Source`
  column), derived from the recorded finding type (`nuclei_template_match` vs first-party
  `web_*`), never from ports or titles. A web-scan task survives reload detection through
  its `Web scan · <host>` name even when it produced no findings.
- `template=web` renders target/scope, effective engine configuration, discovery coverage
  and limitations, discovered HTTP pages/surfaces and a bounded findings table with source,
  severity, endpoint, verification, evidence hash and remediation. Bodies, cookies, tokens
  and passwords are never included; existing templates are byte-identical.
- Full ordinary Rust suite: **2,620 passed, zero failed, 138 ignored** (120.70 seconds).
  Real `web_scanner` suite with framework/Chromium fixtures: **522 passed, zero failed**.
  Session selection with real fixtures: **55 passed**. Clippy with warnings denied passed;
  UI contracts **79 views** (launcher, live flow, explorer, source tags, filters and
  exports asserted); compare-scanners, corpus-manifest and validation-runner contracts
  passed; `tools/validate.sh` → `VALIDATE_OK`.
- Playwright browser suites remain unexecuted (no Playwright module installed).

## web2plan rounds 2–3 · differential SQL, remaining families, BFLA · 2026-11-01

Scope: `web2plan.md` W2 (differential SQL), W3.1/W3.4 (BFLA over GET) and W4
(stored XSS, command, LDAP, XPath, XXE, CRLF). No external host, credential, PoC or
competitor was contacted.

- **W2:** interleaved T/F/B/C/T'/F' rounds; boolean and opt-in timing families confirm only
  on two reproduced rounds under a strict threshold/jitter rule; strict `Report.sql_diff`
  recomputation and forged-row rejection; medium CWE-89 finding with "data extraction not
  attempted"; UI ledger and EN/TR strings.
- **W4:** six independent default-off families. Stored XSS requires an operator write/read
  fixture, one-use permits, two markers executed in the isolated browser and a successful
  restoration or disposable declaration; command/LDAP/XPath/XXE/CRLF require one stable
  declared signature in both independent tests with controls clean. XXE sends one local
  entity document as a single multipart `text/xml` part (the native transport does not
  accept a raw XML body); no external entity or network request is sent.
- **W3.1/W3.4:** BFLA expectations are wired end-to-end over the existing scoped GET
  transport: config/report/validation, engine `apply_bfla`, medium CWE-285/639
  `web_bfla_expectation` finding, UI ledger. Mass assignment and workflow ordering are
  implemented and unit-tested in `authorization_depth` but cannot execute because the
  scanner's authenticated transport is GET-only; they are marked `[!]` in the plan rather
  than claimed complete.
- Full ordinary Rust suite: **2,611 passed, one failed, 138 ignored** (115.01 seconds).
  The single failure is environmental and unrelated: `native_udp::tests::selected_dns_records_work_when_the_initial_chaos_identity_probe_is_silent`
  cannot bind `127.0.0.3:53` because a system DNS listener already holds UDP port 53
  (`EADDRINUSE`); the test was not modified. The session selection with real fixtures
  passed **55/55**.
- Real `web_scanner` suite with framework/Chromium fixtures, serial: **522 passed, zero
  failed, zero ignored** (227.30 seconds).
- `tools/validate.sh` (fmt, clippy `-D warnings`, PoC rules; cargo test skipped because of
  the environment-bound UDP fixture above) → **VALIDATE_OK**. Clippy with warnings denied
  and changed-file rustfmt are clean. UI 77-view, compare-scanners, corpus-manifest and
  validation-runner contracts passed.
- Playwright browser suites remain unexecuted in this environment.

## web2plan round 1 · execution-backed XSS and report packs · 2026-10-31

Scope: `web2plan.md` workstreams W1 (execution-backed XSS confirmation) and W5 (report
packs). No external host, credential, PoC or competitor was contacted.

- **W1 execution-backed XSS:** inert `cumoXss` runtime binding in the isolated browser;
  two independent context-targeted payloads with unique hex markers; confirmation only
  when both markers execute and the response body contains the payload in an executable
  context per the markup state machine. CSP-blocked execution is `blocked_csp`, never
  confirmed. DOM-XSS requires two unique markers reached without server reflection.
  Strict `Report.xss` recompute rejects forged confirmed rows; one medium CWE-79 finding
  per confirmed candidate; payloads and bodies are never serialized.
- **W5 report packs:** `executive`/`developer`/`compliance` scopes with pure renderers;
  `/api/report/{scope}[/task]` read-only routes; compliance pack carries the "mapping aid,
  not a certification" banner and leaves PCI/ISO unmapped; SARIF gain CWE result
  properties and rule tags derived from existing CWE references; three UI download cards
  with EN/TR strings.
- Full ordinary Rust suite: **2,425 passed, zero failed, 132 ignored** (102.85 seconds).
- Real `web_scanner` suite including ignored framework/Chromium fixtures, serial:
  **329 passed, zero failed, zero ignored** (207.82 seconds).
- `tools/validate.sh` → **VALIDATE_OK**. Clippy with warnings denied and changed-file
  rustfmt are clean. JS contracts: UI 77 views, compare-scanners, 24-case corpus
  manifest → all passed.
- Playwright browser suites remain unexecuted in this environment.

## Final integrated validation · 2026-10-31

Scope: the M7 traversal/template/NoSQL-XML/SSRF families, M8 BOLA/IDOR object fixtures,
M11 HTTP/2 ALPN capability, and the previously integrated M5–M13 increments re-verified
together. No external host, credential, PoC or competitor was contacted.

- Full ordinary Rust suite: **2,405 passed, zero failed, 124 ignored** (102.65 seconds).
- Session selection including all ignored real fixtures: **55 passed, zero failed, zero
  ignored** (46.80 seconds).
- Real `web_scanner` suite including ignored framework/Chromium fixtures, serial:
  **305 passed, zero failed, zero ignored** (178.99 seconds).
- `tools/validate.sh` (fmt, clippy `-D warnings`, ordinary suite, PoC rules) →
  **VALIDATE_OK**. Clippy passes with warnings denied and changed-file rustfmt is clean.
- JavaScript contracts: UI **77 views**, 24-case web corpus manifest, compare-scanners
  contract, validation-runner contract → all passed.
- M7 family confirmation rules are enforced by deterministic loopback fixtures: traversal
  requires one stable sensitive-file signature in both tests; template requires the
  evaluated `49` token with no raw echo; NoSQL/XML requires one stable bounded error-class
  signature absent from controls; SSRF requires one stable metadata fingerprint and never
  sends an external request. Echo, a single matching test, unstable controls, login/error
  pages and incomplete/encoded bodies never confirm.
- M8 BOLA requires the owner to prove the object first and the violating role to return
  that object's own marker; a missing owner proof is `unassessed`, never a violation. No
  POST, object creation or mass-assignment probe is sent.
- M11 HTTP/2 offers ALPN `h2`/`http/1.1` in one bounded probe when extended checks are
  enabled and sends no application bytes. An `h2` selection is `http2_capable_unassessed`;
  HTTP/1.1 framing is never permitted on that socket. HTTP/2 framing, HPACK and HTTP/3
  remain unimplemented and are documented as such.
- Playwright browser suites remain unexecuted in this environment (no Playwright module);
  their mocked contracts were reviewed. Official competitor comparison was not performed:
  no licensed Acunetix (or other) installation and no authorized target exist here, and the
  offline comparison harness refuses to fabricate results without both.

## M13 offline comparison harness · 2026-10-30

- `tools/compare-scanners.cjs` computes per-family agreement and, only when every finding
  declares `expected=positive|negative`, recall and precision. It refuses missing or
  malformed input rather than fabricating an empty result, is deterministic, and never
  contacts a network or invokes a scanner binary. `tests/compare_scanners.cjs` passed all
  contract checks including the no-network/no-scanner assertion.
- No competitor run was performed and none is claimed: a licensed Acunetix installation
  and an authorized target are required and neither exists in this environment.
  `docs/COMPETITIVE.md` states this explicitly.

## Integration verification and privacy fix · 2026-10-30

Two regressions found by the real browser gates and fixed before sign-off:

1. **Storage key-name leakage.** The M9 storage observation retained raw key names, which
   leaked a synthetic private marker (`previous_role`) into saved reports and broke the
   existing "no private marker in saved evidence" acceptance gate. Storage key names are
   now policy-masked exactly like path identifiers: credential-style names become
   `[credential]`, every other name becomes a stable `key-<12 hex>` identity hash so
   distinct keys stay distinct without retaining the raw identifier. Values are still
   never read.
2. **Restarted-renderer state numbering.** After a refresh, client-observation rows kept
   the per-renderer state index while retained states continue a shared sequence, so
   validation rejected the evidence (`Invalid browser storage evidence`). Rows are now
   renumbered onto the retained sequence with their evidence hash recomputed.

- Full ordinary Rust suite: **2,285 passed, zero failed, 121 ignored** (108.40 seconds).
- Real `web_scanner` suite including ignored framework/Chromium fixtures, serial:
  **192 passed, zero failed, zero ignored** (185.13 seconds). The authenticated browser
  gates (21 tests) pass, including role separation, refresh replay, expiry and the
  no-private-marker export checks.
- `tools/validate.sh` reports `VALIDATE_OK` (fmt, clippy `-D warnings`, cargo-test,
  PoC rules). The 77-view UI contract, the 24-case web corpus manifest and the CI runner
  contract pass. Playwright browser suites remain unexecuted in this environment.

## M8 authorization expectations and M9 client-side observations · 2026-10-30

**M8:** operator-declared role/object expectations over GET, evaluated with the existing
authenticated transport. A denied role meeting a login form/401/403 is `denied_observed`;
only a complete 200 that differs from the anonymous baseline AND matches the declared
success marker is `unexpectedly_allowed`. Response similarity alone is never evidence.
Violations become `web_authorization_expectation` findings (CWE-285/CWE-862) that state
they are expectation violations, not data-access or privilege-escalation proof. BOLA/IDOR,
mass assignment and workflow ordering remain planned.

**M9:** inert isolated-browser instrumentation records `message` event origin shapes as
runtime origin-check evidence and a structural `event.data` shape (no values), plus
`localStorage`/`sessionStorage` key names only (bounded, credential-style names masked).
`browser::Report` gained additive `postmessage`/`storage` sections with hash-recomputed
validation and no confirmed vulnerability state. The Bridge now retains those rows.

- Full ordinary Rust suite: **2,285 passed, zero failed, 121 ignored** (112.60 seconds).
- Focused: authorization 14 unit + 8 loopback integration tests; chromium 16 passed;
  browser 7 passed; web_scanner 150 passed. Clippy with warnings denied, changed-file
  rustfmt, JavaScript syntax, the 77-view UI contract, the 24-case web corpus manifest
  contract and the CI runner contract all passed. Playwright browser suites remain
  unexecuted in this environment. No external host was contacted.

## M13 pinned fixture corpus · 2026-10-30

- `tests/fixtures/web-corpus/` publishes 24 synthetic local-only cases (12 topics ×
  positive/negative) across six WSTG families with a hashed `manifest.json`.
  `tools/build-web-corpus-fixtures.cjs` derives a hashed `corpus.json` offline and refuses
  to write outside its output directory. `tests/web_corpus_manifest.cjs` validates schema,
  file existence, SHA-256 integrity, per-family positive/negative coverage, the absence of
  credential-like markers and the builder's offline self-containment.
- `node tests/web_corpus_manifest.cjs` passed: 24 cases across reflected-markup,
  sql-error-signature, cookie-policy, security-headers, cors-config, csp-presence,
  client-storage, postmessage-origin, source-map, service-worker, robots-sitemap and
  soft-404 topics. `node --check` passed for both new scripts. No external host was
  contacted and no public application was scanned. `docs/COMPETITIVE.md` records the honest
  scope: no competitor run, no measured recall/precision and no parity claim.

## M12 CI quality gate runner · 2026-10-30

- `tools/validate.sh` gates changed-file rustfmt, clippy `-D warnings`, the ordinary Rust
  suite, JavaScript syntax, the 77-view UI contract, the fixture-gated real web scanner
  suite and the PoC rule catalogue check, offline and fail-fast with a final
  `VALIDATE_OK`/`VALIDATE_FAILED`. `tests/validation_runner.cjs` verified the summary/exit
  contract, skip flags, force-fail injection and offline self-containment. `docs/CI.md`
  documents the steps and a vendor-agnostic CI snippet.
- `bash -n`, `shellcheck` and the runner contract test passed. A full cargo-enabled run
  was executed once and correctly failed on pre-existing working-tree rustfmt diffs and
  one in-progress authorization module lint; those belong to the active M8 increment and
  are tracked there. No external host was contacted.

## M10 product evidence deduplication and M11 cache diagnostics · 2026-10-30

**M10:** `dedup_product_evidence` merges same (vendor, product, version, source-family)
claims with a bounded source list; conflicting versions stay inconclusive with no resolved
version; catch-all claims never open a product record alone; header-only product claims
stay low-confidence `observed_negotiation`; credential-key/identifier paths are redacted;
advertised external hosts are never contacted or recorded as targets. `Fingerprint.product_inventory`
is additive and serde-default so old workspaces load unchanged.

**M11:** four bounded read-only analyzers in `native_http_workflows` (cache-key shape,
authorization boundary, ambiguous security-relevant headers, host-header handling with
operator-declared virtual hosts). Rows carry labels/counters/12-hex body-hash prefixes only
and are conservative indicators. Production now passes `advanced.http_virtual_hosts` to
the extended workflows. HTTP/2-3 and isolated advanced profiles remain planned.

- Full ordinary Rust suite: **2,252 passed, zero failed, 120 ignored** (106.45 seconds).
- Focused selections: identification 22 passed, fingerprint 12 passed, check_catalog 1
  passed, workflows 15 passed. Clippy with warnings denied passed after removing the
  now-unused `complete` wrapper that the virtual-host wiring replaced. No external host was
  contacted.

## M12 finding recheck and remediation comparison · 2026-10-30 (M12 in progress)

- `POST /api/finding/recheck` appends one bounded history event per attempt (hashes and
  counters only), keeps triage monotonic and never rewrites the original evidence; a second
  identical request appends rather than duplicates. `GET /api/tasks/remediation` and the
  pure `classify_remediation`/`classify_finding_history` helpers label findings
  `new`/`persistent`/`changed`/`remediated` without a clock, and a different scope never
  claims a removal. The remediation CSV/report chapter adds an escaped `Recheck` column.
- Full ordinary Rust suite: **2,239 passed, zero failed, 120 ignored** (109.19 seconds).
  Focused selections: comparison 20 passed, recheck 7 passed, remediation 6 passed, api
  47 passed. Clippy with warnings denied passed after removing one
  `manual_ignore_case_cmp` lint in `src/web_scanner/sql.rs`. No external host was contacted
  and no live transport probe was executed (the live path reuses existing verification
  functions and is covered by construction).
- Real `web_scanner` suite with rebuilt framework fixtures: **163 passed, zero failed**.
  Session selection with real fixtures: **51 passed, zero failed**. The 77-view UI contract
  and JavaScript syntax checks passed. Playwright suites remain unexecuted in this
  environment.

## Interim verification · 2026-10-30

- Full ordinary Rust suite: **2,201 passed, zero failed, 120 ignored**.
- Session selection including all ignored real fixtures: **51 passed, zero failed**.
- Real `web_scanner` suite with rebuilt framework fixtures
  (`CUMO_WEB_FRAMEWORK_FIXTURES=/tmp/cumo-web-framework-fixtures`, serial): **163 passed,
  zero failed, zero ignored** (178.39 seconds). The SQL differential family's Rust
  implementation is included and passing; its UI/doc integration is tracked separately.
- SARIF unit tests 9 passed; API export tests 28 passed, 3 ignored (pre-existing
  Chromium/loopback tests). Clippy with warnings denied, changed-file rustfmt, JavaScript
  syntax and the 77-view UI contract passed.

## M7 reflected HTML markup family, M5 replay gating and M12 SARIF export · 2026-10-30

Three parallel increments were integrated and re-verified together.

**M7 reflected HTML markup (GET query):** independent default-off `markup_checks` and
`max_markup_checks` (1..4). Confirmation requires stable matched baseline/control without
the probe, two independent balanced-element probes reflected verbatim in the same status
as the baseline, and a conservative HTML state machine classifying every occurrence as
element markup. Attribute/quoted, raw-text, comment, CDATA, escaped, single-marker,
unstable and incomplete cases never confirm. A confirmed row becomes a low-severity
`web_reflected_markup` finding with a stable origin+path+input identity, CWE-79 reference
and an explicit "script execution was not verified" statement; payloads and response
bodies are never serialized. Report validation recomputes outcome/confidence from stored
observations and rejects forged confirmed rows.

**M5 mutation-aware replay gating:** every mutating browser-login step (Submit, or Click
carrying a permit) must declare `replay:"idempotent"` before an explicit replay is allowed.
The gate is checked before the runtime lock and before any request. Creation-time
execution and recording behavior are unchanged; programs without the declaration remain
create-only and public metadata is unaffected.

**M12 SARIF export:** deterministic SARIF 2.1.0 over task findings (`GET /api/export/sarif`
and `/api/export/sarif/{task_id}`), conservative severity mapping, rule deduplication,
bounded/redacted text fields and a read-only workspace access path.

- Full ordinary Rust suite: **2,201 passed, zero failed, 120 ignored** (98.14 seconds).
- Session selection including all ignored real fixtures: **51 passed, zero failed, zero
  ignored** (34.62 seconds), including the declared-idempotent real Chromium replay gate.
- SARIF unit tests: **9 passed**. API export tests: **28 passed, 3 ignored** (the ignored
  tests require Chromium/loopback peers and are unrelated to the new route).
- Clippy with warnings denied, changed-file rustfmt, JavaScript syntax and the 77-view UI
  contract passed. `tests/native_web_scanner_browser.cjs` and `tests/web_findings_*.cjs`
  remain unexecuted because Playwright is not installed; they were syntax-checked only.
- No external host, credential or PoC was contacted; no vulnerability was claimed.

## Native web engine M6 query verification ledger · 2026-10-30 (M6 in progress)

Scope: the second M6 increment. Reflection comparisons use benign markers over GET only and
never produce a confirmed vulnerability state.

- `Config.reflection_checks` (default off) and `max_reflection_checks` (default 2, 1..8)
  require enabled, anonymous, fresh native discovery with enough request/byte budget. Both
  serialize only when non-default, so disabled runs keep their previous wire form.
- The engine sends matched baseline/control/test GETs for eligible query insertion points on
  the pinned endpoint through the existing scope, robots, path-policy, deadline,
  cancellation and request/byte gates. No form, POST, body, header, redirect, new origin or
  DNS resolution is used; probe requests/bytes are counted as maintenance and skipped
  candidates are reported as omitted.
- `web_scanner::verification` holds the bounded ledger, narrow query encoder, distinct
  markers, conservative evaluation and a pure `reassess` rerun API. Only `unconfirmed`,
  `inconclusive` and `unassessed` are produced; report validation rejects `confirmed` and
  any confidence/outcome mismatch. Evidence stores hashes and counters, never the marker
  values or response bodies.
- The Checks UI adds the default-off control and 1..8 limit, locks it for sessions and
  continuations, and renders escaped EN/TR outcome/confidence rows in the asset report.
- Full ordinary Rust suite: **2,168 passed, zero failed, 119 ignored** (95.83 seconds).
- Real `web_scanner` suite with ignored framework fixtures
  (`CUMO_WEB_FRAMEWORK_FIXTURES=/tmp/cumo-web-framework-fixtures`, serial): **117 passed,
  zero failed, zero ignored** (405.09 seconds), including the new loopback verification
  fixtures (reflection unconfirmed, stable identical responses, unstable controls, encoded
  bodies, request-budget/cancellation omissions and disabled-run wire parity).
- Clippy with warnings denied, changed-file rustfmt, JavaScript syntax and the 77-view UI
  contract passed. `tests/native_web_scanner_browser.cjs` was syntax-checked only because
  Playwright is not installed. No external host was contacted and no vulnerability was
  claimed.

## Native web engine M6 typed insertion inventory · 2026-10-30 (M6 in progress)

Scope: the first M6 increment. This is a passive inventory; no probe request, baseline/
control comparison or vulnerability finding is produced.

- Added `web_scanner::checks` with `Placement`/`Insertion` and one bounded `inventory`
  helper used at every surface-creation site (page queries, page-job queries, HTML forms and
  their action query names, and isolated-browser forms).
- `Surface.insertions` is additive and optional; report validation rejects oversized,
  unsorted, duplicate, invalid or non-retained rows. Older reports remain readable and no
  report version or counter changed.
- Full ordinary Rust suite: **2,150 passed, zero failed, 119 ignored** (95.61 seconds);
  Clippy with warnings denied, changed-file rustfmt, JavaScript syntax and the 77-view UI
  contract passed.
- The real `web_scanner` suite including ignored framework fixtures
  (`CUMO_WEB_FRAMEWORK_FIXTURES=/tmp/cumo-web-framework-fixtures`, serial): **99 passed, zero
  failed, zero ignored** (411.56 seconds). This includes the real React/Vue/Angular browser
  gates and the repeated-refresh fixture, which passed in this serial run; its previously
  observed intermittent failure under overlapping browser processes remains unproven and is
  still tracked in webplan.md. No external host was contacted.

## Native web engine M5 browser token extraction and multipart permits · 2026-10-30 (M5 in progress)

Scope: [browser token extraction and multipart permits](../webplan.md#m5-in-progress--browser-token-extraction-and-multipart-permits--2026-10-30).
No public target, credential or file upload was sent.

- Browser-login `submit` steps accept explicit `extract` declarations (header, JSON pointer,
  hidden input) using the existing native-login extraction helper and bounds. Values remain
  runtime-only, feed later fills and `authorization_variable`, and a missing/ambiguous/
  oversized extraction stops later steps. GET responses and browser-added headers are never
  read.
- POST permits accept `multipart/form-data` with the existing flat `fields` declaration.
  Exactly one bounded boundary is accepted; files, extra part headers, duplicate/missing/
  extra fields and truncated bodies are rejected, and the canonical body keeps that boundary.
  The native transport and session browser path accept only the canonical content type.
- Full ordinary Rust suite: **2,147 passed, zero failed, 119 ignored** (95.30 seconds).
- Session selection including all ignored real fixtures: **46 passed, zero failed, zero
  ignored** (90.81 seconds), including new real isolated-Chromium gates for declared bearer
  extraction and multipart field login end-to-end.
- Permit tests: **11 passed**. Clippy with warnings denied, changed-file rustfmt, JavaScript
  syntax and the 77-view UI contract passed.
- Playwright browser suites were not executed (no Playwright module installed). No external
  host was contacted.

## Native web engine M5 live recorder and session interoperability · 2026-10-30 (M5 in progress)

Scope: [live browser login recorder](../webplan.md#m5-in-progress--live-browser-login-recorder--2026-10-30)
and [declared authentication headers plus typed JSON bodies](../webplan.md#m5-in-progress--declared-authentication-headers-and-typed-json-bodies--2026-10-30).
Two parallel implementation agents covered the two session-interoperability increments; the
workspace-owned recorder queue and its API integration were implemented and reviewed in the
main session. No public target was scanned and no credential or PoC payload was sent.

- The live recorder now has a workspace-owned bounded command queue, sequence-checked
  commands, an eight-step bound, explicit finish/replay and non-blocking cancellation tied to
  revoke, task deletion and expiry. Preview pixels and control locators stay in the runtime
  handle; public state is limited to counters and recording state. A verified program is
  replayed only on an explicit request and a failed replay never falls back to anonymous.
- Native login/refresh steps may declare bounded custom authentication headers. Transport,
  framing, cookie, origin, user-agent and content-encoding names are reserved; declared
  headers reach only their own step at the exact observed origin. Values keep the existing
  literal/variable and size rules.
- Browser login POST permits accept the existing flat `fields` map or a nested typed `body`
  for `json` encoding. Shape matching is exact with no string coercion; duplicate keys and
  undeclared-key substitution are rejected in both declaration and submitted JSON.
- Full ordinary Rust suite: **2,142 passed, zero failed, 117 ignored** (100.55 seconds).
- Session selection including all ignored real fixtures: **40 passed, zero failed, zero
  ignored** (80.57 seconds). This includes the three real isolated-Chromium recording gates
  (fresh-renderer replay with rotated CSRF and native identity, undeclared/mismatched POST
  rejection, preview/pending-request cancellation), real loopback HTTP/TLS login, refresh,
  expiry, revocation, import/export and API lifecycle fixtures.
- Dedicated permit tests: **10 passed**; new declared-header tests cover allowed custom names,
  reserved names, malformed tokens, oversized values and per-step isolation.
- `cargo clippy --offline --all-targets -- -D warnings` passed; changed-file `rustfmt
  --check`, `node --check` for the recorder/detection/app scripts and the 77-view UI contract
  passed.
- Not executed here: the Playwright recorder browser suite (`tests/native_web_recorder_browser.cjs`),
  because no Playwright module is installed in this environment. Its mocked request/response
  contract was reviewed against the implemented endpoints and is unchanged. No competitor,
  public application or external host was contacted.

## Native web engine M5 explicit browser login · 2026-10-29 (M5 in progress)

Scope: [private isolated browser login](DETECTION.md#explicit-isolated-browser-login-m5-foundation)
and the [M5 ledger](../webplan.md#m5-in-progress--explicit-isolated-browser-login-dependency).
Three parallel implementation/review tasks covered POST permissions, login runtime and
Chromium primitives; aggregate Chromium validation ran serially. No public target was scanned.

- Full ordinary Rust suite: **2,132 passed, zero failures, 112 ignored** (6.79 seconds).
  Controlled session suite with ignored fixtures explicitly included: **28 passed**
  (51.49 seconds); Chromium/pipe/isolation/watchdog/typed-DOM suite: **15 passed**
  (15.51 seconds). These are separate, overlapping test selections, not additive totals.
- Full web scanner suite, including ignored fixtures and real React/Vue/Angular bundles:
  **96 passed, zero failures** (418.16 seconds). Existing read-only discovery, private
  journeys, refresh, generation, cache, role quota, API/parser and persistence gates pass.
  The earlier repeated-refresh fixture also passed serially; its original intermittent
  failure remains unproven and its investigation item is retained.
- New controlled Chromium login gates cover current hidden CSRF fields, native cookie
  rotation, form redirects and flat-string JSON SPA login with charset parameters.
  Unknown/duplicate/missing fields, mismatched content types, oversized/invalid encodings,
  undeclared POSTs, second POSTs and origin throttling cannot silently authorize/retry
  a mutation. Wrong protected markers/password forms fail identity after one POST.
  Concurrent revoke and source invalidation stop preparing sessions before later POSTs.
  Metadata omits instructions, selectors, input values, response bodies and cookies.
- Regression review exposed default-port origin serialization differences: Chromium omits
  HTTP 80/HTTPS 443. Canonical session/native-POST origins and shared typed DOM comparisons
  now agree; an actual isolated Chromium fixture verifies explicit-default-port check,
  same-origin frame traversal, fill and submit. Durable target/checkpoint URL formatting
  and hashes remain unchanged. Paused-request tests reject truncated/oversized uploads,
  ambiguous headers, worker provenance and colliding frame/request correlations. Ordinary
  read-only handlers still reject POSTs even when upload metadata is available.
- Clippy with tests and `-D warnings` passed (55.55 seconds), after simplifying a flagged
  boolean without suppression. Session/Chromium/target/native transport Rust formatting,
  JS/Python syntax and diff checks pass. Cargo manifest and lockfile remain unchanged.
- UI contracts (**77 views**), web-finding and adjacent analysis/saved-analysis/surface/
  discovery contracts pass. Session Playwright gates pass EN/TR at 1440px/390px, including
  browser-login JSON admission, scalar step metadata, cleared secret inputs, escaped
  metadata, preserved role selections and workspace/late-response isolation. UI requests
  are mocked; actual login transport is exercised by the controlled Rust fixtures.


- Optimized/LTO release build passed (**5m 27s**) at
  `target/auxiliary-discovery-build/release/cumo`. All five compiled native session/web/
  web-finding/scan-selection/discovery CLI suites passed. The expanded session stdio gate
  executes actual Chromium form login with current hidden CSRF, pinned native cookies
  and derived Origin, then verifies the protected identity with exactly three requests.
  Invalid start/permit paths, empty fields and unsupported encodings cause no target I/O.
  Runtime values/selectors/login paths stay absent from sessions/export/state/disk, and
  revoke/restart clear availability. Stdio starts no scan workers.

Finite browser login is a recording prerequisite, not the live recorder. Custom CSRF
headers/Referer, browser-response bearer extraction, nested/typed JSON, multipart and
general mutation-aware replay remain explicit M5 work. No competitor-parity or production
throughput claim follows from these fixtures. Earlier validation sections are historical.

## Native web engine M5 Workflow profile and multi-role allowance · 2026-10-29 (M5 in progress)

Scope: [Workflow profile and shared allowance](DETECTION.md#workflow-execution-profile-and-shared-allowance)
and [M5 ledger](../webplan.md#m5--authentication-and-state-machines).
Bounded retains its default 8-state/16-interaction/64-attempt limits and profile-less
serialization. Explicit Workflow permits 32/32/256 while preserving entered values and
the existing page/body/time/CPU/backoff boundaries. Only Workflow uses declared per-role
state/interaction/native-request reservations and finite declared-step depth semantics;
generic discovery still obeys crawl depth and all origin/path/robots rules.

- Full ordinary Rust suite: **2,117 passed, zero failures, 105 ignored** (99.48 seconds).
  New ordinary gates cover profile opt-in/caps, legacy serialization, unknown profiles,
  unequal known minima, bounded partial shares and reclaimed unused allowance.
- Full web suite including controlled ignored fixtures and real framework bundles:
  **96 passed, zero failures** (411.69 seconds). Unequal 6/1/5-step roles complete at exact
  shared totals of **16 states, 12 interactions and 91 requests**, including native identity
  assertions. At ten states, the short middle role completes while longer roles remain
  explicitly unassessed. Input configuration stays byte-for-byte unchanged. A six-step
  refresh fixture retains **14 states**, exceeds 64 requests within the configured allowance,
  restarts from checkpoint zero and rejects removal of the Workflow tag from oversized
  evidence. Existing generation/expiry/revoke/parser/framework/isolation gates remain included.
  The earlier intermittent repeated-refresh fixture also passed; its original cause remains
  unproven and the investigation item is retained.
- Session fixtures: **15 passed** (2.09 seconds); Chromium/pipe/isolation/watchdog fixtures:
  **7 passed** (5.93 seconds). Clippy with tests and `-D warnings` passed (14.28 seconds).
  Formatting of **64 changed Rust files**, JS/Python syntax, unchanged Cargo manifest/lockfile
  and diff checks passed. No new runtime dependency.
- UI contracts (**77 views**) and web-finding/analysis/saved-analysis/surface/discovery
  contracts passed. Native web/session, web-finding and scan-selection Playwright suites
  passed EN/TR at 1440px/390px; web-finding light/dark coverage also passed. New checks
  verify unchanged entered budgets, Workflow caps, preserved locked prerequisites in
  FormData, disabled Bounded options plus real keyboard selection, and declared minima/
  shortages with metadata/controls included. No scan is prepared by changing a profile.
- A web-menu fixture inconsistency was reproduced deterministically with explicit API
  refresh: the browser expected TR while its mock backend still returned EN. The fixture
  now updates authoritative backend settings/tasks, loads changes through the real refresh
  path, and verifies language/filter/CSV/triage behavior across forced refreshes. Periodic
  polling remains enabled; product refresh/language code and assertions were not relaxed.
  This also keeps bulk/XSS/CSV fixtures stable when background state reads occur.
- Optimized/LTO runtime build passed (**3m 01s**). All five compiled native web/session/
  web-finding/selection/discovery CLI suites passed. The web CLI now verifies Workflow
  preview/enqueue/restart persistence and rejects oversized, disabled-browser and Bounded/
  Workflow limit conflicts; legacy defaults remain intact. Stdio starts no scan workers.
  Controlled browser fixtures execute actual programs; no public application or competitor
  was scanned.

This completes the explicit profile/allocation increment, not M5 or the scanner roadmap.
Recorded browser login and declared mutation-aware replay remain required. Scalar minima
cannot predict script/body/refresh costs or prove server-side business-state transitions.

## Native web engine M5 explicit private browser journeys · 2026-10-29 (M5 in progress)

Historical private-journey snapshot; Workflow profiles/allocation above supersede its
eight-state/64-attempt ceiling and pending long multi-role allocation limitation.

Scope: [private journey behavior and input format](DETECTION.md#explicit-private-browser-journeys)
and [M5 ledger/remaining work](../webplan.md#m5--authentication-and-state-machines).
The existing runtime session model now owns typed navigation/click/fill instructions and
initial/per-step URL/DOM conditions. Native identity checks guard dispatch and acceptance;
scope/robots/failed/ambiguous/hidden/unsupported conditions stop later steps. Fresh contexts
replay from checkpoint zero with current variables. Version-4 public browser evidence
contains only linked state/context/generation outcomes; private instructions are not persisted.

- Full ordinary Rust suite: **2,115 passed, zero failures, 103 ignored** (101.57 seconds).
  Two new ordinary tests cover unknown grammars/fields, invalid scope, selector/frame/shadow/
  step bounds, undeclared variables, missing runtime variables and aggregate resolved limits.
- Six focused journey tests passed after the final reason/state-link validation changes
  (**96.92 seconds**). Controlled Chromium fixtures cover multiline/quote/script-delimiter
  fill values in a same-origin frame/open shadow root, native input events, explicit clicks/
  navigation, original-record export/import/reload/technical HTML without instructions or
  private values, malformed generations/missing or reused states/inconsistent reasons,
  budget and policy failure, ambiguous/hidden targets, rejected submit buttons, fresh replay
  with rotated Authorization/storage values, and real React/Vue/Angular client routes.
  Cross-origin canaries remain untouched and ordinary browser POSTs remain blocked.
- The first full web run overlapped independent browser fixture processes: **91 passed,
  one failure** (359.94 seconds). The repeated-refresh gate observed two contexts instead
  of three; an isolated unchanged-fixture rerun passed (14.48 seconds). The initial cause
  was not established. Exact assertions remain intact and failure diagnostics now include
  the public report; a final full run uses one browser-test process.
- Final single-browser-process full web suite: **92 passed, zero failures** (365.88
  seconds), including the unchanged repeated-refresh assertions and all six new journey
  tests with final reason/state-link validation. The initial intermittent failure is
  retained as an investigation item; a passing serial run does not establish its cause.
- Session fixtures: **15 passed** (2.08 seconds); Chromium/pipe/isolation/watchdog tests:
  **7 passed** (5.97 seconds). Latest Clippy with tests and `-D warnings` passed (13.78
  seconds). Formatting of **62 changed Rust files**, JS/Python syntax, unchanged Cargo
  manifest/lockfile and diff checks passed. No runtime dependency was added.
- UI contracts (**77 views**), web-finding, analysis/saved-analysis, surface and discovery
  contracts passed. Native session/web, consolidated web-finding and scan-selection
  Playwright suites passed EN/TR at 1440px/390px; the web-finding suite also covers light/dark.
  New assertions cover private journey submission and clearing, public step counts and
  per-generation checkpoint/budget displays. Existing filters, original-record triage,
  mandatory detection, dependency locks and no-write preparation remain covered.
- The final optimized/LTO runtime artifact built successfully (**3m 06s**); all five compiled
  session/web/web-finding/selection/discovery CLI suites passed. The session CLI verifies
  private journey admission/public count without exporting its values, and that runtime
  programs disappear on restart. Stdio starts no scan workers; actual workflow execution
  is covered by controlled Chromium fixtures. No public application or competitor was scanned.

M5 remains incomplete: browser-recorded login, declared mutation-aware replay and long
multi-role allocation/profile gates are still required. URL/DOM conditions do not prove
server-side transitions, correct authorization, vulnerability or commercial parity.

## Native web engine M5 verified refresh context restart · 2026-10-29 (typed journeys pending)

Historical seed-restart snapshot; the explicit private journey increment above adds typed
checkpoint replay without completing browser-recorded login or mutation-aware workflows.

Scope: [M5 implementation ledger](../webplan.md#m5--authentication-and-state-machines).
Verified refresh now destroys the old renderer and starts a fresh isolated process/profile
at the scoped seed, using current native token/cookie/storage state. Allowances, frontier
variant limits and the original session expiry remain cumulative. Old DOM/cache/catch-all
signatures cannot become new-generation evidence. Version-3 browser context summaries retain
generation/state ranges and resource counters; previous anonymous/scoped formats remain readable.
This completes the bounded seed-restart increment, not M5's explicit multi-step journeys.

- `cargo test --offline --bin cumo -- --test-threads=1` — **2,113 passed, zero failures,
  99 ignored** (94.90 seconds). The new ordinary frontier regression verifies cumulative
  path/query/template limits, readmission of the seed and preserved pending admissions.
- Focused web suite with controlled ignored fixtures and
  `CUMO_WEB_FRAMEWORK_FIXTURES=/tmp/cumo-web-framework-fixtures` — **86 passed**, zero
  failures (259.10 seconds). Added gates cover cached and uncached expiry with/without
  remaining state budget, repeated refresh bounded by shared states, new-generation
  catch-all controls, refresh during snapshot acceptance without old-DOM actions, real
  React/Vue/Angular hydration/routing after refresh, and pause/TTL through a fresh renderer.
  Earlier role isolation, parser, scope, resource, teardown and no-secret persistence gates
  remain included. Malformed context generations, offsets and CPU totals are rejected.
- The real-framework fixture was then strengthened and rerun successfully (**41.74 seconds**
  for React, Vue and Angular together): extracted tokens must rotate both browser storage
  and the native Authorization header; every refreshed private request must carry the new
  cookie. Client storage from the old context is absent, cross-origin canaries stay untouched,
  and the explicit native refresh is the only POST received. Public reports omit all tokens,
  cookie values and private body markers. No framework runtime dependency was added.
- Session fixtures: **15 passed** (2.11 seconds); Chromium/pipe/isolation/watchdog regressions:
  **7 passed** (6.80 seconds). Latest Clippy with tests and `-D warnings` passed (13.74 seconds).
  Formatting of **58 changed Rust files**, JS/Python syntax, manifest/lockfile and diff checks
  passed. No runtime Cargo dependency or lockfile change.
- UI contracts (**77 views**), web-finding, analysis/saved-analysis, surface and discovery
  contracts passed. Native web/session/web-finding Playwright suites passed EN/TR and
  1440px/390px layouts; web-finding light/dark coverage also passed. Browser coverage now
  renders both context generations, state offsets, refresh outcome and counters. Existing
  secret-input clearing, isolated reference selection, escaped evidence, menu filters/CSV
  and original-record triage remain covered. UI origins are mocked.
- The latest successful optimized/LTO implementation artifact (**2m 59s**, recorded below)
  already contains this coordinator and context UI. This validation increment adds only
  test modules/documentation relative to that artifact. Its native session/web/selection/
  discovery CLI suites passed again; the web-finding CLI had also passed on that artifact.
  Stdio fixtures start no target scan workers. Real browser peers are controlled loopback
  applications; no public application or competitor was scanned.

Explicit typed browser journeys/checkpoints remain M5 work. Seed restart does not restore
an arbitrary workflow or persist a live process/session across application restart. M6–M13,
compressed response decoding, broader federation and commercial parity remain unproven.

## Web security workspace · 2026-10-29

A dedicated **Web security** navigation/register combines existing first-party and Nuclei
web findings without a second finding store. Derived state contexts classify explicit web
checks and web-endpoint TLS/advisory records, preserving original confidence, evidence,
review status, task identity and history. Ports/titles alone do not classify network issues.

- `cargo test --offline --bin cumo -- --test-threads=1` — **2,112 passed, zero failures,
  94 ignored** (96.86 seconds). The five new web finding tests cover both engines, native
  HTTP/TLS catalog IDs, unrelated protocol exclusion, task-scoped observed HTTP context,
  custom matcher snapshots, unchanged evidence/confidence and original-ID review. Derived
  contexts never enter workspace/export files and state reads do not mutate records.
- Focused web engine including ignored controlled fixtures: **80 passed** (140.77 seconds).
  Session fixtures: **15 passed** (2.14 seconds); Chromium/pipe/isolation/watchdog regressions:
  **7 passed** (5.98 seconds). Clippy with tests and `-D warnings` passed (24.84 seconds).
- UI contracts (**77 views**), the new web finding contract, analysis/saved-analysis,
  surface and auxiliary contracts passed. The new Playwright suite passed EN/TR,
  light/dark and 1440px/390px layouts. It verifies dedicated navigation, source/category/
  task/severity/status/search filters, confidence labels, escaped rows, source scan context,
  original-record triage and no writes during read-only operations. A 64-record fixture
  verifies 50/14-row pages, reset after filters, keyboard focus/viewport at the next page's
  beginning, and export of all 64 matching rows. Filtered CSV excludes unrelated findings
  and escapes spreadsheet formulas. New scan preparation sends no task/target request and
  respects the saved Nuclei default. Native web/session/selection/auxiliary browser suites
  also passed. Screenshots were inspected for desktop EN and mobile TR layouts.
- Changed-file Rust formatting passed (**55 files**, edition 2024, `skip_children=true`),
  JavaScript/Python syntax and `git diff --check` passed. No Cargo dependency/lockfile change.
- The optimized/LTO implementation build passed (**3m 17s**) and all five compiled
  web-finding/session/web/selection/auxiliary CLI suites passed. After the final UI-only
  pagination focus/scroll adjustment, the optimized artifact was rebuilt successfully
  (**3m 05s**) and its web-finding and session CLI suites passed again. The new stdio fixture
  covers context projection, review without confidence promotion, derived-only metadata,
  export and restart; no scan workers start.

Menu revalidation against the current workspace passed: **2,113 ordinary Rust tests,
zero failures, 97 ignored** (96.40 seconds), the five web-finding tests, 77-view UI contracts,
web-finding/analysis/surface/discovery contracts, and the web-finding and scan-selection
Playwright suites. Clippy with tests and `-D warnings`, formatting of 56 changed Rust files,
syntax and diff checks passed. The optimized/LTO artifact built in **2m 59s** and its
web-finding CLI import/review/export/restart fixture passed. No Cargo dependency changed.

The menu is a view of existing findings, not a scan or confirmation engine. Explicit M5
multi-step journey replay and M6–M13 remain incomplete, as recorded in `webplan.md`.

## Native web engine M5 authenticated browser discovery · 2026-10-29 (journey replay pending)

Historical browser integration snapshot; the refresh restart increment above supersedes
its generation-change stopping behavior.

Scope: [M5 implementation ledger and remaining replay gates](../webplan.md#m5--authentication-and-state-machines).
The browser integration now accepts explicitly selected live session references. M5 remains
in progress: generation changes currently stop the renderer; automatic fresh-context restart
and typed multi-step browser journeys still require implementation and their own gates.

The new controlled Chromium fixtures cover public storage input validation, real multi-role
incognito/storage/cookie/cache isolation, assertion-time cookie rotation and HttpOnly
visibility, 100-KiB assets, shared browser budgets, expiry before cached reuse, refresh before
new-generation collection, busy-renderer revoke/source changes, denied storage initialization,
and no-secret workspace export/import/reload/technical HTML. They exposed reentrant CDP
reply loss during cookie synchronization; the final implementation preserves completed outer
replies by command ID with bounded storage. Passive policy output now describes the actual
authenticated response context. No Cargo runtime dependency or lockfile change.

- Full Rust suite: **2,107 passed, zero failures, 94 ignored** (98.29 seconds).
- Focused native web suite including ignored fixtures: **80 passed** (136.40 seconds),
  including the seven new authenticated browser tests and earlier real framework gates.
- Session fixtures: **15 passed** (2.23 seconds); Chromium/pipe/isolation/watchdog regressions:
  **7 passed** (6.83 seconds). Clippy with tests and `-D warnings` passed (13.59 seconds).
- Changed-file Rust formatting passed (**53 files**); JavaScript/Python syntax and
  `git diff --check` passed. UI contracts (75 views), analysis/saved-analysis, surface and
  auxiliary contracts and all four native-web/session/selection/auxiliary browser suites
  passed with EN/TR and 1440px/390px layouts. New UI assertions cover live browser/session
  selection, preserved budgets, generation/reason displays and private storage submission.
- Optimized/LTO release build passed (**3m 02s**) with this implementation. All four compiled
  native session/web/selection/auxiliary CLI suites passed, including browser+reference
  preview/enqueue/restart, strict shared minima, runtime-only private storage and preserved
  legacy profiles. Stdio starts no scan workers.

Real browser peers are controlled loopback fixtures; UI origins are mocked. No public
application or competitor is scanned, and no commercial parity claim follows.

## Native web engine M5 authenticated static discovery · 2026-10-29 (browser integration pending)

Historical static snapshot; the browser integration above supersedes its configuration restrictions.

Scope: [M5 plan and remaining browser gates](../webplan.md#m5--authentication-and-state-machines).
This increment extends the verified session foundation to bounded static discovery. It
retains M1–M4 behavior and does not complete authenticated browser journeys or M5.

- `cargo test --offline --bin cumo -- --test-threads=1` — **2,106 passed,
  zero failures, 88 ignored** (103.32 seconds) against the final implementation.
- `CUMO_WEB_FRAMEWORK_FIXTURES=/tmp/cumo-web-framework-fixtures cargo test --offline
  --bin cumo web_scanner -- --include-ignored --test-threads=1` — **73 passed**
  (77.87 seconds), including M1–M4 and real React/Vue/Angular regressions.
- `cargo test --offline --bin cumo web_sessions -- --include-ignored --test-threads=1`
  — **15 passed** (2.43 seconds), including real verified TLS and large scoped asset tests.
- `cargo clippy --offline --bin cumo --tests -- -D warnings` passed (23.13 seconds).
- The new authenticated discovery fixture set passed **14 tests**, including the ordinary
  configuration test and controlled loopback tests. It covers isolated roles and response/
  API/finding identities; shared request/page/body/deadline bounds; refresh generation
  changes; anonymous metadata and robots restrictions; protected API GETs; legitimate
  denials/password forms vs expired login; observation/origin/subtree and private
  maintenance path admission; pause deadlines; missing references; fresh task ownership;
  export/import without runtime values; UTF-8-bounded historical evidence retention; shared
  origin backoff across baseline, assertion and collection; and charged encoded
  anonymous bytes plus unreadable authenticated-response reserves.
- Native-web and session Playwright suites passed EN/TR at 1440px and 390px with all
  origins mocked. New assertions cover static scan preparation without task/target I/O,
  public reference loading/scope, role preservation, minimum budgets without coercion,
  UDP/browser/native dependency locks, review metadata, generation/maintenance counters,
  explicitly historical coverage and escaped role/reason content. The checkbox event-order
  regression is covered. Workspace draft/late-reply isolation remains covered.
- UI contracts (**75 views**), analysis/saved-analysis, surface and auxiliary contracts
  passed; scan-selection and auxiliary browser suites passed. JavaScript/Python syntax,
  changed-file Rust formatting (**52 files**, edition 2024 with `skip_children=true`) and
  `git diff --check` passed. No runtime Cargo dependency or lockfile change.
- `cargo build --release --locked --offline --target-dir target/auxiliary-discovery-build`
  passed with the final implementation and embedded UI (**4m 13s**, optimized/LTO).
- Against that final binary, `native_web_sessions_cli_smoke.py`,
  `native_web_scanner_cli_smoke.py`, `scan_selection_cli_smoke.py` and
  `auxiliary_discovery_cli_smoke.py` passed. Session references survive scoped task preview,
  enqueue and restart; UDP/multi-port/browser conflicts are rejected without DNS resolution.
  Runtime sessions disappear on restart and missing references remain unassessed. Export,
  state and workspace files contain no fixture credentials. Existing Default TCP/UDP and
  auxiliary profiles retain their behavior. Stdio starts no scan workers.

Authenticated browser storage, per-role renderers/cache identity and browser state/
interaction budget sharing remain unimplemented and explicitly rejected as a session/
configuration combination. Static role response bodies stay at 32 KiB; an isolated
up-to-2-MiB HTTP allowance is exercised separately for future assets. No public application/
competitor was scanned and no competitive-parity claim follows.

## Native web engine M5 foundation · 2026-10-29 (integration in progress)

Historical foundation snapshot; the static integration above supersedes its discovery limitations.

Scope and remaining work: [webplan.md](../webplan.md#m5-in-progress--2026-10-29--session-foundation).
This increment implements ephemeral sessions and the existing role tool's native transport;
it does not yet add authenticated static/browser crawling or complete M5.

- `cargo test --offline --bin cumo -- --test-threads=1` — **2,105 passed,
  zero failures, 75 ignored** (103.80 seconds).
- `cargo test --offline --bin cumo web_sessions -- --include-ignored --test-threads=1`
  — **15 passed** (2.95 seconds) against the final source. Controlled fixtures cover form/JSON login, hidden/JSON token and CSRF
  extraction, cookie rotation/expiry/path/domain constraints, explicit refresh, positive
  identity vs HTTP-200 login pages, case-insensitive HTML and mislabeled markup, budgets,
  throttling, bounded registry capacity, no automatic redirects, ambiguous JSON, cancellation,
  in-flight revoke, source-task deletion, Store teardown, no-secret export/state/disk and
  restart without an authenticated fallback. Invalid private request types never echo values.
  A real Python TLS peer verifies successful trusted collection and rejects untrusted chains,
  wrong DNS identity and wrong IP identity before any session header is received. Complete
  HTTP framing works independently of TLS connection-close behavior.
- `CUMO_WEB_FRAMEWORK_FIXTURES=/tmp/cumo-web-framework-fixtures cargo test --offline
  --bin cumo web_scanner -- --include-ignored --test-threads=1` — **59 passed** (68.60 seconds),
  including M1–M4 native/TLS and real React/Vue/Angular isolated discovery regressions.
- Clippy with `--bin cumo --tests -- -D warnings` passed; all **48** changed/new Rust files
  passed changed-file edition-2024 formatting with `skip_children=true`. JavaScript/Python
  syntax and `git diff --check` passed. No runtime dependency or Cargo lockfile change.
- UI contracts (75 views), analysis/saved-analysis, surface and auxiliary contracts passed.
  The new session Playwright suite passed EN/TR and 1440px/390px with all origins mocked:
  create/assertion/program parameters, cleared secret inputs, preserved other roles,
  unavailable actions, reference scope, refresh, concurrent revoke and metadata escaping.
  It also verifies focused drafts cannot cross workspace switches, old forms cannot submit
  in another workspace, and late creation replies cannot replace the new workspace's data.
  Native-web, scan-selection and auxiliary browser regression suites passed.
- `cargo build --release --locked --offline --target-dir target/auxiliary-discovery-build`
  passed (optimized/LTO, **4m 47s**), with the final implementation and embedded UI.
- Against that optimized binary, `native_web_sessions_cli_smoke.py`,
  `native_web_scanner_cli_smoke.py`, `scan_selection_cli_smoke.py` and
  `auxiliary_discovery_cli_smoke.py` passed. The new stdio/loopback suite imports an
  observation without scanning, creates/asserts a temporary session, performs role GETs,
  verifies no secret in export/state/disk and restarts with a missing reference marked
  unassessed. Explicit refresh/revoke and unobserved-scheme rejection are checked.
  Existing browser/API configuration, Default TCP/UDP and auxiliary profiles retain
  their enqueue/restart behavior. Stdio starts no scan workers.

Only public metadata and session references are serializable. Ordinary role responses now
use the native 32 KiB ceiling rather than curl's former 1 MiB per response; larger/encoded/
ambiguous responses remain unassessed. Exact-origin cookies/programs are a bounded subset,
not a complete browser partition/storage implementation. TTL bounds use, without claiming
memory zeroization or crash recovery. Generic browser/static discovery remains anonymous;
whole-crawl role-aware evidence/cache identity and renderer integration remain M5 work.
No public application or competitor was scanned and no Acunetix-equivalent claim follows.

## Native web engine M4 · 2026-10-29

Implementation, limits and deferred work: [webplan.md](../webplan.md#m4-implemented--2026-10-29).
Optional isolated browser discovery now feeds native scope/transport/parsers and durable
state/event evidence. Runtime Cargo dependencies and `Cargo.lock` are unchanged; pinned
Node packages are test-only real framework fixtures, not application runtime dependencies.

- `cargo test --offline --bin cumo -- --test-threads=1` — **2,102 passed,
  zero failures, 63 ignored** (103.68 seconds).
- `CUMO_WEB_FRAMEWORK_FIXTURES=/tmp/cumo-web-framework-fixtures cargo test --offline
  --bin cumo web_scanner -- --include-ignored --test-threads=1` — **59 passed**.
  This includes real pinned HTTPS, all earlier M1–M3 fixtures and 13 M4 tests covering
  real React/Vue/Angular, actual worker fetch, history/hash/shadow/frame states, field/query
  privacy, native transport and evidence linkage, robots/path/redirect enforcement,
  CSP/encoded/ambiguous responses, resource/event/CPU/RSS/cancellation limits, transient
  retry exhaustion, API parser limits and workspace export/import/restart/technical HTML.
- `cargo test --offline --bin cumo chromium:: -- --include-ignored --test-threads=1`
  — **7 passed** on the final fixed-stack filter implementation. Tests verify actual
  child/exec socket denial with AF_UNIX IPC preserved, unavailable filter rejection without
  fallback, real CDP/JavaScript, independent deadline while the owner waits, sparse-file
  profile bounds and unchanged existing screenshot/PDF behavior.
- `cargo clippy --offline --bin cumo --tests -- -D warnings` passed. All **40** changed/new
  Rust files passed changed-file rustfmt checks (edition 2024, `skip_children=true`).
  JavaScript/Python syntax and `git diff --check` passed. The unrelated legacy generated-file
  repository-wide formatting issue remains outside this work.
- UI (75 views), analysis/saved-analysis, surface and auxiliary Node contracts passed.
  Native-web, scan-selection and auxiliary Playwright suites passed EN/TR and 1440px/390px.
  New checks cover browser opt-in/limits, preserved dependency/conflict choices, review,
  state/network evidence and XSS escaping, alongside earlier API import/continuation checks.
  Browser UI network is mocked; engine runtime tests use only controlled loopback peers.
- `cargo build --release --locked --offline --target-dir target/auxiliary-discovery-build`
  passed (optimized/LTO, **5m 12s**). Existing `target/release` ownership was not altered.
- Against that final compiled binary, `native_web_scanner_cli_smoke.py`,
  `scan_selection_cli_smoke.py` and `auxiliary_discovery_cli_smoke.py` passed. Browser mode,
  4 MiB total / 1 MiB resource budgets and typed API settings survive enqueue/restart;
  invalid limits, parent/conflict settings and unsupported flags are rejected. Stdio starts
  no scan workers or browsers.

Real framework preparation is reproducible from the fixture manifest/lock:

```sh
npm ci --prefix tests/fixtures/web-browser --ignore-scripts
node tools/build-web-browser-fixtures.cjs /tmp/cumo-web-framework-fixtures
```

Versions: React/React DOM 19.3.1, Vue 3.5.44, Angular 22.2.3, esbuild 0.28.2.
Bundles were 223,874 / 64,877 / 973,347 bytes; these are real libraries, not simulated
framework labels. Test packages and generated bundles are excluded from runtime inputs.

Validation here is Linux x86_64 with Chromium and Node 24.21.0 for fixture preparation;
aarch64 filter constants are implemented but not hardware-certified. Aggregate RSS and
profile thresholds are observed guards, not hard cgroup ceilings. Normal return/error/
cancellation/resource stops remove the throwaway profile; abrupt crash recovery remains M12.
Browser headers/session values are not forwarded, WebSocket message semantics and service-
worker offline-cache coverage are unassessed, and no authenticated journey/injection or
commercial parity claim follows. No public application or competitor was scanned.

## Native web engine M3 · 2026-10-29

Implementation and limits: [webplan.md](../webplan.md#m3-implemented--2026-10-29).
M3 adds shared declarative API inventories, explicit scoped GET discovery and per-binding
coverage; it does not establish authenticated access or verify injection vulnerabilities.

- `cargo test --offline --bin cumo -- --test-threads=1` — **2,097 passed,
  zero failures, 50 ignored** (109.92 seconds).
- `cargo test --offline --bin cumo web_scanner -- --include-ignored --test-threads=2`
  — **46 passed**, including real pinned loopback HTTPS and 18 new M3 tests. Coverage
  includes OpenAPI 2/3/3.2 methods/base paths/servers/security/constraints, local/cyclic/
  remote refs, GraphQL introspection/Unicode SDL, WSDL interfaces/imports, OpenRPC,
  duplicate JSON keys and parser budgets, no example-value retention, opt-in GETs,
  template bindings, scope/action/robots exclusion, conflicting declarations, partial
  binding coverage, matching HTTP evidence, task export/import/restart and technical HTML.
  Offline preview is tested while holding the workspace lock: no lock, queue or mutation.
- `cargo clippy --offline --bin cumo --tests -- -D warnings` passed.
- All **30** changed/new Rust files passed changed-file rustfmt checks with edition 2024
  and `skip_children=true`; JavaScript/Python syntax and `git diff --check` passed.
- UI (75 views), analysis, saved-analysis, surface and auxiliary Node contracts passed.
- `native_web_scanner_browser.cjs` passed EN/TR and 1440px/390px with all network mocked:
  offline preview/explicit apply without task creation, sanitized typed config, separate
  GET opt-in, path/budget review, declaration/observation escaping, role HTTP observations,
  Nuclei-off operation and existing safe continuation preparation. Existing scan-selection
  and auxiliary-discovery browser suites passed.
- `cargo build --release --locked --offline --target-dir target/auxiliary-discovery-build`
  passed against the final implementation/UI (optimized/LTO, 5m 13s). Existing unwritable
  `target/release` ownership was not changed.
- Against that compiled binary, `native_web_scanner_cli_smoke.py`,
  `scan_selection_cli_smoke.py` and `auxiliary_discovery_cli_smoke.py` passed. Offline
  API parsing creates no task; sanitized catalogs/GET paths/budgets survive enqueue/restart;
  invalid operation limits, unsupported settings and scope/config conflicts are rejected.
  Stdio starts no scan workers.

The existing native protocol JSON parser retains its 32 KiB / 128-entry limits. API
contracts use bounded wider collections (512 entries) with their own operation limits;
local preview remains 32 KiB, while existing role preview retains its 8 MiB envelope.
API-only pending paths cannot be resumed without their original contract/eligibility
context and are counted as omitted. M4–M13 (browser/stateful/injection/advanced transport/
competitive benchmarking) remain planned. No public target or commercial scanner was
used; Acunetix parity is not claimed. No dependency or lockfile change was needed.

## Native web engine M2 · 2026-10-29

M2 implementation and limits are recorded in [webplan.md](../webplan.md#m2-implemented--2026-10-29).
The native engine now has bounded robots/sitemap discovery, allow/deny path policy,
identifier masking, query/template/pagination limits, matched missing-path controls,
HTTP status retry/backoff and explicit safe continuation checkpoints.

- `cargo test --offline --bin cumo -- --test-threads=1` — **2,079 passed,
  zero failures, 50 ignored**.
- `cargo test --offline --bin cumo web_scanner -- --include-ignored --test-threads=2`
  — **28 passed**, including the real pinned loopback HTTPS fixture. The 16 new M2
  tests cover robots precedence/wildcards, hostile/ambiguous sitemap XML, cyclic and
  capped indexes, exact candidate/query/pagination counters, template limits, privacy,
  matched/mismatched controls, Retry-After, scoped/private resume, inherited gaps,
  API pre-enqueue validation/restart, legacy reports and malicious integer bounds.
- `cargo clippy --offline --bin cumo --tests -- -D warnings` passed.
- All 19 changed/new Rust files passed changed-file rustfmt checks; JavaScript and
  Python syntax plus `git diff --check` passed. The earlier unrelated generated-file
  repository-wide formatting issue remains outside this work.
- UI, analysis, surface and auxiliary-discovery Node contracts passed.
- `native_web_scanner_browser.cjs` passed EN/TR and 1440px/390px, including expanded
  policy/report layouts, metadata/query/retry/privacy serialization, review, coverage,
  report escaping and **Prepare continuation**. Preparation makes no API request;
  preview retains exactly one origin/port and disables Nuclei/UDP for that prepared task.
- Existing `scan_selection_browser.cjs` and `auxiliary_discovery_browser.cjs` passed.
  Browser target/API traffic is mocked throughout.
- `cargo build --release --locked --offline --target-dir target/auxiliary-discovery-build`
  passed. Ownership/permissions of the pre-existing unwritable release directory were
  not modified.
- Against that compiled binary, `native_web_scanner_cli_smoke.py`,
  `scan_selection_cli_smoke.py` and `auxiliary_discovery_cli_smoke.py` passed. M2 options
  survive enqueue/restart; contradictory robots/path settings, invalid limits and
  unsupported capability flags are rejected. Stdio starts no scan workers.

Counters describe each run's candidate admission/filtering rather than all DOM nodes;
continuation templates retain cumulative admission counts. Query values and masked
pending paths are not persisted/replayed, and omitted work remains visible. Catch-all
matches do not establish route absence or exploitation. Resume verifies exact scope
and unchanged policy before target resolution/TCP discovery. The test corpus uses only
isolated loopback peers; no public application or competitor benchmark was scanned.

Continuations currently use finalized bounded-run checkpoints. Atomic live frontier
streaming on stop/crash remains M12 work. Robots parsing is conservative ASCII; unsupported
policy/redirects fail closed. Integer Retry-After up to two seconds is honored; unknown
transport errors and longer/date-valued retry instructions are not blindly retried.
SPA/authenticated/API-operation/injection testing remains M3–M13, without a parity claim.

## Native web engine M1 · 2026-10-29

The requested deep implementation program is saved in [webplan.md](../webplan.md).
M1 adds the first-party bounded static crawler, typed application-surface inventory
and reused per-page passive assessments. M2–M13 remain explicitly planned; modern
browser/authenticated/injection coverage and Acunetix parity are not claimed.

- Full Rust suite: `cargo test --offline --bin cumo -- --test-threads=1` —
  **2,063 passed, zero failures, 50 ignored**. The 11 new ordinary tests cover
  scoped navigation, value omission, supported/unsupported parsing, budgets,
  no-I/O cancellation/disable/proxy states, finding identity, historical evidence,
  API configuration, export/import validation, HTML reporting and store reload.
- `cargo test --offline --bin cumo web_scanner -- --include-ignored --test-threads=2`
  — **12 passed**, including a real pinned loopback HTTPS crawler fixture. Temporary
  certificates/keys are removed; no public target is contacted.
- Scanner regression filter: **31 passed, one ignored**. Existing append and endpoint
  retirement tests now also preserve open native-web findings when equivalent web
  coverage is missing, rather than infer remediation from absence.
- `cargo clippy --offline --bin cumo --tests -- -D warnings` passed. Changed Rust
  files passed rustfmt checks; JavaScript/Python syntax and `git diff --check` passed.
  The previously documented unrelated generated-file formatting issue remains outside scope.
- UI, analysis, surface and auxiliary-discovery Node contracts passed.
- `native_web_scanner_browser.cjs` passed with Nuclei disabled, explicit engine opt-in,
  dependency preservation, preview/enqueue consistency, safe re-analysis options,
  hostile report escaping and expanded evidence/settings layouts at 1440px/390px,
  in English and Turkish. Browser target/API traffic is mocked.
- Existing `scan_selection_browser.cjs` and `auxiliary_discovery_browser.cjs` passed.
- Offline locked release build passed in `target/auxiliary-discovery-build`, avoiding
  the existing ownership issue of `target/release` without changing permissions.
- Against the compiled binary, `native_web_scanner_cli_smoke.py`,
  `scan_selection_cli_smoke.py` and `auxiliary_discovery_cli_smoke.py` passed:
  Nuclei-off engine configuration, strict limits/dependencies, unsupported JavaScript
  flag rejection, enqueue/restart and existing profile behavior. Stdio starts no workers.

Limitations are recorded in the plan ledger and shown in engine reports. In particular,
M1 inventories forms without submission, omits query values without following query
links, rejects conservative unsupported URL/HTML cases, and reports compressed bodies
as unassessed. Path segments remain observed identifiers. Proxy mode cannot silently
fall back to direct crawler traffic. Coverage-aware negative retests, streaming partial
persistence, SPA execution, API operations and competitor benchmarking remain later stages.

## Default port profile and mandatory service identification · 2026-10-28

Implementation, selection rules, provenance and scope limits are documented in
[SCAN-PROFILES.md](SCAN-PROFILES.md). The follow-up completes the requested Default
profile, dependency/conflict handling and required HTTP(S)/RDP/VNC identification;
no follow-up item was deferred.

- `cargo test --offline --bin cumo -- --test-threads=1`: **2,052 passed,
  zero failures, 49 ignored**. Three new ordinary loopback/cancellation tests pass.
- `cargo test --offline --bin cumo scanner::scan_selection_tests -- --include-ignored`:
  **4 passed**, including the new real loopback HTTPS fixture using temporary
  certificates. Automatic HTTP/HTTPS selection and explicit HTTPS URL path scope
  are verified; temporary keys are removed by fixture cleanup.
- `cargo clippy --offline --bin cumo --tests -- -D warnings` passed.
- Changed Rust files passed `rustfmt --check --edition 2024 --config skip_children=true`;
  JavaScript syntax and `git diff --check` passed. The previously documented
  unrelated repository-wide formatter issue remains outside this change.
- UI, analysis, surface and auxiliary-discovery Node contracts passed.
- `scan_selection_browser.cjs`, `native_discovery_browser.cjs`,
  `auxiliary_discovery_browser.cjs` and `safe_browser.cjs` passed. The new suite
  exercises English/Turkish, 1440px/390px, disabled prerequisites, AD/credential
  conflicts, preserved UDP scope, locked FormData fields, mandatory indicators,
  preview/enqueue consistency and expanded advanced-settings overflow. Browser
  target/API traffic is mocked.
- `cargo build --release --locked --offline --target-dir target/auxiliary-discovery-build`
  passed. This writable target directory avoids the pre-existing ownership issue
  of `target/release`; ownership and permissions were not changed.
- Against that release binary, `scan_selection_cli_smoke.py`,
  `auxiliary_discovery_cli_smoke.py` and `native_discovery_cli_smoke.py` passed.
  Default preview counts 1,000 TCP + 64 UDP progress units; options survive restart;
  incompatible requests and unsupported detection-off switches are rejected.
  Stdio smoke tests start no scan workers and send no target probes.

## Auxiliary discovery integration · 2026-10-28

Approved implementation items P1–P12 are mapped to their files, behavior and
limits in [AUXILIARY-DISCOVERY-PLAN.md](AUXILIARY-DISCOVERY-PLAN.md).

- Baseline: `cargo test --offline --bin cumo -- --test-threads=1` — 2,023 passed,
  46 ignored, zero failures.
- Final Rust suite: the same command — **2,049 passed, 48 ignored, zero failures**.
  The two newly ignored environment-dependent checks were also run explicitly:
  selected HTTPS metadata passed against a real loopback TLS server; directed
  ARP passed in a private user/network namespace with a veth responder, including
  rejection of an uncorrelated reply and cancellation.
- `cargo clippy --offline --bin cumo --tests -- -D warnings` passed.
- All changed/new Rust files passed rustfmt checks. Repository-wide
  `cargo fmt --check` still reports the pre-existing formatting of
  `src/native_brute.rs` and `src/native_brute_specs.rs`; checking their original
  HEAD contents reproduces the same failure. Neither file was changed.
- JavaScript syntax, `ui_contract.cjs`, `analysis_contract.cjs`,
  `surface_contract.cjs` and the new `auxiliary_discovery_contract.cjs` passed.
- Existing `native_discovery_browser.cjs` and new
  `auxiliary_discovery_browser.cjs` passed with Chromium. The new browser test
  covers profile options, disabled controls, SAP preview/apply, read-only profile
  retention during port re-analysis, host/link and CSV separation, identity
  search, escaping, Turkish localization and 1440/390 layouts. Browser origins
  are mocked; no scan is launched by those tests.
- DNS regressions passed for selected MX/TXT/CNAME retrieval after a silent
  initial identity probe and rejection of DNS transport on explicit HTTP URLs.
- `git diff --check` passed. No dependency or lockfile changes were needed.

Release validation passed:

- `cargo build --release --locked --target-dir target/auxiliary-discovery-build`
  succeeded. This alternate directory avoids the unwritable pre-existing
  target/release directory; no installed executable was changed.
- `auxiliary_discovery_cli_smoke.py` passed against that release binary: all
  eight profile snapshots persist across restart, SAP preparation is offline,
  UDP DNS configuration validates, unknown profiles are rejected and ARP
  requires an explicit interface. No scan workers start in stdio mode.
- The existing `native_discovery_cli_smoke.py` passed against the same binary,
  preserving structured evidence import/reload, existing configuration contracts
  and invalid-data rejection.

Use `CUMO_TEST_BINARY=target/auxiliary-discovery-build/release/cumo` when running
these CLI scripts in this environment. Browser scripts used the available local
Playwright package through CUMO_PLAYWRIGHT_MODULE and /usr/bin/chromium.

Limits: controlled protocol fixtures and the isolated ARP lab establish the
implemented wire and persistence behavior, not interoperability with every real
vendor release. Existing unrelated ignored tests remain ignored. No production
LAN or external assessment targets were scanned.

## Authorized lab subnet campaign · 2026-10-17

Live validation on operator-owned `192.168.1.0/24` (host `192.168.1.200`,
gateway `192.168.1.1`) using an isolated `--data-dir /tmp/cumo-lab-ws`.

- Host liveness kept inventory at **6** responding hosts (not a /24 false-positive flood).
- Advanced UDP/NetBIOS/LLMNR: silence recorded as `unknown`; DNS reply observed on gateway.
- Web screenshots, built-in exposures, Nuclei (`partial` completion with template matches),
  deep ports `1–1024` on live hosts only, conservative credential audit (no false accepts),
  pause/resume/stop, append, scan compare `meaningful_changes`, bulk finding triage,
  JSON/HTML/PDF export, Operations TLS inventory and encrypted backup create all exercised.
- Fix applied: authenticated HTTP form follow-up now uses configured form field names.
- Not claimed here: FOFA, external webhooks, accepted form-login crawl on this lab.

See `tasks/todo.md` for the per-step matrix.

## Five advanced MVP slices · 2026-10-17

- Identity fusion: `os_confidence` + `device_class` on fingerprints; UI prefers device glyphs.
- CVE confidence demotion on platform conflict / distro-ambiguous versions; Findings confidence filter.
- Scan compare `meaningful_changes` including TLS cert fingerprint/expiry deltas; UI chips + toast.
- Vulnerability analysis MVP strengthen: TLS cert expired/expiring/hostname-mismatch findings; NVD conflicting-OS demotion + CPE aliases; phpinfo/`.env`/`.git/HEAD`/actuator-health exposures; Findings related-CVE evidence and `not_applicable` triage; mandatory catalog 62 rules.
- Opt-in directed NetBIOS/LLMNR UDP probes; silence stays unknown.
- Post-audit same-origin authenticated crawl ≤8 with `WebPage.authenticated` badge.
- Validation: `cargo fmt`, `cargo clippy --offline --bin cumo -- -D warnings`,
  `cargo test --offline --bin cumo -- --test-threads=1` (247 passed, 1 ignored),
  `node tests/ui_contract.cjs`.

## OUI manufacturer + OS logos · 2026-10-17

- Curated catalog aliases map common IEEE OUI registrant strings to licensed brand
  marks; fingerprint MAC/OUI/OS rows and asset identity show logos when matched.
- OS banner/header hints extended (Darwin/Android/Alpine family markers); still
  unverified evidence, not confirmed OS.
- Validation: `cargo test --offline --bin cumo identification::`, `node tests/ui_contract.cjs`.

## Host liveness + screenshot-first · 2026-10-17

- Host liveness gate (default on): ICMP-first, then open TCP only; refused/ARP are
  evidence-only; unconfirmed hosts are not inventoried; evidence on `asset.discovery.liveness`.
  Parallel workers (bounded by socket concurrency, ≤256) with 120–350 ms probe timeouts.
- Web screenshots run immediately when HTTP(S) is detected (shared Chromium queue),
  before fingerprint/exposures; gap-fill after credential audit.
- Validation: `cargo fmt --check`, `cargo clippy --offline --bin cumo -- -D warnings`,
  `cargo test --offline --bin cumo -- --test-threads=1` (241 passed, 1 ignored),
  `node tests/ui_contract.cjs`.

## Concurrent tasks per workspace · 2026-10-17

- Scheduler spawns each `run_task` on its own thread; `active_tasks` tracks up to
  eight concurrent scans per workspace (`MAX_ACTIVE_TASKS`).
- Docs/UI updated: multi-task concurrency within a workspace; Nuclei still global.
- Validation: `cargo fmt --check`, `cargo clippy --offline --bin cumo -- -D warnings`,
  `cargo test --offline --bin cumo -- --test-threads=1` (239 passed, 1 ignored),
  `node tests/ui_contract.cjs`.

## Pcap presets and multi-workspace · 2026-10-17

- Settings: pcap speed presets (`low`/`normal`/`high`/`very_high`) map to
  500/2000/5000/10000 pps; legacy `scan_rate`-only files migrate to the nearest
  preset.
- Engine: `workspaces.json` + `workspaces/<slug>/` layout with shared NVD/Nuclei;
  per-workspace scheduler; create/select/delete APIs; `X-Cumo-Workspace` and
  screenshot `?workspace=` selection.
- Validation: `cargo fmt --check`, `cargo clippy --offline --bin cumo -- -D warnings`,
  `cargo test --offline --bin cumo -- --test-threads=1`, UI/analysis contracts.

## UX feature sprint · 2026-10-17

Operator-speed, visual/UX and feature work from the UX sprint plan:

- Overview today-queue, bulk finding triage API/UI/keyboard, scan review risk
  summary, command palette, empty-workspace onboarding.
- Typography/focus mode, severity age cues, web finder gallery filters, saved
  views (`cumo.*` localStorage only).
- HTTP(S) form login adapter, append/merge scan, TLS certificate expiry actions,
  HTML report templates (`technical`/`executive`/`remediation`), PoC supported-only
  filter.

Validation on this host:

- `cargo fmt --check`, `cargo clippy --offline --bin cumo -- -D warnings`,
  `cargo test --offline --bin cumo -- --test-threads=1`: **237 passed**, 0 failed,
  1 ignored (official NVD feed fixture). New coverage includes
  `http_form_fixture_accepts_redirect_away_from_login_path`,
  `append_scan_preserves_assets_and_sets_append_mode`, bulk finding triage and
  report template smoke assertions.
- `node --check ui/app.js ui/operations.js ui/ux.js`,
  `node tests/ui_contract.cjs`, `node tests/analysis_contract.cjs` passed.

Not claimed: live CSRF/SPA form logins, proprietary third-party append-scan/proxy
parity, or external marketplace schedules.

## Live host validation campaign · 2026-10-17

Re-ran the honesty/doc sync and previously sandbox-blocked fixtures on a normal
Linux host (`cargo`/`Chromium`/`Nuclei`/`FreeRDP`/`OpenSSH` present). Results:

- `cargo fmt --check`, `cargo clippy --offline --bin cumo -- -D warnings`, and
  `cargo build --release --locked` succeeded.
- `cargo test --offline --bin cumo -- --test-threads=1`: **234 passed**, 0 failed,
  1 ignored (official NVD feed fixture requiring local annual files). Previously
  environment-blocked paths now pass here: UDP loopback evidence, HTTP Basic and
  fingerprint loopback fixtures, Chromium screenshot/PDF pipe, PDF report bytes,
  web exposure probes and socket discovery loopback outcomes.
- UI contracts: `node --check ui/app.js ui/assurance.js ui/operations.js`,
  `node tests/ui_contract.cjs`, `node tests/analysis_contract.cjs` passed
  (Capabilities now list Operations recurring monitors as available).
- Release/CLI smokes: `python3 tests/credential_cli_smoke.py`,
  `python3 tests/task_log_cli_smoke.py`,
  `python3 tests/nuclei_smoke.py --loopback /usr/local/cumo/nuclei/nuclei`,
  `python3 tests/installer_update.py`, `bash -n install.sh` passed.
- Stdio smoke: `GET /api/state` and `GET /api/operations` returned ok on a fresh
  temporary workspace.

Not exercised in this campaign: live webhook delivery to an external ticket sink,
full NVD network mirror refresh, live FreeRDP/SSH authentication against real
services, or non-loopback target scans. Those remain operator-scoped.

## Evidence interface additions · 2026-10-17

Eight interface additions are documented in [INTERFACE.md](INTERFACE.md): asset
identity, severity distribution, configurable columns, scan stages, reviewed scan
configuration, dated evidence history, before/after scan evidence, and saved-image
history comparison. UI/analysis contracts and the dedicated evidence, visual,
general, Operations and Assurance browser suites pass. Browser fixtures cover
normal/missing-image paths, persisted preferences, native dialog workflows,
390–1440px widths, English/Turkish and light/dark themes. No target scans,
authentication attempts, live captures or external deliveries were started.

## Interface usability update · 2026-10-17

The presentation update is documented in [INTERFACE.md](INTERFACE.md). UI and
analysis contracts pass. The general, Operations, Assurance and dedicated visual
browser suites pass using synthetic records; the last two functional modules use
isolated stdio workspaces. Presentation checks cover 390–1440px, light/dark and
English/Turkish, native inspection focus containment, mobile section selection,
retained filters/drafts, expandable map groups and table density preferences.
No external target scans, webhook deliveries, system installation or live
workspace restart were performed.

# Current validation record

## Native batch reconciliation (2026-10-26)

- Collective code gate: **1305 ordinary Rust tests passed, 0 failed, 35 ignored**;
  **32 selected private real-service fixtures** passed; Clippy with warnings
  denied, formatting, UI/analysis/AD/surface contracts and both mocked browser
  contracts passed.
- Final catalog validation: the strengthened embedded-catalog invariant test
  passed on the reconciled 619-entry inventory, and the release API smoke passed
  against the release binary built with that catalog (metadata-only, 619 total,
  `full_parity == 0`). The smoke started no scan workers and needed no network.
- Coverage: **276 implemented bounded, 38 partial, 305 pending**. The single
  current continuation record is
  [NATIVE-BATCH-200-01.md](NATIVE-BATCH-200-01.md).
- Logs: `target/native-validation-reconciled/` (`rust-tests.log`,
  `local-handshakes.log`, `clippy.log`, contract logs, `catalog-test.log`,
  `release-build.log`, `release-api.log`).

## Control and assurance expansion (2026-10-17)

- Delivered the six items in [ASSURANCE-PLAN.md](ASSURANCE-PLAN.md) through
  Operations → Control and assurance: central policy, actual probe coverage,
  investigation files, remediation SLAs, expected-state drift and expected inventory.
  [ASSURANCE.md](ASSURANCE.md) documents exact workflows, APIs and boundaries.
- Full Rust suite: **234 passed, 0 failed, 1 ignored**. The ignored test requires
  locally supplied official NVD feed files. New behavior coverage includes IPv4/IPv6
  scope/deny membership, mixed URL/bare-host port enforcement, unsupported-executor
  rejection, policy-aware API creation/verification/rerun, preservation of rerun
  evidence, offline imports, current-policy preservation during restore, real
  loopback connection outcomes, cancellation during rate waits, large-scope paging,
  ICMP unavailable/null-port semantics, historical/truncated unknowns, SLA clocks,
  manual deadline overrides, bounded escalation and idle maintenance, drift evidence
  and deduplication after alert eviction, CSV quotes/BOM/alias validation and stale
  preview rollback, explicit inventory mapping, positive-only inventory evidence,
  and immutable/versioned investigation references.
- `cargo clippy --locked --offline --all-targets -- -D warnings`, formatting,
  JavaScript syntax and diff whitespace checks pass. UI contracts now cover 30
  empty/populated views; existing analysis aggregation contracts and all eight
  installer tests pass.
- New Chromium test uses the real isolated stdio engine: draft policy allow/deny,
  creation rejection before queueing, historical coverage and map, case inspection,
  correlated review files, SLA preview and effective case deadline, baseline drift,
  paged CSV preview without mutation, changed-input rejection, reviewed import and
  explicit profile mapping. Source scans remain byte-for-byte unchanged.
- All six tabs pass at 1440, 700 and 390 px, with keyboard tabs, Turkish, dark
  appearance, escaped input and no document overflow. Existing Operations browser
  flows (including encrypted recovery) and the general overview/analysis/navigation
  browser tests also pass. Screenshots contain only the synthetic sample workspace.
- Tests start no external target scans or webhook deliveries. The native coverage
  fixture binds loopback only. Strict central policy intentionally limits execution
  to native literal-IP checks; external executors are rejected rather than claimed
  to be confined. The server must stay running for maintenance and schedules.

## Operations center expansion (2026-10-17)

- Implemented all eight planned capabilities: recurring monitors/change alerts,
  finding workflow, targeted verification, asset identity, explained work priority,
  certificate inventory/expiry, encrypted recovery and opt-in event integration.
  See [OPERATIONS.md](OPERATIONS.md) and [OPERATIONS-PLAN.md](OPERATIONS-PLAN.md).
- Full isolated Rust suite: **214 passed, 0 failed, 1 ignored**. The ignored test is
  the optional NVD mirror test requiring locally supplied official feed files. New coverage includes backward-compatible
  persistence, transactional rejection, scope-aware changes, expiring decisions,
  identity merge/split, priority factors, interrupted jobs, bounded retries,
  signed/redacted webhook configuration, certificate thresholds/time conversion,
  selected-rule evidence outcomes, encrypted PNG roundtrip, tampering, wrong
  passphrases, preview guards, recovery checkpoints and interrupted-restore rollback.
- The complete Operations browser flow passes against the real compiled stdio
  API in an isolated synthetic workspace: monitor creation, rationale validation,
  expiry/assignee, verification queue, profile merge/split, certificate inspection,
  disabled webhook configuration, backup schedule configuration, encrypted
  create/download/upload/preview/restore and disabled restored automatic actions.
  All six tabs pass at 1440, 700 and 390 px, including Turkish/dark appearance.
  Downloads use a temporary loopback fixture HTTP listener; no external webhook
  delivery or target scan is started by this test.
- Existing UI and analysis contracts pass (28 empty/populated views plus analysis
  aggregation contracts). Existing browser QA also passes for collapsed navigation,
  mobile focus/Escape, search, topology, finding/port inspection, scan form, CSV
  export, themes, language and empty/error recovery. Eight installer tests pass.
- An independent Python `cryptography` AESGCM implementation successfully decrypts
  a fixture backup using independently derived PBKDF2-HMAC-SHA256 material and
  verifies its authenticated header/snapshot. No extra runtime dependency was added.
- Formatting, JavaScript syntax and diff whitespace checks pass. Clippy passes with
  warnings denied. External ticket endpoints, real webhook deliveries and live
  targeted Nuclei/CVE verification are not claimed as integration-tested; their
  configuration remains opt-in. The normal server must stay running for schedules.

## Installer update detection (2026-10-17)

- Existing Cumo binaries are retained when the incremental build produces identical
  bytes. Existing workspace directories keep their ownership and contents.
- Nuclei engine and official template versions are checked independently. Current
  components are retained; newer local versions are not downgraded. Engine archive
  downloads and template updater execution are skipped when unnecessary.
- Template updates start from the existing catalog in staging, preserve community
  files and repository metadata, and retain the prior catalog on updater failure.
  Legacy metadata migrates once using the updater-reported installed version.
- `python3 tests/installer_update.py`: eight offline tests cover fresh/repeated setup,
  independent engine/template updates, version migration, no downgrade, checksum
  rejection, failed-template preservation, unmanaged-template protection and main
  dry-run detection. `bash -n`, ShellCheck and installer dry-run also pass.
- No privileged/system installation or live Nuclei update was performed for this change.

## Collapsible navigation (2026-10-17)

- The top-bar navigation button toggles a 72 px desktop icon rail and restores the
  expanded menu. Browser-local preference survives navigation and reloads. Mobile
  continues to use its independent drawer with focus containment and Escape.
- Rail links retain accessible names, native title hints and active-page markers.
  The toggle exposes its expanded state and EN/TR action label; content width and
  toast alignment follow the rail width.
- Existing UI/analysis contracts, JavaScript syntax, formatting and diff checks pass.
  Browser checks cover pointer and keyboard toggles, accessible icon navigation,
  reload persistence, restored layout and existing mobile/analysis flows.

## Operations analysis module (2026-10-17)

- Added Operations → Analysis using a dedicated embedded `analysis.js` asset;
  existing navigation, review/port dialogs, scan controls and local security model
  remain in use. No frontend dependency, external chart service or scan is added.
- Four analysis views cover services/ports, a host-port matrix, priority targets,
  CVE/KEV and evidence classes, review state, products/vendors/OS/technologies,
  per-task observations and collection quality. Filters, CSV export, keyboard tabs,
  paginated registers, mobile layouts and EN/TR light/dark appearance are included.
- Aggregation tests cover newest endpoint records, repeated-scan deduplication,
  latest triage, distinct Nuclei path/matcher IDs, responding-only UDP counts,
  time/search/port/review/severity scope, immutable source data and legacy records.
  UI tests cover escaped rendering and spreadsheet-safe exports without account data.
- `node tests/analysis_contract.cjs`, `node tests/ui_contract.cjs` (26 empty/populated
  views), JavaScript syntax checks, formatting and `cargo check --locked --offline`
  pass. Chromium QA covers all four tabs, interactive filters, evidence/port dialogs,
  CSV download, mobile tables and dark/Turkish appearance.
- Additional read-only browser QA used both the running application's state and
  the existing LAN workspace. All tabs passed at 1440 and 390 CSS pixels; endpoint
  totals were independently checked and long finding registers paginated correctly.
  The running state retained all 34 findings, including separate matches of the same
  Nuclei template. The LAN data yielded 13 unique endpoints from 26 service records
  across two scans. No target probes or credential attempts were performed.
- Release build passed (`cargo build --release --locked --offline`). Binary inspection
  verified that the compiled executable embeds the exact current HTML, app script,
  analysis script and CSS. Screenshots use the synthetic sample, not private scan data.
- Counting rules, units, limits and reproduction: [ANALYTICS.md](ANALYTICS.md).

## Operations interface redesign (2026-10-16)

- Reworked the embedded HTML/CSS/JavaScript interface around a dark pine
  navigation, warm neutral content, a compact metrics strip and a real scan-record
  map. Map connections represent task membership and observed services, not
  physical links or inferred routes. Removed the arbitrary coverage ring.
- The overview uses the selected task scope for metrics, host/service records,
  severity-ordered open findings and recent tasks. Findings open existing evidence
  dialogs; host and port actions retain the existing analysis workbench.
- Task rows expose status, recorded creation/completion/schedule time and a labeled
  next action. Narrow layouts stack task fields so actions stay beside their context.
- Retained every navigation destination, scan control, EN/TR language choice,
  light/dark/system appearance and local workspace behavior. The mobile drawer
  hides closed links from keyboard focus, contains focus while open, supports
  Escape/backdrop dismissal and restores focus to its trigger.
- `node tests/ui_contract.cjs` passes, including new scope isolation, finding
  priority, timestamp and next-action regressions, plus the existing escaping,
  exports, settings, catalogs and 24 empty/populated view checks.
- Chromium browser QA passes at 390, 700, 768, 1000, 1024 and 1440 CSS pixels.
  Checks cover document overflow, mobile menu focus/Escape, Ctrl+K search,
  map-to-port inspection, finding evidence, new-scan dialog, task view, dark theme,
  Turkish, empty state and initial connection failure/recovery. Additional narrow
  checks cover assets, findings, map, reports and settings.
- `cargo build --release --locked --offline`, `cargo fmt --check`, JavaScript
  syntax checks and `git diff --check` pass. The release binary embeds the updated UI.
- Browser QA intercepts all HTTP requests and uses only the explicitly synthetic
  sample fixture. It starts no scan and contacts no targets. The environment's
  browser process restriction required running this check outside the command sandbox.
- Reproduction: install/provide Playwright externally, then run
  `CUMO_PLAYWRIGHT_MODULE=/absolute/path/to/playwright-core node tests/ui_browser.cjs`.
  `CUMO_CHROMIUM` optionally selects the Chromium executable. Screenshots are written
  to a fresh temporary directory reported by the test. No frontend dependency or
  build system was added to the application.

## Live task logs and sidebar activity (2026-10-16)

- Added direct Scan tasks live-log entry points, a separate monitor, incremental
  polling, EN/TR labels, filtering, scroll control, monitor pause and log download.
- Added bounded persistent per-task history and a compact cursor/generation API;
  old general activity entries migrate when available, reruns reset and deletion cleans up.
- Added phase checkpoints and credential/web-capture summaries without raw responses
  or credential values. Routine state polling does not include per-task log histories.
- Added a live sidebar count for running tasks, including while Settings is open.
- Rust suite: 193 tests; 186 passed, the same 6 environment failures (four socket
  fixtures and two Chromium/PDF fixtures), 1 optional NVD test ignored. The two new
  task-log tests pass. UI contracts, JS syntax, formatting and strict Clippy pass.
- Release build passed (1m47s). Both the compiled task-log CLI smoke and the
  existing credential/configuration smoke passed without starting network scans.
- Usage and retention limits: [TASK-LOGS.md](TASK-LOGS.md).

## Nuclei integration (2026-10-16)

- Added Rust orchestration, isolated subprocess configuration, bounded JSONL parsing,
  scoped/redacted findings, process-group controls, task snapshots and status reports.
- Added managed official/community template updates, staged activation, custom-path
  protection, configuration/update exclusion during queued/active scans, and EN/TR UI.
- Added static official engine/checksum installation via `install.sh`, plus user paths.
- Rust suite: 191 tests, 184 passed, 6 environment failures (the existing four socket
  fixtures and two Chromium/PDF fixtures), 1 optional NVD test ignored. The six new
  Nuclei tests and additional comparison regression pass.
- Strict Clippy and formatting pass. UI contracts, JS/shell syntax and installer dry-run pass. Real Nuclei v3.11.1
  checksum/static verification, CLI help checks and offline template validation pass.
- Final release build passed (1m28s). The real Cumo CLI smoke passed, including
  current embedded UI and default Nuclei configuration/task snapshots. The final
  TLS host/port parsing regression and strict Clippy also passed.
- The real loopback smoke test explicitly fails to bind with EPERM; it is not counted
  as successful end-to-end scanning. Privileged installation and live repository
  updates have not been run here.
- Details, primary sources and reproduction: [NUCLEI.md](NUCLEI.md).

## Quality review and attack surface branding (2026-10-16)

Reviewed findings/NVD rendering and localization, comparison identities and coverage,
scanner discovery storage, workspace persistence, import/triage validation, NVD matching
and mirror snapshots, HTTP request bounds and integration timeouts. This is source and
offline test evidence, not a claim that every deployed workflow has been exercised.

Changes and reasons:
- Catalog download/import/search/progress controls now appear only in NVD Catalog.
  Findings keeps endpoint-specific observations and CVE candidates with their evidence.
- Comparisons include responded UDP probes from discovery reports and key service
  observations by host, port and transport; unknown/error UDP probes are excluded.
- Different analysis depths or task-level errors prevent absence comparisons.
- Technology and edge-service ordering no longer creates false service changes.
- UI branding, the network-node logo, browser title, About and report cover identify
  Cumo as Attack Surface Mapping; the interface descriptor has a Turkish translation.
- Credential help no longer incorrectly claims implicit FTPS is unsupported.
- Oversized HTTP request errors derive the size from the actual configured limit.

Validation: 184 Rust tests: 177 passed, 6 environment failures, 1 ignored optional
NVD feed test. The same four socket fixtures fail with EPERM and the same two Chromium
screenshot/PDF fixtures fail because the browser cannot start. No tests were removed
or marked ignored to hide these failures. Six comparison tests include three new
regressions. UI contracts, syntax, formatting and strict Clippy passed. Release build
passed (1m20s); `python3 tests/credential_cli_smoke.py` passed against that binary,
including its embedded current UI. Live browser layout, lab scans and PDF rendering
still require validation in an unrestricted runtime.

Remaining review limitations: comparison does not persist an NVD catalog revision per
task, so “no longer observed” is not proof of remediation. The custom HTTP server and
large UI/API modules remain maintenance hotspots; a wholesale framework rewrite was
not performed. Runtime performance was not benchmarked, and no speedup is claimed.

## Credential correctness and automatic factory profiles (2026-10-16)

- Reviewed all credential adapters and corrected MySQL handshake/TLS/sequence handling; PostgreSQL incomplete MD5/SCRAM/no-password handling; SMB guest/null and message correlation; SNMP response identity/BER bounds; MQTT CONNACK and anonymous-control behavior; FTP replies/implicit TLS; HTTP framing/challenges/status classification; SSH password proof/auth-only execution, native askpass invocation and password-change prompt rejection; RDP deadlines; child reaping/output bounds and secure-random failures.
- Added eight documented product-family profiles, ten public default candidates, factory-first bounded/deduplicated auditing, post-identification device hints, accepted-account provenance, catalog metadata and English/Turkish Accounts classification. HTTP forms, unknown printed passwords and unsupported runtime variants are not presented as executed checks.
- `cargo test --locked`: 181 tests, 174 passed, six environment failures, one existing ignored optional NVD test. Twenty new fragmented protocol tests, factory/orchestration tests and API backup/provenance checks passed. The failed loopback/Chromium cases remain visible and were not suppressed.
- `cargo fmt -- --check`, `cargo clippy --locked --all-targets -- -D warnings`, `node --check ui/app.js` and `node tests/ui_contract.cjs`: passed; UI contracts cover 24 views plus factory account rendering/localization.
- Real FreeRDP help advertises required stdin/auth-only capabilities. Actual SSH/RDP/TLS/device authentication and loopback listeners remain unverified because of runtime restrictions. No lab credentials were tried; only synthetic fixtures produced accepted results.
- `cargo build --release --locked`: passed (1m18s). `python3 tests/credential_cli_smoke.py` passed against the actual release executable: native/explicit askpass calls, nonzero rejection of password-change/unexpected prompts without secret output, bounded file input, redacted eight-profile metadata and queued opt-in audit settings without network workers.
- A Node child-process smoke harness could not spawn the binary (`EPERM`); the identical CLI checks were retained in a standard-library Python harness and passed. No network or privilege restrictions were relaxed.
- Full behavior, primary manufacturer references and protocol-specific limitations: [CREDENTIAL-VALIDATION.md](CREDENTIAL-VALIDATION.md).


## Local icon catalog and wider target formats (2026-10-16)

- `node tests/ui_contract.cjs`: passed 24 empty/populated view checks plus all 309 logo records, PNG signatures, SVG/path restrictions, real brand aliases, unknown/input escaping, protocol fallbacks, English/Turkish strings, catalog search and actual asset/network/port/web icon integration.
- `cargo fmt -- --check`: passed.
- `cargo clippy --locked --all-targets -- -D warnings`: passed.
- `cargo build --release --locked`: passed (2m00s). Exact current app, icon script/catalog and CSS bytes were verified inside the binary. Release stdio /23 + all-port task creation returned 33,422,850 queued endpoints and no scanned assets.
- `cargo test --locked`: 153 tests; 146 passed, six failed, one ignored. New /23, dotted masks, IPv4/IPv6 ranges, wildcard, interval exclusion/capacity, allocation-free port permutation and /23 API backup round-trip tests passed. API tests did not start scans.
- The same six environment-dependent failures remain: UDP loopback fixture, HTTP credential fixture, fingerprint loopback fixture, HTTP exposure fixture (socket operations denied), Chromium screenshot/PDF fixture (DevTools pipe closes), PDF report fixture (renderer unavailable). They were not suppressed. The optional official NVD fixture remained ignored by its existing default.
- A direct Chromium headless launch also exited with `setsockopt: Operation not permitted`; visual browser inspection is unavailable in this sandbox. CSS syntax and rendered HTML checks passed, but pixel layout is not claimed as verified.
- REA MCP inventory succeeded. Selected renderer analysis timed out and returned partial retained Evidence; see `TECHNOLOGY-ICONS.md` and the saved receipts for limits. Supplied ASAR SHA-256 remained unchanged. No external/lab targets were scanned and the installed service was not restarted.


## NVD navigation and interface audit removal (2026-10-16)

- Removed the user-facing interface quality-check panel, action handler, runtime audit function and retired localization text. Normal English/Turkish language selection and accessibility labels remain available.
- Added a dedicated **NVD catalog** sidebar entry and page at `#nvd`, plus shortcuts from Findings & exposure and Settings. The existing findings-page catalog panel remains available. The dedicated page reuses the same live download/update controls and backend status; it does not start a second updater.
- `node --check ui/app.js` and `node tests/ui_contract.cjs`: passed, now covering 22 views. Contracts assert the retired audit is absent, the NVD route renders its update/log controls, active sidebar navigation and breadcrumbs work, and the new menu/breadcrumb localize into Turkish.
- `cargo build --release --locked`: passed. A direct binary-content check confirmed that the optimized executable contains the exact updated UI source and no retired interface-audit title. No Rust behavior changed in this follow-up, so the Rust suite was not repeated.
- Read-only requests to the running local server confirmed its existing NVD panel was nested in Findings & exposure. A live status snapshot showed an ongoing download, 13/25 checked/cached years, 344,136 source CVEs, 138,997 supported CVEs, 415,129 ranges, and zero reported errors. This is a progress snapshot, not a completed full synchronization claim. The running process was left in place so the existing download can finish; the new embedded interface requires launching the rebuilt executable.

## Full NVD mirror and evidence-based CVE engine (2026-10-16)

- Added a Rust automatic full-source NVD CVE 2.0 mirror at normal server startup, a headless `--update-nvd` mode, and the web **Update NVD now** control. The UI displays actual download bytes/percentage, annual-check progress, CVE import counts, source/detector/range counts, freshness and a bounded live log, with English/Turkish labels. Normal stdio mode remains free of automatic network activity.
- Full-source archives are independent of workspace JSON and the manual 20,000-range cap. Source size/gzip/SHA-256 validation precedes atomic annual generation replacement. Stored archive/index digests are rechecked on cache load. Tests verify warmup/single-flight behavior, unchanged-year reuse after restart, corrupted-index recovery, checksum/network failure rollback, stale manual-CVE/retraction suppression and immutable active-task snapshots. An asynchronous fixture holds a real updater thread halfway through a download while the web status API reads its live byte count and a duplicate POST returns `started=false`.
- Typed product/version/CPE target-platform matching distinguishes version candidates from direct exposure observations. OR alternatives are supported; parent AND, negation and unsupported conditions are not flattened. Exact versions and range bounds must both hold; a primary product's explicit vendor cannot be bypassed through its technology alias. Missing/different/conflicting platform families suppress platform-constrained candidates. The full feed parser successfully handles a 20,001-record synthetic feed while the manual import rejects it at its documented limit.
- Built-in independent checks increased from 53 to **55**, adding Apache server-status and Spring environment-metadata presence checks. Raw positive/negative HTTP response fixtures verify status/marker requirements and that client/environment values are not retained. The normalized workbench has 1,577 bundled/reference entries before workspace custom rules. Rust remains the executable rule source; `resources/exposure-rules.json` was regenerated from the compiled stdio API as a compatibility fixture.
- `cargo fmt --check`, `cargo clippy --locked --all-targets -- -D warnings`, `node --check ui/app.js`, `node tests/ui_contract.cjs`, `bash -n install.sh`, `shellcheck install.sh`, and `./install.sh --dry-run`: passed. UI contracts cover the NVD update action, byte-based 50% progress, disabled running control, errors/log escaping, progress-only refresh behavior and Turkish phase/action labels, in addition to the existing 21 views. Installer changes add/check the gzip dependency; dry-run made no system changes.
- `cargo test --locked -- --test-threads=1`: **149 tests total: 142 passed, 6 failed, 1 ignored by default**. The same six environment-restricted tests remain: UDP fixture, HTTP Basic fixture, fingerprint fixtures and web exposure fixtures cannot bind loopback sockets (`Operation not permitted`); Chromium DevTools pipe startup and PDF rendering also fail. These failures were not disabled or represented as passes.
- The one optional official-feed integration test was **explicitly run and passed** using separately downloaded official NVD 2002 `.meta`/`.json.gz` files. It verified and streamed **6,771 source CVEs**, built detectors for **4,301 CVEs / 13,574 ranges**, retained earlier CVE-1999 identifiers in the 2002 bucket, and reopened the checksum-verified index. Official uncompressed SHA-256: `724c4c7955063d9b1058ad8152d65045a7e92ca090cc16d9af0fa48a7464f704`. The upstream source archive is not vendored into tests; reproduction is documented in [VULNERABILITY-INTELLIGENCE.md](VULNERABILITY-INTELLIGENCE.md).
- A real headless all-years update attempt from the application subprocess failed to resolve `nvd.nist.gov` in this sandbox and exited nonzero after reporting incomplete synchronization. Separately authorized direct curl requests retrieved official metadata, the 2002 annual archive and one NVD API record, enabling the local real-data integration test above. **Successful live synchronization of the entire remote catalog and a rendered browser session are not claimed.** No scan targets, credentials or PoC payloads were sent to any live host.
- `cargo build --release --locked`: passed for the final implementation; optimized binary at `target/release/cumo`.
- Git diff/status inspection is unavailable because the mounted `.git` directory is not recognized as a repository. Relevant changed source, UI, fixture and documentation files were inspected directly. Only Cumo and temporary validation files were edited.

## Whole-application review (2026-10-16)

- Reviewed Rust request handling, workspace persistence, settings validation, scanner orchestration, UI contracts and the newly added FOFA response path. Fixed persisted settings validation so stored theme and language values receive the same allowlist checks as API updates; added regression assertions for invalid and valid persisted values.
- `cargo fmt --check`, targeted settings/integration tests, `cargo clippy --all-targets -- -D warnings`, `cargo build --release --locked`, `node --check ui/app.js`, and `node tests/ui_contract.cjs`: passed. UI contract coverage: 21 empty/populated views.
- Full `cargo test`: 114 passed, 6 failed. The five socket-based fixture failures report `Operation not permitted` when binding loopback UDP/TCP sockets in this sandbox. Chromium DevTools pipe startup failed, causing the PDF report test to fail as well. No external target was contacted. These environment-limited paths remain unverified here.
- Static scan found no `todo!`, `unimplemented!`, or `TODO` markers. Workspace-lock poisoning now returns an explicit operational error through scanner stages; the scheduler exits cleanly, finalization logs the failure, screenshot serving returns a controlled 500, and HTTP workers exit cleanly if their connection-queue lock is poisoned. Remaining `unwrap()` calls in the scanner are for its private worker-coordination locks. A regression test verifies poisoned workspace-lock handling without network access. Clippy is clean. Live network discovery was not exercised because this environment blocks the required sockets.

## Vulnerability and credential workflow follow-up (2026-10-16)

- The capability card now marks Vulnerability & credential analysis as available and describes its actual limits: all 62 built-in evidence checks plus validated workspace rules when the default-on scan option is enabled; optional bounded auditing with bundled dictionaries; accepted accounts separate from findings; no retained passwords and no exploit payload execution. UI contract tests cover this description.
- `cargo fmt --check`, `cargo clippy --all-targets -- -D warnings`, `cargo build --release --locked`, `node --check ui/app.js`, and `node tests/ui_contract.cjs`: passed.
- `cargo test --locked`: 120 tests, 114 passed and 6 could not run successfully in this environment. Four local TCP/UDP fixture tests fail at loopback socket bind with `Operation not permitted`; Chromium DevTools startup and PDF rendering fail in the sandbox. These do not constitute successful live validation.
- The requested `192.168.1.0/24` lab scan was not run: address/route inspection failed with `Operation not permitted`; `sudo -n` confirmed the container's `no new privileges` setting prevents privilege elevation. The runtime must permit local TCP/UDP sockets and Chromium process/pipe use for these checks. No lab hosts were contacted, and no credential attempts or PoC payloads were executed.

## Follow-up validation (2026-10-16)

- `cargo build --release --locked`: passed after the mandatory custom-rule execution change and source-download footer removal.
- `cargo clippy --all-targets -- -D warnings` and `cargo fmt --check`: passed.
- `node --check ui/app.js` and `node tests/ui_contract.cjs`: passed; 19 UI views/contracts checked, including catalog, accounts/findings, and the source-download-free footer.
- `python3 tools/generate_poc_rules.py --check`: passed and verified 1,096 typed Rust definitions. The project has no Python unittest files in `tests/`; `unittest discover` found zero tests and is not counted as validation.
- `cargo test -- --test-threads=1`: 109 passed, 6 failed. The failures are `advanced::tests::udp_loopback_fixture_returns_actual_datagram_evidence`, `auth_attempt::tests::http_basic_fixture_and_closed_ports_do_not_echo_secrets`, `fingerprint::observe::tests::http_ssh_smtp_ftp_and_rdp_fixtures_do_not_keep_secrets`, and `web::tests::exposure_probes_record_markers_without_response_bodies` (loopback socket permission denied); `chromium::tests::screenshot_and_pdf_use_chromium_directly` (DevTools pipe broken); and `report::tests::pdf_report_is_a_valid_document` (PDF renderer unavailable). These are environment failures, not passing live verification.
- Scans now always evaluate all 62 built-in Rust evidence checks and all validated workspace passive rules; the legacy per-rule selection is ignored. The normalized Workbench inventory still contains 1,522 recovered records, but unsupported, opaque and exploit-phase records are not represented as executed. No external target was scanned.
- The footer source archive link was removed. Runtime instructions remain `./target/release/cumo --open` or `cumo --open` when installed; the app binds only to loopback by default.

## Product value plan implementation (2026-10-16)

- Added scan-to-scan change comparison, finding evidence history, spreadsheet-safe remediation-plan CSV, enforced credential-audit safety profiles, completion summaries with opt-in desktop notices, and an English/Turkish accessibility/localization audit. The staged plan and acceptance scope are in [FEATURE-PLAN.md](FEATURE-PLAN.md); feature behavior and limitations are in [FEATURES.md](FEATURES.md).
- Focused Rust tests passed for scan comparison (3), credential profile bounds, old backup migration, read-only comparison API, and persistable finding history. `cargo fmt --check`, `cargo clippy --locked --all-targets -- -D warnings`, `node --check ui/app.js`, and `node tests/ui_contract.cjs` passed; UI contracts cover 21 empty/populated views.
- Full `cargo test --locked -- --test-threads=1`: 128 tests, 122 passed and 6 failed for environment restrictions: four fixture tests cannot bind loopback TCP/UDP sockets (`Operation not permitted`), Chromium DevTools pipe startup fails, and PDF rendering is unavailable. These paths are not claimed as verified.
- `cargo build --release --locked` completed successfully after the feature implementation (the build emitted an unused import warning in the comparison module, then removed); current source also compiles cleanly under Clippy and tests. A final release rebuild was attempted after that import-only cleanup but the sandbox command stream stopped returning output; the release artifact from the successful build predates only the unused-import cleanup, which has no runtime effect.
- No live scan, credential attempt, or PoC was run as part of this feature plan.

Date: 2026-10-15. Scope: supplied Windows reference package and changes to existing Cumo. Rust/Cargo 1.94.1 on Linux.

## Build and static checks

- `cargo fmt --check`: passed.
- `cargo clippy --offline --bin cumo -- -D warnings`: passed.
- `cargo build --release --offline --locked`: passed; optimized binary at `target/release/cumo`.
- `node --check ui/app.js`: passed.
- `node tests/ui_contract.cjs`: passed. Nineteen empty/populated views plus actual Windows catalog wrapper/paging/filter/detail, all-source inventory, heterogeneous CVE fields, custom editor/validator request, default-disabled selection, task backups including custom definitions, escaping and CSS syntax.
- `bash -n install.sh`, `shellcheck install.sh`, installer `--dry-run`: passed. No installation/system modification performed.

## Rust tests

`cargo test --offline --bin cumo -- --test-threads=1` ran **99 tests: 94 passed, 5 failed, none ignored**. Twelve API tests passed, including atomic custom-library import, persistence/reopen, rejection rollback, offline evaluation without state mutation, selection, active-task guards, immutable task definitions and portable task backups/conflict handling. Five custom-rule tests and twelve vulnerability tests passed, including positive/negative offline fixtures for all **53 bundled checks**.

The compiled Rust port adds seven DSL tests and 31 source-derived native callback tests, all passing. All 627 portable phases (571 scan + 56 exploit) were checked against an independent source evaluator with four response fixtures each: 2,508 comparisons passed. The callback tests verify exact request method/URI/headers/body digest and positive/negative response predicates. Three native transport tests passed for origin restrictions, request encoding/framing, HTTP content-length/chunked parsing and interim status handling. These tests send no exploit or network traffic.

`python3 tools/generate_poc_rules.py --check` passed for all 1,096 typed definitions. A Rust test verified zero prohibited brand expressions in ported sources and serialized definitions. Six source records requiring a brand-dependent functional literal are blocked, rather than rewritten as supposedly equivalent rules.

The five failures were not skipped or weakened:

- `auth_attempt::tests::http_basic_fixture_and_closed_ports_do_not_echo_secrets`: loopback bind failed with OS error 1, Operation not permitted.
- `fingerprint::observe::tests::http_ssh_smtp_ftp_and_rdp_fixtures_do_not_keep_secrets`: same loopback bind failure.
- `web::tests::exposure_probes_record_markers_without_response_bodies`: same loopback bind failure.
- `chromium::tests::screenshot_and_pdf_use_chromium_directly`: Chromium DevTools pipe failed with Broken pipe before capture.
- `report::tests::pdf_report_is_a_valid_document`: PDF rendering failed.

A separate socket probe confirmed AF_INET socket creation returns EPERM while AF_UNIX is allowed. Live HTML layout, screenshots, local probes and end-to-end scan/auth flows remain blocked/unverified here. Offline matcher fixtures are not successful original PoC runs or vulnerable-product reproductions.

## Reference catalog preservation

The recovered catalog embeds 1,522 source inventory records and 1,096 unique JSON objects (`docs/reference/cumo-reference-inventory.json`, `resources/cumo-reference-rules.json`). Offline matcher fixtures are not successful original PoC runs. Opaque `.poc` records remain metadata only; unsupported Go/native phases stay explicit in the workbench. Full original feature/rule/PoC parity has not been claimed.

## Reproduction

Run the README checks in an environment permitting loopback sockets and sandboxed Chromium. Start Cumo with `./target/release/cumo --data-dir ./review-workspace --open`, then use the printed loopback address (default http://127.0.0.1:8362). The `--stdio` API validates documents/evidence without sockets or scheduler.

## Final compiled API smoke

The final optimized binary passed stdio API checks for all 1,096 compiled definitions, 571/56 capability counts, exact generation-source digest, offline matching, unsupported-phase rejection before requests, external-target rejection and unchanged empty workspace. An explicit supported scan against literal loopback port 1 returned `error` with `Connect local fixture: Operation not permitted (os error 1)`, never a match. This is not a successful live PoC run.
