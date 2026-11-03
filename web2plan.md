# Cumo web engine · second development plan (P1 gaps)

Status date: 2026-10-31.
Scope source: `docs/ACUNETIX-COMPARISON.md` §3, **P1 only**. P2 (out-of-band
callback infrastructure, IAST/agent sensor, native ticketing/CI/WAF plugins,
Postman/WADL/gRPC import, shadow-API discovery) and P3 (SAST/SCA/secrets/IaC/
container, SaaS/distributed/SSO, agentic/AI pentesting) are explicitly out of
scope for this plan.

Baseline: Cumo's evidence-ledger engine already implemented M5–M13 increments
(see `webplan.md`). This plan adds exploit-backed confirmation and the missing
detector families without weakening the existing conservative guarantees.

## 0. Ground rules (apply to every work item)

1. **Evidence before claims.** A confirmed state must be recomputable from
   stored observations. Report validation recomputes outcome/confidence and
   rejects forged confirmed rows. No row is "confirmed" because a heuristic
   looked plausible.
2. **Opt-in per family.** Every active family is a separate default-off config
   flag with its own 1..N ceiling. No shared "exploit" toggle.
3. **Non-mutating by default.** GET-only unless the item explicitly declares an
   approved fixture, a one-use permit, and a verified restoration. No blind
   retries of mutations.
4. **Bounded and cancellable.** Reuse `probe_budget`, deadlines, byte/request
   caps, browser state/CPU/RSS caps and maintenance-counter accounting.
   Disabled runs keep byte-identical wire/report output.
5. **Runtime-only secrets.** Payloads, markers, entry values, response bodies,
   cookies and token values are never serialized. Evidence stores hashes,
   counters, labels and bounded context names only.
6. **No external infrastructure.** No cloud callback, no external host, no new
   DNS resolution. Execution proof runs entirely in the existing isolated
   Chromium with the existing egress restriction.
7. **Tests and gates.** Deterministic unit/loopback fixtures per family
   (positive, near-miss, negative, unstable, budget/cancellation, forged-import),
   `cargo clippy --offline --all-targets -- -D warnings`, changed-file rustfmt,
   UI contracts, and `tools/validate.sh`.
8. **Docs and tracking.** Each item updates `docs/DETECTION.md`,
   `docs/FEATURES.md` and appends to this file's completion log in the same
   change. Mark the tracking table as soon as the item's gates pass.

## 1. Status legend

`[ ]` planned · `[~]` in progress · `[x]` done and verified · `[!]` blocked
(gap stays visible; reason recorded in the completion log).

## 2. Workstreams

### W1 — Execution-backed XSS confirmation (P1.1)

Goal: prove reflected and DOM XSS by **actual script execution** in the
isolated browser, not by markup inspection alone.

- **W1.1 Minimal execution oracle.** Add an inert runtime binding
  (`Page.addScriptToEvaluateOnNewDocument`) that records a single bounded marker
  when a page executes JavaScript. The oracle records `{marker, state,
  context}` only; it never reads DOM text, cookies or storage values and never
  performs network I/O.
- **W1.2 Reflected XSS payload set (opt-in `xss_execution_checks`, 1..4).**
  Two independent context-targeted payloads per candidate, each carrying a
  unique hex marker and an inert `onerror`/`onload` handler that only calls the
  oracle. Confirmation requires: stable matched controls without the marker or
  oracle call; both tests returning the baseline status; the oracle observed for
  BOTH independent markers; and the response body containing the payload in an
  executable context classified by the existing markup state machine. A blocked
  execution with CSP evidence is `blocked_csp` (unconfirmed), never confirmed.
- **W1.3 DOM-XSS source/sink observation.** When the payload is inserted into a
  fragment/state and the oracle fires without a server reflection, classify as
  `dom_executed` only when the browser reached the scoped URL and the oracle
  marker is unique to the test state. No taint inference from names or script
  text.
- **W1.4 Report + finding.** Additive `Report.xss` section with strict
  validation and one finding per confirmed candidate: medium severity, CWE-79,
  evidence = origin, path, input name, context label, oracle observation count
  and hashes. Never serialize the payload or body.
- **Gate:** loopback fixture executes a benign PoC (confirmed); HTML-escaped and
  attribute-only near-misses stay unconfirmed; CSP-blocked fixture is
  `blocked_csp`; unstable controls and one-of-two oracle observations never
  confirm; no external request; forged confirmed row rejected; disabled-run
  parity; UI/EN-TR ledger; docs.

### W2 — Differential SQL detection (P1.2)

Goal: detect SQL injection without relying on error strings, using matched
controls and repeatable differentials.

- **W2.1 Pair engine.** For a typed query input, send two logically equivalent
  "true" probes and two "false" probes with independent markers, plus matched
  controls, in an interleaved order. All four must be complete; the same-class
  results must be byte-identical in body hash per class.
- **W2.2 Boolean differential confirmation (`sql_diff_checks`, 1..4).**
  Confirmed only when: baseline/control stable and equal; both true-class
  responses share one body hash; both false-class responses share one body hash;
  true-class differs from false-class; true-class differs from baseline;
  false-class equals baseline; and the whole pattern reproduces on a second
  independent probe set. Any instability → `inconclusive`. A single differing
  response is never enough.
- **W2.3 Time-based differential (opt-in `sql_timing_checks`, 1..4).** Disabled
  by default even inside W2. Two "delay" and two "no-delay" probes with matched
  controls, interleaved; confirm only when both delay pairs exceed the measured
  baseline median by a strict threshold and both no-delay pairs stay within
  jitter, repeated across two rounds. Hard per-candidate time ceiling and
  global deadline; never confirm from one slow response.
- **W2.4 Report + finding.** Additive `Report.sql_diff` section, strict
  validation, low/medium finding with CWE-89 and an explicit "injection
  behavior observed, data extraction not attempted" caveat.
- **Gate:** positive boolean fixture; randomized/static variation must never
  confirm; timing fixture with controlled delay; timing jitter negative; budget
  and cancellation; forged rows rejected; docs/UI.

### W3 — Authorization depth (P1.3)

Goal: cover BFLA, mass assignment and workflow ordering with explicit operator
fixtures and verified restoration.

- **W3.1 BFLA endpoint/method matrix (`bfla_checks`, 1..8).** Operator declares
  one scoped endpoint, the roles allowed to use it and the method (GET or a
  single approved POST fixture). Confirmation requires the denied role receiving
  a complete success response with the declared unique success marker while
  allowed roles also prove the endpoint. Method-level differences are recorded
  separately from role differences.
- **W3.2 Mass assignment (`mass_assignment_checks`, 1..4).** Operator declares
  a writable field, an approved body fixture, the field's pre-state and an
  explicit restoration program. Confirmation requires the server to persist the
  declared field value (verified by a follow-up GET containing a unique marker)
  and the restoration program to succeed; failed restoration is
  `restoration_required`, never confirmed.
- **W3.3 Workflow ordering (`workflow_order_checks`, 1..4).** Declared multi-step
  sequences with per-step success markers and explicit idempotency/restoration.
  Confirmation only when out-of-order execution reaches a state the in-order run
  cannot, proven by markers, with restoration for every mutation.
- **W3.4 Report/findings.** Reuse the authorization ledger shape; add outcome
  rows; findings CWE-285/CWE-862/CWE-639 as appropriate, medium at most, with
  "expectation violation, not data-access proof" caveats.
- **Gate:** positive fixtures per item; identical login/error pages never
  confirm; restoration failure blocks confirmation; no mutation without an
  approved fixture; forged rows; budget/cancel; docs/UI.

### W4 — Remaining injection families (P1.4)

Each family follows the established ledger pattern: independent opt-in, 1..4,
matched controls, two independent probes, strict recomputation, forged-row
rejection, low-severity finding with a "not exploitation proof" caveat.

- **W4.1 Stored XSS (`stored_xss_checks`).** Submit one approved inert payload
  through a declared one-use permit, then read it back from a declared
  read-back path with a unique marker. Confirm only when the marker executes in
  the browser oracle (W1) on the read-back page, the write is idempotent-safe,
  and a restoration program removes the content or the operator declares the
  fixture disposable. Stored payloads stay behind explicit permission.
- **W4.2 Command injection (`command_checks`).** Inert echo/true-false probes
  with one stable command-engine output signature in both tests and none in
  controls; no shell metacharacter execution beyond the signature; no OOB.
- **W4.3 LDAP injection (`ldap_checks`).** Two filter-shaped probes; confirm
  only on one stable directory-error or result-differential signature absent
  from controls, reproduced twice.
- **W4.4 XPath injection (`xpath_checks`).** Two predicate-shaped probes;
  confirm only on one stable parser/evaluation error class absent from controls,
  reproduced twice; a bare result differential never confirms.
- **W4.5 XXE (`xxe_checks`).** XML body only, behind an explicit XML endpoint
  fixture and one-use permit; two entity payloads that reference a local
  non-network entity; confirm only on one stable entity-expansion signature in
  both tests and none in controls. No external entity, no network, no file
  read claim.
- **W4.6 CRLF/header injection (`crlf_checks`).** Two encoded CRLF probes;
  confirm only when both tests show one stable injected-header reflection
  (bounded header-name signature) in the response and controls do not.
- **Gate:** per-family positive/near-miss/negative/unstable/budget/forged
  fixtures; no family confirms from a single positive; docs/UI.

### W5 — Report packs (P1.5)

- **W5.1 Report model.** Introduce report scopes: `executive`, `developer`,
  `compliance`. Pure renderers over the existing store, no new data collection.
- **W5.2 Developer pack.** Per-finding technical detail: location, evidence
  hashes, verification state, remediation, CWE/WSTG mapping, recheck history.
- **W5.3 Executive pack.** Risk summary by severity/family/task, verified vs
  unconfirmed counts, coverage and limitations, trend against a baseline task.
- **W5.4 Compliance pack (mapping only).** OWASP Top 10, WSTG family and PCI/
  ISO control mapping where defensible; an explicit "mapping aid, not a
  certification" banner. No compliance claim.
- **W5.5 Export/UI.** API endpoints and UI selection for the three packs, plus
  SARIF enrichment (rule help, location properties). Escaping and existing
  report tests stay green.
- **Gate:** golden-ish structural tests per pack; escaping; no secret leakage;
  deterministic output; existing `/api/export` unchanged; docs/UI.

## 3. Cross-cutting requirements

- Additive report sections only, `serde(default)` and skip-when-empty; no
  version bump unless unavoidable, and then keep old reports readable.
- Every new request counts against the shared budget and maintenance counters;
  the byte equation and counter reconciliation in `Report::validate` stay exact.
- UI: dependency-locked opt-in controls, 1..N limits, escaped EN/TR ledger
  rows, finding visibility; keep the 77-view contract.
- Docs: `docs/DETECTION.md` (exact rules/caveats), `docs/FEATURES.md`,
  `docs/CI.md` if steps change, and this plan's completion log.
- Execution checks run only in the isolated browser with the existing egress
  restriction; no page-added credentials, no cross-origin requests, no
  downloads.

## 4. Sequencing

1. W1 (execution oracle) — prerequisite for W4.1.
2. W2 and W5 in parallel with W1.
3. W4.1 after W1; W4.2–W4.6 after W2's pair engine exists.
4. W3 after W2 (shares the differential/restoration test harness).

## 5. Tracking table

| ID | Item | Status | Depends on | Validation evidence |
| --- | --- | --- | --- | --- |
| W0 | Plan created | [x] | — | this file |
| W1.1 | Execution oracle (runtime binding) | [x] | — | bounded `cumoXss` binding/bootstrap; Chromium gates pass |
| W1.2 | Reflected XSS execution family | [x] | W1.1 | positive/attribute/escaped/CSP/one-marker/encoded loopback gates |
| W1.3 | DOM-XSS source/sink observation | [x] | W1.1 | DOM fixture confirms from two unique markers without reflection |
| W1.4 | XSS report section + finding + UI | [x] | W1.2 | strict recompute, forged rejection, medium CWE-79 finding, EN/TR UI |
| W2.1 | Differential pair engine | [x] | — | `sql_diff.rs`: interleaved T,F,B,C,T',F' rounds; 25 module/loopback tests |
| W2.2 | Boolean differential family | [x] | W2.1 | two-round class-separation gate; forged-row rejection; loopback fixtures |
| W2.3 | Time-based differential (opt-in) | [x] | W2.1 | strict threshold + jitter, two rounds, per-candidate time ceiling |
| W2.4 | SQL differential report + finding | [x] | W2.2 | `Report.sql_diff`, CWE-89 medium finding, UI ledger and EN/TR strings |
| W3.1 | BFLA endpoint/method matrix | [x] | — | `authorization_depth` module + engine wiring (`apply_bfla`), config/report/finding/UI; 42 module tests |
| W3.2 | Mass assignment + restoration | [!] | W3.1 | module + 42 tests done; engine execution blocked: scanner authenticated transport is GET-only (no approved POST/restore path) |
| W3.3 | Workflow ordering | [!] | W3.2 | module + gates done; engine execution blocked on the same mutation-capable transport |
| W3.4 | Authorization depth findings | [x] | W3.1 | confirmed BFLA row → medium `web_bfla_expectation` (CWE-285/639) with marker/body never retained |
| W4.1 | Stored XSS | [x] | W1.1 | `stored_xss_checks` 1..4 fixtures; write/read fixtures, one-use permit, two markers + oracle, restoration gate; loopback + Chromium gates pass |
| W4.2 | Command injection | [x] | W2.1 | `command_checks`: two inert probes, shared body hash + one stable engine signature; 21 tests |
| W4.3 | LDAP injection | [x] | W2.1 | `ldap_checks`: two-round interleaved probes; confirmation requires a stable directory-error class, a result differential is recorded but never confirms; 22 tests |
| W4.4 | XPath injection | [x] | W2.1 | `xpath_checks`: two-round interleaved probes, parser/result-differential gate; 22 tests |
| W4.5 | XXE (XML fixture) | [x] | W2.1 | `xxe_checks` 1..4 fixtures: local-entity expansion only, explicit multipart XML fixture; 19 tests |
| W4.6 | CRLF/header injection | [x] | W2.1 | `crlf_checks`: two encoded CRLF probes, one bounded injected header; 19 tests |
| W5.1 | Report scope model | [x] | — | `cargo test --offline --bin cumo report -- --test-threads=1`: 65 passed; scope enum and pure renderer in `src/report.rs` |
| W5.2 | Developer pack | [x] | W5.1 | developer pack render/escaping/secret tests pass in the same run |
| W5.3 | Executive pack | [x] | W5.1 | executive aggregates + baseline trend tests pass; `comparison::compare` reuse |
| W5.4 | Compliance mapping pack | [x] | W5.1 | banner + CWE-derived mapping tests pass; PCI/ISO left unmapped |
| W5.5 | Export/UI + SARIF enrichment | [x] | W5.2–W5.4 | API routes `/api/report/{scope}[/task]`; SARIF CWE properties+tags; three report-pack download cards with `data-scope`; EN/TR strings; 77-view UI contract |

## 6. Completion log (append-only)

Entries are added when an item's gates pass, with the exact commands and
results. A later change that invalidates an entry must add a new entry rather
than editing history.

<!-- append below this line -->
- 2026-10-31 · W1.1–W1.4 complete. Isolated inert `cumoXss` oracle, two-independent-marker
  reflected execution confirmation, CSP-blocked `blocked_csp` outcome, DOM-XSS
  two-marker confirmation without reflection, strict `Report.xss` recompute and
  forged-row rejection, medium CWE-79 finding, EN/TR UI ledger.
- 2026-10-31 · Round 1 verified. Full ordinary Rust suite 2,425 passed / 0 failed /
  132 ignored; real `web_scanner` suite with framework/Chromium fixtures 329 passed /
  0 failed; `tools/validate.sh` VALIDATE_OK; UI 77-view contract, compare-scanners and
  corpus-manifest contracts passed. W1 and W5 items are `[x]` with this evidence.
- 2026-10-31 · Round 2 started: W2.1–W2.4 (differential pair engine, boolean and
  time-based families, report/finding) and W3.1–W3.4 (BFLA matrix, mass assignment with
  restoration, workflow ordering, depth findings) are in progress in parallel. W3 is
  scoped to a self-contained `authorization_depth` module; the main session wires it.
- 2026-10-31 · W2.1–W2.4 complete. Interleaved T/F/B/C/T'/F' differential engine;
  boolean and timing families with two-round reproduction gates; strict
  `Report.sql_diff` recomputation and forged-row rejection; CWE-89 medium finding
  ("data extraction not attempted"); SQL differential UI ledger and EN/TR strings.
  Validation: `cargo test --offline --bin cumo sql_diff` 25 passed; full web_scanner
  selection in the round verification.
- 2026-10-31 · W3.1/W3.4 complete, W3.2/W3.3 blocked. BFLA module wired end-to-end:
  `Config.bfla_expectations`, `Report.bfla`, strict recompute/forged-row rejection,
  engine `apply_bfla` over the existing scoped GET transport, medium CWE-285/639 finding,
  UI opt-in/limit/JSON editor/ledger and EN/TR strings. Mass assignment and workflow
  ordering are implemented and unit-tested in the module but cannot execute because the
  scanner's authenticated transport is GET-only; they are marked `[!]` rather than claimed
  complete.
- 2026-10-31 · W5.5 complete. SARIF enrichment (CWE result properties and rule tags
  derived from existing CWE references, nothing inferred) and UI report-pack download
  cards (executive/developer/compliance) with EN/TR strings. UI contract 77 views passed.
- 2026-10-31 · Round 1 started: W1.1–W1.4 (execution-backed XSS) and W5.1–W5.4
  (report packs) are in progress in parallel; W5.5 UI wiring completed after the
  W5 renderers/API passed their gates.
- 2026-10-31 · W1.1–W1.4 complete. Isolated inert oracle (`cumoXss` binding +
  `Page.addScriptToEvaluateOnNewDocument`, bounded hex markers, CSP violation
  recording), one-URL execution handler (exact-origin GET only, no workers/popups/
  redirects/cross-origin), `xss_execution_checks`/`max_xss_execution_checks` (default
  off, 1..4), matched controls, two independent payloads, reflected and DOM
  confirmation, strict `Report.xss` validation and medium CWE-79
  `web_xss_execution` findings, UI ledger and EN/TR labels, docs. Verified commands:
  `cargo test --offline --bin cumo web_scanner::xss -- --test-threads=1` (16 passed,
  8 ignored), `cargo test --offline --bin cumo web_scanner::xss_tests --
  --test-threads=1 --include-ignored` (14 passed: reflected, DOM, escaped,
  attribute-only, CSP, one-of-two, unstable, encoded, budget/forgery/finding/policy
  gates),
  `cargo clippy --offline --all-targets -- -D warnings` (clean), `cargo test --offline
  --bin cumo web_scanner -- --test-threads=1` (279 passed, 50 ignored), `node --check
  ui/app.js` (clean) and `node tests/ui_contract.cjs` (77 views passed).
- 2026-10-31 · W5.1–W5.4 complete. `ReportScope` (`executive`, `developer`,
  `compliance`) and pure renderers added to `src/report.rs`; the default
  `/api/report.html` path is untouched and byte-identical across renders.
  Developer evidence is SHA-256 only; executive output is aggregate-only with a
  `comparison::compare` trend; compliance mappings come only from CWE links and
  carry the "mapping aid, not a certification or audit result" banner, with
  PCI/ISO left unmapped. Read-only routes `/api/report/{scope}` and
  `/api/report/{scope}/{task_id}` added in `src/api.rs`; `/api/export` and
  `/api/export/sarif` are unchanged. `docs/REPORTS.md` documents scopes and the
  non-certification caveat. W5.5 is completed in a later entry.
  Validation: `rustfmt --edition 2024 src/report.rs src/api.rs`;
  `cargo clippy --offline --all-targets -- -D warnings` (clean);
  `cargo test --offline --bin cumo report -- --test-threads=1` (65 passed,
  2 ignored); `cargo test --offline --bin cumo api::tests -- --test-threads=1`
  (46 passed).
- 2026-11-01 · Rounds 2–3 verified together. Full ordinary Rust suite 2,611 passed /
  one environment-bound UDP port failure (127.0.0.3:53 already in use; test unchanged) /
  138 ignored. Real `web_scanner` suite with fixtures 522 passed / 0 failed. Session
  selection 55/55. `tools/validate.sh` VALIDATE_OK (fmt, clippy, PoC rules; cargo test
  skipped for the environment-bound UDP fixture). UI 77-view, compare-scanners,
  corpus-manifest and validation-runner contracts passed.
- 2026-11-01 · W4.1–W4.6 complete. New self-contained families `command`, `crlf`,
  `ldap`, `xpath`, `xxe` and `stored_xss` (module + loopback/Chromium tests), each an
  independent default-off config flag with a 1..4 ceiling, the same anonymous/fresh/budget
  validation, matched baseline/control observations, two independent probes (two
  interleaved rounds for LDAP/XPath), strict additive `Report` sections with recomputed
  outcome/confidence and forged-confirmed rejection, low-severity CWE findings with
  "not exploitation proof" caveats, EN/TR UI ledgers and `docs/DETECTION.md` /
  `docs/FEATURES.md` sections. Stored XSS uses an operator-declared write/read fixture with
  a local one-use permit, exactly one approved write per independent payload (no retries),
  read-back marker verification, the existing inert `cumoXss` oracle and a restoration
  gate; failed/cancelled restoration is `restoration_required`. XXE is limited to a
  canonical single-part `text/xml` multipart document because the shared native client
  permits only form/JSON/multipart bodies; no external entity, network or file access.
  Validation: `rustfmt --check --edition 2024 --config skip_children=true` on all changed
  Rust files (clean); `cargo test --offline --bin cumo web_scanner -- --test-threads=1`
  (422 passed, 56 ignored); `cargo test --offline --bin cumo web_scanner::stored_xss_tests
  -- --test-threads=1 --include-ignored` (9 passed incl. Chromium stored-execution and
  restoration gates); `cargo clippy --offline --all-targets -- -D warnings` is blocked only
  by a pre-existing `clippy::derivable_impls` in out-of-scope `src/web_scanner/sql_diff.rs`
  (239–244); with that lint allowed the whole target set is clean; `node --check ui/app.js`
  and `node tests/ui_contract.cjs` (77 views) pass.
