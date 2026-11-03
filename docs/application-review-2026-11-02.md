# Cumo application review — 2026-11-02

## Follow-up: live speed and whole-site execution

Normal scan details and Web scan now share live rate/concurrency sliders, measured
history, pending acknowledgement, and transactional per-task tuning. Actual running
lab and public Web tasks accepted lower and higher settings without changing their
IDs, creation times or accumulated counters. A controlled 241-page scan also verified
pause/resume and persisted every page. Details and execution limits are documented in
[live scan pacing](live-scan-speed.md).

The full application suite passed 2704 tests with zero failures; 82 non-Web-scanner
integration tests remained ignored. Two new whole-site regressions passed separately.
The host loopback and capability isolation requirements are recorded in
[test setup](web-scanner-testing.md). Browser controls, rollback, responsive widths,
124 view contracts, Clippy and formatting were checked; check results do not establish
that every module was redesigned or every optional integration was exercised.

Whole-site mode fixes include the former 32 KiB HTML/128-link parser ceilings,
large inline vector attributes, encoded route handling, root discovery for deep seeds,
aggregate discovery quotas, variant sampling, and browser depth/state handling. Scope,
mutation safeguards, explicit authentication/fixture requirements and individual
transport/renderer bounds remain. Passive subdomain/external-link suggestions are
separate targets, never automatic scan scope expansion.

Network evidence no longer creates hosts solely from unavailable neighbor discovery
or intermediate routers. Durable Web scan identity no longer depends on a generated
task name. These changes preserve existing task data and routes.

The authorized revalidation tasks for both /24 labs and oztiryakiler.com.tr are real
running tasks under `target/live-validation-20261102`; their unfinished results must
not be reported as complete. Their progress and latest evidence are saved separately
from the earlier bounded scans. The running server is retained at 127.0.0.2:8362.
Remaining limits include unavailable authenticated/fixture workflows, non-executed
system integrations, and intermediate Web report counts which are persisted after
endpoint analysis rather than on every HTTP response. Full application redesign is
not claimed by the current follow-up.

## Follow-up: Web scanner test failures resolved

The previously unresolved native HTTP EOF was reproduced with an independent Python
loopback exchange in the workstation's original network namespace. It disappears in
a disposable user/network namespace. The crawl-order regression and all 186 formerly
failing tests pass there; the original 470 non-ignored tests passed together.

All 56 Web scanner ignore attributes were then removed. Framework bundles now build
automatically once per test process, with explicit prerequisite failures. The complete
suite ran through `tools/test-web-scanner.sh`: **526 passed, 0 failed, 0 ignored**,
235.21 seconds. Other modules' 2241 tests were outside this filtered run. The old
failure counts below are historical baseline evidence, superseded for Web scanner
validation by this follow-up. See [test setup and results](web-scanner-testing.md).

No production HTTP parser, security assertion or Chromium isolation was weakened.
The host's network configuration was left unchanged. The test wrapper provides the
working local fixture environment; it does not repair the host's networking.

## Scope and product contract

Cumo is a local, single-user attack-surface inventory and assessment workbench.
Rust owns endpoint planning, discovery, assessment, workspace persistence and reports.
The UI is framework-free JavaScript, with shared CSS and separate analysis, operations,
assurance, AD, surface, findings and recorder modules. Cargo declares serde and serde_json;
protocol implementations and Chromium integration live in this repository.

Existing untracked `outputs/` and `test` were preserved. No data migration, task deletion,
external scan or dependency update was performed.

## Screen and component inventory

The application router exposes overview, assets, findings, Web security, Web scan,
scan tasks, network map, screenshots, Web landscape, analysis, operations, assurance,
accounts, reports, activity, exposure rules, NVD catalog, technology icons, capabilities,
connected services, settings and about. Shared components include navigation, heading,
buttons, fields, tables, badges, notices, dialogs, inspection history and export controls.

Shared controls now use flatter surfaces, tighter corners, stronger field labels,
consistent table typography and reduced-motion behavior. Web scan has a task-specific
layout: target list alongside profile and family policy, then preview, live flow,
findings, analysis and export. No scan configuration or detection family was removed.
Daily navigation contains overview, scan tasks, assets, findings and Web scan.
Network map, screenshots and Web security moved into Analysis alongside Analysis.
Operations and reference groups retain their functions. Hash routes remain unchanged.
There is no measured reduction in task completion time or scan execution time.

## Confirmed defects corrected

### 1. Medium — discovered pages were omitted from the counter

Location: `ui/app.js`, `webScanPageCount`.
Reproduce: provide a service report with `origin` and `pages:[{path:'/a'}]`, without
`page.url`. The native report format uses paths. The old counter displayed zero.
Expected: count each observed page once, resolving report paths against their origin.
Cause: the counter only consumed `page.url`, unlike native reports.
Impact: operators underestimate discovery and may misdiagnose a working crawl as empty.
Change: resolve report paths against origin and deduplicate alongside existing URLs.
Verification: UI regression covers two unique paths and duplicate observations.

### 2. Medium — stopped/failed scans implied completed detection

Location: `ui/app.js`, `webScanPhaseIndex`, `webScanTimeline`.
Reproduce: render `{status:'failed',phase:'crawling'}`.
Previous: completion step was terminal and detection was marked done.
Expected: terminal failure at the recorded crawl phase, later steps pending.
Cause: all terminal statuses mapped unconditionally to completion.
Impact: misleading coverage and false confidence in unperformed checks.
Change: only completed tasks map directly to completion; unsuccessful terminal states
use the recorded phase and show their status at that step.
Verification: regression checks failed crawl index and ensures detection is not done.
Unknown phases remain conservative; they do not establish actual engine progress.

### 3. Medium — preview misread the backend crawl policy

Location: `ui/app.js`, `webScanEffectiveState`; backend contract in `src/api.rs`.
Reproduce: prepare response with `effective.crawl:{paths:true}`.
Previous: UI expected a boolean, so enabled crawling was displayed as unreported.
Expected: display the server-provided crawl policy correctly.
Cause: client/server response shape mismatch.
Change: accept both existing booleans and object policy; also support newline-separated
request target fallback, matching the task payload format.
Verification: regression covers `paths:true`, enabled/disabled policy objects and target
fallback; new browser test exercises the actual object response shape.

### 4. Low — browser regression fixture lagged behind family defaults

Location: `tests/native_web_scanner_browser.cjs`.
Existing test failed strict comparison because expected configuration omitted newer
family flags, limits and fixtures. The expected values now explicitly cover those
families, including disabled defaults and the one-check fixture families. Strict
comparison and submitted/preview payload equality remain intact. EN/TR desktop/mobile
browser test passes after the update.

### 5. High — web launcher accepted targets the engine could not scan

Location: `src/api.rs` (`web_scan::prepare`), `src/web_scanner/scope.rs`.
Reproduce: prepare `https://example.com/a%20b` or `/a//b`, then start the task.
Previous: prepare and enqueue accepted the target; the crawler rejects percent-encoded
and empty-segment paths, so the task returned an `unassessed` report without crawling.
Expected: reject at prepare time, or scan the path.
Change: percent-encoded paths and empty path segments are rejected with a clear error;
`Scope::resolve` now allows a colon inside absolute paths and query values (for example
`?next=http://...`), which previously stopped the crawl silently.
Verification: `web_scan_rejects_ambiguous_or_hostile_targets`,
`scope_resolution_blocks_authority_tricks_and_preserves_exact_origin_subtree`.

### 6. High — explicit scheme was not enforced and ranges bypassed the target limit

Location: `src/api.rs`, `src/targets.rs`.
Reproduce: `{"target":"example.com","scheme":"https"}` or
`{"target":"192.0.2.1-192.0.2.250"}`.
Previous: an explicit scheme still produced a bare host, so discovery probed both HTTP
and HTTPS; and an IP range string was accepted as one target even though task expansion
scanned hundreds of hosts, breaking the documented 1000-target limit.
Expected: the requested scheme is the only protocol probed, and one entry is one host.
Change: an explicit scheme or port now emits a scheme-qualified URL
(`https://example.com:443/`); IP ranges and range-shaped URLs are rejected.
Verification: `web_scan_applies_scheme_and_port_precedence_per_target`,
`web_scan_rejects_ambiguous_or_hostile_targets`.

### 7. Medium — semantically duplicate targets produced duplicate assets

Location: `src/api.rs` (`web_scan::prepare`).
Reproduce: `{"targets":["example.com","http://example.com"]}` with port 80.
Previous: two different texts were kept but identified the same host/port, so assets,
web reports and findings were duplicated.
Expected: one scan identity.
Change: duplicates are detected on scheme, host, port and path.
Verification: `web_scan_accepts_target_lists_and_unions_their_ports`.

### 8. Medium — preview advertised a request that enqueue could reject

Location: `src/api.rs`, `ui/app.js`.
Reproduce: with an enforced assurance policy, prepare a hostname target or Nuclei.
Previous: prepare succeeded and Start failed only at task creation.
Expected: the same policy gate at preview time.
Change: prepare snapshots the workspace policy (short read lock) and runs the enqueue
policy check; the UI also posts the prepared body to `/api/scan/preview` before creating.
Verification: `web_scan_prepare_applies_the_enforced_scope_policy`.

### 9. High — reports serialized operator markers and fixture values

Location: `src/report.rs`, `src/sarif.rs`.
Reproduce: a task with authorization/BFLA expectations or stored-XSS fixtures, then
render `template=web` or the technical report.
Previous: the whole `advanced.web_scanner` structure (including success markers,
object markers and stored-XSS form values) was serialized into shareable HTML/PDF.
Expected: transient comparison inputs never leave the workspace.
Change: report configuration is projected with only entry counts for expectations,
fixtures and sessions; SARIF redaction now also matches `JSESSIONID`,
`AWS_SESSION_TOKEN` and `X-Api-Key`.
Verification: `report_engine_configuration_redacts_markers_and_fixture_values`,
`sarif_never_exports_secret_markers`.

### 10. High — LDAP/XPath confirmed on any generic rejection page

Location: `src/web_scanner/ldap.rs`, `src/web_scanner/xpath.rs`.
Reproduce: an endpoint that returns one identical "invalid input" page for both probe
shapes on two rounds.
Previous: that stable result differential was confirmed as a directory/XPath signature.
Expected: only a bounded directory/XPath error class confirms.
Change: confirmation requires the same error class on both rounds; a bare result
differential is recorded but stays unconfirmed. Docs and tests updated.
Verification: `stable_result_differential_alone_never_confirms` (ledger and loopback).

### 11. Medium — template probe could confirm from a short unrelated number

Location: `src/web_scanner/template.rs`, `src/web_scanner/engine.rs`.
Reproduce: a WAF/error page containing `49` for both `{{7*'7'}}` and `${7*'7'}`.
Previous: the two-digit result was treated as evaluation evidence.
Expected: evidence tied to the probe.
Change: probes are `{{1235*'7919'}}` and `${1235*'7919'}` and confirmation requires the
multi-digit result `9779965`; controls containing either result reject the differential.
Verification: `payloads_are_distinct_expression_forms`,
`evaluated_token_is_a_distinct_numeric_token`, template loopback suite.

### 12. Medium — HTML-escaped XML echo confirmed as entity expansion

Location: `src/web_scanner/xxe.rs`, `src/web_scanner/engine.rs`.
Reproduce: an endpoint that HTML-escapes the submitted XML into `<pre>`.
Previous: the escaped marker was present without the literal `<!ENTITY`, so both tests
"expanded" and the row confirmed.
Expected: an escaped echo is never expansion.
Change: raw and escaped declaration forms are rejected and flagged as payload presence;
escaped outer references are rejected too.
Verification: `entity_signature_requires_expansion_and_rejects_raw_echo`.

### 13. Low — file-like seed scoped the crawl to one resource

Location: `src/web_scanner/scope.rs`, `src/web_scanner/engine.rs`.
Reproduce: scan `https://example.com/app/index.php`.
Previous: `root` was the file path, sibling links were rejected and ~140 directory
probes targeted `/app/index.php/<candidate>`.
Expected: crawl the containing directory without probing below a file.
Change: a file-like seed widens the subtree to its directory and skips directory
discovery for that seed; a report limitation states the omission.
Verification: `directory_discovery_is_skipped_for_a_file_like_seed_path`,
`scope_resolution_blocks_authority_tricks_and_preserves_exact_origin_subtree`.

### 14. Medium — duplicate fixture rows collapsed into one finding identity

Location: `src/web_scanner.rs`, `src/web_scanner/xxe.rs`.
Reproduce: two stored-XSS fixtures with the same read path and field but different write
endpoints, or two XML fixtures with the same path and part.
Previous: rows were distinct but finding ids/rule ids collided, so review and history
merged them.
Expected: one identity per distinct row.
Change: stored-XSS finding keys include the write path; configuration rejects duplicate
fixture identities for both families.
Verification: `duplicate_fixture_identity_is_rejected` (both modules).

## Validation evidence

Passed (2026-11-02, after the fixes above):

- `cargo check --offline --all-targets`, `cargo clippy --offline --all-targets -- -D
  warnings`, changed-file `rustfmt --check` and `git diff --check`: passed.
- `cargo test --offline --bin cumo -- --test-threads=1`: **2694 passed, 0 failed, 82
  ignored** (325.54 s). Two environment caveats, neither related to these changes:
  a repeat of the ordinary run stalled inside the MSSQL TLS protocol fixture in this
  workstation's original network namespace (the same namespace problem documented in
  `docs/web-scanner-testing.md`), and inside a user namespace the unrelated
  `engine::tests::delete_rolls_back_when_the_workspace_directory_cannot_be_removed`
  fails because the mapped user holds `CAP_DAC_OVERRIDE`. The 2694-pass result above is
  the full run before those two environment-specific effects.
- `./tools/test-web-scanner.sh` (all browser/auth/HTTPS fixtures, no ignored tests):
  **529 passed, 0 failed, 0 ignored** (235.97 s, re-run after the seed-scope fix).
- `node tests/ui_contract.cjs` (124 views plus web-scan regressions),
  `node tests/web_corpus_manifest.cjs`, `node tests/compare_scanners.cjs`, and
  `node --check` over `ui/*.js` and `tests/*.cjs`: passed.

Earlier baseline (superseded):

- `cargo test --offline web_scan_ -- --test-threads=1`: 11 passed, 0 failed.
- `node tests/ui_contract.cjs`: 124 empty/populated view contracts plus regressions.
- `web_findings_contract.cjs`, `analysis_contract.cjs`, `surface_contract.cjs`,
  `ad_analysis_contract.cjs`, `auxiliary_discovery_contract.cjs`: passed.
- `ui_browser.cjs`: responsive layouts, navigation, keyboard, topology inspection,
  finding inspection, new-scan workflow, tasks, dark theme, Turkish and empty state.
- `visual_browser.cjs`: grouped navigation, inspection drafts/back, preserved filters,
  density, mobile sections and dark/Turkish presentation.
- `native_web_scanner_browser.cjs`: configuration, API preview/apply, continuation,
  browser evidence, escaping, safe re-analysis, EN/TR and 1440/390 layouts.
- New `web_scan_workspace_browser.cjs`: prepared policy, target entry, visible start
  controls, no document overflow at 1440/1024/768/390, no JavaScript errors.

Browser checks intercept network traffic and do not prove scan-engine execution.
Before/after overview screenshots were captured in `/tmp/cumo-ui-AiFkeh` and
`/tmp/cumo-ui-l7hAmi`. New launcher captures: `/tmp/cumo-web-workspace-gZkgV0`.
These are temporary local artifacts.

Unsuccessful or not run:

- Playwright browser suites are still not executed here (no Playwright module), so the
  `tests/*_browser.cjs` files are not claimed as passing.
- No labeled positive/negative corpus was scanned, so false-positive and false-negative
  rates remain unknown; the report now states which confirmations are impossible by
  construction instead of quoting a rate.
- No live external target, competitor scanner, throughput benchmark or dependency
  advisory audit was performed.
- An attempted `tests/assurance_contract.cjs` run could not run because that file does
  not exist. Assurance has separate Rust/browser tests; no dedicated assurance browser
  result is claimed here.
- Historical environment note: before the namespace isolation wrapper, the reviewed
  workstation's original network namespace returned EOF for loopback client writes, so
  earlier fixture runs were invalid. `tools/test-web-scanner.sh` uses a disposable
  network namespace and all fixture tests now run.

## Remaining risks and coverage limitations

High priority: investigate native HTTP fixture EOF, then rerun the entire engine suite.
The code sequences discovery before detection, and dedicated tests exist, but the
runtime guarantee was not verified successfully in this environment. The launcher full
profile includes 14 non-fixture families; stored XSS and XXE require explicit fixtures.
Their existence must not be equated with successful end-to-end execution.

No labeled corpus was evaluated. False-positive/negative rates are unknown. Existing
contracts cover conservative evidence handling, deduplication, history, source tags,
unknown outcomes and escaping; they do not constitute accuracy calibration.

Shared presentation reaches all pages, but this is not a completed redesign or full
functional audit of every module. Dedicated live validation remains outstanding for
AD/network protocol adapters, accounts authentication, operations monitors/webhooks,
backup/restore, assurance policies, NVD/KEV/EPSS updates, connected external services,
scheduled execution, browser login recording, production HTML/PDF export and large-data
behavior. Settings/about/reference pages received shared styling, not a separate
workflow redesign. Privilege variations and external-service outages were not exercised.

No throughput, memory, query-cost or before/after performance measurements were made.
No dependency vulnerability advisory audit or exhaustive authorization review was
performed. Existing security boundaries and opt-in settings were retained.
