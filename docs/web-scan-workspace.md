# Web Scan workspace

Updated 2026-11-03. This change focuses on Web Scan, not a claim that every Cumo module has been redesigned.

## Information hierarchy

The selected task and lifecycle controls remain at the top. A persistent status banner displays the task status, engine phase, in-flight operations and last successful update for the selected task on every tab. Running, paused, queued, completed and interrupted tasks remain distinct. For active tasks, if refresh fails or the selected task’s last successful response is over 15 seconds old, the banner reports delayed data instead of presenting the stored running state as current evidence. Zero measured activity is explicitly described as waiting for engine activity; it is not inferred to mean completion.

Four stage markers describe queue, discovery, detection and completion without inventing a percentage for an expanding crawl frontier. Large counters separate elapsed time, recorded requests, measured speed and discovered pages. Selected pacing ceilings remain separate from measured throughput.

The overview leads with discovered paths: HTTP status, redacted path, origin and content type. Eight recent observations link to existing page detail dialogs. Response distribution describes the visible inventory, not all HTTP requests. The Site structure tab retains search, origin filters and 50-row pagination for the available inventory. Live engine previews remain separate from the complete saved inventory.

Findings and severity counts occupy a separate column. Passive target suggestions remain visible and only populate a new scan draft. Target configuration is under Target information. Five keyboard-accessible tabs preserve access to overview, findings, structure, statistics and events. Existing task lifecycle and report actions are retained.

## Live response projection

The initial workspace and manual refresh request `GET /api/state?view=workspace`. While the selected Web Scan is queued, running or paused, two-second polling uses `GET /api/tasks/{id}/workspace`, which returns only that task and its events. Workspace-generation and task-selection guards discard stale responses. Completed tasks stop polling and do not incorrectly trigger a delayed-live-data warning. Browser event arrays are serialized as previews of at most 256 entries; task-level `web_event_previews` metadata provides original counts. This only limits the UI payload, never crawling or saved evidence. A scoped serialization guard restores full serialization even on nested scopes or unwinding. Ordinary `/api/state`, persistent snapshots and explicit exports retain all events. Task and service downloads select original evidence from `/api/export`, not the UI preview. The detailed browser panel labels shortened ledgers.

## Code-level corrections

- **Medium — reversed discovery chronology:** `src/scan_runtime/web_progress.rs::Observer::publish` emitted the newest 64 observations in reverse order, while `webScanDiscoveryDesk` selected the tail. With more than eight discoveries, the overview could show older paths as recent. The producer now emits the retained tail in chronological order. A 70-page, network-free regression verifies both endpoints of the 64-row preview and preserves the original 70 pages.
- **Medium — cross-task events:** substring matching in the scoped API and UI could associate `task-10` events with `task-1`. The API now uses the existing `task_log::belongs` matcher; the UI follows the same alphanumeric/hyphen/underscore boundaries. Regressions cover suffixes, prefixes and Unicode boundaries.
- **Medium — stale request errors:** a failed poll for task A could mark task B disconnected after the operator changed selection. Success and failure paths now both check workspace, request sequence and selected task. Deferred Promise tests exercise both late success and late failure without HTTP traffic.
- **Medium — misleading freshness:** a shared timestamp made an unrefreshed task look current after another task was polled. Per-task timestamps now distinguish them, with resets on workspace replacement. Completed tasks do not become “delayed” merely because their polling has intentionally stopped.
- **Medium — paused/queued wording:** the risk panel described every active lifecycle state as running. It now states that assessment remains incomplete without claiming execution. Queued tasks also expose NVD catalog loading when that scheduler prerequisite is blocking them.
- **Medium — malformed poll response:** an unexpected task ID silently triggered a full workspace fetch. The client now rejects it and surfaces the update failure, preserving retained evidence.

Initial/manual workspace loading has a separate 60-second timeout; selected-task polling retains the normal timeout. This accommodates large retained histories without claiming their serialization cost has disappeared. NVD initialization can still delay queued assessment tasks. Neither a warm selected-task response nor a shortened UI ledger proves overall scan acceleration.

## Validation

The latest phase follows the instruction to perform code-level validation only: no application server, live scan or real-target browser test was started.

- Latest focused Rust run: 63 passed, zero failures and zero ignored tests. Covers API behavior, task isolation, ledger preservation and discovery order.
- Latest Node VM contracts: 136 checks passed, including deferred request races, independent freshness, malformed replies and event boundaries. Requests are mocked; no target connections are made.
- `cargo build --offline`, `cargo clippy --offline -- -D warnings`, `cargo fmt --all -- --check`, JavaScript syntax and `git diff --check` passed.
- Logs: `target/code-validation/`.

Earlier-stage validation, before the instruction to stop live testing:

- UI contracts: 124 empty/populated views passed.
- Browser navigation: five tabs, keyboard navigation, retained filters, 122 distinct fixture page identities, page dialogs, task-scoped events, passive suggestions and widths 1440/1024/768/390 passed.
- Status regressions: running, paused and delayed refresh states; discovered HTTP errors are visible in overview.
- Launcher browser: target/start flow and four viewport widths passed.
- Live speed browser: keyboard rate changes, concurrency changes, focus during polling, rejected updates and no lifecycle restart passed.
- Rust API and browser evidence tests: 69 passed, no failures or skips, including full-ledger preservation across preview scopes.

A whole-site scan is not guaranteed complete merely because the interface updates or these tests pass. Historical interrupted tasks remain interrupted; this change does not silently restart them or replace their evidence.

## Shared visual refresh

Web Scan, the scan task list and normal scan details share a semantic blue/teal/violet/amber/coral palette, with separate light and dark tokens. Text labels and counts remain available independently of color. Shared panel headers, tables, focus states, navigation icons and overview counters apply across the application; this is not a claim that every module has been individually redesigned.

The task list adds a status-distribution chart based on matching tasks, explicit totals and shortcuts to active tasks. Normal task details add asset/service/finding counts and a labeled severity distribution. Lifecycle buttons have visible labels and sit above evidence sections; raw configuration is retained under an expandable Scan configuration section. The dialog body scrolls while its evidence sections retain their height, fixing flex shrink that could otherwise collapse indicators into empty lines.

The speed chart and readings use separate colors for measured throughput, the configured ceiling and concurrency. The initial measured value now renders directly from the available snapshot instead of showing a placeholder until the next poll.

Static validation: `tests/scan_visual_browser.cjs` intercepts every browser request and rejects mutations. Web Scan, task list/details, overview and settings passed light/dark checks at 1440, 768 and 390 pixels, including document overflow, dialog overflow and evidence-height assertions. No application server, scan or real-target request runs in this test. The existing pacing mock-browser regression and 136 Node VM contracts also passed. Screenshots and logs are under `target/code-validation/`.

## Rule execution evidence and crawler exposure checks (2026-11-03)

Confirmed high-impact gap: `scanner.rs` invokes the legacy exposure probe plan only
for targets without an explicit URL scheme. Web Scan URL targets therefore did not
request catalog exposure paths unless discovery happened to find them. The crawler
now offers built-in HTTP exposure paths to its existing frontier in full-site mode
when path discovery is enabled. The same origin, scope, exclusion, robots,
cancellation and request scheduling checks remain in force. TCP probes are not
added to Web Scan.

`web_scanner/exposure.rs` applies the existing status/content-marker matcher to the
actual crawler response. Only complete, unambiguous, anonymous responses can
establish public exposure. Wrong paths, missing markers, disallowed HTTP statuses,
authenticated responses and missing-path control matches do not produce exposure
findings. Bodies and matched secret values are not persisted. Findings retain the
origin/path and use `web_exposure_indicator` / `observed_response_markers` rather
than being mislabeled as header-policy observations.

Confirmed visibility gap: native findings are normalized and attached to the task
at the end of service analysis. An empty live findings list does not establish
that no checks ran. The workspace now separates crawler discovery from active
security checks and displays actual response-check evaluations, risk indicators,
observations and unassessed checks. Per-family states distinguish pending,
running, disabled, no eligible inputs, partial evaluation and not assessed.
`Fingerprint.rule_evaluations` records actual built-in/custom matcher invocations,
including legacy-disabled custom definitions on the mandatory analysis path.
A matcher miss only means no match in available service evidence, not a passed
security test. Per-response exposure checks and service catalog evaluations have
separate counters and evidence scopes.

Verification uses synthetic response fixtures for positive and negative exposure
cases, report validation and conversion into normalized findings, actual matcher
ledger checks, incremental live-counter tests, UI contracts and fully intercepted
browser screenshots at 1440/768/390 pixels in light and dark themes. No real target
or lab subnet scan was started. An additional filtered Rust test run also executed
existing isolated local browser fixtures; this is not production-target evidence.

Limits: zero findings remains a valid result when supported by the available
responses; informational observations are not invented vulnerabilities. Optional
families still require their configured prerequisites, and authenticated discovery
does not imply that every anonymous active verification family ran. The separate
potential problem involving redacted numeric routes as active-check candidates
has not been resolved or validated by this change. No whole-suite pass or complete
coverage of a real website is claimed.

## Crawler parallelism correction (2026-11-04)

The full-site prefetch batch used to run before robots/API eligibility checks.
A response prefetched for a subsequently skipped route stayed in the batch cache.
Because a nonempty cache suppresses the next batch, the remaining crawl could
fall back to sequential requests. Prefetch now runs after the current job passes
eligibility, cancellation, deadline and retry-delay gates. Queued robots exclusions
and deferred API routes are excluded from speculative batches; API routes retain
their normal sequential eligibility check. No page/depth limit was introduced.
An offline regression checks selection of allowed, excluded, API and retry jobs.
No production performance measurement has been made. Whole-site discovery still
precedes verification, so a continuously expanding frontier can delay verification.
Normal-scan workspace persistence under the shared lock remains an unmeasured
contention candidate, not a confirmed cause addressed by this correction.

## Progressive checks and progress persistence (2026-11-04)

This supersedes the preceding crawl-before-verification limitation for full-site
scans. The engine checks newly discovered GET insertion points after the first
page and in subsequent discovery batches (32 retained responses between batches).
This is a scheduling interval, not a page, depth or coverage ceiling. Browser
completion receives a final pass for newly rendered inputs. Each family keeps a
separate set of attempted route/input pairs; SQL boolean and timing checks have
separate identities. Evidence rows and evaluated/omitted/confirmed counts are
appended rather than replaced. Declared XML and stored-XSS fixtures retain their
existing authorization gates and execute once, without waiting for the entire
static frontier. Bounded scans retain their previous crawl-first ordering.

The live phase may alternate between discovery and detection. A nonempty discovery
queue is shown as pending during checks, not as completed. A later batch reports
its active family as running even if an earlier batch already recorded results.
An infinite or continuously changing website cannot be guaranteed to finish;
newly observed inputs no longer wait for that completion to receive checks.

Normal scan discovery, host-liveness and service-analysis progress snapshots now
copy state under the workspace mutex, then serialize, fsync and rename after
releasing it. Progress snapshots are coalesced at 30-second intervals and only
one can be outstanding; terminal/transactional saves remain immediate. A shared
ordered writer prevents a delayed snapshot from overwriting a newer final save.
Shutdown drains the current writer and invalidates queued snapshots before data
deletion. Write failures still propagate to the scanner. Atomic rename, private
file permissions and file/directory fsync are preserved.

Offline regression tests cover successive input batches with a nonempty frontier,
no repeated candidates, preserved evidence and counters, no network requests when
cancelled, out-of-order persistence, shutdown, final-save ordering, and committing
progress while another thread holds the workspace mutex. UI contracts cover the
alternating phase display. This verifies the scheduling and locking changes, not
a measured production speedup. Snapshot cloning still briefly holds the workspace
mutex; transactional/final writes remain synchronous. Abnormal process termination
can lose progress since the last successful snapshot, while completed saves retain
the existing durability guarantees.

## Startup validation of full-site browser evidence (2026-11-04)

A full-site report accepts browser states beyond the bounded profile's 8-state
(or workflow 32-state) ceiling. Client storage and postMessage validation still
applied that ceiling unconditionally, so valid evidence referencing later states
could cause workspace startup to fail with `Invalid browser storage evidence`
or `Invalid browser postMessage evidence`. Both checks now use the enclosing
report's full-site policy, matching the main state validator. Known-state checks,
evidence hashes, row shapes and bounded-profile limits remain enforced. No saved
rows need to be deleted or rewritten. Regression coverage serializes and reloads
both profiles beyond their bounded ceilings and rejects unknown states and forged
storage/postMessage hashes.
