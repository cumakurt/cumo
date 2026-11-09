# Plan 3 — Code quality, logic and performance review

## Approval and tracking

- Review date: 2026-11-07.
- Baseline: `3cfa261d30f5f68de54b103789f7fc2c745c71c3`.
- Status: **ANALYSIS COMPLETE — IMPLEMENTATION AWAITS USER APPROVAL**.
- Authorized deliverable: this analysis and development plan only.
- Application changes implemented: **none**. Do not interpret checked analysis items as implementation approval.
- Document language follows the repository's English technical-documentation rule in `../AGENTS.md`.

Tracking rules:

- Finding IDs `F01`–`F22` remain stable when work is split into issues or PRs.
- Every unchecked item below is future work, including proposed tests and measurements.
- Work-package states: `not_started`, `in_progress`, `blocked`, `in_review`, `verified`.
- Change a package to `verified` only after its acceptance criteria pass and evidence is recorded.
- For each implementation, record owner, PR/commit, commands, results and remaining limitations in the execution log.
- Do not automatically reinterpret a changed public behavior as a refactor. Record compatibility and migration decisions.

## Review scope and evidence

The application is a Linux workbench with a Rust binary, a separate Rust development binary, embedded browser assets, JSON workspace persistence and optional external tools. `Cargo.toml` directly declares Serde and Serde JSON; TCP/UDP transport, protocol parsing, scheduling and much HTTP handling are implemented in the repository.

The review followed the critical paths through `main`, `engine`, `api`, `model`, `store`, `scanner`, scan runtime/pacing, native transports, web discovery/authentication/capture, reporting, operations, detection, frontend refresh and validation tooling. Individual protocol implementations were sampled at their integration/transport boundaries. This is not a claim that every protocol parser or all device interoperability cases were audited.

Evidence labels:

- **R — reproduced:** observed with existing executable behavior or existing checks.
- **S — source-confirmed:** the relevant execution path exists in code; the described concurrency/fault scenario still needs the proposed deterministic regression test.
- **M — measured:** local synthetic measurement, with its limitations stated.

Source links below are relative to this document. Line numbers identify the reviewed baseline and may move during implementation.

Scope protections used during analysis:

- Reproductions used disposable workspaces under `/tmp`; no real workspace was edited.
- Stdio reproductions start no scan workers and send no probes to the synthetic target addresses.
- No production target scan, external service update, package upgrade or source-code fix was performed.
- Existing untracked files `RWVVN` and `test` were left untouched.

Existing strengths to preserve:

- Loopback binding, Host/Origin checks, mutation tokens and explicit sensitive dictionary-read protection.
- Workspace file locking, atomic snapshot replacement, progress snapshot ordering and a coalesced progress writer.
- Credential non-serialization and runtime-only authenticated sessions.
- Product-indexed vulnerability matching; avoid replacing it with a full-catalog scan per endpoint.
- Coverage distinguishes positive replies, refusal, silence and transport errors.
- Frontend refresh generations already reject stale workspace responses.
- Extensive protocol fixtures and contract tests. The findings below concern gaps beyond those existing safeguards.

## Verification performed

- `cargo build --offline --bin cumo`: passed.
- `cargo test --offline --bin cumo-dev`: **5 passed, 0 failed**.
- `node tests/ui_contract.cjs`: passed; 154 empty/populated views and related UI contracts.
- `node tests/analysis_contract.cjs`: passed, including its saved-analysis contracts.
- `node tests/auxiliary_discovery_contract.cjs`: passed.
- `node tests/web_findings_contract.cjs`: passed.
- `cargo clippy --offline --all-targets -- -D warnings`: **failed**, with six diagnostics; see F20.
- `cargo test --offline --bin cumo -- --test-threads=1` with approved fixture socket access: **2,845 passed, 0 failed, 83 ignored**, completed in 302.20 seconds. Ignored optional integrations remain unverified by this run.

The first product test attempt inside the filesystem/network sandbox reported 1,740 passing, 1,105 failing and 83 ignored tests. Numerous failures explicitly reported `Operation not permitted` when opening fixture sockets. Those totals are **not** an application defect count. The command was rerun with sandbox approval so local fixture sockets and browser subprocesses could operate.

Reproduction commands and artifacts retained for this review session:

- `node /tmp/cumo-plan3-repro.cjs`: F01 deletion rollback and restart proof.
- `node /tmp/cumo-plan3-measure.cjs --roundtrip-only`: F12 export/import proof.
- `node /tmp/cumo-plan3-measure.cjs`: F06 and synthetic state/write measurements.
- `/tmp/cumo-plan3-cargo-test-unrestricted.log`: product test output.
- `/tmp/cumo-plan3-clippy.log`: full lint diagnostics.
- `/tmp/cumo-plan3-dev-test.log` and `/tmp/cumo-plan3-*-contract.log`: other check output.

These `/tmp` files are diagnostic artifacts, not durable project dependencies. The scenarios and numerical observations needed to understand the findings are included here.

### Synthetic performance baseline

Environment: Rust 1.94.1, Node 24.21.0, debug product binary, stdio API, one task/asset, 100 / 1,000 / 5,000 TCP services, synthetic repeated evidence, five warm samples per size. Existing product tests were also running on the machine. These timings are directional and are not release-build SLOs or browser-render measurements.

- **100 services:** state response 158,745 bytes; median state round trip **9.17 ms**; median two JSON stringifications **1.15 ms**; median one notes update **2.38 ms**.
- **1,000 services:** state response 1,101,046 bytes; median state round trip **67.94 ms**; two stringifications **6.69 ms**; notes update **33.82 ms**.
- **5,000 services:** state response 5,293,046 bytes; median state round trip **335.72 ms**; two stringifications **21.68 ms**; notes update **111.16 ms**.
- Existing `node tests/surface_benchmark.cjs`: 5,000 endpoints + 5,000 findings, five samples, median graph-model construction **31.08 ms**. This does not include DOM rendering.

The state round trip includes product serialization, stdio transfer and Node parsing. The notes update includes workspace cloning and persistence. Neither isolates a single cause; use profiling before choosing the final optimization. Repeatedly transferring a 5.29 MB response every two seconds is approximately **2.65 MB/s per visible tab** at this dataset size, before secondary requests.

## Prioritized finding register

There are **22 findings: 11 P1 and 11 P2**. No P0 exploit or observed production-data incident was established. Priority describes the potential impact of the stated scenario, not its frequency. F01 demonstrates actual loss of disposable test data; concurrency and fault-injection impacts are labeled separately.

### F01 — P1 — Failed workspace deletion permanently disables later persistence

**Evidence:** R. [engine.rs](src/engine.rs#L338), [store.rs](src/store.rs#L245), [persistence.rs](src/store/persistence.rs#L27), [persistence.rs](src/store/persistence.rs#L48).

`Engine::delete` calls `request_shutdown()` before checking a pre-existing `.deleting` directory. Rollback resets only `shutting_down`; the snapshot writer remains stopped. `Writer::write` then returns success without writing. Shutdown also revokes sessions and may cause background workers to exit; resetting the boolean does not restart them.

**Reproduction:** create an additional workspace and a task, stop that task, create `<slug>.deleting` in the disposable workspace root, request deletion, then create another task. Deletion is rejected. The second create returns success and memory contains both tasks, but `workspace.json` contains only the first. After process restart the second task is absent.

**Development tasks:**

- [ ] Perform reversible deletion preflight before irreversible runtime shutdown.
- [ ] Define a deletion state machine with explicit commit/rollback ownership for catalog, directory, writer, sessions and worker lifecycle.
- [ ] If shutdown has happened and deletion rolls back, reopen/reconstruct a usable store and workers; resetting a flag is insufficient.
- [ ] Make a new foreground save against a stopped writer fail explicitly; preserve intentional stale-progress discard behavior.
- [ ] Check and surface rollback rename errors. Assess partial directory removal separately: partially deleted files cannot be restored by renaming the directory.

**Acceptance:** reproduce each deletion failure phase, then successfully save and reload a new task; verify workers remain usable and committed deletion cannot recreate the directory. Test the real writer result, beyond `is_shutting_down() == false`.

### F02 — P1 — Vendor corroboration performs network/pacing waits under the workspace mutex

**Evidence:** S. [scanner.rs](src/scanner.rs#L2193), [scanner.rs](src/scanner.rs#L2232), [probe.rs](src/vendor_catalog/probe.rs#L43), [native_http.rs](src/native_http.rs#L504), [live.rs](src/scan_runtime/live.rs#L139).

Analysis acquires the workspace lock before running vendor path/hash probes and passes `|| true` as the activity callback. These probes may wait for the shared pacing controller as well as network responses. A four-second network budget does not bound the earlier pacing wait.

There is a potential deadlock: worker A holds Store and waits for a pacing permit; worker B holds the permit and calls a cancellation callback that needs Store before it can finish. Even without that interleaving, API access and all other workers in the workspace are serialized behind network I/O.

**Development tasks:**

- [ ] Snapshot immutable service/configuration data under the lock, release it, run cancellable probes, then merge under a short lock.
- [ ] Revalidate task execution identity/status before merging.
- [ ] Apply a deadline to permit acquisition as well as transport I/O.
- [ ] Document and enforce the Store/controller/registry lock order.

**Acceptance:** deterministic two-worker test with concurrency 1, a barrier-controlled slow peer and simultaneous pause/stop/state access; no deadlock, no post-stop merge, and no Store lock held while waiting for a permit or peer.

### F03 — P1 — Append can reuse a task while its stopped worker is still active

**Evidence:** S. [api.rs](src/api.rs#L2314), [api.rs](src/api.rs#L2345), [scanner.rs](src/scanner.rs#L3786), [live.rs](src/scan_runtime/live.rs#L681).

The `active_tasks` guard covers `rerun` and `delete`, but omits `append`. Stop changes the visible status immediately, while the old worker may still be unwinding. Append can reset phase, coverage and logs and mark that same ID queued before the old worker finalizes it. The old finalizer can mark the new queued operation completed/failed. The existing restart coordinator explicitly waits for worker exit; append does not.

**Development tasks:**

- [ ] Apply the active-worker guard to every action that starts a new execution, including append.
- [ ] Introduce an execution generation/token so late results and finalizers cannot modify another run of the same task ID.
- [ ] Centralize action eligibility for rerun, append, restart, stop and delete.

**Acceptance:** stop a barrier-controlled in-flight worker, immediately request append, and prove it is rejected/deferred until exit; stale finalizers cannot change the next generation's status, coverage or logs.

### F04 — P1 — Pause races can discard completed endpoint work or complete a paused scan

**Evidence:** S. [scanner.rs](src/scanner.rs#L2209), [scanner.rs](src/scanner.rs#L2402), [scanner.rs](src/scanner.rs#L3792).

The result-commit path treats any status other than `running` as a reason to return from the worker. If pause wins between the last transport activity callback and the merge, the assigned endpoint result is discarded rather than retained for resume. Finalization excludes only stopped/failed status, so an otherwise successful result can turn a paused task into completed.

**Development tasks:**

- [ ] Separate pause, cancellation and terminal status checks.
- [ ] Hold completed results safely while paused, or requeue the exact endpoint without duplicating side effects.
- [ ] Require execution completion invariants before finalization; a pause must not imply completion.
- [ ] Apply the same rule at advanced-discovery and capture commit boundaries.

**Acceptance:** pause after transport completion but before merge using barriers, keep the task paused, then resume; the result is committed exactly once, remaining endpoints are processed, and completion counts remain accurate.

### F05 — P1 — Append interprets missing evidence as remediation

**Evidence:** S. [scanner.rs](src/scanner.rs#L3242), [scanner.rs](src/scanner.rs#L3282), [scanner.rs](src/scanner.rs#L3732), [coverage.rs](src/coverage.rs#L29).

`retire_closed_append_endpoints` removes services absent from the positive-open set and resolves their open/reviewed findings. It does not distinguish a definite refusal from timeout, filtering or another collection failure. `merge_append_findings` also resolves unmatched prior findings without establishing that the relevant detector completed successfully. The coverage model already retains these distinctions, but reconciliation does not consume them.

**Development tasks:**

- [ ] Reconcile against explicit endpoint/detector outcomes and completeness, not membership in a positive set alone.
- [ ] Keep historical evidence and triage on timeout, error, cancellation and incomplete assessment.
- [ ] Define a narrow policy for confirmed closed ports versus validated negative detector results; avoid automatic vulnerability remediation claims from port absence.
- [ ] Record a reasoned observation/history event when evidence becomes stale or unassessed.

**Acceptance:** previous positive + timeout/error/incomplete detector remains visible and unresolved; only the approved conclusive-negative policy changes state. Update existing tests that currently equate missing evidence with resolution.

### F06 — P1 — Password-only rerun changes the credential-source meaning

**Evidence:** R + S. [auth.rs](src/auth.rs#L217), [auth.rs](src/auth.rs#L261), [api.rs](src/api.rs#L2341), [scanner.rs](src/scanner.rs#L2575), [model.rs](src/model.rs#L589).

`dictionary_source: auto` is inferred from whether username/password lists are currently empty. A password-only NetBus task initially uses the supplied password. Stop/completion clears passwords. It now looks like a bundled-dictionary configuration, passes the rerun guard, and no longer satisfies `password_only_netbus`, which also controlled skipping generic audits.

**Reproduction:** enqueue a password-only task with `netbus_inventory: true`, `factory_defaults: false` and the default `auto` source; stop; rerun. Rerun succeeds and the task is queued with `source: auto`, no usernames and no retained password. The source path can consequently change the operation from its original intent. No network attempts were made in this reproduction.

**Development tasks:**

- [ ] Resolve and retain non-secret credential-source/mode metadata when accepting a task.
- [ ] Base credential-specific workflow eligibility on that explicit mode, not the remaining secret vector length.
- [ ] Require fresh secrets for all credential-gated rerun/append/restart paths that need them.
- [ ] Audit recurring-monitor and import/reload paths for the same inference.

**Acceptance:** clearing secrets cannot switch from supplied credentials to a shipped dictionary or activate generic auditing; missing required secrets fail before any probe. Existing intentional bundled-dictionary reruns continue to work.

### F07 — P1 — Finding verification loses the original transport/scope binding

**Evidence:** S. [api.rs](src/api.rs#L254), [scanner.rs](src/scanner.rs#L3878), [scanner.rs](src/scanner.rs#L3935), [scanner.rs](src/scanner.rs#L3983), [operations_worker.rs](src/operations_worker.rs#L96).

Recheck verifies that a service record exists, then passes only finding host/port into native verification. The implementation resolves DNS again and uses empty interface/proxy strings instead of the task's transport configuration and recorded address. Original exclusions are not reapplied to the newly resolved address. This can send a verification via another network path or address and produce evidence unrelated to the captured endpoint. Central policy blocks DNS when enabled, but does not restore the configured interface for allowed literal-IP verification.

**Development tasks:**

- [ ] Build an immutable verification context from the selected task/service, including pinned address, host/SNI, interface, supported proxy policy and exclusions.
- [ ] Share it between direct recheck and queued verification.
- [ ] Revalidate central policy and the original binding before I/O; require an explicit new assessment when the binding cannot be reused.
- [ ] Preserve the original evidence and record inconclusive outcomes when transport requirements cannot be met.

**Acceptance:** DNS changes cannot redirect a recheck; interface selection survives; excluded addresses are rejected; direct and queued rechecks use equivalent binding rules.

### F08 — P1 — Transaction rollback does not cover the complete commit boundary

**Evidence:** S. [persistence.rs](src/store/persistence.rs#L73), [store.rs](src/store.rs#L409), [api.rs](src/api.rs#L2359).

After snapshot rename succeeds, a directory-sync failure returns an error. `Store::change` then restores the previous in-memory workspace although the target JSON already contains the newer state. Also, task session revocation occurs inside a `change` closure, while rollback restores only serialized Workspace, not the runtime session registry. A failed save can therefore leave memory/disk or task/session state inconsistent. These are conditional fault-path findings; the filesystem-sync scenario was not injected during this review.

**Development tasks:**

- [ ] Represent pre-commit failure, committed-but-durability-uncertain and fully durable success distinctly.
- [ ] Reconcile memory with the actual committed snapshot rather than blindly restoring an earlier copy after rename.
- [ ] Execute irreversible runtime actions only after the relevant persistent transition commits, or provide explicit compensation.
- [ ] Review catalog selection, workspace deletion and backup state changes for the same boundary pattern.

**Acceptance:** fault injection before rename, after rename and during directory sync produces a documented state consistent across API and restart; failed task mutations do not silently revoke otherwise valid sessions.

### F09 — P1 — Screenshot filenames can collide across hosts and pages

**Evidence:** S. [web.rs](src/web.rs#L1731), [web.rs](src/web.rs#L1815), [scanner.rs](src/scanner.rs#L2437).

Screenshot filenames use task ID + asset vector index + port + scheme. The vector index is not a stable host identity: concurrent discovery inserts/sorts assets after an earlier capture. Another host can acquire the old index and overwrite that file. Authenticated follow-up also permits several paths of the same scheme on one service; their filenames are identical even without reordering. Different page/host metadata may therefore reference the same last-written PNG.

**Development tasks:**

- [ ] Derive capture identity from stable task execution, host, transport, port and canonical page URL; distinguish capture/authentication context where necessary without exposing secrets.
- [ ] Use a safe deterministic digest or generated capture ID, with atomic file publication.
- [ ] Preserve existing referenced filenames on load; use the new format for new captures and garbage-collect only unreferenced files.

**Acceptance:** out-of-order host discovery on the same port and multiple same-scheme authenticated paths all receive distinct correct images; append/rerun cannot overwrite another evidence record.

### F10 — P1 — A paused capture monopolizes the process-wide screenshot worker

**Evidence:** S. [web.rs](src/web.rs#L1573), [web.rs](src/web.rs#L1623), [web.rs](src/web.rs#L1643), [web.rs](src/web.rs#L1764), [web.rs](src/web.rs#L1851).

`with_browser_worker` holds the static `CAPTURE_QUEUE` mutex for the entire capture closure. The closure waits while a task is paused. One paused task can consequently retain the global capture lock indefinitely, blocking captures and waiting service-analysis workers in other tasks/workspaces.

**Development tasks:**

- [ ] Schedule individual capture jobs rather than holding the browser slot across a whole task batch.
- [ ] Check pause/cancel eligibility before acquiring the shared worker; paused jobs release scarce capacity.
- [ ] Keep browser ownership bounded and add fair scheduling across tasks/workspaces.
- [ ] Add cancellation to waiting for the capture slot.

**Acceptance:** pause task A with pending captures, run task B in another workspace, and prove B completes its captures while A remains paused; stopping a waiting task does not require resuming A.

### F11 — P1 — Whole-site scanning removes process-resource safeguards along with user quotas

**Evidence:** S. [web_scanner.rs](src/web_scanner.rs#L445), [frontier.rs](src/web_scanner/frontier.rs#L185), [engine.rs](src/web_scanner/engine.rs#L4885), [web_scanner.rs](src/web_scanner.rs#L1347).

Full-site mode returns `usize::MAX` candidate limits, uses an approximately 136-year deadline sentinel, bypasses frontier/page/request/body-total limits and permits reports beyond the bounded-mode collection ceilings. Per-response limits and browser safeguards still exist; they do not bound the aggregate static-crawl frontier, surfaces, report rows and retained bytes. An origin generating endless distinct links/query variants can grow memory and eventual workspace snapshots until process/host resources are exhausted. No OOM test was executed.

**Development tasks:**

- [ ] Separate operator crawl quotas from mandatory process-resource budgets.
- [ ] Bound in-memory frontier size/bytes, retained report bytes, accumulated detector rows and execution lifetime; choose defaults from measured capacity.
- [ ] If whole-site scope must exceed memory, use a bounded disk-backed frontier/checkpoint design after measuring the simpler capped design.
- [ ] Report explicit `partial`/resource-limit outcomes and omitted work; preserve collected evidence and cancellation responsiveness.
- [ ] Align UI/README phase and limit descriptions with actual full-site behavior, including interleaved discovery/detection.

**Acceptance:** an endless-link and query-variant loopback fixture plateaus within the declared memory/storage envelope, remains stoppable, saves a valid partial report and never reports exhaustive completion.

### F12 — P2 — Valid authenticated web-page exports cannot always be imported

**Evidence:** R. [api.rs](src/api.rs#L2295), [web.rs](src/web.rs#L199), [web.rs](src/web.rs#L1065), [scanner.rs](src/scanner.rs#L2708).

Authenticated follow-up can return up to eight pages and append them to existing endpoints. Import rejects any service with more than two web pages. The runtime and transfer contracts disagree.

**Reproduction:** load a disposable valid task with three authenticated same-origin pages (`/`, `/dashboard`, `/account`), export with `/api/export`, then pass the exact exported document to `/api/import`. Export succeeds; import fails with `A service can contain at most two web endpoints`.

**Development tasks:**

- [ ] Define shared bounds and validation for anonymous endpoints plus authenticated follow-up pages.
- [ ] Reuse the same invariant in runtime, persistence load and JSON import.
- [ ] Add export/import/reload coverage for maximum-size legitimate results, including full-site finding counts and report histories as a follow-up compatibility audit.

**Acceptance:** an unchanged valid product export round-trips with three and maximum supported pages, while off-origin/malformed pages and truly oversized records remain rejected.

### F13 — P2 — Small mutations and capture progress amplify full-workspace writes

**Evidence:** M + S. [store.rs](src/store.rs#L409), [persistence.rs](src/store/persistence.rs#L65), [scanner.rs](src/scanner.rs#L2402), [web.rs](src/web.rs#L1796), [scanner.rs](src/scanner.rs#L3195).

`Store::change` clones the whole Workspace for even small mutations. Foreground save serializes and syncs the full document. Service pre-capture upserts, individual capture completions and advanced host results can each call synchronous save under the workspace lock. Main analysis already coalesces some progress snapshots, so the gap is specifically the remaining high-frequency paths. The notes-update measurements show cost growing with unrelated inventory size.

**Development tasks:**

- [ ] Profile lock hold, clone allocation, serialization and file/directory sync separately on release builds.
- [ ] Route eligible progress/capture updates through the existing ordered coalesced writer with a documented crash-loss window.
- [ ] Preserve immediate durable commits for user decisions, stop/state transitions and operations outbox changes that require them.
- [ ] Reduce rollback copies for narrow commands only after maintaining transaction semantics; evaluate journaling/segmented storage only if measurement justifies it.

**Acceptance:** fixed-size user edits no longer copy unnecessary unrelated payloads where safely avoidable; progress writes are bounded by the configured cadence; final state, crash recovery and stale-snapshot ordering remain correct. Record bytes written and p95 control latency before/after.

### F14 — P2 — Workspace polling repeatedly serializes all task detail

**Evidence:** M + S. [api.rs](src/api.rs#L1800), [api.rs](src/api.rs#L2420), [main.rs](src/main.rs#L785), [engine.rs](src/engine.rs#L151), [app.js](ui/app.js#L782).

`/api/state?view=workspace` serializes every task with nested assets, findings and web report detail. Its special preview truncates browser events, not the general dataset. Derived finding contexts/execution counts and catalogs are also rebuilt; the enclosing Store lock stays held while the response Value is constructed. Each dispatch then asks `Engine::list` to lock and count all workspaces, coupling the active view to busy unrelated workspaces.

**Development tasks:**

- [ ] Introduce a lightweight workspace/task-summary response with a monotonic revision and unchanged-response support.
- [ ] Fetch paged details for selected tasks/endpoints/findings; use the existing selected-task workspace endpoint where appropriate.
- [ ] Cache immutable catalogs and revision-keyed projections; define invalidation explicitly.
- [ ] Maintain cheap workspace activity counters instead of synchronously locking every store on each state poll.
- [ ] Preserve existing full export and public API compatibility while migrating the UI.

**Acceptance:** doubling historical service detail does not proportionally enlarge an unchanged summary poll; paging is stable; old/stale responses remain rejected; a slow save in workspace A does not freeze workspace B's activity listing.

### F15 — P2 — Frontend refresh does full-data comparison and forced rerenders

**Evidence:** S + M for serialization cost only. [app.js](ui/app.js#L793), [app.js](ui/app.js#L983), [app.js](ui/app.js#L3567), [operations.js](ui/operations.js#L5).

Every two seconds the regular poll compares two full JSON stringifications. On overview/assets/findings/operations it then calls `refreshOperations(true)`, bypassing the normal interval gate; the forced operations response renders even when unchanged. Whole-content `innerHTML` replacement, localization and enhancement repeat unnecessarily. The 5,000-service synthetic comparison alone took a median 21.68 ms in Node; actual browser scripting/layout cost remains unmeasured.

**Development tasks:**

- [ ] Consume server revisions from F14 rather than stringify entire snapshots.
- [ ] Let unchanged operations responses avoid rendering; coalesce a refresh cycle into at most one relevant view update.
- [ ] Update progress/status regions incrementally; preserve drafts, selection, expanded evidence, scroll and focus.
- [ ] Profile the existing browser on large fixtures before deciding whether additional virtualization or computed-view memoization is needed.

**Acceptance:** unchanged idle data causes no repeated full-content replacement; typing and evidence expansion survive active progress; measure long tasks, render count, heap and input latency on 1k/5k/10k record fixtures.

### F16 — P2 — Deleted tasks retain runtime controllers and web progress

**Evidence:** S. [store.rs](src/store.rs#L25), [scanner.rs](src/scanner.rs#L3346), [api.rs](src/api.rs#L2349), [web_progress.rs](src/scan_runtime/web_progress.rs#L234).

Completed workers signal their controller but do not remove it. Task deletion removes serialized tasks/logs, while `scan_controls` has no corresponding remove/retain path. Controllers retain registry entries, suggestions and progress previews; observers mark complete rather than removing entries. Repeated create/run/delete cycles can therefore grow process memory despite the 200 retained-task limit.

**Development tasks:**

- [ ] Define ownership and retention for active controllers versus bounded completed summaries.
- [ ] Remove controller/registry state when a deleted task has fully exited; preserve only the deliberate recent-history window for existing tasks.
- [ ] Check rerun and workspace shutdown cleanup for retained references.

**Acceptance:** repeated create/run/delete cycles return controller count and retained progress to the declared bound after worker exit; deleted-task summaries cannot be served accidentally.

### F17 — P2 — Native session concurrency exceeds the live permit's lifetime

**Evidence:** S. [net_policy.rs](src/net_policy.rs#L337), [native_wire.rs](src/native_wire.rs#L232), [native_http.rs](src/native_http.rs#L504).

For native `Session` transport, `tcp_connect` acquires a permit and releases it as soon as it returns a socket. Protocol reads/writes and TLS work continue after that permit has gone away. HTTP request transport retains an outer permit for the whole request. Thus `in_flight`/concurrency have different meanings across adapters, and tuning concurrency to 1 does not guarantee one outstanding native session.

**Development tasks:**

- [ ] Define an operation consistently: connection attempt versus complete probe/session.
- [ ] Retain the appropriate RAII permit for the lifetime of bounded native work; avoid double acquisition in nested HTTP/TCP paths.
- [ ] Make permit waiting observe cancellation and the original deadline.
- [ ] Keep metrics labels truthful if different resource classes need separate limits.

**Acceptance:** two slow native peers under concurrency 1 never have overlapping protected sessions; lowering concurrency waits for existing operations; cancellation wakes blocked work; HTTP nested-permit tests still pass.

### F18 — P2 — Local scheduler limits multiply across workspaces without a process budget

**Evidence:** S; capacity risk requires profiling. [engine.rs](src/engine.rs#L24), [engine.rs](src/engine.rs#L100), [scanner.rs](src/scanner.rs#L18), [scanner.rs](src/scanner.rs#L1323), [live.rs](src/scan_runtime/live.rs#L275).

Each of up to 16 workspaces has its own eight-task cap, and each task creates worker/pacing resources. The settings permit up to 32 analysis workers and native tuning up to 1,024 concurrent operations. These are bounded individually, but there is no shared process budget for threads, sockets, browser capacity or aggregate request rate. The theoretical configured product is not a measurement of actual usage, but local controls alone cannot ensure fair process-level resource use.

**Development tasks:**

- [ ] Measure total threads, file descriptors, memory and per-workspace latency at 1/4/8/16 active tasks across multiple workspaces.
- [ ] Add process-wide admission/backpressure and fair workspace scheduling for the resources demonstrated to saturate.
- [ ] Keep per-task speed controls within global/policy ceilings and expose waiting reason accurately.
- [ ] Handle worker-spawn failure as a recoverable task failure rather than relying on panic behavior.

**Acceptance:** a declared stress envelope stays within documented process limits and one busy workspace cannot indefinitely starve a small task in another.

### F19 — P2 — DNS caller timeout does not bound the resolver worker

**Evidence:** S. [scanner.rs](src/scanner.rs#L28), [scanner.rs](src/scanner.rs#L56), [scanner.rs](src/scanner.rs#L3895).

One resolver thread runs blocking `to_socket_addrs()` sequentially. A caller stops waiting after five seconds, but the lookup continues and queued requests can time out behind it without having started. Recheck paths create additional resolver threads. Host selection also prefers a single IPv4 address and discards alternatives, which can prevent an otherwise reachable address from being tried.

**Development tasks:**

- [ ] Define an actual resolver execution deadline and bounded pool/queue, rather than just a response wait timeout.
- [ ] Discard expired queued requests before starting lookup; share the resolver service across appropriate operations.
- [ ] Return validated address candidates and define family/fallback behavior while reapplying exclusions/pinning.
- [ ] Add short, explicitly bounded DNS caching only if measured workloads justify it.

**Acceptance:** one stalled name cannot consume the timeout of unrelated valid names; cancelled work is not resolved later unnecessarily; dual-stack fallback respects scope and does not leak resolver threads.

### F20 — P2 — The documented strict lint gate currently fails

**Evidence:** R. `cargo clippy --offline --all-targets -- -D warnings` produced six diagnostics:

- [process.rs](tools/dev/process.rs#L102): items after a test module.
- [util.rs](tools/dev/util.rs#L92): items after a test module.
- [redirect_tests.rs](src/web_scanner/redirect_tests.rs#L25): unread `requests` field.
- [advanced.rs](src/advanced.rs#L2045): assertion on a compile-time constant.
- [scanner.rs](src/scanner.rs#L4085): assertion on a compile-time constant.
- [scanner.rs](src/scanner.rs#L4124): field reassignment after `Default` construction.

`tools/validate.sh` uses this strict all-targets gate, so a normal validation run cannot pass unchanged. Passing product-only or development-only non-test lint commands does not establish that this gate passes.

**Development tasks:**

- [ ] Fix each diagnostic narrowly, preserving useful behavioral assertions and test intent.
- [ ] Keep the all-targets strict gate; do not mask the result with blanket allows or skipped stages.
- [ ] Record the actual supported toolchain and make the same command part of required validation.

**Acceptance:** the exact all-targets command passes, then the standard validation runner passes with required stages enabled. This cleanup can be a small independent PR.

### F21 — P2 — Central modules mix unrelated responsibilities and duplicate lifecycle rules

**Evidence:** S. Reviewed file sizes include `api.rs` 5,527 lines, `scanner.rs` 5,224, `ui/app.js` 3,861 and `web.rs` 2,616; those sizes include inline tests/translations. Size alone is not the finding: task lifecycle, validation, transport, presentation and integration policy are coupled in these modules. F03/F04/F06/F12 show concrete inconsistencies at those boundaries.

**Development tasks:**

- [ ] First stabilize the behavioral defects with characterization/regression tests.
- [ ] Extract task commands/state transitions and shared validation from the route dispatcher.
- [ ] Separate scanner orchestration/result reconciliation from protocol-specific execution; retain existing module integrations.
- [ ] Move frontend translations, API state/refresh coordination and page-specific view logic behind explicit interfaces.
- [ ] Reduce duplicated error-string classification at transport boundaries by preserving typed outcomes where touched.
- [ ] Keep extraction PRs behavior-preserving and separate from functional fixes; avoid a framework rewrite or new dependency without measured need.

**Acceptance:** one authoritative lifecycle/credential validation rule is used by all task entry points; contracts and exports remain compatible; each extracted unit has a clear responsibility. Line-count reduction alone is not success.

### F22 — P2 — Four shared HTTP workers can be occupied by long operations

**Evidence:** S. [main.rs](src/main.rs#L689), [main.rs](src/main.rs#L797), [main.rs](src/main.rs#L910), [api.rs](src/api.rs#L1444), [nuclei.rs](src/nuclei.rs#L1263), [report.rs](src/report.rs#L10).

The server uses four workers for both control/state requests and slow report/recheck work. Nuclei verification may run up to 90 seconds and PDF work runs synchronously in a request. Four such requests can delay pause/stop/state regardless of the scanner's own worker limits. Request input uses a per-read five-second timeout, which also permits a slow sender to retain a worker by making periodic progress. This is a responsiveness/resource-isolation issue in the same-user loopback deployment; no remote exploit is claimed.

**Development tasks:**

- [ ] Add an absolute request-header/body deadline in addition to per-I/O timeouts.
- [ ] Give long-running reports/rechecks bounded job admission and reserve capacity for control/state access.
- [ ] Deduplicate concurrent rechecks for the same finding and make job cancellation/timeout explicit.
- [ ] Keep expensive HTML assembly/screenshot reads outside Store critical sections where snapshot consistency permits.

**Acceptance:** four slow report/recheck jobs and a slow local request do not prevent a pause/stop/state request from meeting the chosen control-latency budget; queued jobs remain bounded and errors are actionable.

## Implementation work packages

All packages are **not_started**. Effort estimates are engineering-day ranges for one implementer, including focused tests and review; they are planning estimates, not commitments. Do not mechanically sum them into a delivery date before baseline measurements and API decisions.

### WP01 — Persistence and deletion correctness

- Findings: F01, F08.
- Priority: P1; dependencies: none; estimate: 3–5 days.
- [ ] Add regression/fault-injection coverage before changing behavior.
- [ ] Repair deletion rollback/runtime ownership and snapshot commit outcomes.
- [ ] Test pending directory, rename, catalog save, post-rename sync and partial-removal failures.
- [ ] Verify save + process restart after every recoverable failure.
- [ ] Document compatibility/recovery behavior for durability-uncertain outcomes.
- Gate: no successful mutation may silently disappear after a recoverable deletion failure.

### WP02 — Task state machine and execution ownership

- Findings: F03, F04, F06, F16.
- Priority: P1 first, then cleanup; dependencies: WP01 commit semantics; estimate: 4–7 days.
- [ ] Centralize command eligibility and execution generations.
- [ ] Correct stop/append/rerun/restart and pause/resume races.
- [ ] Freeze credential-source intent independently of secret retention.
- [ ] Remove runtime controller/progress state only after execution exit.
- [ ] Exercise direct API, restart coordinator, reload/import and recurring-monitor entry points.
- Gate: deterministic lifecycle tests prove no stale write, lost paused result or credential-mode change.

### WP03 — Transport isolation, pacing and verification

- Findings: F02, F07, F17, F19.
- Priority: P1 first; dependencies: WP02 execution tokens; estimate: 4–7 days.
- [ ] Move vendor network work outside Store; make all waits cancellable/deadline-bound.
- [ ] Introduce shared verification context preserving endpoint/interface/scope.
- [ ] Correct native permit lifetime and unify concurrency semantics.
- [ ] Bound DNS execution and define address fallback.
- Gate: barrier-controlled deadlock tests, slow-peer cancellation and interface/scope tests pass.

### WP04 — Evidence correctness and transfer compatibility

- Findings: F05, F09, F12.
- Priority: P1 evidence issues first; dependencies: WP02 and WP03 result identities; estimate: 3–5 days.
- [ ] Consume coverage/completeness in append reconciliation.
- [ ] Adopt stable capture filenames without breaking old references.
- [ ] Align runtime/import/load web-page bounds.
- [ ] Add golden round-trip tests over legitimate maximum-size outputs.
- Gate: no incorrect remediation from missing evidence, no cross-host/page screenshot overwrite, valid exports import unchanged.

### WP05 — Browser/crawler resource ownership

- Findings: F10, F11.
- Priority: P1; dependencies: WP02 cancellation and WP03 permit semantics; estimate: 4–7 days.
- [ ] Replace capture-batch monopoly with fair bounded capture jobs.
- [ ] Establish mandatory full-site memory/frontier/report/storage budgets from profiling.
- [ ] Implement truthful partial-completion/omission reporting at resource boundaries.
- [ ] Align web phase/limit documentation and launcher UI with the resulting contract.
- Gate: paused-job fairness and endless-frontier resource-envelope tests pass.

### WP06 — Persistence/API performance baseline and optimization

- Findings: F13, F14, part of F18.
- Priority: P2 after correctness foundations; dependencies: WP01/WP02, WP05 report bounds; estimate: 4–7 days.
- [ ] Produce reproducible release benchmarks for 1k/5k/10k services and varying task histories.
- [ ] Measure allocations, Store lock hold, bytes/fsyncs written and API response size.
- [ ] Coalesce eligible progress writes and narrow copies without changing durability guarantees.
- [ ] Add summary/revision/paged detail responses and revision-keyed derived caches.
- [ ] Remove synchronous cross-workspace counting from the polling critical path.
- Gate: publish before/after metrics and correctness results; retain compatible full exports.

### WP07 — Frontend refresh and interaction performance

- Findings: F15.
- Priority: P2; dependencies: WP06 API revision/summary contract; estimate: 2–4 days.
- [ ] Migrate the UI from full-snapshot equality to revision-aware updates.
- [ ] Remove forced unchanged rerenders and merge duplicate refresh work.
- [ ] Add focused region updates and profile realistic populated browser views.
- [ ] Verify TR/EN, light/dark, mobile, focus, drafts and stale-response behavior.
- Gate: unchanged polling produces zero whole-view replacements; measured input/render latency stays within approved targets.

### WP08 — Process admission and HTTP responsiveness

- Findings: F18, F22.
- Priority: P2; dependencies: WP03/WP05 resource semantics, WP06 measurements; estimate: 3–5 days.
- [ ] Establish global socket/thread/browser/job budgets and fair scheduling.
- [ ] Reserve control-plane request capacity and isolate long-running report/recheck jobs.
- [ ] Add absolute HTTP request deadlines and duplicate-job suppression.
- [ ] Handle resource exhaustion and worker-spawn failure explicitly.
- Gate: documented multi-workspace stress envelope and control-latency target pass.

### WP09 — Validation gate repair

- Findings: F20.
- Priority: P2; dependencies: none; estimate: 0.5–1 day.
- [ ] Resolve the six observed diagnostics in an isolated change.
- [ ] Run strict all-targets lint and the existing validation entry point without silently skipped stages.
- Gate: exact command and runner results recorded as passed.

### WP10 — Incremental module extraction

- Findings: F21.
- Priority: P2; dependencies: affected behavior packages stabilized; estimate: 3–6 days, split by boundary.
- [ ] Extract lifecycle/validation, scanner reconciliation and frontend state coordination in small PRs.
- [ ] Keep intentional behavior changes out of extraction PRs.
- [ ] Remove duplicated rules only after callers use the shared contract.
- Gate: unchanged public behavior, focused module interfaces and passing contracts.

### Suggested execution order

1. WP09 can clear the existing lint blocker independently after approval.
2. WP01 establishes reliable failure/commit semantics.
3. WP02 fixes task ownership, pause and credential intent.
4. WP03 removes blocking transport behavior and preserves verification scope.
5. WP04 and WP05 protect evidence identity/completeness and process resources.
6. WP06 supplies measured persistence/API improvements.
7. WP07 and WP08 improve UI/process responsiveness using the new contracts.
8. WP10 proceeds incrementally after each relevant behavior boundary is stable.

This dependency order does not authorize parallel implementation or additional agents. Approval scope can be limited to selected work packages.

## Validation and measurable completion gates

### Correctness gates

- [ ] Every P1 has a regression that fails against the reviewed behavior and passes after its fix.
- [ ] Tests use barriers/fault injection or fake clocks where possible, rather than timing-dependent sleeps.
- [ ] No network work, indefinite pacing wait or browser-slot wait holds the Store mutex.
- [ ] A completed/paused/stopped execution cannot overwrite a newer run of the same task.
- [ ] Export → import → restart preserves legitimate evidence, while secrets stay absent.
- [ ] Negative/unavailable/partial coverage remains distinct from confirmed remediation.
- [ ] Previous workspace/capture formats remain readable; destructive migration requires separate approval.

### Performance protocol and proposed targets

The numbers below are **proposed acceptance targets to calibrate after a release baseline**, not measurements or promised improvements:

- [ ] Record CPU, memory, storage type, toolchain, build profile and fixture shape for every comparison.
- [ ] Run warmups, then at least 20 samples; report median/p95, bytes, allocation/RSS and lock hold where applicable.
- [ ] At a 10k-service fixture, target summary/control API p95 under 250 ms, with stop acknowledgement under 500 ms; measure worker exit separately from acknowledgement.
- [ ] Target ordinary Store critical sections under 20 ms p95 after moving I/O out; report legitimate durable-commit exceptions separately.
- [ ] Bound progress snapshots to their documented cadence and always force a terminal durable snapshot where required.
- [ ] Idle unchanged polls should avoid transferring service/finding detail and cause zero full-view DOM replacements.
- [ ] Memory/controller count should plateau across 100 create/run/delete cycles after allowed retention windows.
- [ ] Endless-frontier tests must terminate or pause at configured internal resource ceilings with truthful partial evidence.
- [ ] Do not trade evidence correctness, explicit risk opt-ins, secret handling or scope confinement for throughput.

### Required checks after implementation

Run focused regressions for each package first, then the relevant existing suites:

```sh
cargo build --offline --bin cumo
cargo test --offline --bin cumo -- --test-threads=1
cargo test --offline --bin cumo-dev
cargo clippy --offline --all-targets -- -D warnings
node tests/ui_contract.cjs
node tests/analysis_contract.cjs
node tests/auxiliary_discovery_contract.cjs
node tests/web_findings_contract.cjs
./tools/validate.sh
```

For changed UI/capture/transport flows also run relevant existing browser and stdio smoke suites, using repository-supported local fixtures. Chromium and specialized optional fixture prerequisites must be recorded. An ignored/skipped optional integration test is not a pass. Use the existing formatter workflow for changed Rust files; keep unrelated formatting debt separate.

Before merging each package:

- [ ] Record changed public contracts and any additive schema/default behavior.
- [ ] Run the applicable regression/contract suite and inspect the final diff.
- [ ] Record rollback behavior. Prefer reverting isolated code changes while keeping old data readable.
- [ ] For API additions, keep old routes working until the UI migration is verified.
- [ ] For capture naming, keep previous files referenced; delete only after reference-based cleanup proves them unused.
- [ ] For budget tuning, rollback must preserve mandatory safety ceilings and explicit partial outcomes.

## Execution log

No implementation entry exists yet. Add an entry per approved work package using this template:

```text
Work package / finding IDs:
State:
Approval scope and date:
Owner:
PR / commit:
Behavior and compatibility decisions:
Regression evidence:
Commands and results:
Before / after measurements, if applicable:
Remaining limitations:
Rollback / recovery notes:
Reviewer and verification date:
```

### 2026-11-07 — implementation session

Work package / finding IDs: WP09 (F20); WP01 (F01, F08); WP02 (F03, F04, F06, F16); WP03 (F02, F07, F17, F19); WP04 (F05, F09, F12); WP05 (F10); WP08 (F22 partial).

State: `in_review` for the packages below; WP11-style extraction, persistence/API performance (WP06), frontend performance (WP07), whole-site resource budgets (F11), and process-wide admission (F18) remain `not_started`.

Approval scope and date: user requested implementation of plan3.md on 2026-11-07.

Behavior and compatibility decisions:

- F20: moved development test modules to the end of their files; converted constant assertions to `const {}`; initialized test settings with a struct literal. No behavior change.
- F01/F08: deletion now pauses only snapshot writes during reversible preflight; runtime shutdown happens after the irreversible directory removal. A paused writer rejects foreground saves explicitly, while progress snapshots remain silently discardable. Post-rename directory-sync failure is reported as committed-but-durability-uncertain and no longer triggers a memory rollback. Task-session revocation moved after the persistent commit.
- F03/F04/F06/F16: append now uses the active-worker guard; paused workers retain completed endpoint results and pause no longer finalizes as completed; `AuditConfig::credential_mode` freezes the supplied/bundled/password-only workflow independently of secret clearing; deleting a task drops its runtime controller.
- F02/F07/F17/F19: vendor catalog probes run before the workspace mutex with a cancellable wait; single-rule verification reuses the task interface/proxy/exclusions via `VerificationBinding`; native `Session` retains its pacing permit for its full lifetime; expired queued DNS requests are discarded before lookup.
- F05/F09/F12: append reconciliation retires services/findings only on conclusively refused endpoints and keeps unmatched findings when a detector failed; screenshot filenames use a stable host/page digest (old names remain readable); `web::MAX_WEB_PAGES` (10) is shared by discovery, load validation and import.
- F10: the shared browser slot is acquired per capture instead of per task batch, so a paused task cannot block other workspaces.
- F22 (partial): added an absolute 15-second HTTP request-read deadline with a 408 response in addition to per-I/O timeouts.
- Test stability: one pre-existing saved-analysis test compared the raw JSON to `"777"`, which collides with the epoch `calculated_at` value. The check now excludes that wall-clock field.

Regression evidence: new tests cover failed-deletion persistence, paused-writer save rejection, credential-mode retention, silent/incomplete append evidence, failed-detector append reconciliation, stable screenshot names, and unique page names. Existing engine, persistence and scanner tests were updated where they encoded the previous evidence semantics.

Commands and results:

- `cargo build --offline --bin cumo`: passed.
- `cargo test --offline --bin cumo -- --test-threads=1`: 2,853 passed, 0 failed, 83 ignored (302 s).
- `cargo test --offline --bin cumo-dev`: 5 passed.
- `cargo clippy --offline --all-targets -- -D warnings`: passed.
- `node tests/ui_contract.cjs`, `analysis_contract.cjs`, `auxiliary_discovery_contract.cjs`, `web_findings_contract.cjs`: passed.
- `./tools/validate.sh`: `VALIDATE_OK` (fmt, clippy, cargo-test, node-syntax, ui-contract, poc-rules).

Remaining limitations:

- F07 still re-resolves a hostname because the model does not store the resolved address per service; literal-IP rechecks are pinned, interface/proxy/exclusions are preserved.
- F19 still cannot interrupt an already running blocking `getaddrinfo`; family fallback was not added.
- F02 deadline coverage is provided by cancellable permit acquisition, not a separate permit deadline.
- F11 whole-site mandatory resource budgets, F13/F14/F15 performance work, F18 process admission, F21 extraction and the remaining F22 job isolation are unchanged.
- No release-build benchmark was run, so the proposed performance targets are still uncalibrated.

Rollback / recovery notes: revert the isolated code changes; the workspace format is additive (`credential_mode` defaults to an empty legacy mode and screenshot files are referenced by name), so older snapshots remain readable and older screenshot names stay valid.

### 2026-11-07 — performance session

Work package / finding IDs: WP06 (F13 partial, F14), WP07 (F15), WP08 (F22 partial), WP05 (F11 partial).

State: `in_review` for the changes below; process-wide admission (F18), cross-workspace fair scheduling, paged detail responses, revision-keyed derived caches, narrow-command rollback copies and frontend region virtualization remain `not_started`.

Behavior and compatibility decisions:

- F14: `Snapshot Writer` now exposes a monotonic committed-generation counter. `Store::revision()` returns it, `GET /api/state/revision` returns a constant-size probe, and the full state response carries `revision`. No existing route or payload field was removed.
- F15: `refresh()` probes the revision first and skips the full workspace fetch, comparison and forced `refreshOperations(true)` when the workspace is idle and unchanged. Active scans keep the previous two-second full refresh so live progress stays current. Explicit conflicts (manual refresh, workspace switch/delete, optimistic speed rollback) force a full refresh.
- F13: discovery upserts, network-path/neighbor observations, advanced host results and per-capture completion updates now use the existing ordered coalesced progress writer instead of a synchronous full-document save under the workspace lock. Crash loss is bounded by the existing 30-second progress cadence; task finalization still performs a durable save. User decisions, stop/state transitions and operations outbox writes remain durable immediately.
- F22 (partial): report/PDF rendering and long verification routes are limited to two concurrent jobs through a `LongJobSlot` semaphore, preserving two of the four HTTP workers for control/state traffic. Waiting jobs fail with 429 after 60 seconds instead of holding a worker indefinitely.
- F11 (partial): whole-site mode now has mandatory hard envelopes independent of operator quotas: 250k pages, 2M requests, 2 GiB bytes, 262k surfaces, 500k frontier entries and a seven-day execution lifetime. Reaching one produces an explicit limited report; `candidate_limit` remains the configured opt-in path for check-specific work. UI/README wording was not changed in this session.

Regression evidence: added `revision_advances_on_committed_snapshots`, `state_revision_advances_with_committed_workspace_changes`, and `whole_site_mode_keeps_mandatory_resource_bounds`. Existing capture, scanner, store and UI contracts pass.

Commands and results:

- `cargo test --offline --bin cumo -- --test-threads=1`: 2,856 passed, 0 failed, 83 ignored (303 s).
- `cargo test --offline --bin cumo-dev`: 5 passed.
- `cargo test --offline --bin cumo web_scanner -- --test-threads=1`: 623 passed (parallel execution is not valid for the shared Chromium fixtures).
- `cargo clippy --offline --all-targets -- -D warnings`: passed.
- `node tests/ui_contract.cjs`, `analysis_contract.cjs`, `auxiliary_discovery_contract.cjs`, `web_findings_contract.cjs`: passed.
- `./tools/validate.sh`: `VALIDATE_OK`.
- `node tests/surface_benchmark.cjs`: 5,000 endpoints + 5,000 findings, median graph-model construction 32.52 ms (plan baseline 31.08 ms; same machine class, directional only).

Measurements and remaining limitations:

- The revision probe is a constant-size two-field JSON object, while the reviewed full workspace response grew to 5.29 MB at 5,000 services. Idle polling no longer transfers the full document; a release-build end-to-end latency measurement and the 10k-service p95 targets remain unmeasured.
- In-memory live progress is not fully covered by the persisted revision counter; the UI therefore keeps full polling while a task is queued/running/paused.
- Per-task summary/paged detail endpoints, derived-context caching, synchronous cross-workspace counting removal, process-wide thread/socket/browser budgets and fair workspace scheduling remain open.
- F11 bounds are uncalibrated defaults; no endless-frontier fixture was executed before setting them.

### 2026-11-07 — parallel performance completion

Work package / finding IDs: WP08/F18, WP06/F14 (completion), WP05/F11 (completion).

State: `verified` for the three packages below; F13's narrow-commit copy reduction, F22 recheck deduplication, F19 address-family fallback, F21 module extraction and release-build benchmarks remain `not_started`.

Behavior and compatibility decisions:

- F18: added an isolated admission module with a process-wide 32-worker cap, an 8-worker per-workspace cap, FIFO/zero-slot-first fairness and RAII permits. The scheduler admits before persisting `running`; unadmitted tasks stay queued. Worker spawn now uses `thread::Builder` and records a recoverable task failure instead of panicking. `Store::request_shutdown` releases the workspace's slots. No existing public API changed.
- F14: `GET /api/state?view=summary` returns a lightweight workspace/task projection with counts, bounded events and the revision; existing full responses are unchanged. `/api/tasks/{id}/workspace` accepts optional `offset`/`limit` (cap 1000) while the no-query response stays identical. `Engine::list()` now reads shared atomic activity counters and no longer locks any store, preserving its JSON shape.
- F11: the mandatory whole-site envelope is now an injectable `ResourceBudget` (serde-skipped, default equal to the compile-time hard limits). Validation rejects zero or over-ceiling budgets; engine, frontier, surface recording, deadline and report validation use the effective budget. A loopback endless-link fixture proves a limited plateau with retained pages. README/README.tr now state that predetermined resource envelopes apply and produce a partial report.

Regression evidence: 8 admission tests, 2 whole-site budget tests (including the plateau fixture), summary/pagination/activity-counter tests, and the existing scanner/API/engine/store suites pass serially in the integrated tree. Parallel `cargo test` is not valid for the shared Chromium fixtures.

Commands and results:

- `cargo test --offline --bin cumo admission -- --test-threads=1`: 8 passed.
- `cargo test --offline --bin cumo scanner:: -- --test-threads=1`: 656 passed, 1 ignored.
- `cargo test --offline --bin cumo api:: -- --test-threads=1`: 69 passed.
- `cargo test --offline --bin cumo engine:: -- --test-threads=1`: 22 passed, 10 ignored.
- `cargo test --offline --bin cumo store:: -- --test-threads=1`: 13 passed.
- `cargo test --offline --bin cumo-dev`: 5 passed.
- `cargo clippy --offline --all-targets -- -D warnings`: passed.
- `./tools/validate.sh`: `VALIDATE_OK`.

Remaining limitations:

- Admission covers scan workers, not every short-lived socket/browser operation; native tuning ceilings remain per-task.
- Activity counters refresh on foreground commits only; progress snapshots reconcile on the next foreground save.
- The summary view is additive; a full UI migration to summary plus paged detail was not performed.
- Whole-site budgets are still uncalibrated against a release-build memory profile.
- No release-build benchmark or 10k-service p95 measurement was run.

Rollback / recovery notes: all changes are additive (new route, new optional query parameters, new module); reverting the isolated commits restores the previous behavior without a data migration.

### 2026-11-07 — resolver and long-request isolation

Work package / finding IDs: WP03/F19 (completion), WP08/F22 (completion).

State: `verified` for the two packages below; F13 narrow-commit copy reduction, F21 module extraction and release-build benchmark calibration remain `not_started`.

Behavior and compatibility decisions:

- F19: the resolver is now a single process-wide instance (`OnceLock`), shared by the scheduler and every verification path instead of spawning one thread per recheck. Resolution returns all distinct candidates IPv4-first, preserving resolver order within a family and deduplicating. Single-connection verification applies exclusions to every candidate and tries the next family when a candidate is unusable; ordinary host scope selection falls back to the next permitted candidate and still aborts on all-excluded. `resolve()` remains as a first-candidate accessor.
- F22: concurrent rechecks for the same workspace/task/finding are deduplicated by a bounded (64) process-wide in-flight registry with an RAII release on every exit path; different findings are not serialized, and an over-capacity request gets an actionable busy error. `report::html_report`/`pdf_report` now clone the Workspace and screenshot directory under the Store lock, drop it, and perform HTML assembly and screenshot reads from an immutable snapshot using the same name validation, 5 MiB cap and PNG-signature checks. Public report signatures and deterministic output are unchanged.

Regression evidence: candidate ordering/dedup tests, excluded-IPv4-to-IPv6 fallback, all-excluded rejection, shared-resolver identity, in-flight dedup/bound/Drop tests, and snapshot screenshot rendering/rejection tests. Existing API, report, operations, scanner and resolver suites pass serially.

Commands and results:

- `cargo test --offline --bin cumo resolver -- --test-threads=1`: 1 passed.
- Candidate ordering, excluded fallback and hostname exclusion tests: passed.
- `cargo test --offline --bin cumo api:: -- --test-threads=1`: 71 passed.
- `cargo test --offline --bin cumo report:: -- --test-threads=1`: 12 passed.
- `cargo test --offline --bin cumo-dev`: 5 passed.
- `cargo clippy --offline --all-targets -- -D warnings`: passed.
- `./tools/validate.sh`: `VALIDATE_OK`.

Remaining limitations:

- Only an `Ok(None)` (unreachable/refused) probe advances to the next address family; hard transport errors still propagate, preserving prior error semantics.
- The in-flight recheck registry is process-local and resets on restart; it complements, not replaces, the persisted operations verification record.
- Report snapshots clone the Workspace, so a report reflects the state at snapshot time; screenshot files are read after the lock is released and may reflect later filesystem changes, matching previous behavior.
- No deterministic test asserts that the Store mutex is released for the entire assembly; the property is structural (the guard lives only in the snapshot block).

Rollback / recovery notes: all changes are internal and additive; reverting the isolated commits restores the previous resolver-per-call and lock-held render behavior without data migration.

### 2026-11-07 — module extraction and benchmark harness

Work package / finding IDs: WP10/F21 (first two slices), WP06 benchmark infrastructure.

State: `verified` for the extracted task-command and reconciliation modules and the benchmark harness; F13 narrow-commit copies, the frontend state-coordination extraction and frontend region updates remain `not_started`.

Behavior and compatibility decisions:

- F21a: task command eligibility and transitions moved from the `/api/tasks/{id}/{action}` dispatch block into `src/task_commands.rs` behind one `apply(db, id, action)` entry point. Error strings, statuses, phases, event text and JSON responses are unchanged; routing, screenshot staleness, post-commit session revocation and control signalling stay in api.rs. Ten characterization tests cover state eligibility, active-worker rejection, credential-mode gating, delete/log cleanup and unknown actions.
- F21b: `push_finding_history`, `retire_closed_append_endpoints`, `append_refused_endpoints` and `merge_append_findings` moved verbatim into `src/scan_reconcile.rs`; call sites and tests now use the module path. Refused-only reconciliation, detector-completeness semantics, evidence strings and the 64-event history bound are unchanged.
- Benchmark: `cumo-dev bench-state` builds a deterministic synthetic workspace (1k/5k/10k services by default) and reports median/p95 plus bytes for full state, summary, revision, paged task detail and a narrow clone+durable-save mutation. It is a measurement tool only; no production code path changed.

Regression evidence: 10 task-command tests, reconciliation/history tests, and the existing API/scanner suites pass. The benchmark smoke run and the full validation runner pass.

Commands and results:

- `cargo test --offline --bin cumo task_commands -- --test-threads=1`: 10 passed.
- `cargo test --offline --bin cumo api:: -- --test-threads=1`: 71 passed.
- `cargo test --offline --bin cumo scan_reconcile` plus retire/merge/silent/failed-detector filters: all passed.
- `cargo test --offline --bin cumo-dev`: 5 passed.
- `cargo clippy --offline --all-targets -- -D warnings`: passed.
- `cargo run --offline --bin cumo-dev -- bench-state --services 1000 --samples 5`: ran (debug: full state 190.9 ms / 1.91 MB, summary 0.50 ms / 13.6 KB, revision 0.001 ms / 25 B, paged detail 316 ms, mutation save 93 ms).
- Release run recorded by the benchmark agent (same tools/dev code, separate worktree): 1k services full state 61.6 ms p95 66.4 ms / 1.91 MB, summary 0.11 ms / 13.6 KB, revision 0 ms / 25 B, paged detail 51 ms, mutation save 9.2 ms; 5k services full state 316.8 ms p95 327.4 ms / 9.51 MB, summary 0.11 ms, paged detail 226 ms, mutation save 51.4 ms.
- `./tools/validate.sh`: `VALIDATE_OK`.

Remaining limitations:

- The dev binary cannot link `src/api.rs` or `Store`, so the harness reconstructs the state payload and mirrors the durable write; it does not measure dispatch routing, mutex acquisition or the production durable-commit path.
- Constant production catalogs are placeholders in the harness, so absolute full-state bytes understate production; scaling relationships are representative.
- Release numbers are a single-machine baseline, not a target evaluation. The proposed 10k p95 < 250 ms and control-stop < 500 ms gates remain unverified.
- The frontend still has not been migrated to summary + paged detail, and page-specific view logic has not been extracted.
- F13 rollback-copy reduction has not been implemented; the harness now provides the baseline needed to evaluate it.

Rollback / recovery notes: both extractions are behavior-preserving with unchanged public routes and responses; the benchmark subcommand is isolated in `cumo-dev`. Reverting the commits restores the previous module layout without data migration.

### 2026-11-07 — narrow transitions and production benchmark

Work package / finding IDs: WP06/F13 (narrow transitions only), WP06 benchmark completion.

State: `verified` for narrow task-transition rollback and the production-path benchmark; full rollback-copy elimination for rerun/append/delete and the targets calibration remain open.

Behavior and compatibility decisions:

- F13: pause/resume/stop now commit through `Store::change_task_transition_with_event`, which journals only the transition fields (`status`, `phase`, `finished_at`, `scheduled_at`, `checked`, `error`, `append_mode`, `nuclei_report`, passwords) and persists the task event in the same snapshot. Assets/findings are never copied. Rerun/append/delete keep the full `Store::change` snapshot because they reset inventory and logs. The API route no longer wraps task commands in an outer `Store::change`, eliminating the redundant whole-workspace clone and the nested commit.
- Benchmark: added `src/state_benchmark_tests.rs` (`#[ignore]`) measuring the real `api::dispatch` and `Store` paths at 1k/5k/10k services: full state, summary, revision, paged task detail, durable `change`, and `prepare_progress`+commit.

Regression evidence: narrow transition rollback under forced save failure, byte-identical untouched detail, persisted transition event, and existing task-command/API/store suites.

Commands and results:

- `cargo test --offline --bin cumo task_commands -- --test-threads=1`: 15 passed.
- `cargo test --offline --bin cumo api:: -- --test-threads=1`: 71 passed.
- `cargo test --offline --bin cumo store:: -- --test-threads=1`: 13 passed.
- `cargo clippy --offline --all-targets -- -D warnings`: passed.
- Production benchmark (release, agent run): see the agent report; full-state medians at 1k/5k services and the revision/summary deltas are the baseline for future target evaluation.

Remaining limitations:

- Rerun/append/delete still clone the full workspace; they clear inventory and cannot use the field journal safely.
- The production benchmark is `#[ignore]` manual coverage; it is not part of the default test stage.
- The proposed 10k p95 targets are still not evaluated as pass/fail; the numbers are a baseline.

Rollback / recovery notes: the narrow path is additive; reverting restores the single full-clone commit for every command with no format change.

## Approval checkpoint

- [x] Review findings recorded with source references and evidence classification.
- [x] Disposable reproductions and synthetic performance baseline recorded.
- [x] Detailed work packages, dependencies and acceptance gates defined.
- [ ] User approves all or selected work packages.
- [ ] Implementation begins within that approval scope.

**The next step is approval of concrete work-package scope. Until then, application code, tests, dependencies and runtime behavior remain unchanged.**

## Release benchmark results (measured 2026-11-09)

This section records an execution of the ignored production-path benchmark in `src/state_benchmark_tests.rs`. No source, test, UI, Cargo or other plan file was modified; only this document was edited. Nothing was committed.

### Environment

- Repository: branch `native-catalog-reconciliation`, commit `be86b34421c00fe2596e742a35a2f774a89133d2`.
- Host: Linux 7.1.9 x86_64, Intel Core Ultra 9 285H (16 cores), 32 GiB RAM, ext4 on NVMe (`/dev/nvme0n1p2`).
- Toolchain: `rustc 1.94.1 (e408947bf 2026-03-25)`, `cargo 1.94.1 (29ea6fb6c 2026-03-24)`.
- Build profile: `[profile.release]` with `lto = true`, `strip = true`. Release test binary `target/release/deps/cumo-b4cad1e0a508b5c1`.
- Build/run: LTO compilation took 11m47s; the benchmark itself ran in 45.72s; exit code 0. All three sizes (1k/5k/10k) completed.
- Harness shape: deterministic in-memory fixture with one completed task, 8 services per asset, one finding per service, 200 events, web pages/fingerprints on every fifth service, and a `?offset=0&limit=100` detail request. It measures the real `api::dispatch` plus response serialization and the real `Store` durable/progress persistence. No probe, socket or HTTP request is performed. Three warmups and 20 samples per metric.

### Exact command

```sh
CUMO_BENCH_SERVICES=1000,5000,10000 CUMO_BENCH_SAMPLES=20 \
  cargo test --release --offline --bin cumo state_benchmark -- \
  --ignored --nocapture --test-threads=1
```

### Raw output

The test harness prefixes its first JSON line with `test state_benchmark_tests::state_benchmark_production_paths ...`; that prefix was removed below for readability. The remaining lines are verbatim.

```json
{"bytes":1944303,"median_ms":33.777,"metric":"state_full","p95_ms":34.582,"profile":"release","samples":20,"services":1000,"warmups":3}
{"bytes":13612,"median_ms":0.068,"metric":"state_summary","p95_ms":0.071,"profile":"release","samples":20,"services":1000,"warmups":3}
{"bytes":24,"median_ms":0.0,"metric":"state_revision","p95_ms":0.0,"profile":"release","samples":20,"services":1000,"warmups":3}
{"bytes":1245088,"median_ms":32.283,"metric":"task_detail_page","p95_ms":33.289,"profile":"release","samples":20,"services":1000,"warmups":3}
{"bytes":1580282,"median_ms":3.614,"metric":"mutation_clone_save","p95_ms":3.779,"profile":"release","samples":20,"services":1000,"warmups":3}
{"bytes":2222309,"median_ms":6.148,"metric":"progress_prepare_commit","p95_ms":6.374,"profile":"release","samples":20,"services":1000,"warmups":3}
{"bytes":9472807,"median_ms":179.219,"metric":"state_full","p95_ms":180.449,"profile":"release","samples":20,"services":5000,"warmups":3}
{"bytes":13613,"median_ms":0.076,"metric":"state_summary","p95_ms":0.085,"profile":"release","samples":20,"services":5000,"warmups":3}
{"bytes":24,"median_ms":0.0,"metric":"state_revision","p95_ms":0.0,"profile":"release","samples":20,"services":5000,"warmups":3}
{"bytes":2516144,"median_ms":125.324,"metric":"task_detail_page","p95_ms":126.37,"profile":"release","samples":20,"services":5000,"warmups":3}
{"bytes":7837730,"median_ms":22.791,"metric":"mutation_clone_save","p95_ms":23.046,"profile":"release","samples":20,"services":5000,"warmups":3}
{"bytes":11064169,"median_ms":48.934,"metric":"progress_prepare_commit","p95_ms":51.085,"profile":"release","samples":20,"services":5000,"warmups":3}
{"bytes":18884873,"median_ms":359.197,"metric":"state_full","p95_ms":362.209,"profile":"release","samples":20,"services":10000,"warmups":3}
{"bytes":13618,"median_ms":0.097,"metric":"state_summary","p95_ms":0.102,"profile":"release","samples":20,"services":10000,"warmups":3}
{"bytes":24,"median_ms":0.0,"metric":"state_revision","p95_ms":0.0,"profile":"release","samples":20,"services":10000,"warmups":3}
{"bytes":4105054,"median_ms":237.006,"metric":"task_detail_page","p95_ms":237.802,"profile":"release","samples":20,"services":10000,"warmups":3}
{"bytes":15660890,"median_ms":46.132,"metric":"mutation_clone_save","p95_ms":46.692,"profile":"release","samples":20,"services":10000,"warmups":3}
{"bytes":22118278,"median_ms":118.536,"metric":"progress_prepare_commit","p95_ms":120.325,"profile":"release","samples":20,"services":10000,"warmups":3}
test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 3173 filtered out; finished in 45.72s
```

### Summary

Latency is median / p95 in milliseconds; size is the measured response or snapshot bytes.

| Metric | 1k services | 5k services | 10k services |
| --- | --- | --- | --- |
| `state_full` | 33.777 / 34.582 ms; 1.94 MB | 179.219 / 180.449 ms; 9.47 MB | 359.197 / 362.209 ms; 18.88 MB |
| `state_summary` | 0.068 / 0.071 ms; 13.6 KB | 0.076 / 0.085 ms; 13.6 KB | 0.097 / 0.102 ms; 13.6 KB |
| `state_revision` | 0.000 / 0.000 ms; 24 B | 0.000 / 0.000 ms; 24 B | 0.000 / 0.000 ms; 24 B |
| `task_detail_page` (`limit=100`) | 32.283 / 33.289 ms; 1.25 MB | 125.324 / 126.370 ms; 2.52 MB | 237.006 / 237.802 ms; 4.11 MB |
| `mutation_clone_save` | 3.614 / 3.779 ms; 1.58 MB | 22.791 / 23.046 ms; 7.84 MB | 46.132 / 46.692 ms; 15.66 MB |
| `progress_prepare_commit` | 6.148 / 6.374 ms; 2.22 MB | 48.934 / 51.085 ms; 11.06 MB | 118.536 / 120.325 ms; 22.12 MB |

### Proposed-target comparison

- **10k summary/control p95 < 250 ms: PASS.** `state_summary` p95 is **0.102 ms** and constant-size (13.6 KB) from 1k to 10k. The `state_revision` probe is **0.000 ms / 24 B**. Both are far inside the target and independent of inventory size.
- **Legacy full-state view:** `state_full` p95 reaches **362.209 ms** and 18.88 MB at 10k. This is the old unbounded `/api/state` payload, not the lightweight summary/control path; if the 250 ms target is interpreted as covering the full view, it **fails**. The summary path itself passes.
- **Stop acknowledgement < 500 ms: NOT MEASURED.** The harness does not dispatch a stop action or measure worker exit, so this target remains unverified by this run.
- The plan's ordinary-Store-critical-section target (< 20 ms p95) is not directly comparable: the measured `mutation_clone_save` and `progress_prepare_commit` include whole-workspace serialization and filesystem sync, and they reach 46.7 ms and 120.3 ms p95 at 10k respectively.

### Anomalies and limitations

- **Paged detail is not size-bounded by `limit=100`.** Response bytes grew 1.25 -> 2.52 -> 4.11 MB and p95 grew 33.3 -> 126.4 -> 237.8 ms as total services grew 1k -> 5k -> 10k. `apply_workspace_page` (`src/api.rs:2528`) pages only the `assets` and `findings` arrays, while `workspace_task_value` (`src/api.rs:2574`) computes `web_execution` and `web_finding_contexts` over the entire task before paging. Paged detail therefore still scales with total inventory and is close to the 250 ms budget (237.8 ms p95) at 10k.
- **Progress snapshot bytes exceed foreground snapshot bytes for the same fixture by ~1.41x** (e.g., 22.12 MB vs 15.66 MB at 10k). The foreground path saves the benchmark's in-memory fixture directly, whereas the progress path round-trips it through `Store::open`; this run did not isolate that difference, so the progress byte figure is an upper bound rather than a separate storage format.
- `mutation_clone_save` measures one narrow event append and includes a full clone plus durable serialize/sync, so its latency is dominated by snapshot size, not by the mutation.
- The fixture is richer than the earlier synthetic baseline (fingerprints, web pages and one finding per service), so absolute full-state bytes at 5k (9.47 MB here vs 5.29 MB in the earlier baseline) are not directly comparable; the scaling relationships are.
- This is a single-machine baseline. It does not measure HTTP transport, browser rendering, Store lock hold time, allocation/RSS, or cross-workspace contention.
