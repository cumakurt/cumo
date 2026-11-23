# AUD-0002 — independent adversarial verification

**Verdict: PASS** (residual R-S1: isolation is per `BrowserContext`, not per process).

The full analysis — environment, method, V3 revert harness, exact commands, the AUD-0001 bypass
sweep and the shared reasoning — lives in the sibling record and is **not duplicated here**:

> `docs/audit/remediation/AUD-0001/independent-verifier.md` (section "AUD-0002 — independent
> verification", with its own V1–V9 table and V5 bypass table).

This file records AUD-0002's own verdict, its own evidence hashes/commands, and the residual risk
that is specific to it.

---

## What was verified for AUD-0002 specifically

Claimed root cause: *a process-wide screenshot browser creates targets in its persistent default
context; closing a target does not clear that context's cookies/storage/auth cache.*

Implemented fix: *fresh disposable `BrowserContext` per capture, disposed on success and on output
error, with the per-capture Rust broker/auth/origin state reset.*

| Step | Result | Evidence |
|---|---|---|
| V1 root-cause match | **MATCH** | create per-capture context `src/chromium.rs:236-243`; create the target inside it `:245`; dispose after success **and** failure `:255-260`; reset `authorization`/`capture_network`/`capture_origin`/`host_guard` `:251-254`. Matches the finding's recommendation verbatim ("never fall back to the default context") |
| V2 regression on current source | **1 passed / 0 failed** | `cargo test --bin cumo chromium::capture_tests::screenshot_shared_browser_retains_cookie_between_distinct_origins -- --test-threads=1` → `1 passed; 0 failed; 0 ignored; 0 measured; 3214 filtered out; finished in 2.95s` |
| V3 test-of-the-test | **FAILS after revert** | `/tmp` copy only: default context reused instead of a fresh one → `shared_browser=true distinct_origin_ports=true workspace_a_cookie_received_by_b=true`, `panicked at capture_tests.rs:105: A cookie reached a different capture origin`, `result: FAILED. 0 passed; 1 failed` |
| V4 adjacent state | **PASS** | cookie/localStorage/sessionStorage/SW/CacheStorage/IDB/cert-exception state is all StoragePartition-scoped; `Target.getBrowserContexts` is asserted empty after a *failed* capture (`src/chromium/capture_tests.rs:194-201`) and the next capture still succeeds |
| V5 bypass hunt | **no leak found** | see the V5 table in the shared section: cross-port cookie, same-URL cross-task cookie, cross-capture Basic auth, storage, service worker, default-context reachability, dispose-failure — every row blocked or not applicable |
| V6 suites | **chromium:: 21 passed / 0 failed / 7 ignored; web:: 21 passed / 0 failed / 0 ignored** | `cargo test --bin cumo chromium:: -- --test-threads=1`, `cargo test --bin cumo web:: -- --test-threads=1` (serial) |
| V7 controls (S-07, S-15, A-05) | **PARTIAL** | S-07/S-15 re-derived from code + measurement; A-05 (evidence/logging) not re-audited |
| V8 positive controls | **PASS** | within-capture cookie delivered (`capture_tests.rs:157-160`), explicit Basic auth delivered (`:161-165`), JS executes (`:147-150`), PNG produced (`:151`), 200 KB body + post-failure recovery (`:179-207`) — isolation is not achieved by breaking cookies or the capture |
| V9 verdict | **PASS** | — |

## Residual risk specific to AUD-0002

* **R-S1 (P2) — the shared process is still the blast radius.** Per-`BrowserContext` isolation
  separates *state*, not *memory*: a renderer/browser-process compromise during capture A persists
  into the process that later captures workspace B. Mitigated by the AUD-0001 seccomp filter (the
  process has no Internet sockets) but not eliminated. Closing this needs a process-per-workspace
  model, which was explicitly out of scope.
* **R-S2 (P2) — single serialized browser is a cross-tenant timing channel.** One mutex
  (`src/web.rs:1647,1734-1745`); a hostile page can occupy the slot for the capture budget and delay
  other workspaces. Bounded, unchanged by this fix.
* **R-S3 (P3) — `print_html` still uses the shared default context** (`src/chromium.rs:342`). Not
  reachable from a scanned page and network-dead (`capture_network = None`), but it is the last
  consumer of the pre-fix shared jar and should be moved to a disposable context.

## Note on record accuracy

`fix-record.md` and `verification-current.md` for AUD-0002 describe the change accurately, but their
`[DOĞRULANAMADI]` section is right that no independent V9 existed. This document supplies it.
Unrelated observation, outside AUD-0002's scope: the record's "Final complete tests 3118/0/87"
count is stale relative to this tree (3215 tests are collected by the `--bin cumo` harness today);
it does not affect the finding's status.
