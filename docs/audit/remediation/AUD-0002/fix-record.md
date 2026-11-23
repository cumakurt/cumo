# AUD-0002 — current fix record, 2026-11-13

[DOĞRULANDI] Phase1; controls S-07, S-15, A-05; P0; confidence DOĞRULANDI; effort S; automation C. Attempt 1/3. Status fix_proposed; not verified_closed. Location and original ≤10-line evidence: ../../findings.json and finding.md.

[DOĞRULANDI] Root cause: A process-wide screenshot browser creates targets in its persistent default context. Closing a target does not clear that context cookies/storage/auth cache.

[DOĞRULANDI] Applied change: Fresh disposable BrowserContext per capture. Dispose on success and output error; reset Rust authentication/origin/broker state. Positive image, JS, PNG and within-capture cookie controls preserved.

[DOĞRULANDI] Changed files: src/chromium.rs, src/chromium/capture_tests.rs. Saved dirty baselines, cumulative audit-only continuation diff and hashes: ../../artifacts/continuation-20261112/source-preservation.json, audit-only-continuation.diff and source-hashes.json; original initial patches retained. No user diff was reset or included as new audit work. No commit/PR/merge/deploy.

[DOĞRULANDI] RED: ../../remediation/AUD-0002/red.txt; GREEN: ../../artifacts/continuation-20261112/capture-positive-green.log. Actual test selectors and child exits are in ../../artifacts/continuation-20261112/checks.json. Regression: `chromium::capture_tests::screenshot_shared_browser_retains_cookie_between_distinct_origins`. Positive controls: real allowed HTTP traffic/content, live state/PNG or ordinary retained evidence and original hashes, as appropriate. Original RED logs and historical repro are retained in finding.md. AUD-0004 additional encoded JSON/form RED test really ran1 test and failed101; the earlier exact-selector0-test run is excluded.

[DOĞRULANDI] Final complete tests3118/0/87 and dev5/0; clippy/fmt/diff pass. Bounded benchmark delta: ../../benchmarks/oracle-delta.json; limited to10 synthetic differential-decision fixtures,5 repeats each. No global detector precision or full acceptance delta is inferred.

[DOĞRULANAMADI] Remaining risk: Incidental state from previous captures is intentionally unavailable. Shared capture queue remains serialized. No complete fresh-session closure verdict. Complete independent V1–V9, hosted CI guard and broad benchmark/GUI/performance gates remain pending. Decision: local successful implementation; formal closure not granted. Rollback must reverse only the saved audit diff while preserving prior user changes; it reintroduces the documented vulnerability and is not executed.
