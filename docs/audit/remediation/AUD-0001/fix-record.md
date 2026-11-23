# AUD-0001 — current fix record, 2026-11-13

[DOĞRULANDI] Phase1; controls S-01, S-05, L-01, L-02; P0; confidence DOĞRULANDI; effort L; automation C. Attempt 1/3. Status fix_proposed; not verified_closed. Location and original ≤10-line evidence: ../../findings.json and finding.md.

[DOĞRULANDI] Root cause: Screenshot Browser::launch_mode(false) uses direct network access and only Fetch.requestPaused origin filtering; WebSocket handshake bypasses that event.

[DOĞRULANDI] Applied change: Fail-closed Chromium kernel egress isolation plus parent GET-only pinned-IP broker. Preserve selected host scope and strict origin for explicit URLs; cap requests, bytes and deadlines. Bounded CDP pipe writes preserve larger valid responses.

[DOĞRULANDI] Changed files: src/chromium.rs, src/chromium/capture_network.rs, src/native_http.rs, src/scanner.rs, src/chromium/capture_tests.rs. Saved dirty baselines, cumulative audit-only continuation diff and hashes: ../../artifacts/continuation-20261112/source-preservation.json, audit-only-continuation.diff and source-hashes.json; original initial patches retained. No user diff was reset or included as new audit work. No commit/PR/merge/deploy.

[DOĞRULANDI] RED: ../../artifacts/continuation-20261112/capture-egress-red.log; GREEN: ../../artifacts/continuation-20261112/first-green.log. Actual test selectors and child exits are in ../../artifacts/continuation-20261112/checks.json. Regression: `chromium::capture_tests::screenshot_egress_is_blocked_across_protocols_and_child_targets`. Positive controls: real allowed HTTP traffic/content, live state/PNG or ordinary retained evidence and original hashes, as appropriate. Original RED logs and historical repro are retained in finding.md. AUD-0004 additional encoded JSON/form RED test really ran1 test and failed101; the earlier exact-selector0-test run is excluded.

[DOĞRULANDI] Final complete tests3118/0/87 and dev5/0; clippy/fmt/diff pass. Bounded benchmark delta: ../../benchmarks/oracle-delta.json; limited to10 synthetic differential-decision fixtures,5 repeats each. No global detector precision or full acceptance delta is inferred.

[DOĞRULANAMADI] Remaining risk: Unsupported child requests/protocols fail closed; some page assets may be unavailable. Host-only target captures intentionally retain same-host multiport scope. This is not a proof of all scanner paths or platform coverage. Complete independent V1–V9, hosted CI guard and broad benchmark/GUI/performance gates remain pending. Decision: local successful implementation; formal closure not granted. Rollback must reverse only the saved audit diff while preserving prior user changes; it reintroduces the documented vulnerability and is not executed.
