# AUD-0006 — current fix record, 2026-11-13

[DOĞRULANDI] Phase2; controls S-01, L-01, C-01; P0; confidence DOĞRULANDI; effort M; automation C. Attempt 1/3. Status fix_proposed; not verified_closed. Location and original ≤10-line evidence: ../../findings.json and finding.md.

[DOĞRULANDI] Root cause: Full-site discovery permits encoded routes while policy::allows compares raw route strings using literal prefix equality. Equivalent decoded resource paths do not share the configured deny decision.

[DOĞRULANDI] Applied change: Require both raw and bounded canonical comparison paths to satisfy configured allow/deny rules. Handle nested percent encoding, slash/dot and matrix aliases; fail closed for ambiguous encodings without modifying outgoing wire bytes or widening allowlists.

[DOĞRULANDI] Changed files: src/web_scanner/policy.rs, src/web_scanner/policy/audit_tests.rs. Saved dirty baselines, cumulative audit-only continuation diff and hashes: ../../artifacts/continuation-20261112/source-preservation.json, audit-only-continuation.diff and source-hashes.json; original initial patches retained. No user diff was reset or included as new audit work. No commit/PR/merge/deploy.

[DOĞRULANDI] RED: ../../artifacts/continuation-20261112/policy-red.log; GREEN: ../../artifacts/continuation-20261112/policy-green.log. Actual test selectors and child exits are in ../../artifacts/continuation-20261112/checks.json. Regression: `web_scanner::policy::audit_tests`. Positive controls: real allowed HTTP traffic/content, live state/PNG or ordinary retained evidence and original hashes, as appropriate. Original RED logs and historical repro are retained in finding.md. AUD-0004 additional encoded JSON/form RED test really ran1 test and failed101; the earlier exact-selector0-test run is excluded.

[DOĞRULANDI] Final complete tests3118/0/87 and dev5/0; clippy/fmt/diff pass. Bounded benchmark delta: ../../benchmarks/oracle-delta.json; limited to10 synthetic differential-decision fixtures,5 repeats each. No global detector precision or full acceptance delta is inferred.

[DOĞRULANAMADI] Remaining risk: Conservative comparison can reject ambiguous paths when rules are set. Backend-specific routing equivalence beyond tested variants and universal scope-log proof remain unmeasured. Complete independent V1–V9, hosted CI guard and broad benchmark/GUI/performance gates remain pending. Decision: local successful implementation; formal closure not granted. Rollback must reverse only the saved audit diff while preserving prior user changes; it reintroduces the documented vulnerability and is not executed.
