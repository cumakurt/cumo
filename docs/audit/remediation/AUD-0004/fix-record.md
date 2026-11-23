# AUD-0004 — current fix record, 2026-11-13

[DOĞRULANDI] Phase4; controls S-07, E-08, ET-04; P1; confidence DOĞRULANDI; effort S; automation B. Attempt 2/3. Status fix_proposed; not verified_closed. Location and original ≤10-line evidence: ../../findings.json and finding.md.

[DOĞRULANDI] Root cause: Authentication gating was used as a proxy for body sensitivity; existing assignment sanitizer was not applied to anonymous wire evidence.

[DOĞRULANDI] Applied change: Apply existing assignment masking to anonymous retained evidence. Decode JSON keys and redact complete values, including escaped quotes/nested content; classify decoded form keys. Incomplete structured content is omitted. Preserve original wire hashes and ordinary evidence.

[DOĞRULANDI] Changed files: src/web_scanner/http_evidence.rs, src/web_scanner/sensitive_evidence.rs. Saved dirty baselines, cumulative audit-only continuation diff and hashes: ../../artifacts/continuation-20261112/source-preservation.json, audit-only-continuation.diff and source-hashes.json; original initial patches retained. No user diff was reset or included as new audit work. No commit/PR/merge/deploy.

[DOĞRULANDI] RED: ../../artifacts/continuation-20261112/encoded-secret-red-valid.log; GREEN: ../../artifacts/continuation-20261112/encoded-secret-green.log. Actual test selectors and child exits are in ../../artifacts/continuation-20261112/checks.json. Regression: `web_scanner::http_evidence::tests::anonymous_wire_bodies_redact_assignments_without_losing_ordinary_evidence`. Positive controls: real allowed HTTP traffic/content, live state/PNG or ordinary retained evidence and original hashes, as appropriate. Original RED logs and historical repro are retained in finding.md. AUD-0004 additional encoded JSON/form RED test really ran1 test and failed101; the earlier exact-selector0-test run is excluded.

[DOĞRULANDI] Final complete tests3118/0/87 and dev5/0; clippy/fmt/diff pass. Bounded benchmark delta: ../../benchmarks/oracle-delta.json; limited to10 synthetic differential-decision fixtures,5 repeats each. No global detector precision or full acceptance delta is inferred.

[DOĞRULANAMADI] Remaining risk: Heuristic recognized-key masking does not classify arbitrary PII, unknown formats or unlabelled secrets. Existing persisted records are not retroactively scrubbed. Initial zero-selected exact test was a runner error, not RED proof. Complete independent V1–V9, hosted CI guard and broad benchmark/GUI/performance gates remain pending. Decision: local successful implementation; formal closure not granted. Rollback must reverse only the saved audit diff while preserving prior user changes; it reintroduces the documented vulnerability and is not executed.
