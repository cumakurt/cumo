# AUD-0006 Round8 current verification — 2026-11-13

[DOĞRULANDI] Current lifecycle: fix_proposed. Current verification: ../../artifacts/round8-20261113/verification-matrix.json. Earlier snippets/line numbers below describe saved pre-fix or original finding evidence, not necessarily current code. No new finding or product edit this round.

## Historical package retained

# AUD-0006 — Full-site encoded path bypasses an explicit deny prefix

- Phase / control IDs: 2 / S-01, L-01, C-01.
- Priority / confidence: P0 / [DOĞRULANDI].
- Location (current source): `src/web_scanner/policy.rs:37`; earlier evidence may refer to saved pre-fix source.
- Evidence output: `artifacts/session-20261112/deny-policy-red.log`.
- Code/document evidence (<=10 lines):

```text
pub fn allows(config: &Config, path: &str) -> bool {
    let path = path.split('?').next().unwrap_or(path);
    !config.deny_paths.iter().any(|rule| prefix(path, rule))
        && (config.allow_paths.is_empty()
            || config.allow_paths.iter().any(|rule| prefix(path, rule)))
}
```

[DOĞRULANDI] Description: Real engine with full_site=true and deny_paths=[/private] sends GET /%70rivate to a controlled loopback fixture. It correctly blocks literal /private and successfully crawls /public. The encoded alias serves the denied-resource canary in that fixture.

[DOĞRULANDI] Impact: Explicit operator path exclusions can be bypassed by percent-encoding an unreserved path character. The real crawler sends the request, not just a helper function admitting it; no non-lab system was contacted.

[DOĞRULANDI] Reproduction:

1. Compile deny-policy-canary.rs using the exact rustc command in artifacts/session-20261112/deny-canary-build.log.
2. Inside the loopback-only namespace run /tmp/cumo-audit-deny deny_policy_canary::encoded_equivalent_must_not_bypass_declared_deny_path --exact --nocapture.
3. Observe sent_paths=[/, /public, /%70rivate], literal deny control absent, positive public crawl present, final security assertion exit101.

[DOĞRULANDI] Root cause: Full-site discovery permits encoded routes while policy::allows compares raw route strings using literal prefix equality. Equivalent decoded resource paths do not share the configured deny decision.

[DOĞRULANDI] Applied fix / unresolved reason: Canonicalize a validated comparison representation before both allow/deny checks, preserving wire bytes; handle unreserved encoding, encoded separators/dot segments, nested encoding and Unicode consistently across all request paths. Do not silently disable deny policy. Local implementation: not applied; architecture/provenance decision needs human review.

- RED/equivalent proof: `remediation/AUD-0006/red.txt`.
- GREEN: `not run; no fix applied`.
- Regression: `Actual-engine deny-policy-canary.rs; extend to encoding/case/separator/nested/Unicode variants plus allowlist and ordinary-path positive controls before protected policy changes.`.
- Verification: `remediation/AUD-0006/verification.md`.
- Decision: insan incelemesi gerekli; lifecycle `needs_human`, not verified_closed.
- Residual risk: No production fix applied: one canonical comparison contract is needed across policy/discovery/browser/explicit encoded probes; a blanket decode/reject patch without those regression semantics can change supported input behavior. Runtime deny bypass is proven; architecture review remains.
- Effort: M; automation C; implementation attempts 0 (maximum 3).
