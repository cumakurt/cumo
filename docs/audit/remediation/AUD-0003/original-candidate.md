# AUD-0003 — Full-site scope gate admits encoded parent path segments

- Phase / control IDs: 2 / S-01, L-01, C-01.
- Priority / confidence: P0 / [DOĞRULANDI].
- Location (current source): `src/web_scanner/scope.rs:146`; earlier evidence may refer to saved pre-fix source.
- Evidence output: `artifacts/session-20261112/scope-red.log`.
- Code/document evidence (<=10 lines):

```text
full_site checks percent syntax; route.split('/') normalizes only literal '..'; restricted root comparison uses the still-encoded route.
```

[DOĞRULANDI] Description: With restricted root /app/, full-site resolution admits /app/%2e%2e/admin. The equivalent unencoded parent path is rejected. An offline assertion against the actual Scope and Target source fails (exit 101).

[DOĞRULANDI] Impact: The path subtree boundary does not cover decoded dot-segment semantics. [VARSAYIM] A target/proxy decoding these segments can serve an out-of-subtree resource. No real target was contacted.

[DOĞRULANDI] Reproduction:

1. rustc --edition=2024 --test docs/audit/artifacts/session-20261112/scope-regression.rs -o /tmp/cumo-audit-scope
2. /tmp/cumo-audit-scope encoded_dot_segments_must_not_escape_restricted_subtree --nocapture

[DOĞRULANDI] Root cause: Full-site mode lifts percent rejection without canonicalizing encoded route semantics before literal root comparison.

[DOĞRULANDI] Applied fix / unresolved reason: Define one fail-closed encoded path policy across scope, allow/deny, redirects, discovery and browser fulfillment. Reject encoded dot segments/separators and residual encodings before scope comparison, preserving explicitly declared probe semantics. Local implementation: not applied; architecture/provenance decision needs human review.

- RED/equivalent proof: `remediation/AUD-0003/red.txt`.
- GREEN: `not run; no fix applied`.
- Regression: `scope-regression.rs asserts rejection and includes ordinary in-root positive control; add mixed-case, nested encoding, encoded separators, policy deny-prefix and real loopback normalization tests.`.
- Verification: `remediation/AUD-0003/verification.md`.
- Decision: insan incelemesi gerekli; lifecycle `needs_human`, not verified_closed.
- Residual risk: No production fix attempted: encoded discovery, explicit payload probes and backend semantics need a common policy and broader regression proof. Root admission is proven; server-side traversal is not claimed universally.
- Effort: M; automation C; implementation attempts 0 (maximum 3).
