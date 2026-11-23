# AUD-0004 Round8 current verification — 2026-11-13

[DOĞRULANDI] Current lifecycle: fix_proposed. Current verification: ../../artifacts/round8-20261113/verification-matrix.json. Earlier snippets/line numbers below describe saved pre-fix or original finding evidence, not necessarily current code. No new finding or product edit this round.

## Historical package retained

# AUD-0004 — Anonymous retained wire evidence persists credential assignments

- Phase / control IDs: 4 / S-07, E-08, ET-04.
- Priority / confidence: P1 / [DOĞRULANDI].
- Location (current source): `src/web_scanner/http_evidence.rs:139`; earlier evidence may refer to saved pre-fix source.
- Evidence output: `artifacts/session-20261112/wire-red.log`.
- Code/document evidence (<=10 lines):

```text
    let body = if !authenticated && !encoded && text {
        std::str::from_utf8(&response.body).unwrap_or("")
    } else {
        ""
    };
```

[DOĞRULANDI] Description: Actual record() source persists known password/api_key/token assignment values from unauthenticated text responses and request bodies. Missing auth headers do not establish absence of sensitive content.

[DOĞRULANDI] Impact: Retained evidence is serialized to workspace/export/UI; synthetic credentials survived the purportedly redacted evidence boundary.

[DOĞRULANDI] Reproduction:

1. Compile wire-canary.rs with the serde/serde_json extern paths recorded in wire-build.log.
2. Run /tmp/cumo-audit-wire against baseline source: assertion fails exit101 while ordinary evidence positive control passes.

[DOĞRULANDI] Root cause: Authentication gating was used as a proxy for body sensitivity; existing assignment sanitizer was not applied to anonymous wire evidence.

[DOĞRULANDI] Applied fix / unresolved reason: Reuse the existing credential-assignment redactor before bounding or retaining anonymous body text and generic header lines; preserve original wire hashes and visible redaction note. Local implementation: applied and executed RED/GREEN.

- RED/equivalent proof: `remediation/AUD-0004/red.txt`.
- GREEN: `remediation/AUD-0004/green.txt`.
- Regression: `web_scanner::http_evidence::tests::anonymous_wire_bodies_redact_assignments_without_losing_ordinary_evidence`.
- Verification: `remediation/AUD-0004/verification.md`.
- Decision: başarılı (yerel düzeltme testleri); insan incelemesi gerekli; lifecycle `needs_human`, not verified_closed.
- Residual risk: Assignment-based masking is heuristic; arbitrary PII, encoded/unlabelled secrets are not proven covered. Existing persisted snapshots are not retroactively scrubbed. Independent variant/full-gate verification pending.
- Effort: S; automation B; implementation attempts 1 (maximum 3).
