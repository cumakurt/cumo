# AUD-0005 Round8 current verification — 2026-11-13

[DOĞRULANDI] Current lifecycle: needs_human. Current verification: ../../artifacts/round8-20261113/verification-matrix.json. Earlier snippets/line numbers below describe saved pre-fix or original finding evidence, not necessarily current code. No new finding or product edit this round.

## Historical package retained

# AUD-0005 — Bundled dictionary license provenance remains unresolved

- Phase / control IDs: 8 / CT-08, CT-10.
- Priority / confidence: P2 / [DOĞRULANDI].
- Location (current source): `resources/dictionaries/README.md:3`; earlier evidence may refer to saved pre-fix source.
- Evidence output: `artifacts/session-20261112/content-license-contract.log`.
- Code/document evidence (<=10 lines):

```text
No separate dictionary license was present alongside these files in the supplied package.
```

[DOĞRULANDI] Description: The repository documents redistribution of 12 recovered dictionary data files but no separate dictionary license. Manifest records source/hash/format, not an explicit license grant.

[DOĞRULANDI] Impact: Release/license review cannot infer rights from the application AGPL notice. [DOĞRULANAMADI] This audit does not decide whether redistribution is lawful.

[DOĞRULANDI] Reproduction:

1. Inspect resources/dictionaries/README.md and NOTICE.
2. Parse resources/dictionaries/manifest.json: count files without explicit license metadata; verify SHA-256 against each file without printing dictionary contents.
3. python3 docs/audit/artifacts/session-20261112/check-content-license.py (exit 1)

[DOĞRULANDI] Root cause: Recovered third-party data was retained with hashes and origin labels but applicable separate license terms were not supplied/documented.

[DOĞRULANDI] Applied fix / unresolved reason: Project owner should obtain and record applicable source terms/permission or decide an authorized replacement/removal in a separate reviewed change; do not invent a license. Local implementation: not applied; architecture/provenance decision needs human review.

- RED/equivalent proof: `remediation/AUD-0005/red.txt`.
- GREEN: `not run; no fix applied`.
- Regression: `Metadata/notice review against actual supplied license terms and artifact hashes; metadata contract fails until terms are supplied.`.
- Verification: `remediation/AUD-0005/verification.md`.
- Decision: insan incelemesi gerekli; lifecycle `needs_human`, not verified_closed.
- Residual risk: Licensing and upstream permission require owner/legal review; no dictionary, ground truth, notice or application license was changed.
- Effort: M; automation D; implementation attempts 0 (maximum 3).
