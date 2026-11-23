# Audit orchestration tooling (plan Section 17.13)

Audit-only scripts. They never modify product source, tests or ground truth.

| Script | Purpose | Current result |
|---|---|---|
| `next_finding.py` | Pick the next finding by priority → actionable state → dependencies → id | `NEXT: AUD-0001 (P0, fix_proposed, level C)` |
| `ledger_update.py` | Validate/apply lifecycle transitions; refuses `verified_closed` without a PASS verdict | `ledger: OK — 13 findings; fix_proposed=7, needs_human=3, verified_closed=3` |
| `test_weakening_check.py` | Detect deleted assertions, new skip/ignore markers, loosened thresholds | audit-only delta **clean**; whole tree flags the pre-existing user diff |
| `variant_sweep.sh` / `.py` | Re-run guard invariants across `src/` and `tests/` | `RESULT: clean` — 2 redacted whole-Task serializers, 9 curl `--disable`, 26 explicit-Chromium contracts, redactor compound-key coverage |
| `audit_log_verify.py` | Verify the hash-chained outbound-request log and count out-of-scope requests | `UNAVAILABLE` end to end (no request path appends yet). The verifier itself is proven against four fixtures: clean → 0, one denied → 1, tampered → 1, absent → 2 |
| `bench_delta.py` | Compare TPR/FPR/precision/coverage against a baseline with plan tolerances | oracle corpus: `PASS — within tolerance` (delta 0) |
| `gate.sh` | `commit` / `pr` / `wave` / `final` gate runner | writes a run log under the ignored audit artifacts directory |

## Why some steps are SKIPPED instead of PASS

`gate.sh` prints `SKIP` with a reason for anything it cannot actually run:

- **SAST (semgrep)** and **secret scan (gitleaks)**: not installed in this environment.
- **Playwright E2E / axe**: `playwright` module absent, so 26 browser suites do not execute.
- **Benchmark smoke / full 5-run benchmark**: no isolated lab targets or ground truth.
- **Performance and chaos**: no safe fault harness.
- **Fresh full re-audit**: must be a new session (plan 17.14.6); a script cannot synthesize it.

A skipped step is never reported as a passing step.

## Known precision limits

- `test_weakening_check.py` flags the *pre-existing* user working-tree diff
  (7 assertion lines removed in `tests/*.cjs` and `src/chromium/discovery.rs`).
  Those are the repository owner's changes, preserved as-is; they are not
  audit-caused weakening.
  The commit gate therefore runs it with `--staged` (what is about to be
  committed) and only reports the whole tree as informational. Use
  `--paths` to isolate an audit-only delta.
- `variant_sweep.py` detects `#[cfg(test)]` modules by brace tracking. A test
  module declared through a macro or an `include!` would be misclassified.
- `audit_log_verify.py` returns exit 2 today. Treating exit 2 as success would
  hide a real gap; the gate therefore reports it as a failure until the
  capability exists. The chain primitive and the two open wiring decisions are in
  `docs/audit/remediation/AUD-0018/wiring-design.md`.

## Guard rules (proven by mutation)

`variant_sweep.py` enforces these, and each was validated by injecting a
synthetic violation into a throwaway copy (`artifacts/<round>/guard-rule-mutation.log`):

| Rule | Catches |
|---|---|
| whole-Task serialisers must call `redact_export_secrets` | AUD-0012 / AUD-0010 regression |
| every curl invocation starts with `--disable` | AUD-0007 regression |
| browser contracts resolve an explicit Chromium (`executablePath … \|\| undefined` forbidden) | AUD-0016 regression |
| redactor keeps ≥32 fragments, `sensitive_key`, compound-key segment matching and both regression tests | AUD-0004 regression across two verifier rounds |
| deny-prefix ASCII folding present | AUD-0014 regression |
| no `sh -c` with interpolated input, no SAST suppressions | general hygiene |
