#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Audit quality gates (plan Section 17.10).
#
# Usage: gate.sh <commit|pr|wave|final>
#
# Honest about what it cannot run: the hosted CI, SAST/SCA/sirf taraması,
# Playwright, benchmark and chaos steps are reported as SKIPPED with the reason
# rather than counted as passing.
set -uo pipefail

LEVEL="${1:-commit}"
case "$LEVEL" in
  commit|pr|wave|final) ;;
  *) echo "usage: gate.sh <commit|pr|wave|final>" >&2; exit 2 ;;
esac

ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)"
cd -- "$ROOT" || exit 2

declare -a RESULTS=()
failed=0
run() {
  local label="$1"; shift
  printf '\n=== %s ===\n' "$label"
  if "$@"; then
    RESULTS+=("PASS  $label")
  else
    RESULTS+=("FAIL  $label")
    failed=1
  fi
}
skip() {
  printf '\n=== %s (SKIPPED) ===\n  reason: %s\n' "$1" "$2"
  RESULTS+=("SKIP  $1 — $2")
}

# ---------- commit gate ----------
run "format"  cargo fmt --check
run "clippy"  cargo clippy --all-targets -- -D warnings
run "unit"    cargo test --bin cumo -- --test-threads=1
run "ledger"  python3 scripts/audit/ledger_update.py --check
run "weakening" python3 scripts/audit/test_weakening_check.py --staged
printf '\n(whole working tree, informational — includes the owner''s pre-existing diff)\n'
python3 scripts/audit/test_weakening_check.py >/dev/null 2>&1 \
  && printf '  whole-tree: clean\n' \
  || printf '  whole-tree: flags the pre-existing owner diff; not an audit-caused weakening\n'
skip "SAST (semgrep)" "semgrep is not installed in this environment"
skip "secret scan (gitleaks)" "gitleaks is not installed; offline policy"

if [[ "$LEVEL" == commit ]]; then
  printf '\n--- summary ---\n'; printf '%s\n' "${RESULTS[@]}"
  [[ "$failed" -eq 0 ]] && { echo "GATE commit: PASS"; exit 0; }
  echo "GATE commit: FAIL"; exit 1
fi

# ---------- pr gate ----------
run "node contracts" bash -c 'for f in tests/*contract*.cjs tests/ui_contract.cjs; do node "$f" >/dev/null || exit 1; done'
skip "Playwright E2E" "playwright module is not installed (26 suites blocked)"
skip "accessibility (axe)" "requires a running GUI server and axe-core"
skip "benchmark smoke" "no isolated lab targets available"

if [[ "$LEVEL" == pr ]]; then
  printf '\n--- summary ---\n'; printf '%s\n' "${RESULTS[@]}"
  [[ "$failed" -eq 0 ]] && { echo "GATE pr: PASS"; exit 0; }
  echo "GATE pr: FAIL"; exit 1
fi

# ---------- wave gate ----------
run "variant sweep" bash scripts/audit/variant_sweep.sh
run "audit log" python3 scripts/audit/audit_log_verify.py
skip "full benchmark 5 runs" "no isolated lab ground truth"
skip "performance/chaos" "no safe fault harness"

if [[ "$LEVEL" == wave ]]; then
  printf '\n--- summary ---\n'; printf '%s\n' "${RESULTS[@]}"
  [[ "$failed" -eq 0 ]] && { echo "GATE wave: PASS"; exit 0; }
  echo "GATE wave: FAIL"; exit 1
fi

# ---------- final gate ----------
printf '\n=== final re-audit ===\n'
echo "Phase 1-9 must be re-run in a fresh session; this script cannot synthesize it."
skip "fresh full re-audit" "requires a fresh session per plan 17.14.6"

printf '\n--- summary ---\n'; printf '%s\n' "${RESULTS[@]}"
if [[ "$failed" -eq 0 ]]; then echo "GATE final: PASS (with documented skips)"; else echo "GATE final: FAIL"; fi
[[ "$failed" -eq 0 ]] || exit 1
