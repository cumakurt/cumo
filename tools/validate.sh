#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Deterministic offline validation runner for Cumo.
#
# Executes the quality gates recorded in README.md without network
# access, live scans, external targets, or credentials. Each step prints one
# summary line; the final line is exactly one VALIDATE_OK or VALIDATE_FAILED.
# Usage and environment flags: README.md.
set -euo pipefail

ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
cd -- "$ROOT"

summary() {
  printf '[validate] %-12s %s\n' "$1" "$2"
}

fail_run() {
  summary "$1" "$2"
  printf 'VALIDATE_FAILED\n'
  exit 1
}

should_skip() {
  case "$1" in
    fmt)
      [[ -n "${VALIDATE_SKIP_FMT:-}" || -n "${VALIDATE_SKIP_CARGO:-}" ]] ;;
    clippy)
      [[ -n "${VALIDATE_SKIP_CLIPPY:-}" ]] ;;
    cargo-test)
      [[ -n "${VALIDATE_SKIP_CARGO:-}" || -n "${VALIDATE_SKIP_TEST:-}" ]] ;;
    node-syntax)
      [[ -n "${VALIDATE_SKIP_NODE:-}" ]] ;;
    ui-contract)
      [[ -n "${VALIDATE_SKIP_NODE:-}" || -n "${VALIDATE_SKIP_UI_CONTRACT:-}" ]] ;;
    web-fixtures)
      # Optional stage: only selected when CUMO_WEB_FRAMEWORK_FIXTURES is set.
      [[ -n "${VALIDATE_SKIP_WEB_FIXTURES:-}" || -z "${CUMO_WEB_FRAMEWORK_FIXTURES:-}" ]] ;;
    poc-rules)
      [[ -n "${VALIDATE_SKIP_POC_RULES:-}" ]] ;;
    *)
      return 1 ;;
  esac
}

run_step() {
  local id="$1"
  shift
  if [[ -n "${VALIDATE_FORCE_FAIL:-}" && "${VALIDATE_FORCE_FAIL}" == "$id" ]]; then
    fail_run "$id" 'FAIL (VALIDATE_FORCE_FAIL)'
  fi
  if should_skip "$id"; then
    summary "$id" 'skip'
    return 0
  fi
  if "$@"; then
    summary "$id" 'pass'
  else
    local code=$?
    summary "$id" "FAIL (exit ${code})"
    printf 'VALIDATE_FAILED\n'
    exit "$code"
  fi
}

# First-party Rust sources changed versus HEAD (or VALIDATE_RUSTFMT_BASE).
# Matches the changed-file rustfmt form recorded in README.md:
# rustfmt --check --edition 2024 --config skip_children=true.
changed_rust_sources() {
  if [[ -n "${VALIDATE_RUSTFMT_BASE:-}" ]]; then
    git diff --name-only --diff-filter=ACMR "${VALIDATE_RUSTFMT_BASE}...HEAD" -- '*.rs'
  else
    {
      git diff --name-only --diff-filter=ACMR HEAD -- '*.rs'
      git ls-files --others --exclude-standard -- '*.rs'
    } | sort -u
  fi
}

stage_fmt() {
  local files=()
  local path listing
  listing="$(changed_rust_sources)" || return $?
  while IFS= read -r path; do
    [[ -n "$path" ]] || continue
    [[ -f "$path" ]] || continue
    # Documented pre-existing formatting debt; `cargo fmt --check` still
    # reports these files (see README.md).
    case "$path" in
      src/native_brute.rs|src/native_brute_specs.rs) continue ;;
    esac
    if [[ "$path" == 'build.rs' || "$path" == src/* || "$path" == tools/dev/* ]]; then
      files+=("$path")
    fi
  done <<< "$listing"
  if [[ ${#files[@]} -eq 0 ]]; then
    printf 'rustfmt: no changed first-party Rust sources\n'
    return 0
  fi
  printf 'rustfmt: %s file(s), edition 2024, skip_children=true\n' "${#files[@]}"
  rustfmt --check --edition 2024 --config skip_children=true "${files[@]}"
}

stage_clippy() {
  cargo clippy --offline --all-targets -- -D warnings
}

stage_cargo_test() {
  cargo test --offline --bin cumo -- --test-threads=1
}

stage_node_syntax() {
  local script code
  shopt -s nullglob
  for script in ui/*.js tests/*.cjs; do
    if node --check "$script"; then
      continue
    else
      code=$?
      printf 'node --check failed: %s\n' "$script" >&2
      shopt -u nullglob
      return "$code"
    fi
  done
  shopt -u nullglob
  return 0
}

stage_ui_contract() {
  # Offline contract scripts. Several of these were outside the gate, so a
  # regression in a view model, a scope filter or an escaping rule could pass
  # validation unnoticed. All of them run offline and print one summary line.
  local script
  for script in tests/*contract*.cjs; do
    node "$script" || return $?
  done
}

stage_web_fixtures() {
  # Requires CUMO_WEB_FRAMEWORK_FIXTURES; the skip gate already confirmed it.
  node tools/build-web-browser-fixtures.cjs "$CUMO_WEB_FRAMEWORK_FIXTURES" || return $?
  cargo test --offline --bin cumo web_scanner -- --include-ignored --test-threads=1
}

stage_poc_rules() {
  cargo run --offline --bin cumo-dev -- generate-poc-rules --check
}

run_step fmt stage_fmt
run_step clippy stage_clippy
run_step cargo-test stage_cargo_test
run_step node-syntax stage_node_syntax
run_step ui-contract stage_ui_contract
run_step web-fixtures stage_web_fixtures
run_step poc-rules stage_poc_rules

printf 'VALIDATE_OK\n'