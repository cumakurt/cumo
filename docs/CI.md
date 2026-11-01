# CI quality gates

`tools/validate.sh` is the deterministic, offline validation runner for this
repository. It is the M12 CI quality-gate entry point: one command, fixed step
order, no network access, no live scan, no external host, and no credential.

The runner never starts a Cumo scan, never contacts a target, and never reads
outside the repository (except the operator-provided fixture directory named
by `CUMO_WEB_FRAMEWORK_FIXTURES`).

## Command

```sh
bash tools/validate.sh
```

Exit status is `0` only when every enabled step passes. The script prints one
`[validate] <step> <status>` summary line per step and exactly one final line:

| Final line | Meaning |
| --- | --- |
| `VALIDATE_OK` | All enabled steps passed. |
| `VALIDATE_FAILED` | The first failing step stopped the run. |

`VALIDATE_OK` and `VALIDATE_FAILED` never appear together.

## Steps (in order)

| Step id | Command | Notes |
| --- | --- | --- |
| `fmt` | `rustfmt --check --edition 2024 --config skip_children=true` on changed first-party Rust sources (`src/**/*.rs`, `build.rs`) | Changed-file form from [VALIDATION.md](VALIDATION.md). `src/native_brute.rs` and `src/native_brute_specs.rs` are excluded as documented pre-existing formatting debt. Set `VALIDATE_RUSTFMT_BASE` to a git ref to check that range (`ref...HEAD`) instead of the working tree. |
| `clippy` | `cargo clippy --offline --all-targets -- -D warnings` | Warnings are errors. |
| `cargo-test` | `cargo test --offline --bin cumo -- --test-threads=1` | Ordinary suite only; ignored tests stay excluded. |
| `node-syntax` | `node --check` on each `ui/*.js` and `tests/*.cjs` | Syntax only; no execution of those scripts. |
| `ui-contract` | `node tests/ui_contract.cjs` | 77-view UI contract. |
| `web-fixtures` | `node tools/build-web-browser-fixtures.cjs "$CUMO_WEB_FRAMEWORK_FIXTURES"` then `cargo test --offline --bin cumo web_scanner -- --include-ignored --test-threads=1` | Optional. Runs only when `CUMO_WEB_FRAMEWORK_FIXTURES` is set (and not skipped). |
| `poc-rules` | `python3 tools/generate_poc_rules.py --check` | Runs only when the script exists. |

The first failure prints its summary line and `VALIDATE_FAILED`, then exits
non-zero. Later steps do not run.

## Environment flags

Every step is skippable. A non-empty value enables the skip.

| Flag | Skips |
| --- | --- |
| `VALIDATE_SKIP_FMT` | `fmt` |
| `VALIDATE_SKIP_CLIPPY` | `clippy` |
| `VALIDATE_SKIP_CARGO` | `fmt` and `cargo-test` (Rust toolchain stages other than Clippy) |
| `VALIDATE_SKIP_TEST` | `cargo-test` |
| `VALIDATE_SKIP_NODE` | `node-syntax` and `ui-contract` |
| `VALIDATE_SKIP_UI_CONTRACT` | `ui-contract` |
| `VALIDATE_SKIP_WEB_FIXTURES` | `web-fixtures` |
| `VALIDATE_SKIP_POC_RULES` | `poc-rules` |

Other inputs:

| Variable | Effect |
| --- | --- |
| `CUMO_WEB_FRAMEWORK_FIXTURES` | Selects the optional fixture stage and is passed through to the `web_scanner` tests. Rebuild the bundles first with `npm ci --prefix tests/fixtures/web-browser --ignore-scripts` when the Node fixture packages are not already installed (this prep step is **not** run by `validate.sh`). |
| `VALIDATE_RUSTFMT_BASE` | Git ref for the `fmt` changed-file set (`ref...HEAD`). Without it, the set is the working tree versus HEAD (staged, unstaged, and untracked). |
| `VALIDATE_FORCE_FAIL` | Test hook. When set to a step id (`fmt`, `clippy`, `cargo-test`, `node-syntax`, `ui-contract`, `web-fixtures`, `poc-rules`), that step fails immediately with `FAIL (VALIDATE_FORCE_FAIL)`. Used by `tests/validation_runner.cjs`. |

Fast offline check of the runner itself (skips Rust stages and Node stages):

```sh
VALIDATE_SKIP_CARGO=1 VALIDATE_SKIP_CLIPPY=1 VALIDATE_SKIP_NODE=1 bash tools/validate.sh
node tests/validation_runner.cjs
```

## Offline guarantee

* Cargo stages pass `--offline`; they do not fetch crates or update the lockfile.
* `node --check`, `node tests/ui_contract.cjs`, `rustfmt`, and
  `python3 tools/generate_poc_rules.py --check` are local file operations.
* The fixture stage builds bundles from already-installed
  `tests/fixtures/web-browser/node_modules`; it does not install packages.
* The runner contains no `curl`, `wget`, `npm install`, or other network or
  package-install invocation, and no path outside the repository.
* No scan worker is started. No target, credential, or PoC payload is sent.

## CI wiring (vendor-agnostic)

Wire the runner as a single job step. Cache the Cargo registry/target and the
Node fixture `node_modules` if the platform supports caches; no step requires
network after those are present.

```yaml
# Example shape only — adapt to the CI system in use.
steps:
  - name: Validate
    run: |
      # Optional when checking a branch against its base:
      #   export VALIDATE_RUSTFMT_BASE=origin/main
      bash tools/validate.sh
    env:
      # Optional fixture-gated stage (needs the prepared fixture tree):
      # CUMO_WEB_FRAMEWORK_FIXTURES: /tmp/cumo-web-framework-fixtures
      CARGO_NET_OFFLINE: "true"
```

Self-test of the runner contract (fast; skips cargo/clippy/node stages):

```yaml
  - name: Validate runner contract
    run: node tests/validation_runner.cjs
```

## Limits

* The runner executes **no live scan** and contacts **no external host**.
* Ignored Rust tests (environment-dependent fixtures) are not executed by
  `cargo-test`; use the documented explicit selections in
  [VALIDATION.md](VALIDATION.md) when those fixtures are available.
* Playwright browser suites are not part of this runner; they remain
  opt-in local checks as recorded in [VALIDATION.md](VALIDATION.md).
* A green `VALIDATE_OK` is a static/test quality gate, not a security
  assessment result and not a release-parity claim.