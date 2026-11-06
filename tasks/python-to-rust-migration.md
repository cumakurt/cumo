# Python removal and README reconciliation

Scope: preserve existing product behavior while replacing project-owned Python tooling and fixtures with Rust. Third-party analysis inputs under `in/` are outside the application source. The product engine is already Rust; remaining Python is in development tools, CLI smoke tests and local protocol fixtures.

- [x] Add an integrated Rust developer-tool entry point with existing dependencies only.
- [x] Port PoC generation, brute-cohort generation, behavior inventory and remaining-work planning; verify deterministic output and manual-note preservation.
- [x] Port native validation runner and process-ownership contracts.
- [x] Port CLI smoke checks and installer regression tests.
- [x] Replace standalone and embedded Python protocol fixtures and sandbox probes with Rust equivalents.
- [x] Update all callers, scripts and generated provenance; remove Python files only after equivalent verification.
- [x] Rewrite English and Turkish READMEs against the resulting code, defaults, modules, actual limits and existing documentation links.
- [x] Check for remaining executable Python dependencies, generated drift, broken links and integration regressions.

## Replacement map

| Removed Python | Rust replacement |
|---|---|
| `tools/build-behavior-inventory.py` | `cumo-dev build-behavior-inventory --source DIR` |
| `tools/build-remaining-work-plan.py` | `cumo-dev build-work-plan` |
| `tools/gen-brute-cohort.py` | `cumo-dev generate-brute-cohort` |
| `tools/generate_poc_rules.py` | `cumo-dev generate-poc-rules` |
| `tools/validate-native.py` | `cumo-dev validate-native` |
| `tests/*_cli_smoke.py` | `cumo-dev smoke <contract>` with `tests/contracts/*.json` |
| `tests/installer_update.py` | `cumo-dev installer-test` |
| `tests/native_validation_runner_test.py` | `cumo-dev process-contract` |
| `tests/native_work_plan_test.py` | `cumo-dev build-work-plan` regression coverage |
| `tests/fixtures/native_mssql_peer.py` | `cumo-dev fixture-tds` |
| `tests/helpers/native_smb_private_fixture.py` | `cumo-dev fixture-smb` |
| `tests/auxiliary_arp_lab.py` | `cumo-dev fixture-arp` |
| `tests/nuclei_smoke.py` | `cumo-dev nuclei-smoke` |

## Verification performed

- `cargo test --offline --bin cumo -- --test-threads=1`: 2838 passed, 0 failed, 83 ignored.
- `cargo clippy --offline --bin cumo -- -D warnings`: clean.
- `rustfmt --check --edition 2024 --config skip_children=true` on every changed first-party file.
- `cumo-dev generate-poc-rules --check`: 1096 typed rule definitions verified.
- `cumo-dev generate-brute-cohort --check`: 74 credential specifications verified.
- `cumo-dev smoke web_scanner`: offline contract preview, limits and restart contracts passed.
- `cumo-dev installer-test`: eight installer/update regressions passed.
- `cumo-dev build-work-plan`: manual progress preserved.
- `find . -name '*.py'` outside `target/`: no matches; empty `__pycache__` directories removed.
