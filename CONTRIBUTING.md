# Contributing to Cumo

Cumo is a local network inventory and security assessment workbench written in
Rust, with an embedded HTML/CSS/JS interface. This guide covers the workflow the
repository actually supports; it does not describe a hosted CI pipeline, because
none exists yet.

## Prerequisites

- Linux, Rust **1.94+**, Cargo, a C linker, OpenSSL development libraries.
- `chromium` (or `google-chrome`) for screenshots, browser discovery and PDF.
- Optional: `curl` (HTTP identification), `nuclei` (template matching).
- Node.js only for the offline contract scripts under `tests/`.

```sh
./install.sh --dry-run
cargo build --locked --release --bin cumo
```

## Local validation

The full validation entry point is `tools/validate.sh`. It runs offline and prints exactly
one `VALIDATE_OK` or `VALIDATE_FAILED` line.

```sh
bash tools/validate.sh
```

For a focused scanner regression check, run the following command. Web and TCP/UDP checks use loopback services. SMB starts a temporary Samba share and requires local Samba tools and root or subordinate UID/GID mappings. AD checks the interpretation of synthetic directory evidence. Each run prints its log directory and returns a failure if a named test fails or is missing.

```sh
cargo run --offline --locked --bin cumo-dev -- validate-scanners
```

Individual steps, in the order the gate runs them:

| Step | Command |
|---|---|
| format | `cargo fmt --check` |
| lints | `cargo clippy --all-targets -- -D warnings` |
| tests | `cargo test` (browser tests serialize themselves) |
| node syntax | `node --check` over `ui/*.js` and `tests/*.cjs` |
| UI contract | `node tests/ui_contract.cjs` |
| PoC rules | `cargo run --offline --bin cumo-dev -- generate-poc-rules --check` |

### Browser-dependent tests

Chromium-backed tests share process-wide resources and each browser peaks above
a gigabyte of RSS, so concurrent runs on a loaded machine fail with
`limited`/`unavailable` states. Each browser-backed test therefore takes the
process-wide guard from `chromium::serial_test_guard()` as its first statement.
The default parallel harness is safe; other tests keep running in parallel
around the serialized browser lane.

```sh
cargo test              # parallel, browser tests queue on the guard
cargo test -- --test-threads=1   # fully serial if you prefer
```

Do not remove the guard to gain speed and do not silence a failing browser test;
fix the isolation instead.

### Playwright suites

The `tests/*_browser.cjs` scripts need Playwright. It is not vendored:

```sh
CUMO_PLAYWRIGHT_MODULE=/path/to/playwright node tests/ui_browser.cjs
```

When the module is absent, `tools/validate.sh` reports `web-fixtures skip`.
A skip is not a pass.

## Making a change

1. Read the area you are changing before editing it; prefer the existing pattern.
2. Keep the diff focused. Do not mix refactoring with behaviour changes.
3. Add or update a test that fails before the change and passes after it.
4. Run `bash tools/validate.sh` and, for scope, evidence, credential or browser
   changes, the targeted tests named in the relevant audit record.
5. Update documentation when behaviour, configuration or an interface changes.

## Audit trail

Security-relevant changes are tracked in `docs/audit/`. If your change touches a
finding, update:

- `docs/audit/findings.json` (lifecycle + fix + verification fields),
- `docs/audit/remediation/<ID>/` (finding record, RED/GREEN output, verification),
- `docs/audit/11-remediation-ledger.md`.

Helper scripts live in `scripts/audit/` (see its `README.md`):

```sh
python3 scripts/audit/next_finding.py
python3 scripts/audit/ledger_update.py --check
bash scripts/audit/variant_sweep.sh
bash scripts/audit/gate.sh commit
```

A finding is only `verified_closed` with a `PASS` verification verdict and a
package reference. The ledger tool refuses the transition otherwise.

## Rules that must not be relaxed

- Do not weaken tests: no deleted assertions, no new `#[ignore]`, no loosened
  thresholds without explicit owner approval. `test_weakening_check.py` enforces
  this on staged changes.
- Do not change ground-truth fixtures to make a benchmark pass.
- Do not add SAST suppressions (`nosec`, `nosemgrep`, `eslint-disable`) silently.
- Do not commit credentials, tokens or production connection strings.
- Protected paths (scope gate, audit log, authentication/session, secret
  handling, DB migration, plugin loading) require human review before merge.

## Scope and safety

Only run scans against systems you are authorized to assess. Test fixtures in
this repository bind to `127.0.0.1` and use documentation ranges
(`192.0.2.0/24`); do not introduce tests that reach third-party hosts.

## Commits and releases

- No direct pushes to `main`; changes go through review.
- Keep commit messages specific about the behaviour that changed.
- The project is pre-1.0; there is no changelog file or signed release process
  yet. If you add one, document the command in `README.md`.

## Reporting a security issue in Cumo

See `SECURITY.md`. Do not open a public issue for a defect in the tool itself.
