# Bundled data

Production data used by Cumo:

- `exposure-rules.json` — export compatibility fixture for the 62 built-in evidence checks (runtime definitions live in `src/builtin_rules.rs`).
- `custom-rule-example.json` — importable passive custom-rule examples for the workbench.
- `dictionaries/` — bundled credential dictionary profiles.
- `manufacturer-defaults.tsv` — vendor/product/model-scoped defaults imported from the DEFAULT catalog database. Regenerate with `python3 tools/import-default-credentials.py [default.db]`. The source data is GPL-3.0-or-later; Cumo's AGPL-3.0-only license does not relicense it.
- `kerberos/test.ccache` — MIT FILE credential cache from a throwaway `CUMO.TEST` realm, used only by the credential-cache parser tests. It holds no real account or key material.
- `cumo-reference-inventory.json` — embedded reference inventory for the unified rule catalog; runtime data is kept outside the optional documentation tree.
- `cumo-reference-rules.json` — inert recovered rule catalog served by `/api/reference-rules` and used to regenerate typed PoC definitions.
- `cumo-go-callback-overrides.json` — offline generation overlay for `cumo-dev generate-poc-rules`.
- `vendor-vulnerability-catalog.json` — factual application/version/vulnerability metadata derived from an operator-supplied vendor database.
- `vendor-version-fingerprints.json` — path/hash tables used only to corroborate a version for an already named application.

Vendor catalog provenance is recorded in each document's `source` block (database SHA-256, counts and per-file digests). Regenerate both files with Cumo itself; no other runtime is required:

```sh
cargo run --offline -- --build-vendor-catalog ../your-vendor-directory
cargo run --offline -- --check-vendor-catalog ../your-vendor-directory
```

The embedded vendor data is third-party factual metadata. Cumo's AGPL-3.0-only license does not relicense it, and no vendor executable check or payload is included.

Typed rule behavior is Rust source under `src/poc.rs` / `src/poc_rules.rs`. Regenerate with:

```sh
cargo run --offline --bin cumo-dev -- generate-poc-rules --check
```

Original authorship and licensing remain with the recovered catalog authors. Cumo's AGPL-3.0-only license does not relicense imported third-party data.

Developer metadata is also inert JSON:

- `native-behavior-mappings.json` stores reviewed coverage bindings, not protocol code.
- `native-brute-cohort.json` and generated `native-brute-bindings.json` describe credential adapters; unsupported backends remain explicit.
- `native-work-plan-overrides.json` supplies reviewed implementation notes.
- `native-validation-groups.json` selects exact ignored Rust tests for optional private fixture groups.
- `tds-fixture-queries.json` contains a fixed read-only allowlist for the independent Rust TDS test peer.

Generators, validation orchestration, installer regressions and protocol peers live in `tools/dev/` and compile as `cumo-dev`. No Python runtime is required. Run `cargo run --offline --bin cumo-dev -- help` for commands. The behavior inventory requires the exact reviewed 619-entry reference directory; a different system installation may lack identifiers and is rejected rather than silently changing coverage.
