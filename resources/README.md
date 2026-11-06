# Bundled data

Production data used by Cumo:

- `exposure-rules.json` — export compatibility fixture for the 62 built-in evidence checks (runtime definitions live in `src/builtin_rules.rs`).
- `custom-rule-example.json` — importable passive custom-rule examples for the workbench.
- `dictionaries/` — bundled credential dictionary profiles.
- `cumo-reference-inventory.json` — embedded reference inventory for the unified rule catalog; runtime data is kept outside the optional documentation tree.
- `cumo-reference-rules.json` — inert recovered rule catalog served by `/api/reference-rules` and used to regenerate typed PoC definitions.
- `cumo-go-callback-overrides.json` — offline generation overlay for `tools/generate_poc_rules.py`.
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
python3 tools/generate_poc_rules.py --check
```

Original authorship and licensing remain with the recovered catalog authors. Cumo's AGPL-3.0-only license does not relicense imported third-party data.
