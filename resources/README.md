# Reference rule data

`windows-reference-rules.json` is the current primary inert catalog: 1,096 canonical-content-deduplicated JSON objects from the supplied Windows distribution. Source files and engine byte ranges are mapped in `docs/reference/windows-reference-inventory.json` (1,522 source records). `tools/inventory_reference.py` reproduces extraction without executing target code. Opaque `.poc` files remain metadata only; Go callbacks are not compiled or invoked.

`reference-rules.json` preserves the historical 412-object Linux catalog and is retained for provenance/comparison. It is not evidence for the current Windows package. See `docs/reference/WINDOWS-ANALYSIS.md` for current identity and limitations.

All original JSON is inert, untrusted reference data. Cumo does not execute its requests, exploit steps, brute-force definitions, callbacks or expressions. The independently executable catalog remains `exposure-rules.json`; custom Cumo passive rules use the different version-1 format illustrated in `custom-rule-example.json`.

Original authorship and licensing remain with the reference product's authors. Cumo's AGPL-3.0-only license does not relicense imported third-party data. Existing historical source identity/offsets are retained in `docs/reference/embedded-rule-metadata.json`.

## Compiled rule definitions

Production rule behavior is Rust source: `src/builtin_rules.rs`, `src/poc.rs`, `src/poc_rules.rs` and the generated typed chunks. The original JSON catalog and callback overlay are offline generation/provenance inputs; production does not parse them to execute rules. Supported phases are run explicitly through the separate local fixture runtime; raw reference viewer data is never executed. Full per-phase support/blockers live in `docs/reference/rust-phase-coverage.json`.
