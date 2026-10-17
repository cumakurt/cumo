# Bundled data

Production data used by Cumo:

- `exposure-rules.json` — export compatibility fixture for the 62 built-in evidence checks (runtime definitions live in `src/builtin_rules.rs`).
- `custom-rule-example.json` — importable passive custom-rule examples for the workbench.
- `dictionaries/` — bundled credential dictionary profiles.
- `cumo-reference-rules.json` — inert recovered rule catalog served by `/api/reference-rules` and used to regenerate typed PoC definitions.
- `cumo-go-callback-overrides.json` — offline generation overlay for `tools/generate_poc_rules.py`.

Typed rule behavior is Rust source under `src/poc.rs` / `src/poc_rules.rs`. Regenerate with:

```sh
python3 tools/generate_poc_rules.py --check
```

Original authorship and licensing remain with the recovered catalog authors. Cumo's AGPL-3.0-only license does not relicense imported third-party data.
