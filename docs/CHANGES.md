# Historical change log

This file is a short historical note for earlier port and validation work.
For the **current** Cumo capability matrix, use [FEATURES.md](FEATURES.md),
[OPERATIONS.md](OPERATIONS.md), [ASSURANCE.md](ASSURANCE.md) and
[ADVANCED-DISCOVERY.md](ADVANCED-DISCOVERY.md).

## Rule runtime

Typed Rust definitions live in `src/builtin_rules.rs`, `src/poc.rs` and
`src/poc_rules.rs` (generated chunks). Offline regeneration:

```sh
python3 tools/generate_poc_rules.py --check
```

Source catalogs used for regeneration and the inert reference viewer:

- `resources/cumo-reference-rules.json`
- `resources/cumo-go-callback-overrides.json`
- `docs/reference/cumo-reference-inventory.json`

See [RULE-WORKBENCH.md](RULE-WORKBENCH.md) and [VALIDATION.md](VALIDATION.md).
