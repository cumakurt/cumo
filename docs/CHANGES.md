# Changes for the supplied Windows Goby reference

This file is a **historical port log** for the Windows Goby reference work.
It records what that migration delivered and what remained absent at the time.
For the **current** Cumo capability matrix, use [FEATURES.md](FEATURES.md),
[OPERATIONS.md](OPERATIONS.md), [ASSURANCE.md](ASSURANCE.md) and
[ADVANCED-DISCOVERY.md](ADVANCED-DISCOVERY.md). Built-in exposure checks are now
**55** (Apache server-status and Spring environment-metadata were added after
the 53-check port described below).

All implementation and report changes are under Cumo. Every Goby source file matches the recorded SHA-256 manifest; its runtime attempt used a separate temporary copy.

## Analysis and results

- [Current analysis](reference/WINDOWS-ANALYSIS.md): actual Windows package, REA evidence, modules/flows/configuration/integrations, recovery boundaries and runtime failure.
- [Feature comparison](reference/FEATURE-COMPARISON.html): feature-level Goby/Cumo comparison with implementation and validation limits.
- [Per-example comparison](reference/goby-windows-examples.html): all 1,522 source records, correspondence, dependencies/reasons and independent fixture status. The linked JSON contains complete metadata.
- [Validation](VALIDATION.md): exact current build/test results and environment failures.
- [Usage/API guide](RULE-WORKBENCH.md): rule editor, formats, offline validation, task backups and runtime instructions.

Full original Goby parity has not been achieved. At the time of this port log, proprietary fingerprint/PoC runtimes, arbitrary Go callbacks and exploit expressions, opaque `.poc` execution, HTTP form authentication, remote engines, extension marketplace and original proprietary task/DOCX formats remained absent. Later Cumo work added local HTTP(S) proxy for web/Nuclei probes, Linux interface bind, printer exclusion, append/merge scan, branded HTML/PDF covers, UDP/ICMP/IPv6/URL/mDNS discovery (with documented limits), FOFA staging, local Operations recurring monitors and Assurance controls; those must not be read as absent from current Cumo and are not original Goby product surface. The comparison table distinguishes source-backed reference features from Cumo implementation. Unavailable proprietary semantics, missing isolated product fixtures and sandbox socket/browser restrictions still prevent declaring full original-example validation.

## Final Rust rule port

The later user instruction expanded the port beyond an inert catalog and then limited it to suitable/permitted rules. At completion of that pass, **53** independent definitions lived in `src/builtin_rules.rs` (the tree now has **62**). `src/poc.rs`, `src/poc_rules.rs` and 35 generated chunks implement 1,096 typed constructors, with 566 supported scan phases and 56 supported exploit phases. Thirty-one real native scan callbacks were translated. Unsupported phases are blocked with exact reasons. Generated runtime rule files and serialized typed definitions contain no prohibited original brand expression.

`src/poc_transport.rs` provides bounded native TCP/OpenSSL HTTP(S) execution for explicitly selected loopback fixtures. `src/poc_callback_tests.rs` verifies each of the 31 callback ports against source-derived requests/predicates. The API and UI expose actual compiled capabilities, typed definitions, offline response evaluation and local fixture run results. Original PoCs do not run automatically during discovery. The original sandbox could not exercise live loopback sockets; a later host campaign recorded in [VALIDATION.md](VALIDATION.md) passed those fixtures. Full original Goby parity remains unachieved.

`tools/generate_poc_rules.py`, callback inventory/generation tools, `resources/goby-go-callback-overrides.json` (generation input only), `docs/reference/rust-phase-coverage.json`, `GO-CALLBACKS.md` and per-source callback/opaque analyses document reproducibility and exact boundaries. The final compiled API smoke is recorded in `docs/reference/current-rust-api-smoke.json`.

## Application files

- `src/rules.rs` (new): bounded version-1 passive rule validation/import/export and combined ID selection.
- `src/vulnerability.rs`: custom rules reuse the observation matcher; at port time all 53 bundled rules had positive/negative offline fixtures (now 62).
- `src/model.rs`: workspace custom library and immutable per-task custom definitions; backwards-compatible defaults.
- `src/store.rs`: validate persisted libraries/task definitions before use.
- `src/scanner.rs`: use task rule definitions and preserve normal discovery/analysis flow.
- `src/api.rs`: combined catalog, custom import/export/offline evaluation, current reference/inventory endpoints, library guards and portable task backup/import with atomic conflict rejection; integration tests.
- `src/main.rs`: register Rust rule module.
- `src/report.rs`: existing report test fixture includes the new task field; report behavior unchanged.
- `ui/app.js`: modern rule workbench, custom JSON editor/validator, searchable/paged reference catalog, per-source verification/dependencies, inventory exports and portable backups.
- `ui/style.css`: workbench summaries/editor/inventory presentation and responsive layout.
- `tests/ui_contract.cjs`: populated reference/custom workbench, disabled-default selection, escaping and backup coverage; corrected old report contract to use the existing backend download flow.
- `build.rs`: source archive includes new tooling and all newly embedded inventory sources.

## Data, tooling and documentation

- `resources/goby-windows-rules.json` (new): 1,096 unique current reference JSON structures, inert and retaining third-party authorship/license.
- `resources/custom-rule-example.json` (new): two independently implemented importable passive examples.
- `tools/inventory_goby.py` and `tools/test_inventory_goby.py` (new): reproducible read-only recovery, correspondence, coverage and source-preservation tests.
- `docs/reference/goby-windows-{manifest,inventory}.json`, `goby-windows-examples.html`, `feature-comparison.json`, `FEATURE-COMPARISON.html`, `WINDOWS-ANALYSIS.md` (new): complete current analysis outputs.
- `docs/reference/rea-current-{focused,go}.json`, `current-runtime-attempt.json` (new): actual current-tool evidence and startup outcome.
- `README.md`, `resources/README.md`, `docs/FEATURES.md`, `docs/VALIDATION.md`, `docs/RULE-WORKBENCH.md`, this file: usage, provenance and exact limits.
- Historical Linux analysis files receive an explicit historical-artifact notice. The prior validation record is retained in `docs/reference/VALIDATION-HISTORY.md`.

The existing Rust + embedded HTML/CSS/JavaScript architecture is retained, with no new application dependency or framework migration. Rust implements rule behavior, persistence, APIs and scanner integration; existing JavaScript/CSS renders the browser interface.

## Run

From the Cumo directory, build with `cargo build --release --locked`, then run `./target/release/cumo --data-dir ./review-workspace --open`. Open the printed loopback address (default `http://127.0.0.1:8362`). Keep the process running. Existing user workspaces were not opened or scanned during validation.
