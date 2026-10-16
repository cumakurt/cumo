# Rule workbench

Cumo retains its Rust engine and embedded HTML/CSS/JavaScript interface. The rule workbench extends the existing architecture without a frontend framework, package manager, CDN or new application dependency.

## Custom rules

Open **Exposure rules → Edit custom library**. Load `resources/custom-rule-example.json`, edit its draft, optionally evaluate a rule against an offline service sample, then save. Importing a file only loads a draft; saving replaces the workspace's custom library. Export saved library downloads the importable version-1 format. Export active catalog includes bundled rules for inspection and is not an importable custom library.

Documents have `version: 1` and a `rules` array. Each rule uses the `ExposureRule` schema in `src/vulnerability.rs`. IDs start with `custom-`, remain unique, and cannot shadow bundled IDs. Libraries allow at most 128 entries and 1 MiB on import. Text fields, matcher lists, ports, statuses and header names have explicit bounds. Unknown fields and executable/request matchers are rejected.

Supported passive matchers are `port`, `verified_service`, `header_present`, `header_equals`, `header_tokens`, `header_missing`, `cookie_missing`, `http_status`, `evidence_prefix`, `version_header`, `framing_missing`, `cookie_none_insecure`, `basic_cleartext`, `cleartext_web`, `ssh_legacy`, `smtp_no_starttls`, `legacy_tls` and `rdp_non_nla`. They inspect recorded observations; none sends a request. A match remains an exposure observation, not proof of exploitability.

The offline validator accepts a zero-based rule index, a host label and service JSON. Required service fields are `port`, `protocol`, `name`, `evidence`, and `basis`; optional fingerprint/web data follows the normal `Service` schema. HTTP matchers require coherent recorded page URL/status/header evidence, as used by the scanner. Merely setting a port or service name does not establish a verified protocol or HTTP response.

New tasks snapshot the custom definitions at creation. Subsequent library edits do not change those tasks or reruns. Replacement is blocked while tasks are queued/running/paused or a worker is draining. When vulnerability scanning is enabled on a task (the default), new tasks and reruns evaluate every supported built-in evidence rule and validated workspace passive rule. Individual rule selection is not offered. Legacy rule selection fields remain accepted for import compatibility.

Task JSON backups include the current custom library and per-task definitions. Import merges identical current-library IDs, rejects differing definitions for the same current-library ID, validates snapshots, and never starts imported tasks. Older version-1 task exports remain supported.

## Compiled Rust phases and local runner

All 53 bundled executable checks are typed Rust source definitions. The recovered catalog is also translated into 1,096 typed Rust rule constructors (`src/poc_rules.rs` and 35 chunks). Supported request/response programs run through `src/poc.rs`; the original JSON is not a runtime interpreter input. The constructors use neutral Cumo IDs/names, and forbidden brand-dependent functional operands are rejected with explicit reasons.

There are 566 portable scan phases and 56 portable exploit phases, including 31 native scan callback ports. AND/OR groups and status/body/header comparisons support equality, inequality, contains, not-contains and starts-with. Nonempty dynamic assignments, templates, regex, missing original callbacks, BruteForce/NetTest/RemoteExec and absent phases are explicitly unsupported. Structural support is separate from live product validation.

Use the **Rust rule runtime** panel to load/filter capabilities, inspect typed structures and choose a local fixture runner. The phase selector disables unsupported/disabled phases; an explicit Run submits the selected phase. Only literal loopback HTTP(S) origins are accepted. No original PoC runs automatically in normal scans. The native Rust transport uses TCP/OpenSSL, a singleton run gate, 32 steps, 15 seconds overall, bounded I/O, 128 KiB requests, 1 MiB responses and at most three same-origin redirects. It rejects ambiguous framing, different Host headers, external redirects and unsupported encoding/framing. HTTPS requires trust. Trace output contains statuses/match decisions, not response bodies/cookies/passwords.

Result statuses are `matched`, `not_matched`, `unsupported` or `error`; only a completed matched predicate is a match. A failed connection is an error, never a negative or a success. Parser/evaluator fixtures are not real vulnerable-product execution.

Additional API routes:

- `GET /api/poc-rules`: actual compiled capability summary and per-phase reasons.
- `GET /api/poc-rules/{index}`: typed Rust definition.
- `POST /api/poc-rules/evaluate`: `{index, phase, responses:[{code,body,head}]}` for offline evaluation.
- `POST /api/poc-rules/run`: `{index, phase, target}` for an explicit loopback fixture; no state mutation or automatic rescan.

## Reference catalog

The Rule Workbench **Load catalog** action loads one normalized searchable list containing 55 mandatory evidence checks, all 1,522 recovered source records, declared dependencies, and Rust phase support status. The source inventory includes duplicate records, opaque containers and unrecovered Go metadata. Unsupported and exploit phases are marked as unavailable for automatic scans.

The reference format is deliberately distinct from the custom-rule format. The reference viewer retains original requests/metadata as provenance. Supported compiled Rust phases are exposed separately in the runtime panel; unsupported expressions and callbacks remain unavailable. Seventeen source records map to limited independent Cumo probes; that does not establish original PoC parity. The per-example table and JSON include explicit reasons and dependencies for every record.

## API

- `GET /api/rules`: combined bundled/custom executable evidence catalog.
- `GET /api/rules/export`: importable current custom library.
- `POST /api/rules/import`: replace custom library with a version-1 document; atomic on validation/save failure.
- `POST /api/rules/validate`: `{rule, service, host}`; returns `valid`, `mode: offline-evidence-only`, `matched` and `findings` without persisting state or performing network work. An invalid request returns an explicit error.
- `GET /api/reference-rules`: metadata wrapper with `rules`, `count`, source identity and inert execution status.
- `GET /api/reference-inventory`: summary and per-source records.

HTTP mutations use the existing same-origin and `X-Cumo-Token` checks. The existing `--stdio` API can evaluate the same requests without opening sockets or starting a scheduler.
