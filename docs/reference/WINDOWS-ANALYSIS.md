# Supplied Windows reference distribution: fresh investigation

> Follow-up implementation now compiles all 1,096 recovered JSON definitions into typed Rust programs; 566 scan phases and 56 exploit phases currently pass preflight and independent offline evaluation. See `rust-phase-coverage.json` and `GO-CALLBACKS.md`. Source recovery and full functional equivalence remain distinct.

This report concerns the supplied reference distribution in the current workspace. Earlier `ANALYSIS.md`, `RULES-ASSESSMENT.md`, `original-manifest.json` and the 412-object `resources/reference-rules.json` concern a different, older investigated **Linux artifact**. They are historical evidence, not evidence of equivalence with the supplied Windows package.

## Identity and method

The current ASAR's literal `package.json` declares product version **2.0.5**, `cmd_version: v2.0.312_alpha`, `versionType: redteam`, main entry `dist/electron/main.js` and a proprietary product license field. Dependencies include Electron integration, Vue 2, Element UI, Vue Router/Vuex, ECharts, D3/G6, XLSX and sql.js. This is a shipped Electron distribution, not a complete original source repository. Bundled JavaScript can be inspected, but no original project build or complete unobfuscated source was supplied.

The ASAR SHA-256 is `793ac855d30694a5d1f3c618634218aaa8b9967d0bd98c068e69a4a66872e4e1`. The Go engine `golib/cmd.exe` is 72,742,400 bytes with SHA-256 `493eeb2857b24562dd8648d62730c57d2cfaca4e5c091a290f747a7d4e2fbe73`.

REA MCP inspected the current ASAR, rather than substituting the old Linux results. Its retained response is `rea-current-focused.json`, parent evidence `ev_4f77912e9872210feb02028e721540e556de2aa84aee664259f784ef74fd2e27`, summary `ev_ca3bd3beb9d9925ea7da543336171e4363c16946fdc057314c90a5c2a77422fd`. It inventories 17,861 relevant files and analyzes four JavaScript sources / 103,155 text bytes, 29,841 AST nodes, 304 findings and 14 modules, without parse failures. Semantic graph retention is partial/truncated at 5,000 overall / 1,000 per-source nodes; 17,856 unselected entries remain outside that focused pass. Static findings establish declarations and code candidates, not successful live API calls or execution of every feature. An initial unrestricted full-source analysis was canceled without a result; it contributes no claimed coverage. REA `inspect_go_binary` separately identifies Go 1.18.3 in the PE; evidence `ev_0d1bb42a6d912cbce8fa3ada0b9dc1c342e19c11c989562734b2ceee71c4ecf5` is retained in `rea-current-go.json`.

Supplementary inspection used a Python reader for ASAR offsets, inert literal JSON decoding, Go backtick-literal recovery, and bounded plaintext JSON decoding in the PE. No target JavaScript was evaluated. `tools/inventory_reference.py` reproduces rule/PoC extraction without running the reference product or contacting targets. `windows-reference-manifest.json` hashes every reference distribution file before and after that inventory; both sets are equal. Runtime work and build/test evidence for this task are recorded separately by the application implementation pass; this document does not claim that static source inspection observed live reference-product screens.

An actual passive startup was attempted from a complete temporary distribution copy at `/tmp/cumo-reference-runtime-20261015/dist`, through Wine with an isolated temporary prefix. No scan action was requested. Wine terminated with signal 31 (`SIGSYS`, exit -31), produced no output, and no application GUI was observed. `current-runtime-attempt.json` records the attempt. Consequently live reference-product screens and interactive user flows could not be validated in this Linux sandbox. The original reference files were never used as the runtime working copy.

## Modules and flows established by current source

Current `dist/electron/static/core/nodeJs/scan.js` declares helpers for starting/stopping/restarting scans, task history/deletion, progress/statistics, host and asset queries, vulnerability queries, web lists, screenshots, port groups and network interfaces. A source-supported flow is scope/port configuration → task → progress → asset/service detail → vulnerability/PoC detail → export/report. These are reconstructed source flows, not a completed live scan.

The same current helper exposes `exportAssets`, `importAssets`, batch export helpers, `exportExcel`, `savePdf`, user-PoC import/export, `getPOCList`, `getPocs`, `verifyPoc`, `debugPoc`, `debugExp` and `rescanVulnerability`. User-PoC selection is delegated to the engine catalog/list helpers; verification/debug sends rule content and host/vulnerability information to the native engine. Available function names alone do not prove all remote responses or license-gated features work.

Configuration helpers include server host/port/authentication, environment/DNS/proxy, interface, discovery settings, speed mode, port groups, theme, user information and plugin configuration. Integration declarations include FOFA queries, domain walking, crawler URL retrieval, screenshots, server management, proxy checks, extensions and update/license handling. Existing configuration values and credentials were not copied into Cumo.

There are two separate rule families. Identification rules have add/edit/block/delete helpers (`getConfirmedRules`, `getUnconfirmedRules`, `addConfirmedRules`, etc.) and newline-oriented `golib/rules/user/rule.json`. That supplied file exists and is **empty**: no actual identification examples can be migrated from it. Vulnerability/PoC rules use JSON `Name`, product/query/severity metadata, `ScanSteps`, `ExploitSteps`, expression tests, request data and optional Go callbacks. Current `poc.js` declares visual/source synchronization (`syncVis`, `syncEditor`), JSON/Go save helpers, dictionaries and deletion. This establishes an editor/engine interface, not a portable Cumo runtime.

## Complete supplied-file inventory and recovery boundary

`windows-reference-inventory.json` and the searchable `windows-reference-examples.html` record **every supplied external example** plus each recovered embedded object:

- 353 Name-first plaintext JSON objects recovered from the current engine. Recovery searches literal JSON starts, decodes at most 262,144 bytes per candidate, and verifies the exact byte-range digest. This is a lower bound; compressed/other-order/native-only rules can be missed.
- 986 user JSON files: all parse as JSON objects.
- 70 user Go sources: 69 contain recoverable literal `expJson`; one contains invalid JSON. Go imports are recorded per example, including proprietary vendor Go packages. JSON metadata does not recover callback behavior.
- 113 system `.poc` files with `POC ` magic: opaque binary containers, inventoried by filename/size/SHA-256. Their loader/format was not recovered, and no payload was decrypted or executed.

These 1,522 source records yield **1,096 distinct JSON objects** after canonical-content deduplication. Each record points to its catalog index, source hash/offset, historical exact/same-name match, dependency information, executable Cumo subset IDs where justified, status and limitation codes. The primary Cumo inert catalog is `resources/windows-reference-rules.json`; original authorship/license is retained. Original source data is not relicensed under Cumo's AGPL license.

Only **one source record** matches an old 412-object Linux catalog object exactly after canonical JSON normalization. There are 503 same-name source correspondences, including duplicate source appearances. Matching a name is not matching its steps or behavior.

Seventeen source records have a limited correspondence to independent existing Cumo probes (repository/IDE metadata, Docker, Elasticsearch, Druid, Kong, Jira, Django, Redis and Memcached). Their status is `partial_safe_probe_correspondence`, never full PoC parity. They do not execute the original requests/expressions or exploit steps. The compiled Rust layer now provides separate per-phase support and exact unsupported reasons for every recoverable JSON object. Opaque/malformed sources have no invented executable program. `execution_verified` remains false for every original example; independent Cumo fixture results are a separate claim.

The unrecovered Go literal is `golib/exploits/user/Apache Solr Log4j JNDI RCE.go` (see the exact source path in the JSON inventory): `expJson` contains an illegal trailing comma at JSON line 63, column 14. Its source is preserved and inventoried, but it is excluded from the JSON catalog; it was not silently repaired or reported executable.

No external/real target was scanned and no original exploit, credential attack, arbitrary callback, or binary PoC was run by this inventory. Full generic exploit semantics, remaining dynamic callbacks and license/update services remain outside achieved parity. The feature comparison artifact lists those gaps explicitly.

## Cumo additions and interface choice

The existing Rust engine and local HTTP/browser interface are retained. Application behavior is implemented in Rust; the existing HTML/CSS/JavaScript interface is extended to preserve its flows without a framework migration. Cumo now offers a validated version-1 passive-rule JSON library (maximum 128 custom rules), import/export, editing, offline sample evaluation, exact task selection with persistence and immutable per-task definitions, and protection against replacing the library while a queued/active task could still depend on it. These passive rules inspect recorded evidence and do not provide an arbitrary exploit runtime.

The primary reference API now uses the current 1,096-object Windows catalog. Search, bounded paging, detail inspection and export make the reference examples reviewable. The older 412-object catalog remains historical evidence. Inventory mapping and validation distinguish an inert transferred example, an independent executable probe, and successful validation; they are not reported as interchangeable.

The implementation pass reports positive/negative offline fixture coverage for all 53 independent exposure checks. The new typed Rust rule layer additionally has 622 portable phases (566 scan / 56 exploit), compared with an independent DSL evaluator across four observations per phase: 2,488 successful comparisons. All 1,096 definitions exist in Rust; a generated definition with preflight problems is explicitly unsupported rather than executable. The 31 source-native fixed HTTP scan callbacks passed their individual compiled Rust request/positive/negative fixture tests and replace their original metadata placeholders, while 30 nil-scan Go wrappers use the declarative definition. Nine dynamic Go scan callbacks and native exploit callback gaps are documented individually in `GO-CALLBACKS.md`. API integration verifies import/evaluation/selection and library-mutation constraints. Full suite, release build and environment-blocked runtime test outcomes belong in `../VALIDATION.md`; in this sandbox TCP socket creation returns `EPERM`, and Chromium pipe/PDF failures prevent those runtime checks from passing. No blocked test should be treated as successful live validation.

## Reproduce the evidence checks

From the workspace root:

```sh
python3 cumo/tools/inventory_reference.py
python3 cumo/tools/inventory_go_callbacks.py
python3 -m unittest discover -s cumo/tools -p 'test_*inventory*.py' -v
```

Ten source/inventory tests verify exhaustive external-file mapping, exact embedded ranges/catalog links, valid independent Cumo subset IDs/no original execution claims, complete reference manifest preservation, source callback translation/boundaries, and exact matching of inventory phase statuses to actual Rust preflight evidence. Inventory regeneration writes only Cumo files. It does not launch targets or validate exploit behavior.

## Final execution boundary

The user narrowed the requested port to suitable/permitted rules. All 1,096 recovered definitions have typed Rust constructors, with 566 scan and 56 exploit phases passing structural preflight and offline predicate comparison. The UI exposes those supported phases through a separate explicit loopback fixture runner. The transport is native Rust TCP/OpenSSL, with fixed-request preflight, a single-run gate, 32 steps, 15 seconds, bounded I/O, a pinned literal loopback origin and same-origin redirect limits. Original PoCs are not automatically selected by normal discovery. Live network success remains unverified in this sandbox. Unsupported phases, disabled sources, opaque containers and malformed metadata are never presented as successfully executed.

Ported Rust rule files and serialized typed definitions use neutral Cumo identifiers and were checked for absence of the original brand expression, as requested. Six records with functional operands dependent on that literal are blocked; original provenance evidence is retained separately rather than silently changed.
