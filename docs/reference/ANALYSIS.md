> Historical Linux-artifact investigation. This is not the currently supplied Windows reference distribution. See [WINDOWS-ANALYSIS.md](WINDOWS-ANALYSIS.md) and [current feature comparison](FEATURE-COMPARISON.html) for this task.

# reference product 2.9.32 artifact investigation

## Scope and provenance

Target: `../reference-linux-x64-2.9.32`, inspected on 2026-10-15. The directory contains 134 files. The original files were read only; `original-manifest.json` records SHA-256 hashes so preservation can be verified. Temporary extraction and execution used `/tmp/reference-inspection`, not the original directory.

Primary sources:

- `resources/app.asar/package.json`: reference product 2.9.32, Beta, renderer/main entry points, dependencies and proprietary package license.
- `dist/electron/main.js` and `js/renderer.js` within the ASAR: Electron entry, route labels, UI dispatch, engine-facing paths and local AI task storage identifiers.
- `dist/electron/static/core/nodeJs/{scan,poc,common}.js`: scanning, PoC and common integration modules.
- `js/8563.js`: application chrome, navigation, license tiers, extension actions and toolbar features.
- `js/8763.js`: scan configuration, exclusions, port combinations, periodic tasks, FOFA import, scan modes and brute-force option labels.
- `js/{5209,1588}.js`: batch/single vulnerability scan dialogs and completion preconditions.
- `js/9117.js`, `scan_report.html`, `reportTemp/docReport`: report asset/risk views and templates.
- `js/6275.js`: embedded localization JSON. Inert string decoding recovered catalogs containing up to 676 top-level keys, including asset classification, settings and help/history text. Catalog help counts are not treated as current functional measurements.
- `config/config.json`: nine port presets, network/engine flags, server address, scan modes, theme definitions, FOFA/proxy/AI configuration keys. No credential values were copied into the replacement.
- `golib/reference-cmd-linux -h`: copied executable's help, obtained without starting a scan. Startup logs and available CLI switches are runtime evidence of that executable's own declarations, not successful scan verification.

No original unbundled project, build configuration, source maps, README or changelog was found in the application files extracted outside `node_modules`. Most application JavaScript is bundled and obfuscated. This investigation does not establish that every hidden/license-restricted feature has been recovered.

## REA MCP use

`analyze_javascript_application` inspected the ASAR inventory and selected exact source files as inert text. The source identity is SHA-256 `d1440fe534503fac764cd699c6b34aecdfdbe898375e00f5bbbfcf6e9ffd4300`.

- First selected-source pass: main, renderer and three core modules. Five files, 664,397 text bytes, 96,706 visited AST nodes, 418 static findings and 40 recovered modules; no parse failures.
- Second pass: navigation, scan form, report and single/batch scan chunks. Five files, 582,148 text bytes, 58,976 visited AST nodes and 19 static findings; no parse failures.
- Machine-readable Evidence is retained in `rea-static-evidence.json` and `rea-screen-evidence.json`, including evidence IDs, parameters, limitations and coverage.
- Each pass deliberately limits semantic graph retention to 5,000 nodes overall and 1,000 per source; the results explicitly report partial/truncated semantic coverage. The complete package inventory contains 8,010 relevant files, most dependencies/unselected sources. Static call candidates do not establish runtime reachability.
- `recover_javascript_sources` was attempted. REA returned `capability_unavailable` because its Wakaru provider was not installed. No recovery tool was downloaded or target bootstrap executed. Separate literal decoding read string contents only.

The REA results contain no live browser capture. Electron startup on the temporary distribution copy failed with `sandbox_host_linux.cc ... shutdown: Operation not permitted`. Chromium startup also failed at a forbidden socket operation. An independent Python socket probe confirmed `EPERM` even for loopback sockets. No original GUI screen, dialog interaction or live vulnerability scan is claimed as observed.

## Purpose and architecture

reference product discovers network assets, identifies protocols/products, correlates vulnerability/PoC information and supports assessment/reporting workflows.

The distribution combines:

1. Electron/Chromium shell and Vue/Element-style renderer bundles, CSS, icon fonts and image assets.
2. Node integration modules for engine lifecycle, task operations, PoCs, common helpers, licenses and package handling.
3. A separate 72,618,048-byte Go engine, `golib/reference-cmd-linux`, with HTTP/API and agent modes. The default bind declared by its help is `127.0.0.1:8361`.
4. Configuration, task/result/log/temp directories, report templates, password dictionaries, extension directories and exploit/bypass directories.
5. Local SQLite usage indicated by `extensionDB.sqlite3`, engine `-dsn` options and `ai_analysis.sqlite3` identifiers. The AI store names include tasks, analysis results, feature IDs, status and log records.

The supplied `data/task` directory and `golib/exploits` catalog are empty. The copied engine reported missing product/catalog directories during help initialization. Its startup claims support for 373 protocols and 854 ports, but this was not validated by scanning. A complete operational PoC/product database must not be inferred from UI labels or those counts.

## Reconstructed screen families

These are static UI/code observations, not screenshots.

- Main shell: Scan, Asset, Vulnerability, Report; new scan, task history, server management, Web Finder, PoC management, single/batch scan, network structure, extension/background operations, vulnerability update and event log actions.
- Scan dialog: name, IP/domain scope, exclusions, TCP/UDP custom ports/protocols, port combinations/groups, preset choices, FOFA imports, Assets First/simultaneous/Speed modes, general/web/application/selected PoCs, brute force, periodic tasks and append-target/append-port choices.
- Scan status/results: task state, progress, start/stop/pause/resume, asset/risk summaries, report generation, history and result import/export.
- Assets: host/port/protocol/banner, MAC, components, products/vendors, hardware/software and layer/category classification; query/search/filter and per-IP profile/collection details.
- Vulnerabilities: severity, risk addresses, PoC linkage, descriptions, disclosure/reference/solution fields, detail/evidence, single/batch detection and advanced/license-gated actions.
- Web Finder: website/server/title evidence, related assets, screenshot/FID feature grouping and extension entry points.
- Network structure: network diagram and associated asset/result navigation.
- PoCs: catalog/detail, user PoCs, import/export, creation/edit/debug/run and vulnerability catalog updates; related exploit and dictionary resources.
- Reports: task/asset/risk summary, custom report details/templates, exports and PDF-oriented layout controls.
- Settings: scan/asset/advanced behavior, modes, tags, themes, extensions, system monitor, remote server/proxy/FOFA and LLM provider configuration.
- AI task center: asset analysis, scan parameter recommendation, evidence analysis and PoC optimization labels; persisted task/result state.
- Account/services: sign-in/out, license activation/import and edition-specific entitlements; updates and extension marketplace/rating/sorting.

## Original feature families from configuration and engine help

- Discovery: pcap or socket TCP/UDP mode, interface selection, randomized scan order, rate/concurrency, ping/aliveness checks, ICMP/IPv6 flags, printer avoidance, mDNS/UPnP and deep analysis.
- Identification: protocol/service/product/version/banner information, multiple asset layers/types, user rules, crawler, screenshot/RDP screenshot and host extraction.
- Scoping: targets, blacklist, arbitrary ports and port presets, fast host-list mode, additional scans and task/subtask groups.
- Assessment: general/brute/web/application/selected PoCs, scanvul/rescan/runPoc/checkRules/genPoc modes, scan versus exploit operations, CVE/CNVD metadata and custom PoC paths.
- Data/services: task/API/agent modes, SQLite/MySQL DSNs, export modes, TLS API serving, API auth, WebSocket agent endpoints, remote service management and proxies.
- Connected enrichment: FOFA domain import, subdomain/OSINT enumeration, cloud engine options, updates, licensing and AI provider workflows.

The presence of an option or label establishes advertised/configurable intent only. Licensing, missing catalogs, unavailable services and environment restrictions may prevent actual execution.

## User flows retained or narrowed

1. Original: choose scan scope/settings → scan → asset/protocol/product inventory. Replacement: validated IPv4/domain/CIDR/ranges/exclusions/TCP settings → bounded Rust scan → observed services and explicit identification hints.
2. Original: scan/assets → general or selected single/batch PoC scan → vulnerability/evidence view. Replacement: opt-in exposure rules during discovery → evidence/review states. Original CVE/PoC verification is missing, clearly labeled.
3. Original: task history → import/open prior scan → review/export. Replacement: persistent task history and reference product Rust JSON import → asset/finding review → JSON/CSV/HTML export. Original file compatibility is missing.
4. Original: asset results → Web Finder or network diagram. Replacement: HTTP/HTTPS endpoint list and logical host-membership map. Screenshots, FID and actual network topology are missing.
5. Original: periodic task/configuration → queued/background execution. Replacement: one-time schedule and bounded queue with pause/resume/stop. Recurrence, append behavior and multiple active tasks are missing.
6. Original: report configuration → branded document export. Replacement: scoped self-contained HTML and CSV; PDF via browser printing. Original document formats/templates are missing.

The independent project's coverage is intentionally stated at feature level rather than asserting binary/API equivalence. No original executable, dictionary, image, bundled source or database is embedded in the new application.
