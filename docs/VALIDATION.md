## Default port profile and mandatory service identification · 2026-10-28

Implementation, selection rules, provenance and scope limits are documented in
[SCAN-PROFILES.md](SCAN-PROFILES.md). The follow-up completes the requested Default
profile, dependency/conflict handling and required HTTP(S)/RDP/VNC identification;
no follow-up item was deferred.

- `cargo test --offline --bin cumo -- --test-threads=1`: **2,052 passed,
  zero failures, 49 ignored**. Three new ordinary loopback/cancellation tests pass.
- `cargo test --offline --bin cumo scanner::scan_selection_tests -- --include-ignored`:
  **4 passed**, including the new real loopback HTTPS fixture using temporary
  certificates. Automatic HTTP/HTTPS selection and explicit HTTPS URL path scope
  are verified; temporary keys are removed by fixture cleanup.
- `cargo clippy --offline --bin cumo --tests -- -D warnings` passed.
- Changed Rust files passed `rustfmt --check --edition 2024 --config skip_children=true`;
  JavaScript syntax and `git diff --check` passed. The previously documented
  unrelated repository-wide formatter issue remains outside this change.
- UI, analysis, surface and auxiliary-discovery Node contracts passed.
- `scan_selection_browser.cjs`, `native_discovery_browser.cjs`,
  `auxiliary_discovery_browser.cjs` and `safe_browser.cjs` passed. The new suite
  exercises English/Turkish, 1440px/390px, disabled prerequisites, AD/credential
  conflicts, preserved UDP scope, locked FormData fields, mandatory indicators,
  preview/enqueue consistency and expanded advanced-settings overflow. Browser
  target/API traffic is mocked.
- `cargo build --release --locked --offline --target-dir target/auxiliary-discovery-build`
  passed. This writable target directory avoids the pre-existing ownership issue
  of `target/release`; ownership and permissions were not changed.
- Against that release binary, `scan_selection_cli_smoke.py`,
  `auxiliary_discovery_cli_smoke.py` and `native_discovery_cli_smoke.py` passed.
  Default preview counts 1,000 TCP + 64 UDP progress units; options survive restart;
  incompatible requests and unsupported detection-off switches are rejected.
  Stdio smoke tests start no scan workers and send no target probes.

## Auxiliary discovery integration · 2026-10-28

Approved implementation items P1–P12 are mapped to their files, behavior and
limits in [AUXILIARY-DISCOVERY-PLAN.md](AUXILIARY-DISCOVERY-PLAN.md).

- Baseline: `cargo test --offline --bin cumo -- --test-threads=1` — 2,023 passed,
  46 ignored, zero failures.
- Final Rust suite: the same command — **2,049 passed, 48 ignored, zero failures**.
  The two newly ignored environment-dependent checks were also run explicitly:
  selected HTTPS metadata passed against a real loopback TLS server; directed
  ARP passed in a private user/network namespace with a veth responder, including
  rejection of an uncorrelated reply and cancellation.
- `cargo clippy --offline --bin cumo --tests -- -D warnings` passed.
- All changed/new Rust files passed rustfmt checks. Repository-wide
  `cargo fmt --check` still reports the pre-existing formatting of
  `src/native_brute.rs` and `src/native_brute_specs.rs`; checking their original
  HEAD contents reproduces the same failure. Neither file was changed.
- JavaScript syntax, `ui_contract.cjs`, `analysis_contract.cjs`,
  `surface_contract.cjs` and the new `auxiliary_discovery_contract.cjs` passed.
- Existing `native_discovery_browser.cjs` and new
  `auxiliary_discovery_browser.cjs` passed with Chromium. The new browser test
  covers profile options, disabled controls, SAP preview/apply, read-only profile
  retention during port re-analysis, host/link and CSV separation, identity
  search, escaping, Turkish localization and 1440/390 layouts. Browser origins
  are mocked; no scan is launched by those tests.
- DNS regressions passed for selected MX/TXT/CNAME retrieval after a silent
  initial identity probe and rejection of DNS transport on explicit HTTP URLs.
- `git diff --check` passed. No dependency or lockfile changes were needed.

Release validation passed:

- `cargo build --release --locked --target-dir target/auxiliary-discovery-build`
  succeeded. This alternate directory avoids the unwritable pre-existing
  target/release directory; no installed executable was changed.
- `auxiliary_discovery_cli_smoke.py` passed against that release binary: all
  eight profile snapshots persist across restart, SAP preparation is offline,
  UDP DNS configuration validates, unknown profiles are rejected and ARP
  requires an explicit interface. No scan workers start in stdio mode.
- The existing `native_discovery_cli_smoke.py` passed against the same binary,
  preserving structured evidence import/reload, existing configuration contracts
  and invalid-data rejection.

Use `CUMO_TEST_BINARY=target/auxiliary-discovery-build/release/cumo` when running
these CLI scripts in this environment. Browser scripts used the available local
Playwright package through CUMO_PLAYWRIGHT_MODULE and /usr/bin/chromium.

Limits: controlled protocol fixtures and the isolated ARP lab establish the
implemented wire and persistence behavior, not interoperability with every real
vendor release. Existing unrelated ignored tests remain ignored. No production
LAN or external assessment targets were scanned.

## Authorized lab subnet campaign · 2026-10-17

Live validation on operator-owned `192.168.1.0/24` (host `192.168.1.200`,
gateway `192.168.1.1`) using an isolated `--data-dir /tmp/cumo-lab-ws`.

- Host liveness kept inventory at **6** responding hosts (not a /24 false-positive flood).
- Advanced UDP/NetBIOS/LLMNR: silence recorded as `unknown`; DNS reply observed on gateway.
- Web screenshots, built-in exposures, Nuclei (`partial` completion with template matches),
  deep ports `1–1024` on live hosts only, conservative credential audit (no false accepts),
  pause/resume/stop, append, scan compare `meaningful_changes`, bulk finding triage,
  JSON/HTML/PDF export, Operations TLS inventory and encrypted backup create all exercised.
- Fix applied: authenticated HTTP form follow-up now uses configured form field names.
- Not claimed here: FOFA, external webhooks, accepted form-login crawl on this lab.

See `tasks/todo.md` for the per-step matrix.

## Five advanced MVP slices · 2026-10-17

- Identity fusion: `os_confidence` + `device_class` on fingerprints; UI prefers device glyphs.
- CVE confidence demotion on platform conflict / distro-ambiguous versions; Findings confidence filter.
- Scan compare `meaningful_changes` including TLS cert fingerprint/expiry deltas; UI chips + toast.
- Vulnerability analysis MVP strengthen: TLS cert expired/expiring/hostname-mismatch findings; NVD conflicting-OS demotion + CPE aliases; phpinfo/`.env`/`.git/HEAD`/actuator-health exposures; Findings related-CVE evidence and `not_applicable` triage; mandatory catalog 62 rules.
- Opt-in directed NetBIOS/LLMNR UDP probes; silence stays unknown.
- Post-audit same-origin authenticated crawl ≤8 with `WebPage.authenticated` badge.
- Validation: `cargo fmt`, `cargo clippy --offline --bin cumo -- -D warnings`,
  `cargo test --offline --bin cumo -- --test-threads=1` (247 passed, 1 ignored),
  `node tests/ui_contract.cjs`.

## OUI manufacturer + OS logos · 2026-10-17

- Curated catalog aliases map common IEEE OUI registrant strings to licensed brand
  marks; fingerprint MAC/OUI/OS rows and asset identity show logos when matched.
- OS banner/header hints extended (Darwin/Android/Alpine family markers); still
  unverified evidence, not confirmed OS.
- Validation: `cargo test --offline --bin cumo identification::`, `node tests/ui_contract.cjs`.

## Host liveness + screenshot-first · 2026-10-17

- Host liveness gate (default on): ICMP-first, then open TCP only; refused/ARP are
  evidence-only; unconfirmed hosts are not inventoried; evidence on `asset.discovery.liveness`.
  Parallel workers (bounded by socket concurrency, ≤256) with 120–350 ms probe timeouts.
- Web screenshots run immediately when HTTP(S) is detected (shared Chromium queue),
  before fingerprint/exposures; gap-fill after credential audit.
- Validation: `cargo fmt --check`, `cargo clippy --offline --bin cumo -- -D warnings`,
  `cargo test --offline --bin cumo -- --test-threads=1` (241 passed, 1 ignored),
  `node tests/ui_contract.cjs`.

## Concurrent tasks per workspace · 2026-10-17

- Scheduler spawns each `run_task` on its own thread; `active_tasks` tracks up to
  eight concurrent scans per workspace (`MAX_ACTIVE_TASKS`).
- Docs/UI updated: multi-task concurrency within a workspace; Nuclei still global.
- Validation: `cargo fmt --check`, `cargo clippy --offline --bin cumo -- -D warnings`,
  `cargo test --offline --bin cumo -- --test-threads=1` (239 passed, 1 ignored),
  `node tests/ui_contract.cjs`.

## Pcap presets and multi-workspace · 2026-10-17

- Settings: pcap speed presets (`low`/`normal`/`high`/`very_high`) map to
  500/2000/5000/10000 pps; legacy `scan_rate`-only files migrate to the nearest
  preset.
- Engine: `workspaces.json` + `workspaces/<slug>/` layout with shared NVD/Nuclei;
  per-workspace scheduler; create/select/delete APIs; `X-Cumo-Workspace` and
  screenshot `?workspace=` selection.
- Validation: `cargo fmt --check`, `cargo clippy --offline --bin cumo -- -D warnings`,
  `cargo test --offline --bin cumo -- --test-threads=1`, UI/analysis contracts.

## UX feature sprint · 2026-10-17

Operator-speed, visual/UX and feature work from the UX sprint plan:

- Overview today-queue, bulk finding triage API/UI/keyboard, scan review risk
  summary, command palette, empty-workspace onboarding.
- Typography/focus mode, severity age cues, web finder gallery filters, saved
  views (`cumo.*` localStorage only).
- HTTP(S) form login adapter, append/merge scan, TLS certificate expiry actions,
  HTML report templates (`technical`/`executive`/`remediation`), PoC supported-only
  filter.

Validation on this host:

- `cargo fmt --check`, `cargo clippy --offline --bin cumo -- -D warnings`,
  `cargo test --offline --bin cumo -- --test-threads=1`: **237 passed**, 0 failed,
  1 ignored (official NVD feed fixture). New coverage includes
  `http_form_fixture_accepts_redirect_away_from_login_path`,
  `append_scan_preserves_assets_and_sets_append_mode`, bulk finding triage and
  report template smoke assertions.
- `node --check ui/app.js ui/operations.js ui/ux.js`,
  `node tests/ui_contract.cjs`, `node tests/analysis_contract.cjs` passed.

Not claimed: live CSRF/SPA form logins, proprietary third-party append-scan/proxy
parity, or external marketplace schedules.

## Live host validation campaign · 2026-10-17

Re-ran the honesty/doc sync and previously sandbox-blocked fixtures on a normal
Linux host (`cargo`/`Chromium`/`Nuclei`/`FreeRDP`/`OpenSSH` present). Results:

- `cargo fmt --check`, `cargo clippy --offline --bin cumo -- -D warnings`, and
  `cargo build --release --locked` succeeded.
- `cargo test --offline --bin cumo -- --test-threads=1`: **234 passed**, 0 failed,
  1 ignored (official NVD feed fixture requiring local annual files). Previously
  environment-blocked paths now pass here: UDP loopback evidence, HTTP Basic and
  fingerprint loopback fixtures, Chromium screenshot/PDF pipe, PDF report bytes,
  web exposure probes and socket discovery loopback outcomes.
- UI contracts: `node --check ui/app.js ui/assurance.js ui/operations.js`,
  `node tests/ui_contract.cjs`, `node tests/analysis_contract.cjs` passed
  (Capabilities now list Operations recurring monitors as available).
- Release/CLI smokes: `python3 tests/credential_cli_smoke.py`,
  `python3 tests/task_log_cli_smoke.py`,
  `python3 tests/nuclei_smoke.py --loopback /usr/local/cumo/nuclei/nuclei`,
  `python3 tests/installer_update.py`, `bash -n install.sh` passed.
- Stdio smoke: `GET /api/state` and `GET /api/operations` returned ok on a fresh
  temporary workspace.

Not exercised in this campaign: live webhook delivery to an external ticket sink,
full NVD network mirror refresh, live FreeRDP/SSH authentication against real
services, or non-loopback target scans. Those remain operator-scoped.

## Evidence interface additions · 2026-10-17

Eight interface additions are documented in [INTERFACE.md](INTERFACE.md): asset
identity, severity distribution, configurable columns, scan stages, reviewed scan
configuration, dated evidence history, before/after scan evidence, and saved-image
history comparison. UI/analysis contracts and the dedicated evidence, visual,
general, Operations and Assurance browser suites pass. Browser fixtures cover
normal/missing-image paths, persisted preferences, native dialog workflows,
390–1440px widths, English/Turkish and light/dark themes. No target scans,
authentication attempts, live captures or external deliveries were started.

## Interface usability update · 2026-10-17

The presentation update is documented in [INTERFACE.md](INTERFACE.md). UI and
analysis contracts pass. The general, Operations, Assurance and dedicated visual
browser suites pass using synthetic records; the last two functional modules use
isolated stdio workspaces. Presentation checks cover 390–1440px, light/dark and
English/Turkish, native inspection focus containment, mobile section selection,
retained filters/drafts, expandable map groups and table density preferences.
No external target scans, webhook deliveries, system installation or live
workspace restart were performed.

# Current validation record

## Native batch reconciliation (2026-10-26)

- Collective code gate: **1305 ordinary Rust tests passed, 0 failed, 35 ignored**;
  **32 selected private real-service fixtures** passed; Clippy with warnings
  denied, formatting, UI/analysis/AD/surface contracts and both mocked browser
  contracts passed.
- Final catalog validation: the strengthened embedded-catalog invariant test
  passed on the reconciled 619-entry inventory, and the release API smoke passed
  against the release binary built with that catalog (metadata-only, 619 total,
  `full_parity == 0`). The smoke started no scan workers and needed no network.
- Coverage: **276 implemented bounded, 38 partial, 305 pending**. The single
  current continuation record is
  [NATIVE-BATCH-200-01.md](NATIVE-BATCH-200-01.md).
- Logs: `target/native-validation-reconciled/` (`rust-tests.log`,
  `local-handshakes.log`, `clippy.log`, contract logs, `catalog-test.log`,
  `release-build.log`, `release-api.log`).

## Control and assurance expansion (2026-10-17)

- Delivered the six items in [ASSURANCE-PLAN.md](ASSURANCE-PLAN.md) through
  Operations → Control and assurance: central policy, actual probe coverage,
  investigation files, remediation SLAs, expected-state drift and expected inventory.
  [ASSURANCE.md](ASSURANCE.md) documents exact workflows, APIs and boundaries.
- Full Rust suite: **234 passed, 0 failed, 1 ignored**. The ignored test requires
  locally supplied official NVD feed files. New behavior coverage includes IPv4/IPv6
  scope/deny membership, mixed URL/bare-host port enforcement, unsupported-executor
  rejection, policy-aware API creation/verification/rerun, preservation of rerun
  evidence, offline imports, current-policy preservation during restore, real
  loopback connection outcomes, cancellation during rate waits, large-scope paging,
  ICMP unavailable/null-port semantics, historical/truncated unknowns, SLA clocks,
  manual deadline overrides, bounded escalation and idle maintenance, drift evidence
  and deduplication after alert eviction, CSV quotes/BOM/alias validation and stale
  preview rollback, explicit inventory mapping, positive-only inventory evidence,
  and immutable/versioned investigation references.
- `cargo clippy --locked --offline --all-targets -- -D warnings`, formatting,
  JavaScript syntax and diff whitespace checks pass. UI contracts now cover 30
  empty/populated views; existing analysis aggregation contracts and all eight
  installer tests pass.
- New Chromium test uses the real isolated stdio engine: draft policy allow/deny,
  creation rejection before queueing, historical coverage and map, case inspection,
  correlated review files, SLA preview and effective case deadline, baseline drift,
  paged CSV preview without mutation, changed-input rejection, reviewed import and
  explicit profile mapping. Source scans remain byte-for-byte unchanged.
- All six tabs pass at 1440, 700 and 390 px, with keyboard tabs, Turkish, dark
  appearance, escaped input and no document overflow. Existing Operations browser
  flows (including encrypted recovery) and the general overview/analysis/navigation
  browser tests also pass. Screenshots contain only the synthetic sample workspace.
- Tests start no external target scans or webhook deliveries. The native coverage
  fixture binds loopback only. Strict central policy intentionally limits execution
  to native literal-IP checks; external executors are rejected rather than claimed
  to be confined. The server must stay running for maintenance and schedules.

## Operations center expansion (2026-10-17)

- Implemented all eight planned capabilities: recurring monitors/change alerts,
  finding workflow, targeted verification, asset identity, explained work priority,
  certificate inventory/expiry, encrypted recovery and opt-in event integration.
  See [OPERATIONS.md](OPERATIONS.md) and [OPERATIONS-PLAN.md](OPERATIONS-PLAN.md).
- Full isolated Rust suite: **214 passed, 0 failed, 1 ignored**. The ignored test is
  the optional NVD mirror test requiring locally supplied official feed files. New coverage includes backward-compatible
  persistence, transactional rejection, scope-aware changes, expiring decisions,
  identity merge/split, priority factors, interrupted jobs, bounded retries,
  signed/redacted webhook configuration, certificate thresholds/time conversion,
  selected-rule evidence outcomes, encrypted PNG roundtrip, tampering, wrong
  passphrases, preview guards, recovery checkpoints and interrupted-restore rollback.
- The complete Operations browser flow passes against the real compiled stdio
  API in an isolated synthetic workspace: monitor creation, rationale validation,
  expiry/assignee, verification queue, profile merge/split, certificate inspection,
  disabled webhook configuration, backup schedule configuration, encrypted
  create/download/upload/preview/restore and disabled restored automatic actions.
  All six tabs pass at 1440, 700 and 390 px, including Turkish/dark appearance.
  Downloads use a temporary loopback fixture HTTP listener; no external webhook
  delivery or target scan is started by this test.
- Existing UI and analysis contracts pass (28 empty/populated views plus analysis
  aggregation contracts). Existing browser QA also passes for collapsed navigation,
  mobile focus/Escape, search, topology, finding/port inspection, scan form, CSV
  export, themes, language and empty/error recovery. Eight installer tests pass.
- An independent Python `cryptography` AESGCM implementation successfully decrypts
  a fixture backup using independently derived PBKDF2-HMAC-SHA256 material and
  verifies its authenticated header/snapshot. No extra runtime dependency was added.
- Formatting, JavaScript syntax and diff whitespace checks pass. Clippy passes with
  warnings denied. External ticket endpoints, real webhook deliveries and live
  targeted Nuclei/CVE verification are not claimed as integration-tested; their
  configuration remains opt-in. The normal server must stay running for schedules.

## Installer update detection (2026-10-17)

- Existing Cumo binaries are retained when the incremental build produces identical
  bytes. Existing workspace directories keep their ownership and contents.
- Nuclei engine and official template versions are checked independently. Current
  components are retained; newer local versions are not downgraded. Engine archive
  downloads and template updater execution are skipped when unnecessary.
- Template updates start from the existing catalog in staging, preserve community
  files and repository metadata, and retain the prior catalog on updater failure.
  Legacy metadata migrates once using the updater-reported installed version.
- `python3 tests/installer_update.py`: eight offline tests cover fresh/repeated setup,
  independent engine/template updates, version migration, no downgrade, checksum
  rejection, failed-template preservation, unmanaged-template protection and main
  dry-run detection. `bash -n`, ShellCheck and installer dry-run also pass.
- No privileged/system installation or live Nuclei update was performed for this change.

## Collapsible navigation (2026-10-17)

- The top-bar navigation button toggles a 72 px desktop icon rail and restores the
  expanded menu. Browser-local preference survives navigation and reloads. Mobile
  continues to use its independent drawer with focus containment and Escape.
- Rail links retain accessible names, native title hints and active-page markers.
  The toggle exposes its expanded state and EN/TR action label; content width and
  toast alignment follow the rail width.
- Existing UI/analysis contracts, JavaScript syntax, formatting and diff checks pass.
  Browser checks cover pointer and keyboard toggles, accessible icon navigation,
  reload persistence, restored layout and existing mobile/analysis flows.

## Operations analysis module (2026-10-17)

- Added Operations → Analysis using a dedicated embedded `analysis.js` asset;
  existing navigation, review/port dialogs, scan controls and local security model
  remain in use. No frontend dependency, external chart service or scan is added.
- Four analysis views cover services/ports, a host-port matrix, priority targets,
  CVE/KEV and evidence classes, review state, products/vendors/OS/technologies,
  per-task observations and collection quality. Filters, CSV export, keyboard tabs,
  paginated registers, mobile layouts and EN/TR light/dark appearance are included.
- Aggregation tests cover newest endpoint records, repeated-scan deduplication,
  latest triage, distinct Nuclei path/matcher IDs, responding-only UDP counts,
  time/search/port/review/severity scope, immutable source data and legacy records.
  UI tests cover escaped rendering and spreadsheet-safe exports without account data.
- `node tests/analysis_contract.cjs`, `node tests/ui_contract.cjs` (26 empty/populated
  views), JavaScript syntax checks, formatting and `cargo check --locked --offline`
  pass. Chromium QA covers all four tabs, interactive filters, evidence/port dialogs,
  CSV download, mobile tables and dark/Turkish appearance.
- Additional read-only browser QA used both the running application's state and
  the existing LAN workspace. All tabs passed at 1440 and 390 CSS pixels; endpoint
  totals were independently checked and long finding registers paginated correctly.
  The running state retained all 34 findings, including separate matches of the same
  Nuclei template. The LAN data yielded 13 unique endpoints from 26 service records
  across two scans. No target probes or credential attempts were performed.
- Release build passed (`cargo build --release --locked --offline`). Binary inspection
  verified that the compiled executable embeds the exact current HTML, app script,
  analysis script and CSS. Screenshots use the synthetic sample, not private scan data.
- Counting rules, units, limits and reproduction: [ANALYTICS.md](ANALYTICS.md).

## Operations interface redesign (2026-10-16)

- Reworked the embedded HTML/CSS/JavaScript interface around a dark pine
  navigation, warm neutral content, a compact metrics strip and a real scan-record
  map. Map connections represent task membership and observed services, not
  physical links or inferred routes. Removed the arbitrary coverage ring.
- The overview uses the selected task scope for metrics, host/service records,
  severity-ordered open findings and recent tasks. Findings open existing evidence
  dialogs; host and port actions retain the existing analysis workbench.
- Task rows expose status, recorded creation/completion/schedule time and a labeled
  next action. Narrow layouts stack task fields so actions stay beside their context.
- Retained every navigation destination, scan control, EN/TR language choice,
  light/dark/system appearance and local workspace behavior. The mobile drawer
  hides closed links from keyboard focus, contains focus while open, supports
  Escape/backdrop dismissal and restores focus to its trigger.
- `node tests/ui_contract.cjs` passes, including new scope isolation, finding
  priority, timestamp and next-action regressions, plus the existing escaping,
  exports, settings, catalogs and 24 empty/populated view checks.
- Chromium browser QA passes at 390, 700, 768, 1000, 1024 and 1440 CSS pixels.
  Checks cover document overflow, mobile menu focus/Escape, Ctrl+K search,
  map-to-port inspection, finding evidence, new-scan dialog, task view, dark theme,
  Turkish, empty state and initial connection failure/recovery. Additional narrow
  checks cover assets, findings, map, reports and settings.
- `cargo build --release --locked --offline`, `cargo fmt --check`, JavaScript
  syntax checks and `git diff --check` pass. The release binary embeds the updated UI.
- Browser QA intercepts all HTTP requests and uses only the explicitly synthetic
  sample fixture. It starts no scan and contacts no targets. The environment's
  browser process restriction required running this check outside the command sandbox.
- Reproduction: install/provide Playwright externally, then run
  `CUMO_PLAYWRIGHT_MODULE=/absolute/path/to/playwright-core node tests/ui_browser.cjs`.
  `CUMO_CHROMIUM` optionally selects the Chromium executable. Screenshots are written
  to a fresh temporary directory reported by the test. No frontend dependency or
  build system was added to the application.

## Live task logs and sidebar activity (2026-10-16)

- Added direct Scan tasks live-log entry points, a separate monitor, incremental
  polling, EN/TR labels, filtering, scroll control, monitor pause and log download.
- Added bounded persistent per-task history and a compact cursor/generation API;
  old general activity entries migrate when available, reruns reset and deletion cleans up.
- Added phase checkpoints and credential/web-capture summaries without raw responses
  or credential values. Routine state polling does not include per-task log histories.
- Added a live sidebar count for running tasks, including while Settings is open.
- Rust suite: 193 tests; 186 passed, the same 6 environment failures (four socket
  fixtures and two Chromium/PDF fixtures), 1 optional NVD test ignored. The two new
  task-log tests pass. UI contracts, JS syntax, formatting and strict Clippy pass.
- Release build passed (1m47s). Both the compiled task-log CLI smoke and the
  existing credential/configuration smoke passed without starting network scans.
- Usage and retention limits: [TASK-LOGS.md](TASK-LOGS.md).

## Nuclei integration (2026-10-16)

- Added Rust orchestration, isolated subprocess configuration, bounded JSONL parsing,
  scoped/redacted findings, process-group controls, task snapshots and status reports.
- Added managed official/community template updates, staged activation, custom-path
  protection, configuration/update exclusion during queued/active scans, and EN/TR UI.
- Added static official engine/checksum installation via `install.sh`, plus user paths.
- Rust suite: 191 tests, 184 passed, 6 environment failures (the existing four socket
  fixtures and two Chromium/PDF fixtures), 1 optional NVD test ignored. The six new
  Nuclei tests and additional comparison regression pass.
- Strict Clippy and formatting pass. UI contracts, JS/shell syntax and installer dry-run pass. Real Nuclei v3.11.1
  checksum/static verification, CLI help checks and offline template validation pass.
- Final release build passed (1m28s). The real Cumo CLI smoke passed, including
  current embedded UI and default Nuclei configuration/task snapshots. The final
  TLS host/port parsing regression and strict Clippy also passed.
- The real loopback smoke test explicitly fails to bind with EPERM; it is not counted
  as successful end-to-end scanning. Privileged installation and live repository
  updates have not been run here.
- Details, primary sources and reproduction: [NUCLEI.md](NUCLEI.md).

## Quality review and attack surface branding (2026-10-16)

Reviewed findings/NVD rendering and localization, comparison identities and coverage,
scanner discovery storage, workspace persistence, import/triage validation, NVD matching
and mirror snapshots, HTTP request bounds and integration timeouts. This is source and
offline test evidence, not a claim that every deployed workflow has been exercised.

Changes and reasons:
- Catalog download/import/search/progress controls now appear only in NVD Catalog.
  Findings keeps endpoint-specific observations and CVE candidates with their evidence.
- Comparisons include responded UDP probes from discovery reports and key service
  observations by host, port and transport; unknown/error UDP probes are excluded.
- Different analysis depths or task-level errors prevent absence comparisons.
- Technology and edge-service ordering no longer creates false service changes.
- UI branding, the network-node logo, browser title, About and report cover identify
  Cumo as Attack Surface Mapping; the interface descriptor has a Turkish translation.
- Credential help no longer incorrectly claims implicit FTPS is unsupported.
- Oversized HTTP request errors derive the size from the actual configured limit.

Validation: 184 Rust tests: 177 passed, 6 environment failures, 1 ignored optional
NVD feed test. The same four socket fixtures fail with EPERM and the same two Chromium
screenshot/PDF fixtures fail because the browser cannot start. No tests were removed
or marked ignored to hide these failures. Six comparison tests include three new
regressions. UI contracts, syntax, formatting and strict Clippy passed. Release build
passed (1m20s); `python3 tests/credential_cli_smoke.py` passed against that binary,
including its embedded current UI. Live browser layout, lab scans and PDF rendering
still require validation in an unrestricted runtime.

Remaining review limitations: comparison does not persist an NVD catalog revision per
task, so “no longer observed” is not proof of remediation. The custom HTTP server and
large UI/API modules remain maintenance hotspots; a wholesale framework rewrite was
not performed. Runtime performance was not benchmarked, and no speedup is claimed.

## Credential correctness and automatic factory profiles (2026-10-16)

- Reviewed all credential adapters and corrected MySQL handshake/TLS/sequence handling; PostgreSQL incomplete MD5/SCRAM/no-password handling; SMB guest/null and message correlation; SNMP response identity/BER bounds; MQTT CONNACK and anonymous-control behavior; FTP replies/implicit TLS; HTTP framing/challenges/status classification; SSH password proof/auth-only execution, native askpass invocation and password-change prompt rejection; RDP deadlines; child reaping/output bounds and secure-random failures.
- Added eight documented product-family profiles, ten public default candidates, factory-first bounded/deduplicated auditing, post-identification device hints, accepted-account provenance, catalog metadata and English/Turkish Accounts classification. HTTP forms, unknown printed passwords and unsupported runtime variants are not presented as executed checks.
- `cargo test --locked`: 181 tests, 174 passed, six environment failures, one existing ignored optional NVD test. Twenty new fragmented protocol tests, factory/orchestration tests and API backup/provenance checks passed. The failed loopback/Chromium cases remain visible and were not suppressed.
- `cargo fmt -- --check`, `cargo clippy --locked --all-targets -- -D warnings`, `node --check ui/app.js` and `node tests/ui_contract.cjs`: passed; UI contracts cover 24 views plus factory account rendering/localization.
- Real FreeRDP help advertises required stdin/auth-only capabilities. Actual SSH/RDP/TLS/device authentication and loopback listeners remain unverified because of runtime restrictions. No lab credentials were tried; only synthetic fixtures produced accepted results.
- `cargo build --release --locked`: passed (1m18s). `python3 tests/credential_cli_smoke.py` passed against the actual release executable: native/explicit askpass calls, nonzero rejection of password-change/unexpected prompts without secret output, bounded file input, redacted eight-profile metadata and queued opt-in audit settings without network workers.
- A Node child-process smoke harness could not spawn the binary (`EPERM`); the identical CLI checks were retained in a standard-library Python harness and passed. No network or privilege restrictions were relaxed.
- Full behavior, primary manufacturer references and protocol-specific limitations: [CREDENTIAL-VALIDATION.md](CREDENTIAL-VALIDATION.md).


## Local icon catalog and wider target formats (2026-10-16)

- `node tests/ui_contract.cjs`: passed 24 empty/populated view checks plus all 309 logo records, PNG signatures, SVG/path restrictions, real brand aliases, unknown/input escaping, protocol fallbacks, English/Turkish strings, catalog search and actual asset/network/port/web icon integration.
- `cargo fmt -- --check`: passed.
- `cargo clippy --locked --all-targets -- -D warnings`: passed.
- `cargo build --release --locked`: passed (2m00s). Exact current app, icon script/catalog and CSS bytes were verified inside the binary. Release stdio /23 + all-port task creation returned 33,422,850 queued endpoints and no scanned assets.
- `cargo test --locked`: 153 tests; 146 passed, six failed, one ignored. New /23, dotted masks, IPv4/IPv6 ranges, wildcard, interval exclusion/capacity, allocation-free port permutation and /23 API backup round-trip tests passed. API tests did not start scans.
- The same six environment-dependent failures remain: UDP loopback fixture, HTTP credential fixture, fingerprint loopback fixture, HTTP exposure fixture (socket operations denied), Chromium screenshot/PDF fixture (DevTools pipe closes), PDF report fixture (renderer unavailable). They were not suppressed. The optional official NVD fixture remained ignored by its existing default.
- A direct Chromium headless launch also exited with `setsockopt: Operation not permitted`; visual browser inspection is unavailable in this sandbox. CSS syntax and rendered HTML checks passed, but pixel layout is not claimed as verified.
- REA MCP inventory succeeded. Selected renderer analysis timed out and returned partial retained Evidence; see `TECHNOLOGY-ICONS.md` and the saved receipts for limits. Supplied ASAR SHA-256 remained unchanged. No external/lab targets were scanned and the installed service was not restarted.


## NVD navigation and interface audit removal (2026-10-16)

- Removed the user-facing interface quality-check panel, action handler, runtime audit function and retired localization text. Normal English/Turkish language selection and accessibility labels remain available.
- Added a dedicated **NVD catalog** sidebar entry and page at `#nvd`, plus shortcuts from Findings & exposure and Settings. The existing findings-page catalog panel remains available. The dedicated page reuses the same live download/update controls and backend status; it does not start a second updater.
- `node --check ui/app.js` and `node tests/ui_contract.cjs`: passed, now covering 22 views. Contracts assert the retired audit is absent, the NVD route renders its update/log controls, active sidebar navigation and breadcrumbs work, and the new menu/breadcrumb localize into Turkish.
- `cargo build --release --locked`: passed. A direct binary-content check confirmed that the optimized executable contains the exact updated UI source and no retired interface-audit title. No Rust behavior changed in this follow-up, so the Rust suite was not repeated.
- Read-only requests to the running local server confirmed its existing NVD panel was nested in Findings & exposure. A live status snapshot showed an ongoing download, 13/25 checked/cached years, 344,136 source CVEs, 138,997 supported CVEs, 415,129 ranges, and zero reported errors. This is a progress snapshot, not a completed full synchronization claim. The running process was left in place so the existing download can finish; the new embedded interface requires launching the rebuilt executable.

## Full NVD mirror and evidence-based CVE engine (2026-10-16)

- Added a Rust automatic full-source NVD CVE 2.0 mirror at normal server startup, a headless `--update-nvd` mode, and the web **Update NVD now** control. The UI displays actual download bytes/percentage, annual-check progress, CVE import counts, source/detector/range counts, freshness and a bounded live log, with English/Turkish labels. Normal stdio mode remains free of automatic network activity.
- Full-source archives are independent of workspace JSON and the manual 20,000-range cap. Source size/gzip/SHA-256 validation precedes atomic annual generation replacement. Stored archive/index digests are rechecked on cache load. Tests verify warmup/single-flight behavior, unchanged-year reuse after restart, corrupted-index recovery, checksum/network failure rollback, stale manual-CVE/retraction suppression and immutable active-task snapshots. An asynchronous fixture holds a real updater thread halfway through a download while the web status API reads its live byte count and a duplicate POST returns `started=false`.
- Typed product/version/CPE target-platform matching distinguishes version candidates from direct exposure observations. OR alternatives are supported; parent AND, negation and unsupported conditions are not flattened. Exact versions and range bounds must both hold; a primary product's explicit vendor cannot be bypassed through its technology alias. Missing/different/conflicting platform families suppress platform-constrained candidates. The full feed parser successfully handles a 20,001-record synthetic feed while the manual import rejects it at its documented limit.
- Built-in independent checks increased from 53 to **55**, adding Apache server-status and Spring environment-metadata presence checks. Raw positive/negative HTTP response fixtures verify status/marker requirements and that client/environment values are not retained. The normalized workbench has 1,577 bundled/reference entries before workspace custom rules. Rust remains the executable rule source; `resources/exposure-rules.json` was regenerated from the compiled stdio API as a compatibility fixture.
- `cargo fmt --check`, `cargo clippy --locked --all-targets -- -D warnings`, `node --check ui/app.js`, `node tests/ui_contract.cjs`, `bash -n install.sh`, `shellcheck install.sh`, and `./install.sh --dry-run`: passed. UI contracts cover the NVD update action, byte-based 50% progress, disabled running control, errors/log escaping, progress-only refresh behavior and Turkish phase/action labels, in addition to the existing 21 views. Installer changes add/check the gzip dependency; dry-run made no system changes.
- `cargo test --locked -- --test-threads=1`: **149 tests total: 142 passed, 6 failed, 1 ignored by default**. The same six environment-restricted tests remain: UDP fixture, HTTP Basic fixture, fingerprint fixtures and web exposure fixtures cannot bind loopback sockets (`Operation not permitted`); Chromium DevTools pipe startup and PDF rendering also fail. These failures were not disabled or represented as passes.
- The one optional official-feed integration test was **explicitly run and passed** using separately downloaded official NVD 2002 `.meta`/`.json.gz` files. It verified and streamed **6,771 source CVEs**, built detectors for **4,301 CVEs / 13,574 ranges**, retained earlier CVE-1999 identifiers in the 2002 bucket, and reopened the checksum-verified index. Official uncompressed SHA-256: `724c4c7955063d9b1058ad8152d65045a7e92ca090cc16d9af0fa48a7464f704`. The upstream source archive is not vendored into tests; reproduction is documented in [VULNERABILITY-INTELLIGENCE.md](VULNERABILITY-INTELLIGENCE.md).
- A real headless all-years update attempt from the application subprocess failed to resolve `nvd.nist.gov` in this sandbox and exited nonzero after reporting incomplete synchronization. Separately authorized direct curl requests retrieved official metadata, the 2002 annual archive and one NVD API record, enabling the local real-data integration test above. **Successful live synchronization of the entire remote catalog and a rendered browser session are not claimed.** No scan targets, credentials or PoC payloads were sent to any live host.
- `cargo build --release --locked`: passed for the final implementation; optimized binary at `target/release/cumo`.
- Git diff/status inspection is unavailable because the mounted `.git` directory is not recognized as a repository. Relevant changed source, UI, fixture and documentation files were inspected directly. Only Cumo and temporary validation files were edited.

## Whole-application review (2026-10-16)

- Reviewed Rust request handling, workspace persistence, settings validation, scanner orchestration, UI contracts and the newly added FOFA response path. Fixed persisted settings validation so stored theme and language values receive the same allowlist checks as API updates; added regression assertions for invalid and valid persisted values.
- `cargo fmt --check`, targeted settings/integration tests, `cargo clippy --all-targets -- -D warnings`, `cargo build --release --locked`, `node --check ui/app.js`, and `node tests/ui_contract.cjs`: passed. UI contract coverage: 21 empty/populated views.
- Full `cargo test`: 114 passed, 6 failed. The five socket-based fixture failures report `Operation not permitted` when binding loopback UDP/TCP sockets in this sandbox. Chromium DevTools pipe startup failed, causing the PDF report test to fail as well. No external target was contacted. These environment-limited paths remain unverified here.
- Static scan found no `todo!`, `unimplemented!`, or `TODO` markers. Workspace-lock poisoning now returns an explicit operational error through scanner stages; the scheduler exits cleanly, finalization logs the failure, screenshot serving returns a controlled 500, and HTTP workers exit cleanly if their connection-queue lock is poisoned. Remaining `unwrap()` calls in the scanner are for its private worker-coordination locks. A regression test verifies poisoned workspace-lock handling without network access. Clippy is clean. Live network discovery was not exercised because this environment blocks the required sockets.

## Vulnerability and credential workflow follow-up (2026-10-16)

- The capability card now marks Vulnerability & credential analysis as available and describes its actual limits: all 62 built-in evidence checks plus validated workspace rules when the default-on scan option is enabled; optional bounded auditing with bundled dictionaries; accepted accounts separate from findings; no retained passwords and no exploit payload execution. UI contract tests cover this description.
- `cargo fmt --check`, `cargo clippy --all-targets -- -D warnings`, `cargo build --release --locked`, `node --check ui/app.js`, and `node tests/ui_contract.cjs`: passed.
- `cargo test --locked`: 120 tests, 114 passed and 6 could not run successfully in this environment. Four local TCP/UDP fixture tests fail at loopback socket bind with `Operation not permitted`; Chromium DevTools startup and PDF rendering fail in the sandbox. These do not constitute successful live validation.
- The requested `192.168.1.0/24` lab scan was not run: address/route inspection failed with `Operation not permitted`; `sudo -n` confirmed the container's `no new privileges` setting prevents privilege elevation. The runtime must permit local TCP/UDP sockets and Chromium process/pipe use for these checks. No lab hosts were contacted, and no credential attempts or PoC payloads were executed.

## Follow-up validation (2026-10-16)

- `cargo build --release --locked`: passed after the mandatory custom-rule execution change and source-download footer removal.
- `cargo clippy --all-targets -- -D warnings` and `cargo fmt --check`: passed.
- `node --check ui/app.js` and `node tests/ui_contract.cjs`: passed; 19 UI views/contracts checked, including catalog, accounts/findings, and the source-download-free footer.
- `python3 tools/generate_poc_rules.py --check`: passed and verified 1,096 typed Rust definitions. The project has no Python unittest files in `tests/`; `unittest discover` found zero tests and is not counted as validation.
- `cargo test -- --test-threads=1`: 109 passed, 6 failed. The failures are `advanced::tests::udp_loopback_fixture_returns_actual_datagram_evidence`, `auth_attempt::tests::http_basic_fixture_and_closed_ports_do_not_echo_secrets`, `fingerprint::observe::tests::http_ssh_smtp_ftp_and_rdp_fixtures_do_not_keep_secrets`, and `web::tests::exposure_probes_record_markers_without_response_bodies` (loopback socket permission denied); `chromium::tests::screenshot_and_pdf_use_chromium_directly` (DevTools pipe broken); and `report::tests::pdf_report_is_a_valid_document` (PDF renderer unavailable). These are environment failures, not passing live verification.
- Scans now always evaluate all 62 built-in Rust evidence checks and all validated workspace passive rules; the legacy per-rule selection is ignored. The normalized Workbench inventory still contains 1,522 recovered records, but unsupported, opaque and exploit-phase records are not represented as executed. No external target was scanned.
- The footer source archive link was removed. Runtime instructions remain `./target/release/cumo --open` or `cumo --open` when installed; the app binds only to loopback by default.

## Product value plan implementation (2026-10-16)

- Added scan-to-scan change comparison, finding evidence history, spreadsheet-safe remediation-plan CSV, enforced credential-audit safety profiles, completion summaries with opt-in desktop notices, and an English/Turkish accessibility/localization audit. The staged plan and acceptance scope are in [FEATURE-PLAN.md](FEATURE-PLAN.md); feature behavior and limitations are in [FEATURES.md](FEATURES.md).
- Focused Rust tests passed for scan comparison (3), credential profile bounds, old backup migration, read-only comparison API, and persistable finding history. `cargo fmt --check`, `cargo clippy --locked --all-targets -- -D warnings`, `node --check ui/app.js`, and `node tests/ui_contract.cjs` passed; UI contracts cover 21 empty/populated views.
- Full `cargo test --locked -- --test-threads=1`: 128 tests, 122 passed and 6 failed for environment restrictions: four fixture tests cannot bind loopback TCP/UDP sockets (`Operation not permitted`), Chromium DevTools pipe startup fails, and PDF rendering is unavailable. These paths are not claimed as verified.
- `cargo build --release --locked` completed successfully after the feature implementation (the build emitted an unused import warning in the comparison module, then removed); current source also compiles cleanly under Clippy and tests. A final release rebuild was attempted after that import-only cleanup but the sandbox command stream stopped returning output; the release artifact from the successful build predates only the unused-import cleanup, which has no runtime effect.
- No live scan, credential attempt, or PoC was run as part of this feature plan.

Date: 2026-10-15. Scope: supplied Windows reference package and changes to existing Cumo. Rust/Cargo 1.94.1 on Linux.

## Build and static checks

- `cargo fmt --check`: passed.
- `cargo clippy --offline --bin cumo -- -D warnings`: passed.
- `cargo build --release --offline --locked`: passed; optimized binary at `target/release/cumo`.
- `node --check ui/app.js`: passed.
- `node tests/ui_contract.cjs`: passed. Nineteen empty/populated views plus actual Windows catalog wrapper/paging/filter/detail, all-source inventory, heterogeneous CVE fields, custom editor/validator request, default-disabled selection, task backups including custom definitions, escaping and CSS syntax.
- `bash -n install.sh`, `shellcheck install.sh`, installer `--dry-run`: passed. No installation/system modification performed.

## Rust tests

`cargo test --offline --bin cumo -- --test-threads=1` ran **99 tests: 94 passed, 5 failed, none ignored**. Twelve API tests passed, including atomic custom-library import, persistence/reopen, rejection rollback, offline evaluation without state mutation, selection, active-task guards, immutable task definitions and portable task backups/conflict handling. Five custom-rule tests and twelve vulnerability tests passed, including positive/negative offline fixtures for all **53 bundled checks**.

The compiled Rust port adds seven DSL tests and 31 source-derived native callback tests, all passing. All 627 portable phases (571 scan + 56 exploit) were checked against an independent source evaluator with four response fixtures each: 2,508 comparisons passed. The callback tests verify exact request method/URI/headers/body digest and positive/negative response predicates. Three native transport tests passed for origin restrictions, request encoding/framing, HTTP content-length/chunked parsing and interim status handling. These tests send no exploit or network traffic.

`python3 tools/generate_poc_rules.py --check` passed for all 1,096 typed definitions. A Rust test verified zero prohibited brand expressions in ported sources and serialized definitions. Six source records requiring a brand-dependent functional literal are blocked, rather than rewritten as supposedly equivalent rules.

The five failures were not skipped or weakened:

- `auth_attempt::tests::http_basic_fixture_and_closed_ports_do_not_echo_secrets`: loopback bind failed with OS error 1, Operation not permitted.
- `fingerprint::observe::tests::http_ssh_smtp_ftp_and_rdp_fixtures_do_not_keep_secrets`: same loopback bind failure.
- `web::tests::exposure_probes_record_markers_without_response_bodies`: same loopback bind failure.
- `chromium::tests::screenshot_and_pdf_use_chromium_directly`: Chromium DevTools pipe failed with Broken pipe before capture.
- `report::tests::pdf_report_is_a_valid_document`: PDF rendering failed.

A separate socket probe confirmed AF_INET socket creation returns EPERM while AF_UNIX is allowed. Live HTML layout, screenshots, local probes and end-to-end scan/auth flows remain blocked/unverified here. Offline matcher fixtures are not successful original PoC runs or vulnerable-product reproductions.

## Reference catalog preservation

The recovered catalog embeds 1,522 source inventory records and 1,096 unique JSON objects (`docs/reference/cumo-reference-inventory.json`, `resources/cumo-reference-rules.json`). Offline matcher fixtures are not successful original PoC runs. Opaque `.poc` records remain metadata only; unsupported Go/native phases stay explicit in the workbench. Full original feature/rule/PoC parity has not been claimed.

## Reproduction

Run the README checks in an environment permitting loopback sockets and sandboxed Chromium. Start Cumo with `./target/release/cumo --data-dir ./review-workspace --open`, then use the printed loopback address (default http://127.0.0.1:8362). The `--stdio` API validates documents/evidence without sockets or scheduler.

## Final compiled API smoke

The final optimized binary passed stdio API checks for all 1,096 compiled definitions, 571/56 capability counts, exact generation-source digest, offline matching, unsupported-phase rejection before requests, external-target rejection and unchanged empty workspace. An explicit supported scan against literal loopback port 1 returned `error` with `Connect local fixture: Operation not permitted (os error 1)`, never a match. This is not a successful live PoC run.
