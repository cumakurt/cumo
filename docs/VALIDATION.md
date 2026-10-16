# Current validation record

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

- The capability card now marks Vulnerability & credential analysis as available and describes its actual limits: all 53 built-in evidence checks plus validated workspace rules when the default-on scan option is enabled; optional bounded auditing with bundled dictionaries; accepted accounts separate from findings; no retained passwords and no exploit payload execution. UI contract tests cover this description.
- `cargo fmt --check`, `cargo clippy --all-targets -- -D warnings`, `cargo build --release --locked`, `node --check ui/app.js`, and `node tests/ui_contract.cjs`: passed.
- `cargo test --locked`: 120 tests, 114 passed and 6 could not run successfully in this environment. Four local TCP/UDP fixture tests fail at loopback socket bind with `Operation not permitted`; Chromium DevTools startup and PDF rendering fail in the sandbox. These do not constitute successful live validation.
- The requested `192.168.1.0/24` lab scan was not run: address/route inspection failed with `Operation not permitted`; `sudo -n` confirmed the container's `no new privileges` setting prevents privilege elevation. The runtime must permit local TCP/UDP sockets and Chromium process/pipe use for these checks. No lab hosts were contacted, and no credential attempts or PoC payloads were executed.

## Follow-up validation (2026-10-16)

- `cargo build --release --locked`: passed after the mandatory custom-rule execution change and source-download footer removal.
- `cargo clippy --all-targets -- -D warnings` and `cargo fmt --check`: passed.
- `node --check ui/app.js` and `node tests/ui_contract.cjs`: passed; 19 UI views/contracts checked, including catalog, accounts/findings, and the source-download-free footer.
- `python3 tools/generate_poc_rules.py --check`: passed and verified 1,096 typed Rust definitions. The project has no Python unittest files in `tests/`; `unittest discover` found zero tests and is not counted as validation.
- `cargo test -- --test-threads=1`: 109 passed, 6 failed. The failures are `advanced::tests::udp_loopback_fixture_returns_actual_datagram_evidence`, `auth_attempt::tests::http_basic_fixture_and_closed_ports_do_not_echo_secrets`, `fingerprint::observe::tests::http_ssh_smtp_ftp_and_rdp_fixtures_do_not_keep_secrets`, and `web::tests::exposure_probes_record_markers_without_response_bodies` (loopback socket permission denied); `chromium::tests::screenshot_and_pdf_use_chromium_directly` (DevTools pipe broken); and `report::tests::pdf_report_is_a_valid_document` (PDF renderer unavailable). These are environment failures, not passing live verification.
- Scans now always evaluate all 53 built-in Rust evidence checks and all validated workspace passive rules; the legacy per-rule selection is ignored. The normalized Workbench inventory still contains 1,522 recovered records, but unsupported, opaque and exploit-phase records are not represented as executed. No external target was scanned.
- The footer source archive link was removed. Runtime instructions remain `./target/release/cumo --open` or `cumo --open` when installed; the app binds only to loopback by default.

## Product value plan implementation (2026-10-16)

- Added scan-to-scan change comparison, finding evidence history, spreadsheet-safe remediation-plan CSV, enforced credential-audit safety profiles, completion summaries with opt-in desktop notices, and an English/Turkish accessibility/localization audit. The staged plan and acceptance scope are in [FEATURE-PLAN.md](FEATURE-PLAN.md); feature behavior and limitations are in [FEATURES.md](FEATURES.md).
- Focused Rust tests passed for scan comparison (3), credential profile bounds, old backup migration, read-only comparison API, and persistable finding history. `cargo fmt --check`, `cargo clippy --locked --all-targets -- -D warnings`, `node --check ui/app.js`, and `node tests/ui_contract.cjs` passed; UI contracts cover 21 empty/populated views.
- Full `cargo test --locked -- --test-threads=1`: 128 tests, 122 passed and 6 failed for environment restrictions: four fixture tests cannot bind loopback TCP/UDP sockets (`Operation not permitted`), Chromium DevTools pipe startup fails, and PDF rendering is unavailable. These paths are not claimed as verified.
- `cargo build --release --locked` completed successfully after the feature implementation (the build emitted an unused import warning in the comparison module, then removed); current source also compiles cleanly under Clippy and tests. A final release rebuild was attempted after that import-only cleanup but the sandbox command stream stopped returning output; the release artifact from the successful build predates only the unused-import cleanup, which has no runtime effect.
- No live scan, credential attempt, or PoC was run as part of this feature plan.

Date: 2026-10-15. Scope: supplied Windows Goby reference and changes to existing Cumo. Rust/Cargo 1.94.1 on Linux. Historical live results are preserved in `reference/VALIDATION-HISTORY.md`; they are not substituted for current verification.

## Build and static checks

- `cargo fmt --check`: passed.
- `cargo clippy --offline --bin cumo -- -D warnings`: passed.
- `cargo build --release --offline --locked`: passed; optimized binary at `target/release/cumo`.
- `node --check ui/app.js`: passed.
- `node tests/ui_contract.cjs`: passed. Nineteen empty/populated views plus actual Windows catalog wrapper/paging/filter/detail, all-source inventory, heterogeneous CVE fields, custom editor/validator request, default-disabled selection, task backups including custom definitions, escaping and CSS syntax.
- `bash -n install.sh`, `shellcheck install.sh`, installer `--dry-run`: passed. No installation/system modification performed.

## Rust tests

`cargo test --offline --bin cumo -- --test-threads=1` ran **99 tests: 94 passed, 5 failed, none ignored**. Twelve API tests passed, including atomic custom-library import, persistence/reopen, rejection rollback, offline evaluation without state mutation, selection, active-task guards, immutable task definitions and portable task backups/conflict handling. Five custom-rule tests and twelve vulnerability tests passed, including positive/negative offline fixtures for all **53 bundled checks**.

The compiled Rust port adds seven DSL tests and 31 source-derived native callback tests, all passing. All 622 portable phases (566 scan + 56 exploit) were checked against an independent source evaluator with four response fixtures each: 2,488 comparisons passed. The callback tests verify exact request method/URI/headers/body digest and positive/negative response predicates. Three native transport tests passed for origin restrictions, request encoding/framing, HTTP content-length/chunked parsing and interim status handling. These tests send no exploit or network traffic.

`python3 tools/generate_poc_rules.py --check` passed for all 1,096 typed definitions. Ten Python source/inventory/callback tests passed. A Rust test verified zero prohibited brand expressions in ported sources and serialized definitions. Six source records requiring a brand-dependent functional literal are blocked, rather than rewritten as supposedly equivalent rules.

The five failures were not skipped or weakened:

- `auth_attempt::tests::http_basic_fixture_and_closed_ports_do_not_echo_secrets`: loopback bind failed with OS error 1, Operation not permitted.
- `fingerprint::observe::tests::http_ssh_smtp_ftp_and_rdp_fixtures_do_not_keep_secrets`: same loopback bind failure.
- `web::tests::exposure_probes_record_markers_without_response_bodies`: same loopback bind failure.
- `chromium::tests::screenshot_and_pdf_use_chromium_directly`: Chromium DevTools pipe failed with Broken pipe before capture.
- `report::tests::pdf_report_is_a_valid_document`: PDF rendering failed.

A separate socket probe confirmed AF_INET socket creation returns EPERM while AF_UNIX is allowed. Live HTML layout, screenshots, local probes and end-to-end scan/auth flows remain blocked/unverified here. Offline matcher fixtures are not successful original PoC runs or vulnerable-product reproductions.

## Reference evidence and preservation

REA MCP actually inspected current ASAR selected sources and PE Go metadata. Evidence/limitations are in `reference/rea-current-focused.json` and `reference/rea-current-go.json`. Four JavaScript files parsed without errors; graph coverage is partial. The initial unbounded ASAR pass was canceled and supplies no claimed coverage.

Ten source/inventory/callback tests passed, including: complete mapping of 1,169 external example files, exact embedded JSON ranges/catalog links, valid partial Cumo mappings with no original execution claims, and every original Goby SHA-256 matching its before/after manifest.

The supplied files yield 1,522 source records and 1,096 unique JSON objects. Seventeen records have partial correspondence to independent Cumo probes. Their offline matcher results are recorded separately from original execution verification, which remains false. The 113 opaque .poc records lack a portable decoder/runtime; 70 Go records depend on Go/native callback semantics, and one expJson literal is invalid JSON. Every example's dependencies/reasons are in `reference/goby-windows-examples.html` and `reference/goby-windows-inventory.json`.

Goby startup through Wine used a complete temporary copy and prefix; Wine exited with signal 31 (SIGSYS), without output or GUI. See `reference/current-runtime-attempt.json`. No original application scan/PoC action was requested and no external target was contacted. Goby files were unchanged. Full original feature/rule/PoC parity has not been achieved.

## Reproduction

Run the README checks in an environment permitting loopback sockets and sandboxed Chromium. Start Cumo with `./target/release/cumo --data-dir ./review-workspace --open`, then use the printed loopback address (default http://127.0.0.1:8362). The --stdio API validates documents/evidence without sockets or scheduler. Inventory reproduction requires the supplied sibling goby directory and never executes it.

## Final compiled API smoke

The final optimized binary passed stdio API checks for all 1,096 compiled definitions, 566/56 capability counts, exact generation-source digest, offline matching, unsupported-phase rejection before requests, external-target rejection, unchanged empty workspace, and source-archive dependency completeness. An explicit supported scan against literal loopback port 1 returned `error` with `Connect local fixture: Operation not permitted (os error 1)`, never a match. Details are in `reference/current-rust-api-smoke.json`. This is not a successful live PoC run.
