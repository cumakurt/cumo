# Deep analysis + 192.168.1.0/24 lab validation

- [x] Baseline: fmt / clippy / cargo test / ui contracts
- [x] Static review + P0/P1 fixes on uncommitted MVP
- [x] Release build + isolated lab server (`/tmp/cumo-lab-ws`)
- [x] L1–L5: discovery / advanced / web / vuln+nuclei / deep ports
- [x] L6–L9: targeted audit / lifecycle / export / operations
- [x] Offline: rule workbench, workspaces, stdio smoke
- [x] Closeout: Review section + VALIDATION lab note

## Assumptions

- Ports: practical common-service matrix; deep ports only on confirmed live hosts
- Credential audit: off on main /24; conservative targeted second pass only
- FOFA / external webhooks / full NVD mirror: out of scope for this campaign

## Review

### Baseline

- `cargo fmt --check`, `cargo clippy --offline --bin cumo -- -D warnings`: pass
- `cargo test --offline --bin cumo -- --test-threads=1`: **247 passed**, 1 ignored
- `node tests/ui_contract.cjs`, `node tests/analysis_contract.cjs`: pass

### Code fix (P1)

- `authenticated_followup` / `establish_form_session` hardcoded form field names
  (`username`/`password`). Wired to `AuditConfig.form_username_field` /
  `form_password_field` via [`src/web.rs`](../src/web.rs) and
  [`src/scanner.rs`](../src/scanner.rs).

### Lab results (`192.168.1.0/24`, workspace `/tmp/cumo-lab-ws`)

| Step | Result |
|------|--------|
| **L1** liveness+TCP `/24` ports 22,80,443,445,3389,3306,5432,8080,8443 | **pass** — 6 assets (not ~254 FP), hosts include `.1` and `.200`, 20 findings, screenshots on web |
| **L2** UDP + ICMP + mDNS/UPnP + NetBIOS/LLMNR | **pass** — 6 assets; UDP silence=`unknown`, refused=`closed`; DNS responded on `.1` |
| **L3** web/identity on live hosts | **pass** — 10 pages, 9 screenshots, 18 findings |
| **L4** assessments + Nuclei | **pass** — completed; nuclei `partial` 97% / 93 matches / 110 findings (17 exposure + 93 nuclei); 909 template errors recorded, not a task failure |
| **L5** ports `1-1024` on live hosts | **pass** — 15 services (DNS/SMB/RPC/CUPS/syslog extras) |
| **L6** conservative credential audit | **pass** — adapters ran; 0 false accepts; explicit errors (SSH host-key/TLS/Basic challenge/SMB guest) |
| **L7** pause/resume/stop, append, compare, bulk triage | **pass** — lifecycle OK; append kept 6 assets; `meaningful_changes` populated; bulk reviewed 3 findings |
| **L8** JSON/HTML/PDF export | **pass** — export v1 (no passwords); HTML technical/executive; PDF 8 pages / ~2 MiB. CSV is client-side UI export (smoke-generated 12 rows) |
| **L9** Operations/Assurance | **pass** — operations certificates=4, cases present; assurance policy/coverage; encrypted backup create OK |

### Offline

- Unified rules: 1577 entries
- PoC evaluate: offline unsupported phase returns explicit status (not crash)
- Multi-workspace create/select: OK
- `--stdio` GET `/api/state`: OK

### Out of scope (not claimed)

- FOFA live search, external webhook delivery, authenticated follow-up with a real accepted form login on this lab (no matching credentials), full NVD year mirror completeness beyond background import already running at server start

### Host liveness lesson

- Confirmed: unconfirmed addresses were logged and not inventoried; alive inventory stayed at 6 hosts on `/24`.

# Vulnerability analysis strengthen (MVP)

- [x] TLS certificate expired / expiring ≤30d / hostname-mismatch matchers + builtin rules + fixtures
- [x] NVD `os_confidence=conflicting` demotion, CPE product aliases, UI demoted confidence bucket fix
- [x] HttpExposure rules: phpinfo, `.env`, `.git/HEAD`, Spring actuator health
- [x] Findings UI related evidence (same host/port/CVE) + `not_applicable` triage (API/import/ops/UI)
- [x] Docs (FEATURES / VULNERABILITY-INTELLIGENCE / VALIDATION) + fmt/clippy/cargo test/ui_contract

## Review

- `cargo fmt`, `cargo clippy --offline --bin cumo -- -D warnings`: pass
- `cargo test --offline --bin cumo -- --test-threads=1`: **247 passed**, 1 ignored
- `node tests/ui_contract.cjs`: pass
- Catalog fixture `resources/exposure-rules.json` regenerated to 62 mandatory rules
- EPSS deferred; operator suppress uses first-class `not_applicable` finding/case status

# Visual UX polish (operator triage)

- [x] Finding type badges, confidence meter, TLS cert card
- [x] Related evidence cluster in finding detail
- [x] Asset / fingerprint OS confidence chips
- [x] Topology severity heat, OS/UDP cues, capture thumbnails
- [x] Web gallery risk overlays
- [x] Subtle motion + empty-icon polish + TR strings
- [x] ui_contract validation

## Review

- `node tests/ui_contract.cjs`: pass (includes finding-type, confidence-meter, evidence-cluster)
- UI-only change; cargo suite not required

# Visual UX round 2 (operator density)

- [x] Live scan heartbeat (overview attention + tasks progress phase color)
- [x] Findings age / SLA heat rails
- [x] Compare before/after fingerprint mini rows
- [x] Analysis host / timeline sparklines
- [x] Dark-mode protocol color contrast
- [x] Skeleton loading for ops / assurance / work queue
- [x] Task console log tone borders
- [x] Port sidebar protocol-colored selected state
- [x] ui_contract + review

## Review

- `node --check` on touched UI modules: pass
- `node tests/ui_contract.cjs`: pass (heartbeat, SLA heat, sparkline, skeleton, console tone, port-tint, diff-fingerprint)
- `node tests/analysis_contract.cjs`: pass
- UI-only change; cargo suite not required

# Legacy workflows MVP (Cumo-native)

- [x] Network interface selection (list + Linux SO_BINDTODEVICE / source bind)
- [x] Printer exclusion (ports + device_class skip deep assessment)
- [x] HTTP(S) proxy for curl web probes + Nuclei (Chromium screenshots stay direct)
- [x] Tolerant Cumo JSON import migration (not proprietary third-party)
- [x] Branded HTML/PDF cover (org, title, blurb, optional logo)
- [x] UI settings/scan + capabilities + docs
- [x] Tests + review

## Review

- `cargo clippy --offline --bin cumo -- -D warnings`: pass
- `cargo test --offline --bin cumo -- --test-threads=1`: **251 passed**, 1 ignored
- `node --check ui/app.js`, `node tests/ui_contract.cjs`: pass
- Not in scope (by design): proprietary third-party binaries, DOCX Word templates, SOCKS proxies, Chromium-through-proxy screenshots


# Vulnerability intelligence pack (Nuclei live + EPSS + fingerprint + OSV)

- [x] Nuclei: `last_template_id` on report, live log/task UI, community repo inventory in status
- [x] EPSS: workspace scores map, fetch/import API, apply on CVE findings, UI + ops priority
- [x] Fingerprint: more HTTP/product/version detectors + CPE aliases
- [x] OSV: package evidence on fingerprint; bounded query when ecosystem+name+version present
- [x] Docs (FEATURES / VULNERABILITY-INTELLIGENCE / NUCLEI) + tests

## Scope notes

- CNVD and exploit runtime out of scope
- OSV only for observed package evidence (not full SBOM upload)
- EPSS is a triage signal, not exploit proof


## Review

- Nuclei live `last_template_id` / community inventory: done
- EPSS fetch/import + finding fields + ops priority: done
- Fingerprint HTTP/product/script version detectors + CPE aliases: done
- OSV package candidates when versioned ecosystem evidence exists: done
- `cargo clippy --offline --bin cumo -- -D warnings`: pass
- `cargo test --offline --bin cumo`: **256 passed**, 1 ignored
- `node tests/ui_contract.cjs`: pass
- Out of scope: CNVD, exploit runtime, full SBOM upload


# Nuclei faster + safer scanning

- [x] Safe CLI: `-nh` (skip httpx; targets already probed), tunable `-bs` / `-mhe` / retries
- [x] Safer-faster defaults: rate 100, concurrency 25, bulk 25, timeout 7s, mhe 15
- [x] UI Balanced/Fast presets + new knobs; keep dut/ni/dr/unsigned defaults
- [x] Tests + NUCLEI.md / FEATURES note

## Review

- `-nh`, `-mhe`, configurable `-bs`/`retries`; Balanced defaults + Fast preset
- Safety unchanged: `-dut`, `-ni`, `-dr`, no OAST/unsigned/DAST/headless by default
- `cargo test` nuclei::* pass; clippy `-D warnings` pass; ui_contract pass


# Remove unused offline reference artifacts

Keep (runtime / regen): `resources/cumo-reference-rules.json`, `docs/reference/cumo-reference-inventory.json`, `resources/cumo-go-callback-overrides.json`, `tools/generate_poc_rules.py`, `install-nuclei.sh`, `build-icon-catalog.cjs`.

- [x] Delete offline inventory scripts + historical REA/docs/reference dumps
- [x] Delete unused `resources/reference-rules.json`
- [x] Fix markdown links to removed files
- [x] cargo test / ui_contract


# Scrub remaining brand tokens from application code/paths

- [x] Rename `goby-*` resource/inventory files to `cumo-*`
- [x] Neutralize brand literals in embedded catalogs, overlays, dictionary manifest
- [x] Update API includes, UI copy, generator, docs, tests
- [x] Regenerate typed PoC rules; portable scan phases 566 → 571

## Review

- No contiguous brand token remains in app sources/catalogs (false-positive base64 in `ui/catalog/brands.json` only)
- `cargo test` 256 pass / 1 ignored; `generate_poc_rules.py --check` and `ui_contract` pass

# End-to-end audit fix (2026-10-17)

- [x] Lifecycle: stop/failed gates on analyze/capture; durable startup persist failure
- [x] UI: findings hotkeys ignore inputs; safeHttpUrl; catalog counts 1584/62
- [x] Inventory: live PoC status overlay on unified-rules; VALIDATION checks count
- [x] Security: dictionary GET requires token; UI always sends token
- [x] Verify: fmt / clippy / cargo test / ui contracts + Review

## Review

### Verified fixes

1. **Stop/failed lifecycle (P0)** — `analyze_open` / host liveness / `upsert_service` / auth follow-up no longer mutate after non-`running`; capture gated with `wait_until_runnable`; `capture_aborted` treats `failed` like `stopped`. Tests: `wait_until_runnable_rejects_stopped_and_failed`, `capture_aborts_for_stopped_and_failed_tasks`.
2. **Startup persist (P0)** — failed `running` persist now uses a second `db.change` to durable-fail; passwords cleared only when that save succeeds.
3. **Findings hotkeys (P1)** — ignore when focus is `input/textarea/select/contenteditable` (`ui/ux.js`).
4. **javascript: href (P1)** — `safeHttpUrl()` for web captures and factory docs; contract coverage.
5. **Catalog drift (P1)** — `/api/unified-rules` + `/api/reference-inventory` overlay live PoC preflight (571 portable scans); UI Load **1,584** / fallback **62**.
6. **Dictionary GET token (P1)** — HTTP requires `X-Cumo-Token` for `/api/dictionaries/{profile}`; UI `api()` always sends token.
7. **Provenance hygiene (P2)** — cleared 79 rewritten fake `GifAddress` URLs; dictionary manifest uses `reference-distribution-2.9.32`; regenerated `SOURCE_SHA256` only.

### Validation

- `rustfmt` on touched Rust files; `cargo clippy --offline --bin cumo -- -D warnings`: pass
- `cargo test --offline --bin cumo -- --test-threads=1`: **258 passed**, 1 ignored
- `python3 tools/generate_poc_rules.py --check`: Verified
- `node --check ui/app.js ui/ux.js`; `node tests/ui_contract.cjs`; `node tests/analysis_contract.cjs`: pass

### Open / deferred

- Broad GET auth for `/api/state`, exports, screenshots (loopback same-user model; only dictionaries tightened this round)
- Embedded inventory JSON on disk still stores historical 566 until next offline regen; API overlay is source of truth at runtime
- Author emails / schema keys rewritten during brand scrub remain neutralized (not restored)
- Live FOFA, webhooks, FreeRDP/SSH lab, full NVD mirror sync: not re-run here
- NVD candidate / port-only / auth-port heuristics: intentional candidate FP risk; no labeled FP/FN rates


# End-to-end audit fix round 2 (2026-10-17)

- [x] P0: `active_tasks` cleanup on all `run_task` exits + durable fail
- [x] P1: advanced discovery `running` gate; DNS uses `wait_until_runnable`
- [x] P1: append finding merge (preserve triage; keep Nuclei until reimport)
- [x] P1: workspace delete shuts down scheduler/ops workers
- [x] P2: UI confidence reset; report/backup workspace scoping; finding keyboard index
- [x] P2: Actuator/Docker markers; NVD CPE confidence preference
- [x] Align ASSURANCE.md policy-window wording with fail-closed code
- [x] Verify: fmt / clippy / cargo test / ui contracts + Review

## Assumptions

- Preserve intentional port-only “service exposed” inventory rules
- No broad GET token requirement (loopback same-user model); residual risk stays deferred
- Portable-phase **571** is runtime/API truth; on-disk inventory **566** remains historical until offline regen

## Review

### Verified fixes

1. **`active_tasks` leak (P0)** — `ActiveTaskGuard` clears the slot on every `run_task` exit and durable-fails stuck `running`/`paused` tasks. Test: `active_task_guard_clears_slot_and_fails_running_task`.
2. **Advanced discovery after stop (P1)** — asset merge/`save` requires `status == "running"`.
3. **DNS pause/fail (P1)** — resolution loop uses `wait_until_runnable` instead of only checking `stopped`.
4. **Append wipe (P1)** — `merge_append_findings` regenerates mandatory/custom/NVD/OSV findings while preserving triage and Nuclei hits. Test: `merge_append_findings_preserves_triage_and_nuclei`.
5. **Workspace delete orphans (P1)** — `Store::request_shutdown` + scheduler/ops exit; `save` fails closed while shutting down; brief wait before `remove_dir_all`.
6. **UI workspace / filters (P2)** — report sends `X-Cumo-Workspace`; backup download uses `?workspace=`; `confidenceFilter` resets on navigation; grouped findings use global keyboard indices.
7. **FP markers (P2)** — Actuator requires Spring status values; Docker requires `ApiVersion`+`GitCommit`; fixture JSON synced.
8. **NVD demotion lock-in (P2)** — prefer higher-confidence CPE row per CVE. Test: `better_cpe_row_replaces_earlier_platform_conflict`.
9. **ASSURANCE.md** — policy window documented as fail-closed for new probes.

### Validation

- `cargo fmt --check`: pass
- `cargo clippy --offline --bin cumo -- -D warnings`: pass
- `cargo test --offline --bin cumo -- --test-threads=1`: **261 passed**, 1 ignored
- `node --check ui/app.js ui/ux.js ui/operations.js`: pass
- `node tests/ui_contract.cjs`: pass
- `node tests/analysis_contract.cjs`: pass

### Open / deferred

- Broad GET auth for `/api/state`, exports, screenshots, backups (loopback same-user model)
- Proxy userinfo visible in `/api/state`; curl `-u` argv during authenticated follow-up
- Restore journal may briefly hold dictionary overrides in plaintext
- Port-only inventory exposure rules (intentional noise)
- On-disk reference inventory still historical 566 portable scans; API overlay is 571
- Live LAN / FOFA / full NVD mirror / labeled FP-FN rates: not measured this round

# End-to-end audit fix round 3 (2026-10-17)

- [x] P0: socket discovery uses network_interface; probe does not treat generic "failed" as closed
- [x] P0: liveness preferred-port starvation (reserve non-preferred slots)
- [x] P1: durable finalize save retry; policy-window persist + password clear
- [x] P1: equal-confidence KEV/CVSS tie-break
- [x] P1: backup path_base + workspace delete XSS
- [x] P1: clear ops/assurance on workspace switch; gate stale /api/state
- [x] P2: confidenceFilter saved views; focus clamp; proxy redact; curl stdin; journal dict clear; marker harden
- [x] Verify: fmt / clippy / cargo test / ui contracts + Review

## Assumptions

- Preserve intentional port-only inventory exposure rules and loopback same-user GET model
- Settings form may show redacted proxy (`***@`); save keeps prior secret unless URL is replaced
- Marker hardenings are example-case FP reductions; no labeled FP/FN rates claimed

## Review

### Verified fixes

1. **Interface-bound discovery (P0)** — `socket_discover` uses `net_policy::tcp_connect` with task interface.
2. **Probe false-closed (P1)** — fatal bind/poll/permission errors no longer match generic `"failed"` as closed.
3. **Liveness starvation (P0)** — `liveness_tcp_ports` reserves up to two slots for non-preferred selected ports.
4. **Durable finalize / policy window (P1)** — finalize retries save after failure; policy-window fail clears passwords and persists.
5. **KEV tie-break (P1)** — equal confidence prefers KEV then higher CVSS (`equal_confidence_prefers_kev_and_higher_cvss`).
6. **Backup download (P1)** — `/backups/` uses `path_base` so `?workspace=` works.
7. **Workspace delete XSS (P1)** — delete dialog body escapes the workspace name.
8. **Workspace switch races (P1)** — caches cleared; `refreshGeneration` / workspace-id gate; forced ops/assurance reload.
9. **P2 hygiene** — confidenceFilter in saved views; focus clamp; proxy redact in `/api/state`; Basic auth via curl `--config -`; restore journal clears dictionary overrides; tighter git/svn/jira/docker/dotenv/druid/spring-admin markers.

### Validation

- `cargo fmt --check`: pass
- `cargo clippy --offline --bin cumo -- -D warnings`: pass
- `cargo test --offline --bin cumo -- --test-threads=1`: **262 passed**, 1 ignored
- `node --check` on touched UI modules; `node tests/ui_contract.cjs`; `node tests/analysis_contract.cjs`: pass

### Open / deferred

- Broad GET auth for `/api/state`, exports, screenshots, backups (loopback same-user)
- Append closed-port retirement, screenshot final upsert race, workspace delete vs running verification/delivery, ops stuck `sending`, distro `.el` over-demotion, CVSS Primary pick, engine create catalog rollback
- Nuclei severity floor / OAST / port-only severity demotion / CPE platform_unknown / Spring JSON whitespace
- On-disk reference inventory historical 566; API overlay 571
- Live LAN / FOFA / full NVD / labeled FP-FN rates: not measured

# End-to-end audit fix round 4 (2026-10-17)

- [x] P0/P1: append closed-port retirement + screenshot final merge
- [x] P0/P1: workspace create catalog rollback; delete vs verification/delivery
- [x] P0/P1: ops stuck `sending`/`running` reconcile
- [x] P1: CPE platform_unknown; CVSS Primary; distro `.el[0-9]`; export proxy redact
- [x] P1/P2: TR filter `value=`; ops/assurance workspace race; Spring whitespace; port-only → info
- [x] Verify: fmt / clippy / cargo test / ui contracts + Review

## Assumptions

- Preserve loopback same-user GET model (no broad token gate)
- JSON `/api/export` redacts proxy userinfo; encrypted backup remains the secret-preserving path
- Port-only inventory rules demoted to `info` (still emitted); Nuclei severity floor / OAST pinning deferred
- No labeled FP/FN rates claimed

## Review

### Verified fixes

1. **Append closed-port retirement (P1)** — After TCP append rediscovery, services absent from the open set are pruned; `open`/`reviewed` findings on those ports become `resolved` with history (`accepted`/`not_applicable` kept). Test: `retire_closed_append_endpoints_resolves_stale_open_findings`.
2. **Screenshot final merge (P1)** — Shared `merge_web_page_screenshots` used by `upsert_service` and the final analyze write. Test: `merge_web_page_screenshots_keeps_prior_capture`.
3. **Workspace create rollback (P1)** — Failed `save_catalog` shuts down workers, removes store entry, deletes dir, pops catalog entry. Test: `create_rolls_back_when_catalog_save_fails`.
4. **Workspace delete ops gate (P1)** — Delete blocked while verification `queued|running`, delivery `sending`, or Nuclei running. Test: `delete_rejects_active_verification_and_sending_delivery`.
5. **Ops stuck reclaim (P1)** — `reclaim_interrupted_ops` shared with bootstrap; worker loop reclaims leftover `sending`/`running`; finish path retries lock. Test: `reclaim_interrupted_ops_clears_sending_and_running`.
6. **CPE unknown `target_sw` (P1)** — Unknown platform no longer drops the CPE row (`platform: None`). Test: `parse_cpe_keeps_unknown_target_software`.
7. **CVSS Primary (P1)** — Prefer `type == Primary` within each metric family. Test: `cvss_prefers_primary_metric`.
8. **Distro `.el` (P2)** — Match `.el[0-9]` only (not `.else` / `.elastic`).
9. **Export proxy redact (P1)** — `/api/export` redacts task `http_proxy` userinfo like `/api/state`.
10. **TR findings filters (P1)** — Severity/status options use stable `value=` + translated labels; contract covers Turkish.
11. **Ops/assurance workspace race (P1)** — Generation + workspace id gates; force-refresh queues when a load is in flight; switch clears loading latches.
12. **Spring health whitespace (P2)** — JSON KV markers tolerate whitespace around `:`.
13. **Port-only severity (P2)** — Pure port inventory rules are `info`; fixture JSON synced.

### Validation

- `cargo fmt --check`: pass
- `cargo clippy --offline --bin cumo -- -D warnings`: pass
- `cargo test --offline --bin cumo -- --test-threads=1`: **270 passed**, 1 ignored
- `node --check` on touched UI modules; `node tests/ui_contract.cjs`; `node tests/analysis_contract.cjs`: pass

### Open / deferred

- Broad GET auth for `/api/state`, exports, screenshots, backups (loopback same-user)
- Nuclei severity floor / OAST interactsh pinning
- Proxy `***@` host-change save semantics
- On-disk reference inventory historical 566; API overlay 571
- Live LAN / FOFA / full NVD / labeled FP-FN rates: not measured
