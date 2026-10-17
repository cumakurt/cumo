# End-to-end audit fix round 5 (2026-10-17)

- [x] P1: proxy `***@` host-change merge (keep userinfo, apply new host)
- [x] P1: append merge keeps accepted / resolves stale leftovers
- [x] P1: finding history actions import-safe (`status_changed`) + bounded
- [x] P1: Nuclei OAST requires explicit Interactsh server; severity floor
- [x] P2: workspace delete gate test no longer races ops reclaim
- [x] UI/docs/tests + Review
- [x] Stop scan beside Pause (always visible) + immediate halt (API phase + Nuclei SIGKILL)

## Assumptions

- Preserve loopback same-user GET model
- Nuclei default severity floor remains `info` (all severities) for backward compatibility
- OAST off by default; enabling OAST without a pinned Interactsh URL is rejected
- No labeled FP/FN rates claimed

## Review

### Verified fixes

1. **Proxy redacted host change (P1)** — `/api/settings` used to restore the full stored proxy whenever the form still contained `***@`, so changing host/port while credentials were redacted was silently ignored. `merge_redacted_http_proxy` keeps stored userinfo and applies the new scheme/host/port. Tests: net_policy merge cases + `settings_merge_redacted_proxy_host_changes`.
2. **Append finding wipe (P1)** — `merge_append_findings` dropped prior non-Nuclei findings that no longer matched. Accepted/`not_applicable` are kept; open/reviewed leftovers become `resolved` with history. Test: `merge_append_findings_keeps_accepted_and_resolves_stale_open`.
3. **Import-breaking history action (P1)** — Append retirement wrote `action: "resolved"`, which JSON import rejects (only `observed`/`status_changed`). Now uses `status_changed` and caps finding history at 64 (triage path too).
4. **Nuclei OAST pinning + severity floor (P1)** — OAST requires an explicit Interactsh URL (`-iserver`); public Interactsh is not used. `minimum_severity` maps to `-severity` and filters parse-time. UI + NUCLEI.md updated.
5. **Delete-gate flake (P2)** — Ops worker reclaimed injected `running`/`sending` before delete. Gate extracted to `delete_block_reason`; unit-tested without workers; integration uses non-reclaimed `queued` verification.

### Validation

- `cargo fmt --check` (via `cargo fmt` then suite): clean
- `cargo clippy --offline --bin cumo -- -D warnings`: pass
- `cargo test --offline --bin cumo -- --test-threads=1`: **272 passed**, 1 ignored
- `node --check ui/app.js`; `node tests/ui_contract.cjs`; `node tests/analysis_contract.cjs`: pass

### Stop scan (follow-up)

- Task history Actions shows **Pause** and **Stop** side by side (`nextScanAction`); both stay visible under row collapse (`data-keep-visible` / `task-stop`).
- `POST /api/tasks/{id}/stop` sets `status`/`phase` to `stopped` immediately and marks in-flight Nuclei report `stopped`.
- Nuclei child process group receives **SIGKILL** on Stop (also works after pause SIGSTOP).
- Discovery / credential / web capture paths already exit via `wait_until_runnable` / `stopped()` when status leaves `running`/`paused`.

### Open / deferred

- Broad GET auth for `/api/state`, exports, screenshots, backups (loopback same-user)
- On-disk reference inventory historical 566 portable scans; API overlay 571
- Live LAN / FOFA / full NVD mirror / labeled FP-FN rates: not measured this round
- Subagent exploration hit usage limits; remaining risk surface reviewed manually on critical paths
- In-flight TCP/UDP probe sockets still finish the current attempt before the worker exits (status gate is between probes / at phase boundaries); Nuclei is force-killed immediately.
