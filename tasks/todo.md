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
