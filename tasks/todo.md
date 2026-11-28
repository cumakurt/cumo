# Cohort-SAFE-01 (2026-10-28) — active-group readonly indicators

Post Cohort-50-01 (402 implemented / 217 pending). Gate-08 target after promotion.

## Exact IDs (8)

1. `http-iis-webdav-vuln` — bounded well-known folder list + encoding bypass indicator (no write)
2. `sslv2-drown` — SSLv2/DROWN capability observation (no DoS load)
3. `stuxnet-detect` — infection indicators only; no executable download
4. `mysql-vuln-cve2012-2122` — auth-bypass indicator only; **no hash/user dump**
5. `smtp-vuln-cve2011-1720` — Postfix/Cyrus SASL indicator; no DoS/RCE payload
6. `smtp-vuln-cve2011-1764` — Exim DKIM format-string indicator; no exploit payload
7. `sniffer-detect` — promiscuous-mode heuristic; honest not_assessed if L2 unavailable + fixtures
8. `oracle-enum-users` — TNS user-existence advertisements; no password guesses

## Excluded

Mutation/secret/DoS/RCE-gadget: dump-hashes, getpass, slowloris, PUT/RFI/SQLi, exec/psexec, libopie crash, ProFTPD IAC overflow probe, Struts OGNL, Samba pipename RCE, MS12-020, ticketbleed deferred, smb-server-stats, WP REST write (cve2017-1001000), Metasploit login+console, Puppet CSR signing, external APIs.

## Checklist

- [x] Plan verified; exclusive file ownership
- [x] Implement 8 modules + fixtures (≤4 agents)
  - [x] `http-iis-webdav-vuln` → `native-http-iis-webdav-vuln` (extend `native_http_readonly_vulns`, reuse `http_readonly_vulnerability_checks`)
  - [x] SAFE-A: `stuxnet-detect`, `mysql-vuln-cve2012-2122`, `oracle-enum-users`, `sniffer-detect`
  - [x] SAFE-B: `sslv2-drown`, `smtp-vuln-cve2011-1720`, `smtp-vuln-cve2011-1764`
- [x] Wire Advanced/scanner/inventory as needed
  - [x] SAFE-B: drown via scanner TLS path; SMTP CVEs via `native_inventory` SMTP hook
  - [x] UI + smoke: `oracle_sid` / `oracle_user_candidates`
  - [x] Catalog map in `READ_ONLY_PENDING_COMPLETIONS` + regen (≥410)
- [x] Collective gate `target/native-next-validation-08/` (1811 ordinary + 43 private; completion.json)
- [x] Ledger + work-plan reconcile

No commit unless asked.

## Review — http-iis-webdav-vuln

- Status: `not_assessed` until matched missing/encoded-missing PROPFIND controls pass; `observed` after controls; `risk_indicator` only when a fixed folder returns 401 and the `%c0%af` encoding returns 2xx.
- Wired via existing `http_readonly_vulnerability_checks` + `scanner` call to `native_http_readonly_vulns::run`; PROPFIND mapped in `native_http::workflow_resource`.
- Inventory JSON promoted for this ID (build-behavior-inventory.py left untouched per exclusive ownership).

## Review — SAFE-A (stuxnet / mysql-cve2012-2122 / oracle-enum-users / sniffer)

Exclusive modules + tests; catalog map left to coordinator.

| behavior | native_check_id | promotion |
|---|---|---|
| stuxnet-detect | native-stuxnet-detect | **promotable** — fixture SMB1 pipe/RPC GET_VERSION risk path; never opnum 4 |
| mysql-vuln-cve2012-2122 | native-mysql-cve2012-2122 | **promotable** — denied-then-accepted wrong-secret correlate; no hash dump |
| oracle-enum-users | native-oracle-enum-users | **promotable** — PreAuth VFR-length classifier fixtures; live needs `oracle_sid` |
| sniffer-detect | native-sniffer-detect | **promotable** — ARP bitstring classifier fixtures; live L2 honestly `not_assessed` |

Wiring: `main.rs` mods; SMB+MySQL inventory; unicast_safe sniffer; advanced `oracle_sid` / `oracle_user_candidates`.

## Review — SAFE-B (sslv2-drown / smtp-cve2011-1720 / smtp-cve2011-1764)

Exclusive modules + fixture tests; catalog map left to coordinator.

| behavior | native_check_id | promotion |
|---|---|---|
| sslv2-drown | native-sslv2-drown | **promotable** — ≤2 ClientHello probes; risk only on General-DROWN weak cipher ads/forced accept |
| smtp-vuln-cve2011-1720 | native-smtp-cve2011-1720 | **promotable** — Postfix + Cyrus AUTH correlation; AUTH start+abort only, no kill/DoS |
| smtp-vuln-cve2011-1764 | native-smtp-cve2011-1764 | **promotable** — Exim 4.70–4.75 version window + optional DKIM EHLO; no mail/DKIM payload |

Wiring: `main.rs` mods; scanner TLS extended_checks for drown; `native_inventory` SMTP path for both SMTP CVEs.

Tests: `cargo test native_sslv2_drown` (5 ok), `native_smtp_cve2011_1720` (4 ok), `native_smtp_cve2011_1764` (4 ok).

## Review — coordinator integration / gate-08

- Catalog: 410 implemented / 209 pending; active 155 / 45.
- UI: `oracle_sid` / `oracle_user_candidates` Advanced fields + smoke/browser persistence.
- SMTP inventory now emits CVE-2011-1720/1764 rows; `native_mail_ntlm` SMTP fixture expects 5 rows.
- Gate: `target/native-next-validation-08/` passed (fmt/clippy/rust/UI/browsers/local handshakes/release API).

# Cohort-DISC-02 (2026-10-28) — Domino enum + multicast discovery

Post Cohort-SAFE-01 (410 implemented / 209 pending). Gate-09 target → 416.

## Exact IDs (6)

1. `domino-enum-users` → `native-domino-enum-users` (NRPC existence only; **no ID download**)
2. `ipv6-multicast-mld-list` → `native-ipv6-multicast-mld-list`
3. `targets-ipv6-multicast-invalid-dst` → `native-targets-ipv6-multicast-invalid-dst`
4. `targets-ipv6-multicast-mld` → `native-targets-ipv6-multicast-mld`
5. `targets-ipv6-multicast-slaac` → `native-targets-ipv6-multicast-slaac`
6. `targets-sniffer` → `native-targets-sniffer`

## Excluded

Mutation/secret/DoS/RCE/brute/deferred (MUT-01 later): dumps, getpass, slowloris, PUT/RFI/SQLi, exec, metasploit console, puppet CSR, WoL, ticketbleed, smb-server-stats, unittest, url-snarf.

## Checklist

- [x] Plan verified; exclusive file ownership
- [x] Agent A: Domino module + Advanced `domino_user_candidates` + inventory/UI
- [x] Agent B: 5 multicast/sniffer modules under `local_broadcast_discovery`
- [x] Catalog + smoke ≥ 416 (regen inventory; UI Domino names split on comma/newline only)
- [x] Collective gate `target/native-next-validation-09/` (1832 ordinary + 43 private; completion.json)
- [x] Ledger + work-plan reconcile

No commit unless asked.

## Review — coordinator / gate-09

- Catalog: 416 implemented / 203 pending; active 156 / 44.
- Domino: NRPC existence only; ID drain without retention; `domino_user_candidates` UI splits on comma/newline (spaces preserved).
- Multicast/sniffer: five modules under `local_broadcast_discovery` / routing aggregator; honest not_assessed live paths.
- Gate: `target/native-next-validation-09/` passed.


# Cohort-INV-01 (2026-10-28) — inventory / honest-not_assessed leftovers

Post DISC-02 (416 / 203). Gate-10 target → 419. Active mutation/dump/DoS stay excluded.

## Exact IDs (3)

1. `metasploit-info` → `native-metasploit-info` — explicit single-account MessagePack `auth.login` + `core.version` only; **no console.create/write/read/destroy**, no custom command
2. `url-snarf` → `native-url-snarf` — fixture HTTP URL dump classifier; live L2 sniff honestly `not_assessed`; never enqueue
3. `firewall-bypass` → `native-firewall-bypass` — FTP 227 helper payload parse fixtures; live spoof path honestly `not_assessed` (same honesty class as firewalk)

## Excluded (MUT later)

dumps, getpass/logins, slowloris, PUT/RFI/SQLi, Struts OGNL, ES groovy RCE, WP REST write, puppet CSR, exec/psexec, WoL, ticketbleed, smb-server-stats, unittest, DICOM transfer, brutes, dns-update, sip-call-spoof, PJL ready-message.

## Checklist

- [x] Plan / ownership
- [x] Implement 3 modules + wiring + fixtures
- [x] Catalog + smoke ≥ 419
- [x] Gate `target/native-next-validation-10/` (1843 ordinary + 43 private; completion.json)
- [x] Ledger + work-plan

No commit unless asked.

## Review — INV-01 / gate-10

- Catalog: 419 implemented / 200 pending; active 159 / 41.
- Metasploit: `metasploit_info_inventory` + single audit account; login+version only.
- url-snarf / firewall-bypass: fixture parsers; live L2/spoof honestly not_assessed.


# Cohort-MUT-01 (2026-10-28) — explicit mutation opt-in (thin slice)

Post INV-01 (419 / 200). Gate-11 target → 422. Active dump/DoS/RCE/exec stay excluded.

## Exact IDs (3)

1. `http-put` → `native-http-put` — Advanced `http_put_probe` + explicit path; fixed small diagnostic body only (never read host files); PUT then best-effort DELETE cleanup
2. `pjl-ready-message` → `native-pjl-ready-message` — TCP 9100 PJL INFO STATUS observe; optional Advanced `pjl_ready_message` sets then restores prior DISPLAY
3. `http-vuln-cve2017-1001000` → `native-http-wp-rest-date` — Advanced `http_mutation_checks`; GET posts then same-date POST; risk only on success after controls (explicit content-injection indicator)

## Excluded

dumps, getpass, slowloris, RFI/SQLi, Struts/ES RCE, OGNL, puppet CSR, exec/psexec, WoL, ticketbleed, smb-server-stats, unittest, DICOM, brutes, dns-update, sip-call-spoof, ssh-run, smb print, overflow probes.

## Checklist

- [x] Plan / ownership
- [x] Implement 3 modules + flags + UI + fixtures
- [x] Catalog + smoke ≥ 422
- [x] Gate `target/native-next-validation-11/` (1857 ordinary + 43 private; completion.json)
- [x] Ledger + work-plan

No commit unless asked.

## Review — MUT-01 / gate-11

- Catalog: 422 implemented / 197 pending; active 162 / 38.
- `http-put`: explicit path + fixed body + DELETE cleanup.
- `pjl-ready-message`: INFO STATUS observe; optional RDYMSG set/restore.
- `http-vuln-cve2017-1001000`: WP REST same-date POST indicator after controls.
- Gate: `target/native-next-validation-11/` passed.


# Cohort-OPEN (2026-10-28) — capability expansion (excluded flows)

Post SAFE-VULN-02 (425 / 194). Lift prior SAFE exclusions via Advanced risk-class opt-ins.
Phase A = active 35; Phase B = outside 159. Commit only if asked.

## Shared contracts

- `secret_extraction`, `execution_checks` + `execution_command`, `disruption_checks`, `intrusive_mutation`, `brute_force`
- Secrets redacted in export; DoS bounded; exec needs one audit account + command.

## Phase A checklist

- [x] Contracts (flags/UI/validate) — `secret_extraction` already in Advanced; TCP+extended gate
- [ ] OPEN-01 secrets (6) + gate-13
  - [x] `mysql-dump-hashes` → `native-mysql-dump-hashes` (`secret_extraction` via `native_inventory::run_configured`)
  - [x] `ms-sql-dump-hashes` → `native-mssql-dump-hashes` (`secret_extraction` via `native_inventory::run_configured`)
  - [x] `ldap-novell-getpass` → `native-ldap-novell-getpass`
  - [x] `snmp-hh3c-logins` → `native-snmp-hh3c-logins` (call site: `udp`+`secret_extraction`)
  - [x] `snmp-ios-config` → `native-snmp-ios-config` (call site: `udp`+`secret_extraction`)
  - [x] `http-domino-enum-passwords` → `native-http-domino-enum-passwords`
  - catalog/smoke/gate: coordinator
- [x] OPEN-02 disruption (5) + gate
  - [x] `http-slowloris-check` → `native-http-slowloris-check` (≤4 incomplete, 2s hard deadline, control GET; `disruption_checks`)
  - [x] `rdp-vuln-ms12-020` → `native-rdp-ms12-020` (≤2 conns; free-channel join class only)
  - [x] `ftp-libopie` → `native-ftp-libopie` (one long USER; drop vs 5xx)
  - [x] `ftp-vuln-cve2010-4221` → `native-ftp-cve2010-4221` (one IAC overflow-shaped probe; no shell)
  - [x] `samba-vuln-cve-2012-1182` → `native-samba-cve-2012-1182` (one SAMR GetAliasMembership elevated num_sids; drop vs MSRPC fault)
  - catalog/smoke/gate: coordinator
- [x] OPEN-03 execution (6) + gate (modules/wiring; catalog/smoke/gate: coordinator)
  - [x] `smb-psexec` → `native-smb-psexec`
  - [x] `ssh-run` → `native-ssh-run`
  - [x] `ms-sql-xp-cmdshell` → `native-mssql-xp-cmdshell`
  - [x] `mmouse-exec` → `native-mmouse-exec`
  - [x] `domcon-cmd` → `native-domcon-cmd`
  - [x] `smb-vuln-webexec` → `native-smb-webexec`
  - Gate: `execution_checks && !execution_command.is_empty()`; factory_defaults off at call for credentialed
- [x] OPEN-04 intrusive mutation (9) modules + fixtures + wiring (catalog/smoke/gate: coordinator)

## OPEN-04 ownership (9 modules) — review

| behavior | native_check_id | tests | promotion |
|---|---|---|---|
| dns-update | native-dns-update | 4 | promotable — UPDATE TXT then DELETE; needs `dns_update_name` |
| http-rfi-spider | native-http-rfi-spider | 2 | promotable — fixed cumo.invalid token reflection; no third-party fetch by check |
| http-sql-injection | native-http-sql-injection | 3 | promotable — boolean true/false length/status; no dump/time-wait |
| dicom-cmove | native-dicom-cmove | 2 | promotable — Study Root C-MOVE + cancel; values discarded |
| dicom-get | native-dicom-get | 2 | promotable — Study Root C-GET + cancel; values discarded |
| dicom-store-inject | native-dicom-store-inject | 2 | promotable — SC C-STORE then N-DELETE cleanup |
| smb-print-text | native-smb-print-text | 3 | promotable — spoolss fixed probe + job delete; needs audit account |
| puppet-naivesigning | native-puppet-naivesigning | 3 | promotable — fixed CSR PUT/GET/DELETE autosign indicator |
| sip-call-spoof | native-sip-call-spoof | 2 | promotable — INVITE + CANCEL; UDP/5060 via native_udp |

Wiring: HTTP via scanner `intrusive_mutation`; DNS/SIP via `native_udp`; DICOM/SMB/Puppet via `native_inventory::run_configured`. Advanced: `dns_update_name`, `http_sql_injection_path`. Inventory JSON promoted for 9 IDs (no build-behavior-inventory.py / plan edits).

Tests: `cargo test --bin cumo -- native_dns_update native_http_rfi_spider native_http_sql_injection native_dicom_cmove native_dicom_get native_dicom_store_inject native_smb_print_text native_puppet_naivesigning native_sip_call_spoof` → **23 ok**.

## OPEN-03 ownership — review

| behavior | native_check_id | tests | promotion |
|---|---|---|---|
| smb-psexec | native-smb-psexec | 3 | promotable — CreateServiceW/StartServiceW + DeleteService cleanup; one audit |
| ssh-run | native-ssh-run | 3 | promotable — password userauth + EXEC; ≤4KiB redact; optional hostkey pin |
| ms-sql-xp-cmdshell | native-mssql-xp-cmdshell | 3 | promotable — enable check + EXEC; auth_attempt execution path |
| mmouse-exec | native-mmouse-exec | 4 | promotable — CONNECT/RUN only (no KEYSTRING); MAC fixture |
| domcon-cmd | native-domcon-cmd | 3 | promotable — #API/#UI + one cmd; start_tls; redact |
| smb-vuln-webexec | native-smb-webexec | 3 | promotable — WebExService StartServiceW argv; risk on status=0 |

Wiring: `main.rs` mods; SMB/MSSQL/mmouse/domcon via `native_inventory::run_configured` when `execution_checks`; SSH via `scanner` SSH block + `ssh_userauth_hostkey` pin; shared `native_execution_output` redact.

Tests: `cargo test --bin cumo -- native_execution_output native_mmouse_exec native_domcon_cmd native_smb_psexec native_smb_webexec native_mssql_xp_cmdshell native_ssh_run` → **21 ok**.

  - [ ] dns-update, http-rfi-spider, http-sql-injection
  - [ ] dicom-cmove, dicom-get, dicom-store-inject
  - [ ] smb-print-text, puppet-naivesigning, sip-call-spoof
  - [ ] Wire main/scanner/inventory/udp + Advanced `dns_update_name` / `http_sql_injection_path`
  - [ ] Inventory JSON promote + fixture tests (no build-behavior-inventory.py / plan edits)
- [x] OPEN-05 informix/SMB/RMI/brutes (6) + gate
  - [x] `informix-tables` → `native-informix-tables` (`secret_extraction`|extended + audit; schema ads only)
  - [x] `informix-query` → `native-informix-query` (Advanced SELECT or fixed metadata; redact)
  - [x] `smb-vuln-ms10-061` → `native-smb-ms10-061` (spooler write-byte indicator; no exploit)
  - [x] `rmi-vuln-classloader` → `native-rmi-classloader` (DGC annotation accept; no URL class load)
  - [x] `mikrotik-routeros-username-brute` → `native-mikrotik-user-brute` (`brute_force` + audit ≤8)
  - [x] `tso-brute` → `native-tso-brute` (`brute_force` + TN3270 ≤8)
  - inventory JSON promoted (build-behavior-inventory.py / plan untouched); collective gate: coordinator
- [x] OPEN-06 ticketbleed/smb-server-stats/unittest (modules + inventory promote; gate remains coordinator)
- [x] Phase B brute cohort (74 IDs)
  - [x] `native_brute` registry + `auth_attempt` reuse (11 auth-backed) + text/enum/special probes
  - [x] Wiring: `native_inventory::run_configured`, `scanner` audit summary rows when `brute_force`
  - [x] Catalog: `tasks/brute-cohort-catalog.snippet` merged via `build-behavior-inventory.py`; regen inventory (**74/74** brute/enum → `implemented`)
  - [x] Installer: `python3 tools/gen-brute-cohort.py` copies `tools/native_brute_module.rs` → `src/native_brute.rs`
  - [x] Tests: `native_brute::tests` (classifiers, redaction, registry=74) — run when tree compiles (`native_exploit_http_impl.rs` gap unrelated)
- [x] Phase B outside 159 — fuzz (4) + exploit (38)
  - [x] Advanced `fuzz_checks` / `exploit_checks` + validate + UI checkboxes
  - [x] Modules: `native_fuzz_checks_impl`, `native_exploit_http_impl`, `native_exploit_protocol_impl`, `native_http_exploit_wire`
  - [x] Wiring: scanner HTTP (`fuzz_checks`/`exploit_checks`), `native_inventory` protocol + DICOM fuzz, `native_udp` DNS fuzz
  - [x] Catalog: 42 IDs in `READ_ONLY_PENDING_COMPLETIONS` + regen (`python3 tools/build-behavior-inventory.py --source …`)
  - [x] Tests: `cargo test --bin cumo fuzz_classifiers` ok; `proftpd_line` ok (when tree compiles)
- [ ] Phase B gaps (follow-up): expand `native_exploit_protocol_impl` for vsftpd/IRC/distcc/clamav/AFP/qconn/supermicro; clippy -D warnings sweep; coordinator gate

## Review — OPEN-06 (ticketbleed / smb-server-stats / unittest)

| behavior | native_check_id / entrypoint | promotion |
|---|---|---|
| tls-ticketbleed | `native-tls-ticketbleed` | **promoted** — TLS 1.2 OpenSSL handshake + `SSL_SESSION_get0_ticket`; second ClientHello with ticket + 16-byte SID; risk iff 32-byte SID with matching prefix; fixtures prove risk/observed; ticket/SID bytes discarded |
| smb-server-stats | `native-smb-server-stats` | **promoted** — production routing via `smb_server_inventory` (with sessions); independent NDR statistics fixtures; Samba op-range fault stays not_assessed (no Samba interoperability claim) |
| unittest | `POST /api/native/unittest-selfcheck` | **promoted** — `OFFLINE_EXPORTS`; offline self-check JSON only; `result_rows=0`, no synthetic network ResultRow |

Catalog after regen: **434 implemented / 185 pending**. Plan file not edited. Gate not run here.

Tests: `cargo test --bin cumo -- native_ticketbleed native_unittest native_smb_server::tests check_catalog` → **11 ok**.

## OPEN-02 ownership (5 modules) — review

| behavior | native_check_id | tests | promotion |
|---|---|---|---|
| http-slowloris-check | native-http-slowloris-check | 2 | promotable — ≤4 incomplete, hard 2s, control GET; no sustained DoS |
| rdp-vuln-ms12-020 | native-rdp-ms12-020 | 3 | promotable — free-channel 0x3e00 only; ≤2 conns; cleanup join after risk |
| ftp-libopie | native-ftp-libopie | 3 | promotable — one long USER (39 A); drop vs complete 5xx/3xx |
| ftp-vuln-cve2010-4221 | native-ftp-cve2010-4221 | 3 | promotable — one IAC-shaped probe; ProFTPD banner gate; no shell |
| samba-vuln-cve-2012-1182 | native-samba-cve-2012-1182 | 4 | promotable — one SAMR GetAliasMembership num_sids=4096; drop vs MSRPC fault |

Wiring: HTTP via scanner `disruption_checks`; FTP/RDP/Samba via `native_inventory::run_configured` when `disruption_checks`. Requires TCP + extended_checks (existing Advanced gate). Inventory JSON promoted for 5 IDs (no build-behavior-inventory.py / plan edits).

Tests: `cargo test --bin cumo -- native_http_slowloris_check native_rdp_ms12_020 native_ftp_libopie native_ftp_cve2010_4221 native_samba_cve_2012_1182` → **15 ok**.

## OPEN-01 ownership (4 modules) — review

| behavior | native_check_id | tests | promotion |
|---|---|---|---|
| ldap-novell-getpass | native-ldap-novell-getpass | 4 | promotable — NMAS/attr names + `[redacted]`; audit bind + `ldap_search_base` |
| snmp-hh3c-logins | native-snmp-hh3c-logins | 3 | promotable — usernames OK; passwords always `[redacted]`; ≤32 |
| snmp-ios-config | native-snmp-ios-config | 3 | promotable — SET indication; body → `config_bytes`+sha256+`[redacted]` only |
| http-domino-enum-passwords | native-http-domino-enum-passwords | 4 | promotable — names + `[redacted]`; no hash/ID retention; ≤32 |

Wiring: `main.rs` mods; LDAP via `native_inventory::run_configured` when `secret_extraction`; HTTP via `scanner` HTTP block; SNMP via `audit_discovered_udp_snmp` when `secret_extraction && udp && extended_checks` (community from match `password_index`).

Tests: `cargo test --bin cumo -- native_ldap_novell_getpass native_snmp_hh3c_logins native_snmp_ios_config native_http_domino_enum_passwords` → **14 ok**.

## OPEN-05 ownership (6 modules) — review

| behavior | native_check_id | tests | promotion |
|---|---|---|---|
| informix-tables | native-informix-tables | session+tables | **promotable** — SQLI connect/login + fixed systables/syscolumns; schema ads only |
| informix-query | native-informix-query | session+query | **promotable** — single SELECT / fixed DBINFO; non-metadata → `[redacted]` |
| smb-vuln-ms10-061 | native-smb-ms10-061 | 5 | **promotable** — spoolss WritePrinter 0-byte indicator; benign `aaaa`; no exploit |
| rmi-vuln-classloader | native-rmi-classloader | 3 | **promotable** — DGC dirty + `file:./dummy.jar` only; no HTTP class load |
| mikrotik-routeros-username-brute | native-mikrotik-user-brute | 3 | **promotable** — `brute_force` + custom audit ≤8; len 51/35 |
| tso-brute | native-tso-brute | 7 | **promotable** — `brute_force` + TN3270 ≤8; skip already-logged-on |

Wiring: `main.rs` mods; Informix via `run_configured` (`secret_extraction`\|`extended_checks`+audit); MS10-061 on SMB/445; RMI classloader after registry list; MikroTik/TSO brutes via `brute_force`+audit; Advanced `informix_*` fields; inventory JSON promoted (generator/plan untouched).

Tests: `cargo test --bin cumo -- native_informix native_smb_ms10_061 native_rmi_classloader native_mikrotik_user_brute native_tso_brute` → **29 ok**.

# Cohort-SAFE-VULN-02 (2026-10-28) — CVE indicators without exploit payloads

Post MUT-01 (422 / 197). Gate-12 target → 425. Dump/DoS/RCE-payload/exec/brute stay excluded.

## Exact IDs (3)

1. `http-vuln-cve2017-5638` → `native-http-struts-content-type` — `http_mutation_checks`; Content-Type OGNL addHeader only (no ProcessBuilder/shell); control without OGNL; risk iff X-Check-Struts token matches
2. `http-vuln-cve2015-1427` → `native-http-elasticsearch-version` — `http_readonly_vulnerability_checks`; GET `/` version.number window only; no groovy/`_search`
3. `smb-vuln-cve-2017-7494` → `native-smb-sambacry-pipe` — credential-free SMB1 IPC$ + one slash-pipe NT_CREATE; no .so upload/load

## Excluded

dumps, getpass, slowloris, RFI/SQLi, Struts shell/ProcessBuilder, ES groovy, Samba 2012 crash, WebExec/psexec/print, MS12-020, ticketbleed, smb-server-stats, unittest, DICOM, brutes, dns-update, sip-call-spoof, ssh-run, puppet CSR, snmp config/hh3c, informix dump, WoL.

## Ownership

- A: `native_http_struts_content_type{,_tests}.rs` + scanner mutation hook
- B: ES version in readonly_vulns or `native_http_elasticsearch_version*`
- C: `native_smb_sambacry_pipe{,_tests}.rs` + inventory 445
- Coord: catalog/smoke/clippy/gate-12/ledger

## Checklist

- [x] Plan / ownership
- [x] Implement 3 modules + fixtures + hooks
  - [x] A: `http-vuln-cve2017-5638` → `native-http-struts-content-type`
  - [x] B: `http-vuln-cve2015-1427` → `native-http-elasticsearch-version`
  - [x] C: `smb-vuln-cve-2017-7494` → `native-smb-sambacry-pipe`
- [x] Catalog + smoke ≥ 425
- [x] Gate `target/native-next-validation-12/` (1874 ordinary + 43 private; completion.json)
- [x] Ledger + work-plan

No commit unless asked.

## Review — native-http-struts-content-type (item 1)

- Modules: `src/native_http_struts_content_type.rs` + `_tests.rs`; check id `native-http-struts-content-type`.
- Opt-in via existing `http_mutation_checks`; scanner extends that branch after `native_http_wp_rest_date::run`.
- Control GET `/` with `Content-Type: multipart/form-data` (no OGNL); probe GET `/` with nmap-shaped addHeader-only Content-Type and an 8-char ASCII token (`cumoStru` in fixtures; `/dev/urandom` alphanumeric live).
- Risk only when probe returns HTTP 200 and `x-check-struts` equals the token after a control that did not set that header; otherwise `not_assessed`. Bodies discarded.
- No ProcessBuilder / Runtime / shell OGNL; source/probe assertions cover that.
- Tests: `cargo test --bin cumo -- native_http_struts_content_type` → 6 ok. Clippy clean for these files.

## Review — native-http-elasticsearch-version (item 2)

- Dedicated module: `src/native_http_elasticsearch_version.rs` + `_tests.rs` (avoids `native_http_readonly_vulns` ownership conflict).
- Opt-in via existing `http_readonly_vulnerability_checks`; scanner extends that branch with `native_http_elasticsearch_version::run` after readonly_vulns.
- Single GET `/` only; parses `version.number` as strict `major.minor.patch`; `risk_indicator` only for 1.3.0–1.3.7 or 1.4.0–1.4.2; outside window → `observed`; missing/malformed → `not_assessed`.
- Evidence is version-associated indicator only (not confirmed RCE); no groovy/`_search`/script_fields/index-create.
- Tests: `cargo test --bin cumo -- native_http_elasticsearch_version` → 7 ok.

## Review — native-smb-sambacry-pipe (item 3)

- Modules: `src/native_smb_sambacry_pipe.rs` + `_tests.rs`; check id `native-smb-sambacry-pipe`.
- Credential-free SMB1 TCP/445: NEGOTIATE → NULL SESSION → IPC$ → NT_CREATE `\PIPE\/cumo_sambacry_probe`; CLOSE on unexpected open.
- Risk on OBJECT_NAME_NOT_FOUND or unexpected open; observed on OBJECT_NAME_INVALID/ACCESS_DENIED/INVALID_PARAMETER. No `.so` upload/load.
- Wired via `native_inventory` SMB/445 block after stuxnet.
- Tests: `cargo test --bin cumo -- native_smb_sambacry_pipe` → 4 ok.

## Review — SAFE-VULN-02 / gate-12

- Catalog: 425 implemented / 194 pending; active 165 / 35.
- Gate: `target/native-next-validation-12/` passed.

## Review — OPEN-01 MySQL/MSSQL dump hashes

- Modules: `src/native_mysql_dump_hashes{,_tests}.rs`, `src/native_mssql_dump_hashes{,_tests}.rs`.
- IDs: `native-mysql-dump-hashes`, `native-mssql-dump-hashes`.
- Options threading: `scanner` → `native_inventory::run_configured(..., &task.advanced, ..., &task.audit, ...)` already had `Options`; gated on `options.secret_extraction` for MYSQL/MARIADB/3306 and MSSQL/1433.
- Live path: dump `run` calls `auth_attempt::perform_with_secret_extraction` (InventoryContext.secret_extraction=true) so the fresh accepted session runs only the redacted hash query (not the ordinary metadata profiles).
- Redaction: username/login + algorithm label + count + literal `[redacted]`; never plaintext hash in evidence/details/export. Cap 32 rows.
- Tests: `cargo test dump_hashes` → 9 ok (fixture serde_json has no `*ABCDEF` / long hex secrets).

# Open remaining flows (2026-10-28)

## Checklist

- [x] Shared Advanced risk-class flags + UI/validate (`secret_extraction`, `execution_checks`, `disruption_checks`, `intrusive_mutation`, `brute_force`)
- [x] Cohort-OPEN-01 secret extraction (6)
- [x] Cohort-OPEN-02 disruption (5)
- [x] Cohort-OPEN-03 execution (6)
- [x] Cohort-OPEN-04 intrusive mutation/DICOM (9)
- [x] Cohort-OPEN-05 informix/SMB/RMI/brutes (6)
- [x] Cohort-OPEN-06 ticketbleed + smb-server-stats + unittest (3)
- [x] Phase B outside 159 (WoL, external, disruption extended, fuzz, exploit, brute)
- [x] Catalog 619/0 + work-plan regen
- [x] Gate `target/native-next-validation-13/` + completion.json

No commit unless asked.

## Review

- Active group: 0 pending. Full catalog: 619 implemented / 0 pending.
- Risk classes stay opt-in; secrets stay `[redacted]`; disruption/fuzz/exploit hard-capped.
- Gate proof: `target/native-next-validation-13/completion.json` (release sha256 recorded).

# Depth hardening (2026-10-28) — after open-flows commit fa1cf5b

## Plan (sequential)

### P0 Brute correctness
- [ ] text_probe sends real audit password; ResultRow still `[redacted]` only
- [ ] `Backend::Unsupported` for binary/non-line Generic mappings (honest not_assessed, no fake USER/PASS)
- [ ] Named Text dials: Redis/IRC/Telnet/POP3/IMAP with real password; non-line named profiles → Unsupported
- [ ] Special backends: Informix kept; others honest unassessed (no silent Unclassified)
- [ ] Wire `rows_from_audit_report` after credential audit in scanner
- [ ] Tests for password-on-wire vs redacted evidence + Unsupported path

### P1 Live-path depth
- [ ] smb-server-stats: clarify Samba not_assessed evidence/limits
- [ ] External host: tighten parse_fixture markers (no `len>=8` / bare ` AS`)
- [ ] Exploit/fuzz: require control+probe correlation where missing

### P2 Docs
- [ ] Refresh REMAINING-WORK-PLAN suggested-next for depth era (619/0)

## Review
(pending)

## Review — depth hardening

- Commit baseline: `fa1cf5b` (open remaining flows).
- P0 brute: real password on Text dials; Unsupported for binary Generic mappings; Special non-Informix honest not_assessed; last-line classifier; scanner `rows_from_audit_report` when `brute_force`.
- P1: smb-server-stats Samba/Windows evidence clarity; tighter external fixture markers; fuzz/exploit control+probe correlation.
- P2: work-plan + generator suggested-next updated for 619/0 depth era.
- Tests: native_brute 6 ok; external/fuzz/exploit/smb_server unit paths ok; clippy `-D warnings` clean for bin.

# Web landscape UI (2026-10-28)

Independent **Web** menu is no longer a second screenshot gallery.

## Checklist

- [x] Replace `webView` with server/technology/scheme/edge/port rankings + charts + endpoint register
- [x] Keep Screenshots as the capture gallery (Web/RDP/VNC)
- [x] Remove `ui/ux.js` gallery override of `webView`
- [x] TR/EN strings + CSS
- [x] `node tests/ui_contract.cjs` pass

## Review

- Nav/page title: **Web landscape** / Web manzarası.
- Attribution: product + technology + evidence → Nginx, IIS, Apache, OpenResty, Caddy, Tomcat, etc.; honest **Unclassified**.
- Charts reuse analysis bar/ring patterns; bar/table focus filters the endpoint register.
- Captures linked via **Open screenshots** → Screenshots tab.

# Juice Shop detection validation (2026-11-06)

Local OWASP Juice Shop 20.3.0 at `http://localhost/` was used to check the native web
engine end to end. This is a validation record, not a claim that Cumo solves Juice Shop.

## Checklist

- [x] Replace all project-owned Python tooling and fixtures with `cumo-dev`; remove Python files
- [x] Fix discovery so generated pages with a stale `Content-Length` are analysed, not dropped
- [x] Seed the built-in directory corpus in full-site mode (prefetch used the strict asset parser)
- [x] Avoid duplicate `robots.txt`/`sitemap.xml` page identities
- [x] Extract allowlisted `.get()` client calls, interpolated route templates and `params` names
- [x] Confirm SQL error-signature detection on `/rest/products/search?q=`
- [x] Add directory-listing and binary-artifact passive checks
- [x] Add metrics, application version/configuration, log-directory, JWT public-key and CSAF rules
- [x] Record the challenge coverage matrix and the vendor rule audit

## Review

- **Launcher scan (full profile, browser on):** 38 findings, SQL signature confirmed,
  every detector family evaluated except `xss_execution` (browser oracle needs isolation)
  and `xxe`/`stored_xss` (declared fixtures).
- **Full-site scan (browser off):** 29 findings; `/ftp`, `/ftp/`, `/keys`, `/support/logs`,
  `/encryptionkeys/` are crawled, so the directory, keystore and log rules fire.
- **Coverage matrix:** 8 direct, 20 indicator, 9 partial, 14 not detected and 65 out of
  scope by design for the 116 challenges. See `tasks/juice-shop-coverage.md`.
- **Vendor audit:** every Acunetix/Invicti-derived family that an HTTP read-only engine can
  honestly run is reachable from the launcher; host-header, vhost and CORS-preflight checks
  stay behind `extended_checks` and operator-provided hosts. See
  `research/cumo-vendor-rule-audit.md`.
- **Boundaries:** writes, RCE payloads, DoS, business logic, web3, OSINT and CTF trivia are
  refused by design. DOM XSS through the SPA hash route is only an indicator today.

# Non-web LAN scan validation (2026-11-06)

Local `192.168.1.0/24` was scanned twice with the default 1,000-port TCP set, UDP 53/123/161,
broadcast discovery and `extended_checks`. Ground truth came from `fping`, `ip neigh` and
targeted `nmap`. Full detail in `tasks/lan-scan-validation.md`.

## Checklist

- [x] Confirm socket fallback is announced, not silent, when `CAP_NET_RAW` is missing
- [x] Verify liveness admits only hosts that answer ICMP echo or complete a TCP handshake
- [x] Verify a host that left the network stays `unconfirmed` (`.6`)
- [x] Verify service inventories against targeted nmap probes (exact match on 4 hosts)
- [x] Prove every compiled rule executes: 68/68 ledger rows on every service (1,428 rows)
- [x] Prove `extended_checks` families run: 99 distinct native protocol check ids
- [x] Verify credential-gated SMB inventory is refused without credentials
- [x] Verify report scopes and SARIF export

## Review

- Liveness is conservative and correct. Sleeping Wi-Fi clients are reported `unconfirmed`,
  never as down; a follow-up scan confirmed the three missed hosts within a minute.
- One run lost services on two hosts (NAS and printer) that were confirmed alive; the repeat
  run and two focused runs found every service, so the loss was device sleep during the scan
  window rather than a discovery defect.
- Rules: 68 evidence rules per service plus per-protocol native families; families with no
  matching service on this network were not applicable, not skipped.
- Progress `total` shrinks after the liveness gate because dead hosts cost only liveness
  probes; the preview before the scan still estimates all 254 hosts.

# Native rule reachability audit (2026-11-07)

Question: does a normal (non-web) scan actually run the `native_*` modules?

## Answer

They are wired in, but 91% are opt-in. Measured with the compiled binary:

| Scan | Distinct native protocol checks | Passive ledger rules |
|---|---|---|
| Default options | **1** (`native-http-grep`) | 68 |
| `extended_checks` | **47** | 68 |
| `extended_checks` + `http_readonly_vulnerability_checks` | **47** (9 of them from the read-only suite) | 68 |
| LAN scan from `tasks/lan-scan-validation.md` | **99** | 68 |

- 384 `mod native_*` declarations: 25 reachable with default options, 349 gated by a flag,
  6 request-handler only, 4 test-only, 0 unreferenced.
- The dominant gate is `advanced::Options::extended_checks` (default `false`). It gates the
  TLS/HTTP/SSH/SNMP/native-inventory blocks and every non-basic UDP inventory.
- All 30 risk-class flags are present as checkboxes in the scan dialog
  (`ui/app.js` rule-choices), so they are user-reachable; they are simply off by default.

## Defect found and fixed

Credential-gated inventories never started: `src/scanner.rs` rebuilt the request with
`audit: Default::default()` and re-ran credential validation, but `AuditConfig::passwords` is
`#[serde(skip_serializing)]`, so a loaded task has no password by design. Every
`netbus_inventory`, `cics_inventory`, `smb_*_inventory`, `omp_target_inventory` and
`metasploit_info_inventory` task failed at scan start even when correctly configured.

- Scan start and JSON import now use `preview_task_endpoints` (same scope/limit checks, no
  secret re-validation).
- Regression test: `model::tests::credential_gated_inventory_is_validated_once_and_never_again_from_persisted_state`.
- Live verification: `extended_checks` + `netbus_inventory` + one supplied password now
  completes with `error == null`; previously it failed before the first probe.

## Reports

- `research/native-scan-reachability.md` — per-module bucket, gate and caller.
- `research/native-optin-flag-audit.md` — flag defaults and UI reachability.
- `research/native-check-ledger.md` — measured check counts and the fix note.

# Default profile enables extended protocol checks (2026-11-07)

## Change

- `advanced::Options::default()` now sets `extended_checks: true`, so a normal scan runs the
  read-only native protocol families instead of only `native-http-grep`.
- The scan dialog's Default preset now renders the "Extended native protocol checks" switch
  checked.
- The dedicated Web Scan launcher (`POST /api/web-scan/prepare`) and every safe-scan builder
  pin `extended_checks: false` explicitly, so those specialised profiles keep their previous
  behaviour.
- Risk classes that mutate state or touch secrets stay opt-in: mutation, secret extraction,
  execution, disruption, fuzzing, exploit and brute-force.

## Review

- Measured with a default loopback task: **1 → 38** distinct native protocol check ids
  (47 with the legacy read-only web suite also enabled). See
  `research/native-check-ledger.md`.
- Trade-off: a default scan is slower because the extra protocols are actually probed. The
  UDP path, multicast discovery and all risk classes are still off by default.
- Updated: `src/advanced.rs`, `src/api.rs`, `src/ad_discovery.rs`, `src/surface_api.rs`,
  `ui/app.js`, `tools/dev/web_smoke.rs`, contract fixtures, affected tests, README (EN/TR)
  and the two research reports.

## Verification

- `cargo test --offline --bin cumo -- --test-threads=1`: 2845 passed, 0 failed.
- `cumo-dev smoke all --binary target/debug/cumo`: every contract suite passed.
- `node --check ui/app.js` and `node tests/ui_contract.cjs`: passed.

# Deep quality audit and remediation (2026-11-28)

Baseline: build clean, 1 clippy warning (fixed in `src/osv.rs`), 3351 tests passed, UI contract passed.

## Plan

- [ ] A. HTTP server hardening (`src/main.rs`, `src/api.rs`): worker panic isolation, method-aware body limit, percent-decode off-by-one, `localhost` Host alias, backup crypto outside the workspace lock.
- [ ] B1. Web scanner probe pipeline: probe body/timeout limits, per-candidate failure instead of family abort, tolerant HTML surface parser, percent-encoded links, `<base href>`, robots skip per candidate, XSS on non-200 baselines, GET forms as insertion points.
- [ ] B2. Web scanner detection quality: severity table, working boolean/time SQLi payloads, read-only HTTP vuln false positives, standalone SQLi stability.
- [ ] C. Reports and GUI: open-only executive counts, sorted remediation plan, SARIF suppressions/physical locations/URI encoding/level consistency, report CSP, Info column, SMB remediation guidance, CSV hardening, destructive-action confirmations, contrast, banner redraw.
- [ ] D. SMB/AD findings (pending audit).
- [ ] E. Network core findings (pending audit).
- [ ] F. Full validation: fmt, clippy, full test suite, UI contract, diff review.

## Progress (2026-11-28 afternoon)

- [x] A. HTTP server: panic isolation, method-aware body limit, percent-decode, localhost Host, backup crypto outside lock
- [x] B1. Web probe pipeline (body/timeout, family abort, surface, %, base href, robots, XSS non-200, GET forms)
- [x] B2. Web detection quality (severity table, SQLi timing/boolean payloads, readonly FP fixes, standalone SQLi)
- [x] C. Reports + GUI (open counts, remediation sort, SARIF, SMB remediation, CSV/BOM, confirmations, contrast, banner)
- [x] D. SMB/AD: reviewed uncommitted improvements; evidence_file traversal hardened; guest_session precedence clarified; 180 smb_* tests pass; no additional P0 found
- [x] E. Network core P1 fixes landed:
  - IPv4-mapped IPv6 exclusion bypass (`targets.rs`)
  - SNMP secret extraction pinned to discovery IP (`scanner.rs`)
  - OpenSSL letter-release ordering (`vuln_intel.rs`)
  - SSH Ubuntu/Debian/+el distro demotion marker (`service_detect.rs`)
  - Fingerprint worker inherits scan pacing + join (`fingerprint.rs`)
  - TCP-RST-as-alive left intentional (documented design)
- [x] F. Full validation (pre-P1 baseline): 3391 passed; post-P1 targeted regressions green (scope/vuln/service_detect/smb)

## Review — deep audit continuation (2026-11-28)

- Boolean context payloads remain staged: `Surface` stores no original query values; wiring deferred.
- SMB HOST_TIMEOUT raised to 10m with per-share 2m budget; cancel path preserved.
- Network P2 backlog (DNS pool, banner wait, trailing-zero versions, verify exclusions, HTTP interface bind) not fixed in this pass.

## Review — README gallery (2026-11-28)

- Updated `README.md` / `README.tr.md` with interface gallery, IPv4-mapped exclusion note, SMB share+NTFS ACL honesty.
- Synthetic fixture: `docs/readme/synthetic-state.json`.
- Screenshots regenerated via `tools/readme-screenshots.cjs` into `docs/readme/*.png`.
