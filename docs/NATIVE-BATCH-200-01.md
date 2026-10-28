# Native workflow delivery and continuation ledger

Last reconciled: 2026-10-28. This file is the single current continuation record. Coverage comes from `resources/native-behavior-inventory.json`; mapping
and scope definitions come from `tools/build-behavior-inventory.py`. Read these
files together when continuing with a different coding application.

## Current verified state

- Full catalog: **619 implemented bounded, 0 partial, 0 pending**;
  619 unique behavior identifiers. Full reference parity is not asserted.
- Active 200-entry group: **200 implemented bounded, 0 partial,
  0 pending**. The numbered ledger below contains exactly these 200 IDs.
- Outside this group: **0 pending**; former outside-159 WoL/external/DoS/fuzzer/exploit/brute
  cohorts are implemented behind Advanced risk-class opt-ins.
- `implemented` means a tested CUMO workflow within its explicitly recorded
  limits. It does not mean unrestricted scanning, ground-truth product/version
  identification, complete reference parity, or a clean target.
- `partial` means related working functionality exists but a core assessment
  remains incomplete. `pending` includes both unimplemented work and explicit
  deferrals. A source file or a not_assessed row is not implementation credit.

The operator requested completion of the 38 former partial workflows. Their missing cores are implemented below. Subsequent nine-workflow, seven-workflow, six-workflow, four-workflow, Cohort-50 broadcast, Cohort-SAFE, and Open-remaining-flows batches are integrated; their collective gates are recorded below. The detailed self-tracking checklist is [REMAINING-WORK-PLAN.md](REMAINING-WORK-PLAN.md). IT and OT remain in scope; keep four agents at most, with separate file
ownership and one coordinator for shared wiring and collective verification.
Do not edit registered source, UI, embedded resources, fixtures or build-watched
inputs while a compiler or validation process owns them.

## Completed Open remaining flows (2026-10-28, Advanced risk-class expansion)

Capability expansion behind explicit Advanced opt-ins (`secret_extraction`,
`disruption_checks`, `execution_checks`, `intrusive_mutation`, `brute_force`,
plus `fuzz_checks` / `exploit_checks` / `external_service_queries` /
`wake_on_lan_*`). Ordinary discovery does not enable these classes.

Phase A (active 35): secret extraction (6), disruption (5), execution (6),
intrusive mutation/DICOM (9), informix/SMB/RMI/brutes (6), ticketbleed /
smb-server-stats / unittest (3).

Phase B (outside 159): Wake-on-LAN, external provider queries, extended
disruption classifiers, fuzz probes, exploit-class indicators, and generated
brute/enum cohort — all hard-capped, cancelable, with secrets redacted.

Collective gate: **passed**, `target/native-next-validation-13/`.
The full runner exited 0 with ordinary Rust tests, clippy `-D warnings`, UI/
surface contracts, saved-analysis browsers, local handshake fixtures
(tls/ssh/rmi/smb/webdav/ipp/autoindex/snmp/mqtt/mysql), release build and API smoke.
Proof: `target/native-next-validation-13/completion.json`.

## Completed Cohort-OPEN-01 delivery (2026-10-28, secret extraction)

Six secret-extraction workflows behind Advanced `secret_extraction`.
Hash/password/config bodies are retained only as `[redacted]`
(plus counts/algorithms/usernames where applicable).

IDs: `mysql-dump-hashes`, `ms-sql-dump-hashes`, `ldap-novell-getpass`,
`snmp-hh3c-logins`, `snmp-ios-config`, `http-domino-enum-passwords`.

Integrated into gate `target/native-next-validation-13/`.
Proof: `target/native-next-validation-13/completion.json`.

## Completed Cohort-SAFE-VULN-02 delivery (2026-10-28, CVE indicators without exploit payloads)

Three payload-free CVE indicator workflows raise bounded completion to 425; full
parity remains 0. Active 200 group is 165 implemented / 35 pending.

IDs: `http-vuln-cve2017-5638` (Struts Content-Type addHeader-only OGNL; no
ProcessBuilder/shell), `http-vuln-cve2015-1427` (Elasticsearch GET / version
window only; no groovy), `smb-vuln-cve-2017-7494` (slash-pipe NT_CREATE; no
shared-library upload/load).

Collective gate: **passed**, `target/native-next-validation-12/`.
The full runner exited 0: **1874 ordinary Rust tests passed**, 46 ignored, plus
**43 selected private real-service tests passed**.
Proof: `target/native-next-validation-12/completion.json`.

## Completed Cohort-MUT-01 delivery (2026-10-28, explicit mutation opt-in)

Three explicit mutation/opt-in workflows raise bounded completion to 422; full
parity remains 0. Active 200 group is 162 implemented / 38 pending.

IDs: `http-put` (fixed diagnostic PUT body + DELETE cleanup; never reads host
files), `pjl-ready-message` (INFO STATUS observe; optional RDYMSG set/restore),
`http-vuln-cve2017-1001000` (WP REST same-date POST indicator after controls).

Collective gate: **passed**, `target/native-next-validation-11/`.
The full runner exited 0: **1857 ordinary Rust tests passed**, 46 ignored, plus
**43 selected private real-service tests passed**.
Proof: `target/native-next-validation-11/completion.json`.

## Completed Cohort-INV-01 delivery (2026-10-28, inventory leftovers)

Three SAFE-compatible inventory/honest-not_assessed workflows raise bounded
completion to 419; full parity remains 0. Active 200 group is 159 implemented / 41 pending.

IDs: `metasploit-info` (auth.login + core.version only; no console),
`url-snarf` (fixture HTTP URL dump; L2 sniff not_assessed),
`firewall-bypass` (FTP 227 helper parse fixtures; live spoof not_assessed).

Collective gate: **passed**, `target/native-next-validation-10/`.
The full runner exited 0: **1843 ordinary Rust tests passed**, 46 ignored, plus
**43 selected private real-service tests passed**.
Proof: `target/native-next-validation-10/completion.json`.

## Completed Cohort-DISC-02 delivery (2026-10-28, Domino + multicast leftovers)

Six SAFE-compatible discovery workflows now have native request/result paths,
raising bounded completion to 416; full parity remains 0. Offline complete=6,
protocol complete=410. The active 200 group is 156 implemented / 44 pending.

IDs: `domino-enum-users` (NRPC existence only; never downloads Domino ID files),
`ipv6-multicast-mld-list`, `targets-ipv6-multicast-invalid-dst`,
`targets-ipv6-multicast-mld`, `targets-ipv6-multicast-slaac`, `targets-sniffer`.

Multicast/sniffer modules reuse `local_broadcast_discovery` with fixture parsers
and honest `not_assessed` live paths; returned addresses are never enqueued.
Domino uses Advanced `domino_user_candidates` (TCP + extended_checks).

Collective gate: **passed**, `target/native-next-validation-09/`.
The full runner exited 0: **1832 ordinary Rust tests passed**, 46 ignored, plus
**43 selected private real-service tests passed**.
Proof: `target/native-next-validation-09/completion.json`.

## Completed Cohort-SAFE-01 delivery (2026-10-28, readonly risk indicators)

Eight active-group pending workflows now have native request/result paths,
raising bounded completion to 410; full parity remains 0. Offline complete=6,
protocol complete=404. The active 200 group is 155 implemented / 45 pending.

IDs (all promoted with independent fixtures): `http-iis-webdav-vuln`,
`sslv2-drown`, `stuxnet-detect`, `mysql-vuln-cve2012-2122`,
`smtp-vuln-cve2011-1720`, `smtp-vuln-cve2011-1764`, `sniffer-detect`,
`oracle-enum-users`.

Shared wiring: `http_readonly_vulnerability_checks` covers IIS WebDAV;
scanner TLS extended-checks path covers DROWN; SMB/MySQL/SMTP inventory hooks
cover Stuxnet and the two SMTP CVE indicators plus MySQL CVE-2012-2122;
`native_unicast_safe` covers sniffer (honest `not_assessed` without L2);
Advanced `oracle_sid` / `oracle_user_candidates` gate Oracle PreAuth enum.

Mutation/secret/DoS/RCE-gadget/WoL/external IDs stay excluded. `tls-ticketbleed`
remains deferred/uncredited.

Collective gate: **passed**, `target/native-next-validation-08/`.
The full runner exited 0: **1811 ordinary Rust tests passed**, 46 ignored, plus
**43 selected private real-service tests passed**.
Proof: `target/native-next-validation-08/completion.json`.

## Completed Cohort-50-01 delivery (2026-10-28, broadcast + safe discovery)

Fifty pending workflows now have native request/result paths, raising bounded
completion to 402; full parity remains 0. Offline complete=6, protocol complete=396.
The active 200 group is 147 implemented / 53 pending.

Shared opt-in: `local_broadcast_discovery` (default false; requires
`extended_checks` and an explicit network interface). Helpers live in
`native_broadcast_scope` / `native_local_broadcast`. Returned addresses/names are
advertisements only and are never enqueued as scan targets. Agent D unicast-safe
checks run under `extended_checks` via `native_unicast_safe`.

Cohort IDs (all promoted with independent fixtures): ATAOE, BJNP, DB2, DHCP,
DHCPv6, DNS-SD, Dropbox, EIGRP, HID discoveryd, IGMP, Jenkins, listener, MS SQL,
NetBIOS master browser, NetWorker, Novell, OSPFv2, pcAnywhere, PC Duo, PIM,
broadcast ping, PPPoE, RIP, RIPng, SonicWall, Sybase ASA, TellStick, UPnP info,
Versant, WPAD, WSDD, XDMCP, EAP info, LLMNR resolve, LLTD, mrinfo, mtrace,
multicast PROFINET, targets-ipv6-multicast-echo, DB2 DAS, EPPC processes,
firewalk, IP forwarding, IP ID sequence, IPv6 node info, NAT-PMP mapport,
Conficker P2P, path MTU, qscan, SMB mbenum.

Collective gate: **passed**, `target/native-next-validation-07/`.
The full runner exited 0: **1775 ordinary Rust tests passed**, 46 ignored, plus
**40 selected private real-service tests passed**.
Proof: `target/native-next-validation-07/completion.json`.

L2/raw-IP/ICMPv6-gated IDs keep honest `not_assessed` live outcomes while retaining
fixture-backed parsers (documented in each inventory limits string).

Next: continue active-group pending from [REMAINING-WORK-PLAN.md](REMAINING-WORK-PLAN.md).
Keep `smb-server-stats` disabled/uncredited. Mutation/secret/DoS/WoL and external
provider checks remain out of this cohort.

## Completed two-workflow delivery (2026-10-28, MS17 + FTP bounce)

Two pending workflows now have native request/result paths, raising bounded
completion to352; full parity remains0. Offline complete=6, protocol complete=346.
The active200 group is117 implemented/83pending.

- `smb-vuln-ms17-010` → `native-smb-ms17-010`: credential-free selected TCP/445
  SMB1 NEGOTIATE NT LM 0.12, NULL SESSION_SETUP, IPC$ TREE_CONNECT and one
  SMB_COM_TRANSACTION PeekNamedPipe against `\PIPE\` with FID 0.
  `STATUS_INSUFF_SERVER_RESOURCES` is a qualified unpatched MS17-010-associated
  risk indicator; ACCESS_DENIED/INVALID_HANDLE are patched-class observations.
  No exploit, EternalBlue payload, shell or Samba interoperability claim.
- `ftp-bounce` → `native-ftp-bounce`: extended-checks FTP path; anonymous control
  login with fixed reserved-domain diagnostic email, then two PORT commands using
  the selected peer's own IPv4 octets (`80,80` then `0,80`). Risk only if both
  replies are 2xx. No data connection, LIST/RETR/STOR, PASV/EPSV or third-party
  bounce target.

Source map: `src/native_smb_ms17{,_tests}.rs`, `src/native_ftp_bounce{,_tests}.rs`;
wiring in `native_inventory` (SMB/445 beside Double Pulsar; FTP under
`run_configured` / extended checks).

Collective gate: **passed**, `target/native-next-validation-06/`.
The full runner exited0: **1599 ordinary Rust tests passed**,46 ignored, plus
**43 selected private real-service tests passed**.
Proof: `target/native-next-validation-06/completion.json`.

Next: continue active-group pending from [REMAINING-WORK-PLAN.md](REMAINING-WORK-PLAN.md).
Keep `smb-server-stats` disabled/uncredited.

## Completed three-workflow delivery (2026-10-28, HTTP readonly)

Three pending workflows now have native request/result paths, raising bounded
completion to350; full parity remains0. Offline complete=6, protocol complete=344.
The active200 group is115 implemented/85pending.

- `http-malware-host` → `native-http-malware-host`: explicit read-only HTTP
  opt-in. Missing-path non-302 GET control gates one GET `/ts/in.cgi?open2`.
  Only a diagnostic 302 after a non-302 missing control is a qualified
  malware-host risk indicator; always-302 catchalls stay unassessed.
- `http-vuln-cve2011-3368` → `native-http-proxy-loopback-bypass`: missing-path
  non-200 GET control gates up to three fixed loopback rewrite GETs
  (`/@localhost`, `/:@localhost`, `/:@localhost:80`) on the selected endpoint
  only. Only a rewrite 200 after a non-200 missing control is a qualified
  CVE-2011-3368-associated indicator. No RFC1918 timing or third-party hosts.
- `http-vuln-misfortune-cookie` → `native-http-misfortune-cookie`: plain GET `/`
  control without the RomPager misfortune phrase gates one GET `/` with fixed
  Cookie `C107373883=/cumo_misfortune_probe`. Only the exact RomPager not-found
  phrase tying that probe path is a qualified CVE-2014-9222-associated indicator.

Source map: `src/native_http.rs` (fixed Cookie method),
`src/native_http_readonly_vulns{,_tests}.rs`; shared
`http_readonly_vulnerability_checks` wiring unchanged.

Collective gate: **passed**, `target/native-next-validation-05/`.
The full runner exited0: **1591 ordinary Rust tests passed**,46 ignored, plus
**43 selected private real-service tests passed**. Formatting, contracts, Clippy,
browser scenarios, private fixtures, release build, release API smoke and
operations browser all passed.
Proof: `target/native-next-validation-05/completion.json`.

Next: continue active-group pending from [REMAINING-WORK-PLAN.md](REMAINING-WORK-PLAN.md).
Keep `smb-server-stats` disabled/uncredited. Skip mutation, secret-dump, DoS and
RCE-gadget entries until separate contracts exist.

## Completed four-workflow delivery (2026-10-28)

Four pending workflows now have native request/result paths, raising bounded
completion to347; full parity remains0. Offline complete=6, protocol complete=341.
The active200 group is112 implemented/88pending.

- `smb-enum-processes` → `native-smb-enum-processes`: explicit `smb_registry_inventory`
  with one supplied account and factory defaults off; signed SMB2 WINREG OpenHKPD
  QueryValue of Counter 009 and Process object 230. At most 64 process name/pid
  advertisements. No process control, memory read or execution; independent PERF
  fixtures only, no Samba interoperability claim.
- `smb-system-info` → `native-smb-system-info`: same inventory gate; signed SMB2
  WINREG OpenHKLM allowlisted CurrentVersion, ProductOptions, environment and up
  to four CentralProcessor keys. Returned strings/dwords are advertisements only;
  no arbitrary key crawl or writes.
- `http-vuln-cve2011-3192` → `native-http-apache-range-filter`: explicit read-only
  HTTP opt-in. Missing-path simple Range control then root HEAD bytes=0-100 gates
  an eleven-range overlapping HEAD. Only a second 206 after a first 206 is a
  qualified CVE-2011-3192 risk indicator; shared request/body/deadline budget.
- `http-vuln-cve2015-1635` → `native-http-httpsys-range`: explicit read-only HTTP
  opt-in. Missing-path oversized Range control then root GET
  bytes=0-18446744073709551615. Risk requires status 416, Microsoft Server
  advertisement and exact Requested Range Not Satisfiable phrase without the
  patched invalid-header phrase.

Source map: `src/native_smb_registry{,_tests}.rs`,
`src/native_http_readonly_vulns{,_tests}.rs`; wiring in `advanced`, `model`,
`native_inventory`, `scanner`, `main`, `api` and `ui/app.js`.

Collective gate: **passed**, `target/native-next-validation-04/`.
The full runner exited0: **1590 ordinary Rust tests passed**,46 ignored, plus
**43 selected private real-service tests passed**. Formatting, contracts, Clippy,
browser scenarios, private fixtures, release build, release API smoke and
operations browser all passed. Initial API-count and Clippy failures are retained
under `target/native-next-validation-04-*-fail/`.
Proof: `target/native-next-validation-04/completion.json`.

Next: continue active-group pending from [REMAINING-WORK-PLAN.md](REMAINING-WORK-PLAN.md).
Keep `smb-server-stats` disabled/uncredited.

## Completed three-workflow delivery (2026-10-28)

Three pending workflows now have native request/result paths, raising bounded
completion to343; full parity remains0. Offline complete=6, protocol complete=337.
The active200 group is108 implemented/92pending.

- `ntp-monlist` → `native-ntp-monlist`: explicit `ntp_monitor_inventory` with UDP
  and extended checks; one NTPv2 mode7 MON_GETLIST_1 request. At most eight
  ordered packets, 48 client advertisements and 4096 response bytes. Client
  addresses remain unverified historical advertisements; no amplification
  conclusion, broadcast or returned-address follow-up.
- `sip-enum-users` → `native-sip-enum-users`: explicit `sip_user_candidates`
  (at most eight) with UDP5060 OPTIONS, two fresh synthetic 404 controls and
  correlated candidate replies. Distinct routing is not account proof; no calls,
  registration, authentication or password guesses.
- `krb5-enum-users` → `native-krb5-enum-users`: explicit `kerberos_realm` plus at
  most eight `kerberos_user_candidates` on selected KERBEROS/KRB5 or TCP88. At
  most ten no-preauthentication AS-REQs with two absent-user controls; aggregate
  <=48 KiB. Candidate differences after client-unknown controls are qualified
  recognition indicators only.

Source map: `src/native_ntp_monitor{,_tests}.rs`, `src/native_sip_users{,_tests}.rs`,
`src/native_kerberos_users{,_tests}.rs`; wiring in `advanced`, `native_inventory`,
`native_udp`, `main` and `ui/app.js`.

Collective gate: **passed**, `target/native-next-validation-03/`.
The full runner exited0: **1582 ordinary Rust tests passed**,46 ignored, plus
**43 selected private real-service tests passed**. Formatting, contracts, Clippy,
browser scenarios, private fixtures, release build, release API smoke and
operations browser all passed. Initial format/rust-budget/clippy failures are
retained under `target/native-next-validation-03-*-fail/`.
Proof: `target/native-next-validation-03/completion.json`.

Next: signed SMB process/system metadata and HTTP Range readonly vulns
(`smb-enum-processes`, `smb-system-info`, `http-vuln-cve2011-3192`,
`http-vuln-cve2015-1635`). Keep `smb-server-stats` disabled/uncredited.

## Completed four-workflow delivery (2026-10-27)

Four pending workflows now have native request/result paths, raising bounded
completion to340; full parity remains0. Offline complete=6 (five preparation,
one export), protocol complete=334. The active200 group is105 implemented/95pending.

- `smb-enum-services` → `native-smb-enum-services`: explicit signed SMB2 SCMR
  inventory, one supplied account and factory defaults off; OpenSCManager,
  EnumServicesStatus and close only. One4096-byte page, up to64 advertised names,
  display names, types and states; paging and cleanup failures remain explicit.
  Private Samba interoperability passed; no service creation/start/stop/configuration.
- `profinet-cm-lookup` → `native-profinet-cm-lookup`: explicit selected UDP34964,
  extended checks and pinned unicast EPM lookup. Up to3 single-entry pages,
  strict activity/sequence/server-boot/cursor/NDR/tower checks. PNIO interface and
  annotation advertisements only; no broadcast, controller changes, association,
  process reads/writes or returned-endpoint follow. Independent UDP fixtures
  cover the supported profile; physical OT hardware has not been validated.
- `http-vuln-cve2010-2861` → `native-http-coldfusion-traversal`: opt-in fixed
  legacy Unix ColdFusion configuration traversal, literal application gate and
  denied-direct/missing controls. Complete WDDX structure unique to traversal
  required; identical configuration in a denied direct response is rejected.
  No password/hash target, body persistence or confirmed-CVE assertion.
- `http-vuln-cve2017-8917` → `native-http-joomla-fields-sqli`: opt-in attributed
  Joomla/com_fields check, normal ordering control, two fresh arithmetic XPath
  diagnostics and paired missing-component controls. Reflection and catchalls
  rejected; no database records/identity, credentials, writes or OS commands.
  A positive result is a qualified risk indicator, not confirmed patch status.

New Advanced options defaultfalse: `smb_service_inventory` (TCP/extended),
`profinet_cm_lookup` (UDP/extended, port34964 must be explicitly selected),
`http_readonly_vulnerability_checks` (TCP/extended). HTTP checks share a12-request,
256KiB, at most2-second budget on the selected direct HTTP/HTTPS peer and never
bypass a configured proxy. The scan audit form now exposes `factory_defaults`:
keep its existing enabled default for ordinary auditing, turn it off for supplied-
account SCMR and manager inventories. Actual wizard submit/API regression tests
cover both paths and secret-free previews.

Source map: `src/native_smb_services{,_tests}.rs`,
`src/native_profinet_cm{,_tests}.rs`, `src/native_http_readonly_vulns{,_tests}.rs`;
wiring in `advanced`, `model`, `native_inventory`, `native_udp`, `scanner`, `main`,
`native_smb_rpc`, `native_smb_fixture` and `ui/app.js`. Catalog generation remains
in `tools/build-behavior-inventory.py`. The checklist generator now preserves
uppercase checkmarks and writes atomically without truncating personal notes;
three Python regression tests cover preservation, idempotence and write failure.

Collective gate: **passed**, `target/native-next-validation-02/`.
The full19-stage runner exited0: **1548 ordinary Rust tests passed**,46 ignored,
plus **43 selected private real-service tests passed**. Formatting, runner and
work-plan contracts, warnings-as-errors Clippy, four UI/analysis contracts, five
browser scenarios, private fixtures, optimized release build, release API smoke
and operations browser all passed. Release API verifies the four exact catalog
bindings, new option validation, SCMR credential/factory-default guards,
secret-free exports and option persistence across restart. No scan workers or
production targets were started by API/browser fixtures.

Proof: `target/native-next-validation-02/completion.json`, source digests and
per-stage logs. All711 recorded input files stayed unchanged during validation.
Only this ledger was reconciled afterward; the completion proof records its
new hash separately. The first collective attempt stopped at three Clippy
simplification warnings; corrected before the complete successful rerun.
Original failure logs remain in `target/native-next-validation-01/`.
Earlier1522-test proof belongs to the previous delivery, not these new inputs.

## Desktop evidence and reliability integration (2026-10-26)

The current working changes add verified custom-port RDP/VNC discovery and workspace-owned remote desktop captures. The Screenshots navigation separates Web, RDP and VNC, retains the Web finder, and supports capture errors, task filters, history comparison and responsive viewing. VNC reads an advertised None-security framebuffer without input or credential attempts. RDP uses the selected preconnected endpoint and system FreeRDP/Xvfb/X11 helpers; received BitmapUpdate evidence and a real nonuniform client surface are required. NLA-only access is recorded as unavailable without credentials. Captures participate in existing access control, task deletion, JSON-import sanitization and encrypted backup/restore.

Related fixes tighten form-authentication evidence and response framing, keep credential follow-ups on the selected address/interface, make cancellation reap credential helper processes, retain restore passphrases for retries and bound scheduled-backup retries after persistence failure. Service refreshes retain prior screenshots. Catalog descriptions now state the actual bounded Git, DICOM, certificate, Redis, NFS and SQL inventory behavior; these changes do not increase completion counts.

Source map: `src/remote_desktop.rs`, `src/remote_{rdp,vnc,png}.rs`, `src/desktop_capture.rs`, `src/service_probe.rs`, `src/scanner.rs`, `src/model.rs`, `src/store.rs`, `src/api.rs`, `src/backup.rs`, `src/web.rs`, `src/auth_attempt.rs`, `src/operations_worker.rs`, `ui/app.js`, `ui/operations.js`, `ui/style.css`. Storage and protocol regression fixtures are in `src/desktop_storage_tests.rs` and the `src/remote_*_tests.rs` modules; UI/browser contracts cover the gallery and retry behavior.

The final completed integration gate is recorded under `target/desktop-final-validation/`: **1,339 ordinary Rust tests and 35 private local service fixtures passed**, including real xrdp/VNC captures and real Xvfb success/cancellation/failure cleanup. Formatting, Clippy, runner/UI/analysis contracts, saved-analysis/evidence/target-planner/operations browser checks, the release build and release API smoke all passed. See `rust-tests.log`, `local-handshakes.log`, `clippy.log`, the `*-contract.log` and `*-browser.log` files, `release-build.log` and `release-api.log` in that directory. The tested binary is `target/ad-validated/release/cumo`.

The final gate includes ownership-safe display artifact cleanup, bounded graceful/hard process termination, Turkish remote viewer titles and readable mobile protocol counts. Input hashes in `source-digests.json` were verified unchanged throughout validation. Only this handoff's validation report was updated afterward; `completion.json` records that documentation-only update and the release binary hash. The earlier `target/desktop-validation/` proof (1,335 ordinary / 34 private fixtures) predates these final follow-ups.

Continue with `tools/validate-native.py` and the existing command below, adding `--desktop` and using a separate log directory to preserve the proof. The desktop option requires local xrdp, FreeRDP, Xvfb, Xtightvnc and X11 tools; it uses no external target. Its exact real-service test selection is `LOCAL_DESKTOP_TESTS` in that runner. Earlier release proofs below predate this integration.

## Partial workflow completion workset (2026-10-27)

All 38 baseline partial workflows now have implemented CUMO core paths: 33 protocol/inventory workflows and five genuine offline target-preparation API/UI workflows. Baseline was 276 implemented / 38 partial / 305 pending; the post38 catalog was 314 implemented / 0 partial / 305 pending. These are bounded implementations, not complete reference parity or confirmed vulnerabilities. No pending workflow was promoted at that checkpoint. Offline preparation has an explicit entrypoint/mode binding and intentionally no invented ResultRow identifier.

Four agents implemented and cross-reviewed HTTP, TCP/inventory, RMI/iSCSI, TLS/UDP and shared integration. Final evidence under `target/partial38-release-validation/`: **1,410 ordinary Rust tests and 38 private local service fixtures passed**, including actual Samba over direct TCP/NetBIOS, exact TLS cipher selection, full certificate metadata and the existing desktop fixtures. Formatting, Clippy, UI/analysis contracts, saved-analysis/evidence/target-planner/operations browser checks, the optimized release build and release API import/reload/scope checks all passed. The binary is `target/ad-validated/release/cumo`.

The first release API invocation stopped at six obsolete assertions expecting the former partial coverage. That test contract was updated to verify all 38 implemented bindings, including the five genuine offline entrypoints, and passed against the unchanged compiled binary; the remaining operations browser check then passed. Original failure evidence is retained in `release-api-before-contract-update.log`. `completion.json` records each completed stage, the binary hash and the test/documentation-only updates after the build. Runtime source, UI, resources and dependency inputs were unchanged during the final checks. No production task or external-target scan was started by these fixtures.

Explicit configuration: `advanced.nrpe_checks` supplies up to16 no-argument monitoring names; `advanced.ftp_data_ports` permits up to64 same-peer EPSV ports inside printer/central policy; `advanced.cics_inventory` opts into fixed read-only CEMT, optionally one supplied audit pair; `advanced.netbus_inventory` requires explicit audit enablement and one supplied password. Secrets remain memory-only in the existing audit contract. NFS follows only mountd ports already in the selected task TCP scope. SQL Browser data is reused only from already-collected selected-peer observations. Web-associated native HTTP/TLS probes do not bypass an explicit HTTP proxy. Readiness previews remain secret-free; enqueue still enforces single-credential requirements. Explicit NetBus-only password envelopes are accepted without a dummy username and never trigger unrelated generic/factory audits.

Target preparation supports up to eight IPv6 prefixes, bounded /25-/32 IPv4 subnet input, an original16-word suffix list with optional segment filtering, XML status/family filters, and saved native path observations. Preview creates no task and sends no network request; the existing explicit Apply step controls target scope.

- `cics-info`: implemented bounded; check `native-cics-inventory`. Explicit read-only CICS inventory with fixed CEMT SYSTEM/DSNAME/LIBRARY/TASK/TRANSACTION/PROGRAM inquiries, bounded screens and optional single supplied CESN sign-on; selected APPLID/release/user/resource advertisements only. No transaction execution, dataset read/write or credential guessing; unsupported terminal layouts are unassessed.
- `dicom-info`: implemented bounded; check `native-dicom-info`. Six bounded associations negotiate 22 standard SOP classes against six transfer syntaxes using unique presentation contexts and correlated complete replies. Server capabilities are advertisements, not patient/image access permission; no clinical dataset operation or returned peer.
- `ftp-anon`: implemented bounded; check `native-ftp-anonymous-listing`. Explicit anonymous USER/PASS, same-peer EPSV restricted to supplied allowed passive ports, bounded LIST and Unix write-mode advertisements; protected control/data transport where selected. No file contents, upload, write permission test or returned-address connection. Without permitted data ports listing remains unassessed.
- `http-backup-finder`: implemented bounded; check `native-http-backup-discovery`. Selected/discovered source relation, bounded backup filename variants and missing-backup controls; validated backup structure/relationship only, no recursive crawl, decompression, extraction or file execution. Shared pinned deadline,48-request and512KiB body budgets; no credentials/cookies, external redirects or target writes.
- `http-cookie-flags`: implemented bounded; check `native-http-cookie-policy`. Scoped cookie Secure/HttpOnly/SameSite, duplicate and invalid attribute semantics; cookie values discarded. No authenticated-session coverage or assertion of missing flags outside selected responses. Shared pinned deadline,48-request and512KiB body budgets; no credentials/cookies, external redirects or target writes.
- `http-cors`: implemented bounded; check `native-http-cors-policy`. Two-origin comparisons and safe OPTIONS preflight with credential/wildcard semantics; selected unauthenticated responses only, no authenticated-content or browser authorization proof. Shared pinned deadline,48-request and512KiB body budgets; no credentials/cookies, external redirects or target writes.
- `http-cross-domain-policy`: implemented bounded; check `native-http-crossdomain-policy`. Complete bounded Flash/Silverlight XML policy grants, wildcard/insecure semantics and malformed-document rejection. No browser execution or effective cross-origin access claim. Shared pinned deadline,48-request and512KiB body budgets; no credentials/cookies, external redirects or target writes.
- `http-enum`: implemented bounded; check `native-http-application-enum`. Generated bounded WordPress/phpMyAdmin/Jenkins/Tomcat fingerprint candidates, paired content markers and randomized negative controls suppress catchalls. Finite fingerprint database, no exhaustive directory inventory or trusted version proof. Shared pinned deadline,48-request and512KiB body budgets; no credentials/cookies, external redirects or target writes.
- `http-git`: implemented bounded; check `native-http-git-inventory`. Validated Git HEAD followed by bounded config/refs/packs/index metadata inventory with secret/body suppression. No object/pack download, repository reconstruction or advertised endpoint follow. Shared pinned deadline,48-request and512KiB body budgets; no credentials/cookies, external redirects or target writes.
- `http-method-tamper`: implemented bounded; check `native-http-method-tamper`. Denied GET baseline followed by HEAD/unknown-method comparisons and same-method nonexistent-path controls, generic-error/catchall suppression. Distinct content remains a qualified risk indicator, not confirmed private-content ownership or authorization bypass; no destructive method. Shared pinned deadline,48-request and512KiB body budgets; no credentials/cookies, external redirects or target writes.
- `http-methods`: implemented bounded; check `native-http-method-validation`. Actual GET/HEAD/OPTIONS/unknown-token response comparison alongside Allow advertisements. Destructive/POST methods are not executed and declared support is distinct from effective application behavior. Shared pinned deadline,48-request and512KiB body budgets; no credentials/cookies, external redirects or target writes.
- `http-passwd`: implemented bounded; check `native-http-traversal-files`. Four bounded raw/encoded/query Unix/Windows traversal candidates with complete passwd/boot.ini shapes and selected/missing-page controls; no stored usernames, hashes, body or filesystem-origin certainty. No file write or arbitrary-path crawl. Shared pinned deadline,48-request and512KiB body budgets; no credentials/cookies, external redirects or target writes.
- `http-sap-netweaver-leak`: implemented bounded; check `native-http-sap-km-root-listing`. Anonymous Uri=/ KM root request with actual KM label tags and multiple distinct inert navigation advertisements. Counts retained, returned repositories/files/links never fetched; no effective authorization/CVE claim. Shared pinned deadline,48-request and512KiB body budgets; no credentials/cookies, external redirects or target writes.
- `http-security-headers`: implemented bounded; check `native-http-security-policy`. Selected HSTS/CSP/XFO/nosniff/referrer/permissions semantics, qualified nonce/hash/strict-dynamic interactions and explicit unsupported scope. No full browser simulation or nonce-to-document matching claim. Shared pinned deadline,48-request and512KiB body budgets; no credentials/cookies, external redirects or target writes.
- `http-title`: implemented bounded; check `native-http-title-workflow`. Complete selected title parsing with up to three same-origin/scheme safe redirects, loop and endpoint boundaries; per-path GET baseline preserved. Cross-origin/query redirects are not followed. Shared pinned deadline,48-request and512KiB body budgets; no credentials/cookies, external redirects or target writes.
- `http-trane-info`: implemented bounded; check `native-http-trane-inventory`. Coherent Trane About plus supported installed/equipment summary list, kernel/hardware labels and equipment/offline/family counts. Error/foreign wrappers rejected; no serial/identifier retention, equipment follow-up or controller writes. Shared pinned deadline,48-request and512KiB body budgets; no credentials/cookies, external redirects or target writes.
- `http-userdir-enum`: implemented bounded; check `native-http-userdir-enumeration`. Up to eight configured userdir names or four bounded common candidates, actual listing qualification and missing-user negative control. No OS-account attribution, login or returned-location follow. Shared pinned deadline,48-request and512KiB body budgets; no credentials/cookies, external redirects or target writes.
- `ike-version`: implemented bounded; check `native-ike-version`. Correlated expanded IKEv1 Main Mode SA profiles and IKEv2 SA_INIT with fresh MODP2048 KE/nonce, strict offered-transform matching and bounded known vendor/version advertisements. Provider/deadline bounded; no Aggressive Mode, authentication, key derivation, phase2 or returned endpoint. Unknown vendor bytes retain only length/hash.
- `ipmi-cipher-zero`: implemented bounded; check `native-ipmi-cipher-zero`. Cipher suites plus genuine correlated RMCP+ OpenSession/RAKP1-4 with None algorithms, empty username and callback privilege, followed by best-effort own-session close. Advertisement alone is never activation proof. No privileged command, user enumeration, password guess, power or configuration operation; only demonstrated minimal session acceptance is a risk indicator.
- `iscsi-info`: implemented bounded; check `native-iscsi-discovery`. Pinned discovery-only None/no-digest session with bounded multi-PDU login and SendTargets continuation including split keys, stable transfer/task tags, sequences and logout. At most eight PDUs and32KiB per exchange; target/portal names remain advertisements. No normal session, CHAP, SCSI/LUN/disk operation or returned-target connection.
- `ms-sql-info`: implemented bounded; check `native-mssql-instance-inventory`. Actual selected-endpoint TDS PRELOGIN full version/revision and conservative release/service-pack mapping, consolidated with already-selected SQL Browser server/instance/named-pipe advertisements when available. No LOGIN7, credentials, query or connection to advertised instance/pipe; unknown builds remain unmapped.
- `netbus-info`: implemented bounded; check `native-netbus-authenticated-inventory`. Explicit opt-in and one supplied password, exact Access acceptance then fixed GetInfo/GetSetup/GetACL/GetApps/GetVolume inventory with bounded typed replies and secret redaction. No dictionary/default retries, application start/stop, command/file action, configuration change or returned peer.
- `nfs-showmount`: implemented bounded; check `native-nfs-showmount`. Mountd-specific portmapper GETPORT100005v3/v1 plus complete EXPORT paths/client policies, same selected address/interface and explicit allowed-port gate; direct selected mountd supported. Bounded XDR/record correlation and version fallback; no MOUNT, NFS handle, file read/write or inferred effective authorization.
- `nrpe-enum`: implemented bounded; check `native-nrpe-configured-checks`. Up to16 operator-selected monitoring check names without arguments/shell syntax, real framed CRC-validated NRPEv2/v4 requests and typed return codes with bounded deadline/TLS handling. Command output discarded; no arbitrary arguments, configuration-file/plugin-list read or unselected command execution.
- `rdp-enum-encryption`: implemented bounded; check `native-rdp-enum-encryption`. Actual X.224 selection for six security-layer offers and four standard-security method offers through bounded MCS/GCC Server Security Data with real certificate framing. Exact profile/deadline coverage recorded; no credential, input, desktop or trust/effective bulk-encryption assertion.
- `redis-info`: implemented bounded; check `native-redis-metadata`. Actual bounded INFO response projects allowlisted Server/Clients/Memory/Persistence/Stats/Replication/CPU/Cluster/Keyspace operational fields with typed values. Secret identifiers, config paths, raw body and unknown sections discarded. No keys, CONFIG, authentication guess or mutation.
- `rmi-dumpregistry`: implemented bounded; check `native-rmi-registry-dump`. JRMP Registry.list plus up to eight unique binding lookups with strict native static-stub/proxy/RemoteObject wire schemas and class/interface/codebase/reference advertisements. Bounded128 names/32KiB replies and explicit partial failures. No Java execution/classloading, arbitrary deserialization, remote object method/DGC/callback or returned-target request.
- `smb-os-discovery`: implemented bounded; check `native-smb1-os-info`. Selected-transport SMB1 negotiate/session Type1-Type2 metadata including bounded NativeOS/NativeLANManager/domain strings, alongside existing SMB2 NTLM names/version/time. No Type3, completed authentication, share/file or returned-target operation; strings are server advertisements, not installed-OS/patch proof.
- `smb-protocols`: implemented bounded; check `native-smb1-protocol-matrix`. Five singleton SMB2/3 dialect attempts and four singleton legacy SMB dialects on direct TCP or correctly framed NetBIOS sessions. Complete correlated negotiation and explicit per-profile outcomes; bounded deadlines, no Type3/tree/file/write or inferred enforcement. Servers requiring another called name remain unassessed.
- `smb2-vuln-uptime`: implemented bounded; check `native-smb2-uptime-assessment`. Distinct assessment of valid negotiated system/start-time advertisements against fixed disclosure/patch-age boundaries with explicit risk qualifications. Zero/future/inverted clocks and insufficient dates are unassessed. No installed-patch/CVE confirmation, exploit, new connection or duplicate baseline-only credit.
- `ssl-cert`: implemented bounded; check `native-certificate-inventory`. Observed leaf certificate subject/issuer, validity/name match, serial, signature/public-key algorithm/bits and all bounded public extension values including unknown DER hex, persisted and displayed. Compact row plus full typed inventory; no trust, AIA/CRL/DNS lookup or ownership proof.
- `ssl-enum-ciphers`: implemented bounded; check `native-ssl-enum-ciphers`. Per-suite exact-version handshakes over the selected endpoint against the local provider cipher universe for TLS1.0-1.3, with weak-profile labels and explicit attempted/accepted/deadline/cancellation coverage. Local provider restrictions and failed handshakes do not prove server rejection or secure configuration; no application data.
- `targets-ipv6-eui64`: implemented bounded; entrypoint `POST /api/native/prepare-targets`, mode `ipv6_eui64`. Modified EUI-64 derivation from explicit valid unicast MACs and up to eight supplied /64 networks, bounded128 candidates with exclusions/deduplication, preview and explicit apply. Modern privacy identifiers and reachability are not inferred.
- `targets-ipv6-map4to6`: implemented bounded; entrypoint `POST /api/native/prepare-targets`, mode `ipv4_in_ipv6`. Low-order IPv4 embedding from supplied literals or bounded /25-/32 IPv4 networks into up to eight explicit IPv6 networks; 128 total candidate cap, exclusions/deduplication, preview and explicit apply. No DNS, route or NAT64 inference.
- `targets-ipv6-wordlist`: implemented bounded; entrypoint `POST /api/native/prepare-targets`, mode `ipv6_suffixes`. Explicit hexadecimal wordlist or original built-in16 candidate words, optional hextet count/left alignment, up to eight explicit network prefixes, total128 bound, exclusion/deduplication, preview and explicit apply. No automatic network expansion or host-existence conclusion.
- `targets-traceroute`: implemented bounded; entrypoint `POST /api/native/prepare-targets`, mode `observed_path`. Imports validated observed hop addresses from one to four saved/imported native path reports, exclusions/deduplication, preview and explicit apply. Missing hops are not invented; preparing candidates does not probe or scan routers.
- `targets-xml`: implemented bounded; entrypoint `POST /api/native/prepare-targets`, mode `xml`. Bounded local XML import with explicit host-state/address-family filters, literal-address validation, exclusion/deduplication, preview and explicit apply. No source fetch, DNS or scan occurs during preparation.
- `xdmcp-discover`: implemented bounded; check `native-xdmcp-discover`. Two directed Query profiles with explicit None and XDM-AUTHENTICATION-1 offers, complete correlated Willing/Unwilling authentication-name advertisements, retained local binding and deadline/cancellation. No Request/Manage, desktop allocation, authorization cookie acquisition or authentication-success claim.

## Subsequent nine-workflow pending batch

Collective validation for this delivery: `target/pending9-validation/`.
The previous38 delivery proof remains in `target/partial38-release-validation/`.
The full collective runner exited successfully on the integrated tree:
**1456 ordinary Rust tests passed**,41 ignored, plus **38 selected private
real-service tests passed**. Formatting, Clippy with warnings denied, four UI/
analysis contracts, saved-analysis/evidence/target-planner browser scenarios,
release build, strengthened release API smoke and operations browser passed.
Proof: `target/pending9-validation/completion.json` and per-stage logs. Source
digests were unchanged throughout validation; only this continuation document
was reconciled after the runner. Initial zero-budget and Clippy item-order
failures are retained in separately named logs; both were fixed before the
successful complete run. New protocol tests use bounded loopback fixtures;
these are not live production-device or confirmed-vulnerability claims.

- `pcworx-info`: `native-pcworx-info`. Three fixed framed PC Worx engineering-session identification exchanges on one pinned endpoint; bounded device/firmware advertisements only, no PLC control, memory access or returned peer.
- `citrix-enum-apps`: `native-citrix-enum-apps`. Directed UDP ICA Browser master handshake and bounded paged application-name enumeration; no HTTP XML credit reuse, broadcast or advertised-peer follow-up. UDP completeness and advertisements are unverified.
- `citrix-enum-servers`: `native-citrix-enum-servers`. Directed UDP ICA Browser master handshake and bounded paged server-name enumeration; no HTTP XML credit reuse, broadcast or advertised-peer follow-up. UDP completeness and advertisements are unverified.
- `teamspeak2-version`: `native-teamspeak2-version`. Explicit teamspeak2_guest_inventory with UDP and extended checks enables one CRC-validated anonymous guest login request for bounded server/platform/version advertisements; no channel, voice, input or returned-target operation. Guest session effects are possible; identity remains unverified.
- `http-frontpage-login`: `native-http-frontpage-login`. Fixed FrontPage version metadata GET gates fixed read-only root open-service author RPC; strict method/root/version/metadata shape and count-only projection. No author writes, credentials or redirects; anonymous metadata does not prove write privileges.
- `http-vmware-path-vuln`: `native-http-vmware-path-vuln`. Two fixed SDK traversal spellings for inventory XML only, gated by complete direct/missing-path negative controls. Strict XML entry counts only; no VM configuration or discovered file follow-up. Routing differences are risk indicators, not confirmed filesystem access or CVE.
- `http-vuln-cve2010-0738`: `native-http-vuln-cve2010-0738`. Fixed or explicitly selected JBoss jmx-console GET/HEAD comparison with same-method missing-path controls. Protected GET and divergent HEAD candidate only; no JMX action or state change, no confirmed CVE. Shared HTTP group budget 24 requests/256KiB/2s.
- `vnc-title`: `native-vnc-title`. Genuine shared RFB3.3/3.7/3.8 None-only ServerInit on the selected endpoint, preserving configured outer TLS. Bounded desktop title/dimensions/pixel-format; auth-required outcomes explicit. No framebuffer request, credential, clipboard or input.
- `netbus-auth-bypass`: `native-netbus-anonymous-access`. Explicit netbus_anonymous_check enables exactly empty and single-space super-login credentials in independent framed sessions under one deadline. Acceptance is a qualified risk indicator; first acceptance survives incomplete second control. No inventory, files, commands, configuration changes or guessed password list.

TeamSpeak2 guest sessions require `advanced.teamspeak2_guest_inventory`, UDP,
and extended checks. NetBus access diagnostics require
`advanced.netbus_anonymous_check`, TCP, and extended checks. Both options default
to false and appear in Advanced discovery. These are separate from supplied
credential inventory. All observations retain existing access control, selected
address/interface, deadline, cancellation, storage and analysis paths.

DB2 DAS and EPPC remain pending: a reliable framed metadata-only exchange has
not been established. At that checkpoint authenticated SMB inventory and configured known-key matching
were pending. The seven-workflow delivery below adds share/directory and known-key
cores; SMB sessions/services were pending at that checkpoint. Sessions are delivered below; services remain pending. Current active-group counts are above.

## Subsequent seven-workflow pending batch

Final collective validation: **passed**, `target/pending7-validation/`.
The full runner exited0 with **1496 ordinary Rust tests passed**,42 ignored,
plus **39 selected private real-service tests passed**. Formatting, warnings-as-
errors Clippy, four UI/analysis contracts, saved-analysis/evidence/target-planner
browser scenarios (including production serialization of the new controls),
release build/API smoke and operations browser all passed. Release API verifies
new fingerprints and workflow rows through import/export, explicit option
validation and secret-free SMB readiness versus credential-enforced enqueue.
Proof: `target/pending7-validation/completion.json`; per-stage logs and source
hashes are in the same directory. No runtime code/UI/resources/test input changed
during the successful run; only this continuation document was reconciled after it.
Initial DNS fixture compilation, asynchronous SMB interoperability and literal-
format lint findings were fixed before this gate; development failure logs remain
separate and are not represented as successful validation.
Earlier development logs in `target/pending7-*.log` are checkpoints, not proof
of the final embedded catalog. The genuine signed-Samba test succeeded for both
share enumeration and selected-directory metadata before catalog promotion;
the final runner also includes this independent test.

- `dns-brute`: `native-dns-brute`. Up to16 explicit relative hostnames in an explicit zone, bounded A/AAAA queries and two fresh wildcard controls per family and distinct parent (at most96 queries). Correlated pinned DNS TCP/optional TLS only, RD=0; alias-only controls unassessed, wildcard uncertainty explicit, no CNAME/returned-target following.
- `dns-ip6-arpa-scan`: `native-dns-ip6-arpa-scan`. Exhaustive PTR queries only for one supplied IPv6 literal or canonical /124-/128 scope, at most16 leaves, through the selected pinned DNS TCP/optional TLS endpoint. Strict question/resource correlation, per-scope coverage; no broad recursive reverse-tree discovery or returned-host scanning.
- `irc-botnet-channels`: `native-irc-botnet-channels`. Explicit guest opt-in and up to8 literal selected channel names; correlated temporary registration, LIST and bounded PING/QUIT only. Channel counts and fixed recognizable-name indicators, no topics, JOIN/messages or credentials. Prior validated replies survive missing LIST end with explicit incomplete coverage; names do not prove malware.
- `tftp-enum`: `native-tftp-enum`. Up to8 explicitly selected relative filenames, first DATA/OACK/ERROR only, same pinned IP and exact selected or up to16 allowed transfer ports. No ACK, continuation, upload or contents/size retention; scoped ERROR cancellation best effort, prior evidence retained on later failure, OACK/errors do not prove file availability.
- `ssl-known-key`: `native-ssl-known-key`. Exact offline comparison of observed certificate SHA256/legacySHA1 or public SPKI SHA256 against up to128 operator-supplied fingerprints. Includes renewed-certificate/same-key matching; no bundled threat feed, fetch, private key or extra handshake. Match inherits list semantics and is a qualified indicator, not compromise/attribution/CVE proof.
- `smb-enum-shares`: `native-smb-enum-shares`. Explicit opt-in and exactly one supplied audit pair/domain; native NTLMv2 signed SMB2.0.2/2.1 session, fixed IPC$/srvsvc RPC bind and NetrShareEnum level0, at most64 share names. Correlated signed final responses, bounded async interim handling, close/disconnect/logoff. No returned-share follow-up, file contents, writes or privilege inference; paging may omit further shares.
- `smb-ls`: `native-smb-ls`. Explicit selected share and canonical relative directory using one supplied audit pair and signed SMB2.0.2/2.1. One bounded directory query page with at most64 names/size/attributes, strict framing/correlation/signatures. No recursion, DFS referrals, returned-host connections or disk-content read/write; account visibility and paging limit inventory.

New Advanced discovery configuration:
- `known_tls_fingerprints`: up to128 explicit cert-sha256, spki-sha256 or legacy
  cert-sha1 fingerprints. Empty disables matching. Observed public SPKI SHA256
  and certificate SHA1 are stored/displayed alongside existing certificate fields;
  no key/certificate download or private-key handling is added.
- `dns_candidates` requires `dns_zone`, TCP and extended checks;
  `dns_ipv6_scope` accepts an IPv6 literal or canonical /124-/128, also TCP/extended.
- `irc_guest_inventory` and `irc_channels` explicitly enable temporary registration
  and selected LIST. TLS aliases never fall back to plaintext.
- `tftp_filenames` requires UDP and extended checks; `tftp_transfer_ports` explicitly
  scopes additional same-peer TIDs, including central allowed-port and printer policy.
- `smb_inventory` requires TCP/extended and exactly one supplied audit username/
  password pair. Empty `smb_share` enumerates names only; a valid selected share
  plus optional relative `smb_directory` also lists one page. Preview remains
  secret-free; enqueue enforces credentials. Existing audit secrets stay memory-only.

All options default off/empty. Earlier validated IRC/TFTP replies survive later
failures with explicit incomplete coverage. No channel join/message, completed
file download/upload, disk-content read/write, DFS referral or returned-target
scan is added. The private Samba test uses temporary subordinate user/group
mappings (or root in an isolated test environment), generated credentials and
private passdb; it never changes system accounts or runtime product dependencies.

At that checkpoint105 active-group entries remained pending; current counts are above; the184 pending entries
outside the group remain unchanged. SMB session/service enumeration, DB2 DAS,
EPPC and all other unimplemented workflows retain pending status.

## Subsequent six-workflow delivery and final handoff

Previous six-workflow gate: **passed**, `target/pending6-validation/`.
The complete runner exited0: **1522 ordinary Rust tests passed**,45 ignored,
plus **42 selected private real-service tests passed**. Formatting, warnings-as-
errors Clippy, four UI/analysis contracts, saved-analysis/evidence/target-planner/
KML browser scenarios, release build, release API smoke and operations browser
all passed on frozen inputs. Release API verifies offline KML/export catalog,
secret-free new inventory previews and credential-enforced enqueue.

Proof: `target/pending6-validation/completion.json`; per-stage logs and
`source-digests.json` are in the same directory. Only this document and the
human checklist checkpoint were reconciled after the successful run; runtime,
UI, embedded catalog, fixtures and validation tools stayed unchanged.
Earlier callback-type lint and fixture-selection failures were corrected before
the successful complete run and retained under separately named logs.

Wrap-up is complete. The operator's remaining-work plan contains **all283 pending
items:99 in the active200 group and184 outside**. Every item has a checkbox,
state, file pointers, proposed core, dependencies/contracts, verification and
promotion criteria, plus a preserved owner/blocker/proof notes block. The generator
was independently checked for idempotence, note/checkbox preservation and completed-
item archiving. The operator subsequently resumed development; the current four-workflow delivery is recorded above.
Do not reuse previous checkpoints as proof of this final tree. Current development
checkpoints: `target/pending7b-rust-initial.log` (1520 ordinary tests passed before
final refinements), private interoperability logs under `target/pending7b-*`, and
`target/pending7b-geo-browser-initial.log`. All pending work is itemized with manual
checkboxes and preserved owner/blocker/proof notes in [REMAINING-WORK-PLAN.md](REMAINING-WORK-PLAN.md).

- `smb-enum-sessions`: Explicit one-pair signed SMB2 SRVSVC NetrSessionEnum; bounded level10 page with level1 fallback only after exact unsupported-level124 response. Up to64 advertised file-share sessions with user/client/age/idle metadata and paging notice. No physical-login/registry inventory, session delete, returned-peer follow-up or privilege inference; private administrator-scoped Samba interoperability verified.
- `smb-enum-domains`: Explicit one-pair signed SMB2 SAMR domain-name enumeration and SID lookup, up to8 advertised domains and4pages. Actual returned identifiers only, strict NDR32/handle/SID validation and close cleanup; no domain discovery outside peer, RID guessing, password policy inference or account modification.
- `smb-enum-users`: Signed same-peer SAMR enumeration of advertised domains and up to64 returned user names/RIDs/SIDs per domain within4pages/5seconds. Per-domain denied/interrupted coverage; earlier validated pages retained, no RID sweep, password/hash/profile extraction, membership graph or account changes.
- `smb-enum-groups`: Signed same-peer SAMR domain-group and local-alias names/RIDs/SIDs, separately qualified, bounded8domains/4pages/64entries per class and5seconds. Returned IDs only; per-class denial/paging explicit, no membership claim, RID guessing, modification or returned-host connection.
- `omp2-enum-targets`: Explicit custom single account, factory defaults disabled; system/scoped-CA and host-verified pinned TLS before authenticate, then one same-session get_targets. Strict status200/direct-child XML,32KiB/128targets/512-byte display caps and secret redaction. No returned-host resolution/enqueue, scan command, credential reference or rawXML persistence; account scope/paging qualified.
- `ip-geolocation-map-kml`: Offline KML2.2 export of up to512 explicit IP/latitude/longitude/label records within128KiB. Literal unicast addresses, finite coordinate bounds, duplicate/conflict handling and XML escaping; browser download only. Coordinates are supplied/unverified; no geolocation provider, network/DNS, server file write, scan creation or target expansion.

Integration and files:
- `src/native_smb_rpc.rs`: bounded DCE/NDR32, canonical pipe bind/context/call
  correlation, fragmented signed pipe READ and allocation/resource limits.
- `src/native_smb_server.rs`: one session page, level10 with level1 fallback only
  after a complete unsupported-level124 response. The private Samba fixture
  needs its private administrator group mapping; ordinary account denial is
  an unassessed inventory, not an absent session list.
- `src/native_smb_accounts.rs` and tests: SAMR returned domains/SIDs, user names/
  RIDs/SIDs, domain groups/local aliases (no membership graph). Earlier validated
  pages survive later errors with incomplete coverage; close every handle.
- `src/native_smb_fixture.rs` and `tests/helpers/native_smb_private_fixture.py`:
  reusable private test service, generated secrets, cleanup, temporary namespace/
  passdb, optional fixture-only administrator mapping. No host group/account change.
- `src/native_omp_targets.rs` and tests: authenticate/get_targets only after verified
  TLS; returned names/hosts are never resolved or scanned. `audit.omp_ca_certificates`
  supplies optional public trust roots. Generic audit protocol selection is separate.
- `src/native_wire.rs`, `src/tls.rs`, `src/auth.rs`: cancellable verified credential
  transport and scoped CA validation; inventory-only TLS behavior is preserved.
- `src/native_geo_export.rs`, `src/api.rs`, `ui/app.js`: Reports → Location map,
  supplied coordinate input, validated offline KML and browser download. No lookup,
  server-side output path, saved geolocation claim or scan/task creation.
- `src/advanced.rs`, `src/model.rs`, `src/native_inventory.rs`: new default-off
  `smb_server_inventory`, `smb_account_inventory`, `omp_target_inventory`; TCP and
  extended checks required, exact one supplied pair at enqueue, secret-free preview.
  OMP additionally requires custom dictionary source and factory defaults disabled.
- `src/check_catalog.rs` and generator: offline export is a genuine entrypoint,
  never a synthetic native check; offline_complete=6, target_preparation_complete=5,
  offline_export_complete=1. Protocol complete=330; full parity remains0.
- Browser/API/runner tests: new `tests/native_geo_export_browser.cjs` covers actual
  form/download, stale input, escaped errors, no external map/scan requests;
  existing target-planner browser covers new Advanced fields.

Unfinished prototype: `smb-server-stats` remains pending and has no production
routing. The private Samba peer returned DCE fault0x1c010002 (unsupported operation).
Its request/parser prototype is in `native_smb_server.rs`, but unit fixtures are
not live supported-peer proof. Do not count it or silently enable it. Services,
process/hardware inventory and account membership are separate remaining cores.
Informix SQLI and DB2 DAS/EPPC framing remain researched/pending; no opaque or
other-protocol fallback was added.

Historical wrap-up: the six-workflow delivery was completed and committed before
the operator explicitly resumed development. Preserve unrelated manual changes
and use the current header and checklist for continuation. Next app/agent should read the canonical header, the latest proof,
and the full checkbox plan before making any source changes.

## Previous integration and gap fixes (before the 38-flow completion)

The seven previously disconnected real workflows are now registered and routed:
Lexmark HBN3, Vuze DHT, WDB metadata, explicit HTTP fetch, Flume master metadata,
NCP User-search counts, and the bounded Heartbleed-class echo assessment.
Ticketbleed is registered only to explain its explicit not_assessed deferral; it
has no network trigger and remains pending. It earns no completed-workflow credit.

Three existing partial cores were completed before selecting new work:

- CCcam now requires two independent distinct 16-byte greeting screens under one
  original deadline. It remains a low-confidence response heuristic and cannot
  promote service identity.
- Selected open redirects now receive one pinned GET with a fresh reserved
  .invalid canary. A risk indicator requires an exact unique 3xx Location match;
  query/canary/header data is discarded and the destination is never followed.
- OVS agent fingerprints now cover the existing document and both supported
  historical access-error profiles. A real root GET 501 gates reuse of one
  fixed system.listMethods diagnostic. Candidate families remain unverified.

Additional correctness fixes include NCP task-number/flag parsing, one-connection
CICS projection from the existing TN3270 display, exact BackOrifice reply-ID
correlation, cleanup reserves for WDB, Lexmark/WDB secret/identifier redaction,
strict CRLF HTTP headers and singleton Location handling. Heartbeat risk evidence
requires the full fresh sent prefix, exact declared echo length, selected DNS SNI,
valid offered cipher/extensions and complete bounded handshake framing. No
extra memory byte is interpreted or retained. Native source branding was removed.

At this historical checkpoint, Citrix UDP enumeration was pending and the SMB
uptime/offline preparation entries were partial. The38-flow and subsequent
nine-flow deliveries above supersede those statuses; UDP and XML bindings remain
distinct, and offline preparation has genuine API/mode bindings without
synthetic protocol check IDs.

## Earlier validation and reproducibility (historical checkpoint)

The earlier collective code gate passed **1305 ordinary Rust tests, 0 failures,
35 ignored**, and **32 selected private real-service cases**. Clippy with
warnings denied, formatting, UI/AD/analysis/surface contracts and both mocked
browser contracts passed. Logs: `target/native-validation-reconciled/`.
Older checkpoint logs do not validate these later edits.

The 1305-test run preceded the final catalog regeneration and the strengthened
catalog invariant test. The final 619-entry catalog was validated separately on
the current tree:

- `check_catalog::tests::inventory_is_complete_unique_and_never_claims_placeholder_execution`
  passed (1 passed, 0 failed), including unique implemented `native_check_id`
  values; log: `target/native-validation-reconciled/catalog-test.log`.
- The release build with the current embedded catalog succeeded
  (`cargo build --offline --locked --release --bin cumo`); log:
  `target/native-validation-reconciled/release-build.log`.
- The release API smoke passed against that binary; log:
  `target/native-validation-reconciled/release-api.log`. Recorded output:
  `Native release smoke passed: structured evidence import/reload and
  invalid-detail rejection, coverage catalog, read-only preview, IPv6 fallback,
  hop validation and queued options. No scan workers started.`
- The smoke reports the catalog as metadata-only with **619** total rows,
  `full_parity == 0`, and implemented + partial + pending equal to 619.

No live lab/DC or external target scan is implied by these private/offline
fixtures.

The latest operator-approved reconciliation allows collective validation of the
current completed implementations while the full 200-entry group remains open.
This supersedes the earlier instruction to wait for all 200 before testing; it
does not authorize labeling unfinished or deferred entries as complete.

```sh
CARGO_TARGET_DIR=target/ad-validated \
CUMO_PLAYWRIGHT_MODULE=/depo/cuma/Postman/app/resources/app/node_modules/playwright-core \
CUMO_CHROMIUM=/usr/bin/chromium \
python3 tools/validate-native.py \
  --tls --ssh --rmi --smb --webdav --ipp --autoindex --snmp --mqtt --mysql \
  --saved-analysis-browser --target-dir target/ad-validated \
  --logs target/native-validation-reconciled
```

Replace machine-specific browser paths when moving environments. Local daemon
fixtures use private temporary state and must stay one combined invocation with
`--test-threads=1`; ordinary Rust tests may run in parallel. Do not reconfigure
installed services or run duplicate builds against the same registered inputs.
The SSH selection includes wrong-host-key-pin rejection before username data.

After real code, integration and independent fixtures pass the collective gate,
update only earned mappings and regenerate the catalog from the explicit
read-only reference metadata directory:

```sh
python3 tools/build-behavior-inventory.py --source "$REFERENCE_SCRIPTS_DIR"
```

The external directory is inert research input, never a runtime executable
requirement. Preserve protocol sources, licenses and original implementation
work. The 619 identifiers/categories/digests are inventory facts, not executable
script bodies. Current regeneration preserves all existing reference metadata.

## Continuation rules and source map

1. Inspect `git status` and the applicable `AGENTS.md` before editing. Operator
   changes and untracked modules must be retained when transferring the project;
   the old checkpoint commit does not contain later work. Never clean/reset or
   checkout-overwrite those files. Validation logs and build outputs are ignored.
2. Recheck the current catalog and final validation proof before selecting pending work.
   Complete real missing behavior rather than duplicating projections,
   inventing installed-state proof or marking deferral rows as executed checks.
3. Keep original timeout, cancellation, pinned peer/interface/TLS and scope
   exclusions. Returned endpoints are advertisements, not automatic scan targets.
   Credential-bearing inventories use fresh explicitly configured accepted audit
   sessions and fixed read-only metadata; no saved credential replay or dumps.
4. Preserve the 64-row/64-KiB saved protocol-report contract, explicit omissions,
   privacy limits and existing analysis routing. AD stays in Scan and Analysis;
   do not add a separate AD assessment navigation item.
   Native profiles remain scoped read-only assessments. Intrusive operations,
   broadcast/listener modes and third-party calls require a separate supported
   execution contract; category labels alone do not enable those operations.
5. Assign one existing missing flow to each owner. Complete and collectively
   verify it before selecting that owner's next flow. Do not start a new 200-entry
   group while existing limited/partial contracts still have unresolved gaps.

Shared registration: `src/main.rs`, `src/scanner.rs`, `src/native_inventory.rs`,
`src/native_udp.rs`, `src/native_http.rs`. API/options: `src/advanced.rs`,
`src/api.rs`, `ui/app.js`. Persistence and analysis: `src/protocol_checks.rs`,
`src/native_saved_analysis.rs`, `ui/surface.js`.

Each catalog adapter names the concrete modules. New integration modules and
companions are `native_lexmark`, `native_vuze`, `native_wdb`, `native_flume`,
`native_http_fetch`, `native_ncp_users`, `native_heartbleed`, and the deferral-only
`native_ticketbleed`. Existing gaps completed here live in `native_cccam`,
`native_redirect_query`, `native_agent_document`; CICS uses `from_screen` in
`native_cics`, without extra network I/O. Module companion fixtures are named
`*_tests.rs`. See `docs/NATIVE-PROTOCOL-CHECKS.md` for detailed protocol bounds.

## Active 200-entry ledger

1. `ms-sql-config` — implemented bounded; categories: discovery, safe.
   Native check: `native-mssql-config`; adapters: `native_mssql_session/auth_attempt/auth/scanner`.
2. `ms-sql-hasdbaccess` — implemented bounded; categories: auth, discovery, safe.
   Native check: `native-mssql-database-access`; adapters: `native_mssql_session/auth_attempt/auth/scanner`.
3. `ms-sql-query` — implemented bounded; categories: discovery, safe.
   Native check: `native-mssql-query`; adapters: `native_mssql_session/auth_attempt/auth/scanner`.
4. `ms-sql-tables` — implemented bounded; categories: discovery, safe.
   Native check: `native-mssql-tables`; adapters: `native_mssql_session/auth_attempt/auth/scanner`.
5. `ms-sql-empty-password` — implemented bounded; categories: auth, intrusive.
   Native check: `native-mssql-empty-password`; adapters: `native_mssql_session/auth_attempt/auth/scanner`.
6. `rusers` — implemented bounded; categories: discovery, safe.
   Native check: `native-rpc-rusers`; adapters: `native_rpc_programs/native_inventory`.
7. `rpc-grind` — implemented bounded; categories: version.
   Native check: `native-rpc-program-identification`; adapters: `native_rpc_programs/native_inventory`.
8. `wdb-version` — implemented bounded; categories: default, discovery, safe, version, vuln.
   Native check: `native-wdb-version`; adapters: `native_wdb/native_udp`.
9. `msrpc-enum` — implemented bounded; categories: discovery, safe.
   Native check: `native-msrpc-endpoint-map`; adapters: `native_msrpc/native_inventory`.
10. `socks-open-proxy` — implemented bounded; categories: default, discovery, external, safe.
   Native check: `native-socks-controlled-echo`; adapters: `native_socks_echo/native_inventory/scanner/advanced`.
11. `ssh-auth-methods` — implemented bounded; categories: auth, intrusive.
   Native check: `native-ssh-auth-methods`; adapters: `native_ssh_userauth/native_ssh_protected/native_ssh_hostkey/scanner/advanced`.
12. `tls-nextprotoneg` — implemented bounded; categories: default, discovery, safe.
   Native check: `native-tls-npn`; adapters: `native_npn/tls/scanner`.
13. `ipmi-cipher-zero` — implemented bounded; categories: safe, vuln.
   Native check: `native-ipmi-cipher-zero`; adapters: `native_ipmi/native_ipmi_zero/native_udp`.
14. `http-default-accounts` — implemented bounded; categories: auth, discovery, intrusive.
   Native check: `native-http-default-account`; adapters: `auth/factory_credentials/scanner`.
15. `nfs-statfs` — implemented bounded; categories: discovery, safe.
   Native check: `native-nfs4-space`; adapters: `native_nfs4/native_inventory`.
16. `nfs-ls` — implemented bounded; categories: discovery, safe.
   Native check: `native-nfs4-root-list`; adapters: `native_nfs4/native_inventory`.
17. `ldap-search` — implemented bounded; categories: discovery, safe.
   Native check: `native-ldap-selected-object`; adapters: `native_ldap_search/native_inventory/scanner/advanced`.
18. `maxdb-info` — implemented bounded; categories: default, safe, version.
   Native check: `native-maxdb-info`; adapters: `native_maxdb/native_inventory`.
19. `pcworx-info` — implemented bounded; categories: discovery.
   Native check: `native-pcworx-info`; adapters: `native_pcworx/native_inventory`.
20. `iec61850-mms` — implemented bounded; categories: discovery, intrusive, version.
   Native check: `native-mms-identify`; adapters: `native_mms/native_inventory/scanner/advanced`.
21. `acarsd-info` — implemented bounded; categories: discovery, safe.
   Native check: `native-acarsd-info`; adapters: `native_acarsd/native_inventory`.
22. `afp-ls` — implemented bounded; categories: discovery, safe.
   Native check: `native-afp-ls`; adapters: `native_afp_ls/native_afp_volumes/native_afp/scanner/advanced`.
23. `auth-owners` — implemented bounded; categories: default, safe.
   Native check: `native-ident-control-owner`; adapters: `native_ident/native_inventory`.
24. `auth-spoof` — implemented bounded; categories: malware, safe.
   Native check: `native-ident-invalid-pair-context`; adapters: `native_ident/native_inventory`.
25. `backorifice-info` — implemented bounded; categories: default, discovery, safe.
   Native check: `native-backorifice-info`; adapters: `native_backorifice/native_udp`.
26. `bittorrent-discovery` — implemented bounded; categories: discovery, safe.
   Native check: `native-dht-discovery`; adapters: `native_dht/native_udp`.
27. `cccam-version` — implemented bounded; categories: version.
   Native check: `native-cccam-version`; adapters: `native_cccam/native_inventory`.
28. `cics-info` — implemented bounded; categories: discovery, safe.
   Native check: `native-cics-inventory`; adapters: `native_cics/native_tn3270/native_inventory`.
29. `citrix-enum-apps` — implemented bounded; categories: discovery, safe.
   Native check: `native-citrix-enum-apps`; adapters: `native_ica_browser/native_udp`.
30. `citrix-enum-servers` — implemented bounded; categories: discovery, safe.
   Native check: `native-citrix-enum-servers`; adapters: `native_ica_browser/native_udp`.
31. `db2-das-info` — implemented bounded; categories: discovery, safe, version.
   Native check: `native-db2-das-info`; adapters: `native_db2_das/native_unicast_safe/advanced`.
32. `dhcp-discover` — implemented bounded; categories: discovery, safe.
   Native check: `native-dhcp-offer`; adapters: `native_dhcp/native_udp/advanced`.
33. `dicom-cfind-ls` — implemented bounded; categories: discovery, safe.
   Native check: `native-dicom-cfind-ls`; adapters: `native_dicom_cfind/native_inventory`.
34. `dicom-web-enum` — implemented bounded; categories: discovery, safe.
   Native check: `native-dicom-web-enum`; adapters: `native_dicomweb/scanner`.
35. `eppc-enum-processes` — implemented bounded; categories: discovery, safe.
   Native check: `native-eppc-enum-processes`; adapters: `native_eppc/native_unicast_safe/advanced`.
36. `firewalk` — implemented bounded; categories: discovery, safe.
   Native check: `native-firewalk`; adapters: `native_firewalk/native_unicast_safe/advanced`.
37. `flume-master-info` — implemented bounded; categories: default, discovery, safe.
   Native check: `native-flume-master-info`; adapters: `native_flume/native_http/scanner`.
38. `freelancer-info` — implemented bounded; categories: default, discovery, safe, version.
   Native check: `native-freelancer-info`; adapters: `native_freelancer/native_udp`.
39. `ftp-bounce` — implemented bounded; categories: default, safe.
   Native check: `native-ftp-bounce`; adapters: `native_ftp_bounce/native_ftp/native_inventory/advanced`.
40. `http-backup-finder` — implemented bounded; categories: discovery, safe.
   Native check: `native-http-backup-discovery`; adapters: `native_http_workflows/native_http_resources/scanner`.
41. `http-fetch` — implemented bounded; categories: safe.
   Native check: `native-http-fetch`; adapters: `native_http_fetch/native_http/scanner`.
42. `http-frontpage-login` — implemented bounded; categories: safe, vuln.
   Native check: `native-http-frontpage-login`; adapters: `native_http_legacy/native_http/scanner`.
43. `http-malware-host` — implemented bounded; categories: malware, safe.
   Native check: `native-http-malware-host`; adapters: `native_http_readonly_vulns/scanner/advanced`.
44. `http-method-tamper` — implemented bounded; categories: auth, vuln.
   Native check: `native-http-method-tamper`; adapters: `native_http_workflows/native_http_resources/scanner`.
45. `http-sap-netweaver-leak` — implemented bounded; categories: discovery, safe.
   Native check: `native-http-sap-km-root-listing`; adapters: `native_http_workflows/native_http_resources/scanner`.
46. `http-slowloris-check` — pending; categories: safe, vuln.
   Native implementation and independent response fixtures are pending
47. `http-traceroute` — implemented bounded; categories: discovery, safe.
   Native check: `native-http-trace-hop`; adapters: `native_http_trace/native_wire/scanner`.
48. `http-trane-info` — implemented bounded; categories: discovery, safe, version.
   Native check: `native-http-trane-inventory`; adapters: `native_http_workflows/native_http_resources/scanner`.
49. `http-vmware-path-vuln` — implemented bounded; categories: safe, vuln.
   Native check: `native-http-vmware-path-vuln`; adapters: `native_http_legacy/native_http/scanner`.
50. `http-vuln-cve2010-0738` — implemented bounded; categories: auth, safe, vuln.
   Native check: `native-http-vuln-cve2010-0738`; adapters: `native_http_legacy/native_http/scanner`.
51. `http-vuln-cve2011-3192` — implemented bounded; categories: safe, vuln.
   Native check: `native-http-apache-range-filter`; adapters: `native_http_readonly_vulns/scanner/advanced`.
52. `http-vuln-cve2015-1635` — implemented bounded; categories: safe, vuln.
   Native check: `native-http-httpsys-range`; adapters: `native_http_readonly_vulns/scanner/advanced`.
53. `http-vuln-cve2017-1001000` — implemented (`native-http-wp-rest-date`); categories: safe, vuln.
   Native implementation and independent response fixtures are pending
54. `ip-forwarding` — implemented bounded; categories: discovery, safe.
   Native check: `native-ip-forwarding`; adapters: `native_ip_forward/native_unicast_safe/advanced`.
55. `ip-geolocation-map-kml` — implemented bounded; categories: safe.
   Entrypoint: `POST /api/native/geolocation-kml`.
56. `ipidseq` — implemented bounded; categories: discovery, safe.
   Native check: `native-ipidseq`; adapters: `native_ipidseq/native_unicast_safe/advanced`.
57. `ipv6-node-info` — implemented bounded; categories: default, discovery, safe.
   Native check: `native-ipv6-node-info`; adapters: `native_ipv6_nodeinfo/native_unicast_safe/advanced`.
58. `irc-botnet-channels` — implemented bounded; categories: discovery, safe, vuln.
   Native check: `native-irc-botnet-channels`; adapters: `native_irc_channels/native_inventory/advanced`.
59. `ldap-novell-getpass` — implemented (`native-ldap-novell-getpass`); categories: discovery, safe.
   Native implementation and independent response fixtures are pending
60. `lexmark-config` — implemented bounded; categories: discovery, safe.
   Native check: `native-lexmark-config`; adapters: `native_lexmark/native_udp`.
61. `mikrotik-routeros-version` — implemented bounded; categories: default, discovery, safe, version.
   Native check: `native-mikrotik-routeros-version`; adapters: `native_mikrotik/native_inventory`.
62. `ms-sql-dac` — implemented bounded; categories: discovery, safe.
   Native check: `native-mssql-dac`; adapters: `native_sql_browser/native_udp`.
63. `ms-sql-dump-hashes` — implemented as `native-mssql-dump-hashes`; categories: auth, discovery, safe.
   Native implementation and independent response fixtures are pending
64. `mysql-dump-hashes` — implemented as `native-mysql-dump-hashes`; categories: auth, discovery, safe.
   Native implementation and independent response fixtures are pending
65. `nat-pmp-mapport` — implemented bounded; categories: discovery, safe.
   Native check: `native-nat-pmp-mapport`; adapters: `native_natpmp_map/native_unicast_safe/advanced`.
66. `ncp-enum-users` — implemented bounded; categories: auth, safe.
   Native check: `native-ncp-enum-users`; adapters: `native_ncp_users/native_inventory`.
67. `netbus-auth-bypass` — implemented bounded; categories: auth, safe, vuln.
   Native check: `native-netbus-anonymous-access`; adapters: `native_netbus/native_inventory/advanced`.
68. `netbus-info` — implemented bounded; categories: default, discovery, safe.
   Native check: `native-netbus-authenticated-inventory`; adapters: `native_netbus/native_inventory/advanced`.
69. `netbus-version` — implemented bounded; categories: version.
   Native check: `native-netbus-version`; adapters: `native_netbus/native_inventory`.
70. `omp2-enum-targets` — implemented bounded; categories: discovery, safe.
   Native check: `native-omp2-enum-targets`; adapters: `native_omp_targets/native_wire/tls/native_inventory/advanced`.
71. `ovs-agent-version` — implemented bounded; categories: version.
   Native check: `native-http-ovs-agent-document`; adapters: `native_agent_document/native_xmlrpc/native_http/observe`.
72. `p2p-conficker` — implemented bounded; categories: default, safe.
   Native check: `native-p2p-conficker`; adapters: `native_conficker/native_unicast_safe/advanced`.
73. `path-mtu` — implemented bounded; categories: discovery, safe.
   Native check: `native-path-mtu`; adapters: `native_path_mtu/native_unicast_safe/advanced`.
74. `qscan` — implemented bounded; categories: discovery, safe.
   Native check: `native-qscan`; adapters: `native_qscan/native_unicast_safe/advanced`.
75. `quake3-master-getservers` — implemented bounded; categories: default, discovery, safe.
   Native check: `native-quake3-master`; adapters: `native_quake_master/native_udp`.
76. `skypev2-version` — implemented bounded; categories: version.
   Native check: `native-skypev2-version`; adapters: `native_skype/native_inventory`.
77. `smb-double-pulsar-backdoor` — implemented bounded; categories: malware, safe, vuln.
   Native check: `native-smb-double-pulsar-backdoor`; adapters: `native_smb_pulsar/native_smb/native_inventory`.
78. `smb-ls` — implemented bounded; categories: discovery, safe.
   Native check: `native-smb-ls`; adapters: `native_smb_inventory/native_smb_session/auth_attempt/native_inventory/advanced`.
79. `smb-mbenum` — implemented bounded; categories: discovery, safe.
   Native check: `native-smb-mbenum`; adapters: `native_smb_mbenum/native_unicast_safe/advanced`.
80. `smb-security-mode` — implemented bounded; categories: default, discovery, safe.
   Native check: `native-smb1-negotiate`; adapters: `native_smb/native_inventory`.
81. `smb-vuln-ms17-010` — implemented bounded; categories: safe, vuln.
   Native check: `native-smb-ms17-010`; adapters: `native_smb_ms17/native_smb/native_inventory`.
82. `smb2-vuln-uptime` — implemented bounded; categories: safe, vuln.
   Native check: `native-smb2-uptime-assessment`; adapters: `native_smb/native_inventory/time_format`.
83. `snmp-hh3c-logins` — implemented (`native-snmp-hh3c-logins`); categories: default, discovery, safe.
   Native implementation and independent response fixtures are pending
84. `ssl-ccs-injection` — implemented bounded; categories: safe, vuln.
   Native check: `native-ccs-injection`; adapters: `native_ccs_injection/native_wire`.
85. `ssl-heartbleed` — implemented bounded; categories: safe, vuln.
   Native check: `native-ssl-heartbleed`; adapters: `native_heartbleed/native_wire/scanner`.
86. `ssl-known-key` — implemented bounded; categories: default, discovery, safe, vuln.
   Native check: `native-ssl-known-key`; adapters: `native_known_keys/tls/tls_certificate_details/scanner/advanced`.
87. `ssl-poodle` — implemented bounded; categories: safe, vuln.
   Native check: `native-sslv3-cbc`; adapters: `native_sslv3_cbc/native_wire`.
88. `targets-traceroute` — implemented bounded; categories: discovery, safe.
   Entrypoint: `POST /api/native/prepare-targets`.
89. `targets-xml` — implemented bounded; categories: safe.
   Entrypoint: `POST /api/native/prepare-targets`.
90. `teamspeak2-version` — implemented bounded; categories: version.
   Native check: `native-teamspeak2-version`; adapters: `native_teamspeak2/native_udp/advanced`.
91. `tls-ticketbleed` — pending; categories: safe, vuln.
   Deferred: native-tls-ticketbleed emits an explicit not_assessed row and opens no transport. A genuine server-issued ticket from a completed handshake plus a second resumption trigger is not implemented by the current bounded adapter; no protocol assessment or completion credit.
92. `tn3270-screen` — implemented bounded; categories: discovery, safe.
   Native check: `native-tn3270-initial-screen`; adapters: `native_tn3270/native_telnet/native_inventory`.
93. `unittest` — pending; categories: safe.
   Native implementation and independent response fixtures are pending
94. `url-snarf` — implemented bounded; categories: safe.
   Native check: `native-url-snarf`; adapters: `native_url_snarf/native_local_broadcast/advanced`.
95. `ventrilo-info` — implemented bounded; categories: default, discovery, safe, version.
   Native check: `native-ventrilo-info`; adapters: `native_ventrilo/native_udp`.
96. `versant-info` — implemented bounded; categories: discovery, safe.
   Native check: `native-versant-info`; adapters: `native_versant/native_inventory`.
97. `vuze-dht-info` — implemented bounded; categories: discovery, safe.
   Native check: `native-vuze-dht-info`; adapters: `native_vuze/native_udp`.
98. `http-aspnet-debug` — implemented bounded; categories: discovery, vuln.
   Native check: `native-http-aspnet-trace`; adapters: `native_aspnet_trace/native_http`.
99. `http-vuln-cve2017-5638` — implemented (`native-http-struts-content-type`); categories: vuln.
   Native implementation and independent response fixtures are pending
100. `targets-ipv6-eui64` — implemented bounded; categories: discovery.
   Entrypoint: `POST /api/native/prepare-targets`.
101. `targets-ipv6-map4to6` — implemented bounded; categories: discovery.
   Entrypoint: `POST /api/native/prepare-targets`.
102. `targets-ipv6-wordlist` — implemented bounded; categories: discovery.
   Entrypoint: `POST /api/native/prepare-targets`.
103. `domcon-cmd` — pending; categories: auth, intrusive.
   Native implementation and independent response fixtures are pending
104. `domino-enum-users` — implemented bounded; categories: auth, intrusive.
   Native check: `native-domino-enum-users`; adapters: `native_domino_enum_users/native_inventory/advanced`.
105. `http-config-backup` — implemented bounded; categories: auth, intrusive.
   Native check: `native-http-config-backup-metadata`; adapters: `native_http_resources/native_http/scanner`.
106. `http-domino-enum-passwords` — implemented (`native-http-domino-enum-passwords`); categories: auth, intrusive.
   Native implementation and independent response fixtures are pending
107. `http-userdir-enum` — implemented bounded; categories: auth, intrusive.
   Native check: `native-http-userdir-enumeration`; adapters: `native_http_workflows/native_http_resources/scanner`.
108. `informix-query` — pending; categories: auth, intrusive.
   Native implementation and independent response fixtures are pending
109. `informix-tables` — pending; categories: auth, intrusive.
   Native implementation and independent response fixtures are pending
110. `krb5-enum-users` — implemented bounded; categories: auth, intrusive.
   Native check: `native-krb5-enum-users`; adapters: `native_kerberos_users/native_inventory/advanced`.
111. `metasploit-info` — implemented bounded; categories: intrusive, safe.
   Native check: `native-metasploit-info`; adapters: `native_metasploit_info/native_inventory/advanced`.
112. `mysql-empty-password` — implemented bounded; categories: auth, intrusive.
   Native check: `native-mysql-empty-password`; adapters: `native_mysql_session/auth_attempt/auth/scanner`.
113. `oracle-enum-users` — implemented bounded; categories: auth, intrusive.
   Native check: `native-oracle-enum-users`; adapters: `native_oracle_enum_users/native_inventory/advanced`.
114. `sip-enum-users` — implemented bounded; categories: auth, intrusive.
   Native check: `native-sip-enum-users`; adapters: `native_sip_users/native_udp/advanced`.
115. `smb-enum-services` — implemented bounded; categories: discovery, intrusive, safe.
   Native check: `native-smb-enum-services`; adapters: `native_smb_services/native_smb_rpc/native_inventory/advanced`.
116. `smb-enum-users` — implemented bounded; categories: auth, intrusive.
   Native check: `native-smb-enum-users`; adapters: `native_smb_accounts/native_smb_rpc/native_smb_session/native_inventory/advanced`.
117. `ssh-publickey-acceptance` — implemented bounded; categories: auth, intrusive.
   Native check: `native-ssh-publickey-precheck`; adapters: `native_ssh_userauth/native_ssh_protected/scanner/advanced`.
118. `dicom-cmove` — pending; categories: discovery, intrusive.
   Native implementation and independent response fixtures are pending
119. `dicom-get` — pending; categories: discovery, intrusive.
   Native implementation and independent response fixtures are pending
120. `dicom-store-inject` — pending; categories: intrusive, vuln.
   Native implementation and independent response fixtures are pending
121. `dns-brute` — implemented bounded; categories: discovery, intrusive.
   Native check: `native-dns-brute`; adapters: `native_dns_candidates/native_dns_zone/native_inventory/advanced`.
122. `dns-cache-snoop` — implemented bounded; categories: discovery, intrusive.
   Native check: `native-dns-cache-snoop`; adapters: `native_dns_cache/native_dns/native_wire`.
123. `dns-ip6-arpa-scan` — implemented bounded; categories: discovery, intrusive.
   Native check: `native-dns-ip6-arpa-scan`; adapters: `native_dns_candidates/native_dns_zone/native_inventory/advanced`.
124. `dns-nsec-enum` — implemented bounded; categories: discovery, intrusive.
   Native check: `native-dns-nsec-intervals`; adapters: `native_dns_nsec/native_dns_zone/scanner/advanced`.
125. `dns-nsec3-enum` — implemented bounded; categories: discovery, intrusive.
   Native check: `native-dns-nsec3-intervals`; adapters: `native_dns_nsec/native_dns_zone/scanner/advanced`.
126. `dns-update` — pending; categories: intrusive, vuln.
   Native implementation and independent response fixtures are pending
127. `firewall-bypass` — implemented bounded; categories: intrusive, vuln.
   Native check: `native-firewall-bypass`; adapters: `native_firewall_bypass/native_unicast_safe/advanced`.
128. `ftp-libopie` — pending; categories: intrusive, vuln.
   Native implementation and independent response fixtures are pending
129. `ftp-vuln-cve2010-4221` — pending; categories: intrusive, vuln.
   Native implementation and independent response fixtures are pending
130. `http-chrono` — implemented bounded; categories: discovery, intrusive.
   Native check: `native-http-request-timing`; adapters: `native_http_chrono/native_http`.
131. `http-drupal-enum` — implemented bounded; categories: discovery, intrusive.
   Native check: `native-http-drupal-manifest`; adapters: `native_drupal_manifest/native_http/scanner`.
132. `http-enum` — implemented bounded; categories: discovery, intrusive, vuln.
   Native check: `native-http-application-enum`; adapters: `native_http_workflows/native_http_resources/scanner`.
133. `http-exif-spider` — implemented bounded; categories: intrusive.
   Native check: `native-http-selected-image-metadata`; adapters: `native_image_metadata/native_http`.
134. `http-iis-webdav-vuln` — implemented bounded; categories: intrusive, vuln.
   Native check: `native-http-iis-webdav-vuln`; adapters: `native_http_readonly_vulns/scanner/advanced`.
135. `http-open-redirect` — implemented bounded; categories: discovery, intrusive.
   Native check: `native-http-open-redirect`; adapters: `native_redirect_query/native_http/scanner`.
136. `http-passwd` — implemented bounded; categories: intrusive, vuln.
   Native check: `native-http-traversal-files`; adapters: `native_http_workflows/native_http_resources/scanner`.
137. `http-put` — implemented (`native-http-put`); categories: discovery, intrusive.
   Native implementation and independent response fixtures are pending
138. `http-rfi-spider` — pending; categories: intrusive.
   Native implementation and independent response fixtures are pending
139. `http-sql-injection` — pending; categories: intrusive, vuln.
   Native implementation and independent response fixtures are pending
140. `http-unsafe-output-escaping` — implemented bounded; categories: discovery, intrusive.
   Native check: `native-http-inert-output-context`; adapters: `native_output_context/native_html/observe`.
141. `http-vhosts` — implemented bounded; categories: discovery, intrusive.
   Native check: `native-http-explicit-vhosts`; adapters: `native_http_vhosts/native_http/scanner`.
142. `http-vuln-cve2010-2861` — implemented bounded; categories: intrusive, vuln.
   Native check: `native-http-coldfusion-traversal`; adapters: `native_http_readonly_vulns/scanner/advanced`.
143. `http-vuln-cve2011-3368` — implemented bounded; categories: intrusive, vuln.
   Native check: `native-http-proxy-loopback-bypass`; adapters: `native_http_readonly_vulns/scanner/advanced`.
144. `http-vuln-cve2015-1427` — implemented (`native-http-elasticsearch-version`); categories: intrusive, vuln.
   Native implementation and independent response fixtures are pending
145. `http-vuln-cve2017-8917` — implemented bounded; categories: intrusive, vuln.
   Native check: `native-http-joomla-fields-sqli`; adapters: `native_http_readonly_vulns/scanner/advanced`.
146. `http-vuln-misfortune-cookie` — implemented bounded; categories: intrusive, vuln.
   Native check: `native-http-misfortune-cookie`; adapters: `native_http_readonly_vulns/scanner/advanced`.
147. `http-waf-detect` — implemented bounded; categories: discovery, intrusive.
   Native check: `native-http-waf-response-filter`; adapters: `native_http_waf/native_wire/native_http`.
148. `mikrotik-routeros-username-brute` — pending; categories: discovery, intrusive.
   Native implementation and independent response fixtures are pending
149. `mmouse-exec` — pending; categories: intrusive.
   Native implementation and independent response fixtures are pending
150. `ms-sql-xp-cmdshell` — pending; categories: intrusive.
   Native implementation and independent response fixtures are pending
151. `mysql-vuln-cve2012-2122` — implemented bounded; categories: discovery, intrusive, vuln.
   Native check: `native-mysql-cve2012-2122`; adapters: `native_mysql_cve2012_2122/native_inventory`.
152. `ntp-monlist` — implemented bounded; categories: discovery, intrusive.
   Native check: `native-ntp-monlist`; adapters: `native_ntp_monitor/native_udp/advanced`.
153. `pjl-ready-message` — implemented (`native-pjl-ready-message`); categories: intrusive.
   Native implementation and independent response fixtures are pending
154. `profinet-cm-lookup` — implemented bounded; categories: discovery, intrusive.
   Native check: `native-profinet-cm-lookup`; adapters: `native_profinet_cm/native_udp/advanced`.
155. `puppet-naivesigning` — pending; categories: intrusive, vuln.
   Native implementation and independent response fixtures are pending
156. `rdp-vuln-ms12-020` — pending; categories: intrusive, vuln.
   Native implementation and independent response fixtures are pending
157. `rmi-vuln-classloader` — pending; categories: intrusive, vuln.
   Native implementation and independent response fixtures are pending
158. `samba-vuln-cve-2012-1182` — pending; categories: intrusive, vuln.
   Native implementation and independent response fixtures are pending
159. `sip-call-spoof` — pending; categories: discovery, intrusive.
   Native implementation and independent response fixtures are pending
160. `smb-enum-domains` — implemented bounded; categories: discovery, intrusive.
   Native check: `native-smb-enum-domains`; adapters: `native_smb_accounts/native_smb_rpc/native_smb_session/native_inventory/advanced`.
161. `smb-enum-groups` — implemented bounded; categories: discovery, intrusive.
   Native check: `native-smb-enum-groups`; adapters: `native_smb_accounts/native_smb_rpc/native_smb_session/native_inventory/advanced`.
162. `smb-enum-processes` — implemented bounded; categories: discovery, intrusive.
   Native check: `native-smb-enum-processes`; adapters: `native_smb_registry/native_smb_rpc/native_inventory/advanced`.
163. `smb-enum-sessions` — implemented bounded; categories: discovery, intrusive.
   Native check: `native-smb-enum-sessions`; adapters: `native_smb_server/native_smb_rpc/native_smb_session/native_inventory/advanced`.
164. `smb-enum-shares` — implemented bounded; categories: discovery, intrusive.
   Native check: `native-smb-enum-shares`; adapters: `native_smb_inventory/native_smb_session/auth_attempt/native_inventory/advanced`.
165. `smb-print-text` — pending; categories: intrusive.
   Native implementation and independent response fixtures are pending
166. `smb-psexec` — pending; categories: intrusive.
   Native implementation and independent response fixtures are pending
167. `smb-server-stats` — pending; categories: discovery, intrusive.
   Native implementation and independent response fixtures are pending
168. `smb-system-info` — implemented bounded; categories: discovery, intrusive.
   Native check: `native-smb-system-info`; adapters: `native_smb_registry/native_smb_rpc/native_inventory/advanced`.
169. `smb-vuln-cve-2017-7494` — implemented (`native-smb-sambacry-pipe`); categories: intrusive, vuln.
   Native implementation and independent response fixtures are pending
170. `smb-vuln-ms10-061` — pending; categories: intrusive, vuln.
   Native implementation and independent response fixtures are pending
171. `smb-vuln-webexec` — pending; categories: intrusive, vuln.
   Native implementation and independent response fixtures are pending
172. `smtp-vuln-cve2011-1720` — implemented bounded; categories: intrusive, vuln.
   Native check: `native-smtp-cve2011-1720`; adapters: `native_smtp_cve2011_1720/native_inventory`.
173. `smtp-vuln-cve2011-1764` — implemented bounded; categories: intrusive, vuln.
   Native check: `native-smtp-cve2011-1764`; adapters: `native_smtp_cve2011_1764/native_inventory`.
174. `sniffer-detect` — implemented bounded; categories: discovery, intrusive.
   Native check: `native-sniffer-detect`; adapters: `native_sniffer_detect/native_unicast_safe/advanced`.
175. `snmp-ios-config` — implemented (`native-snmp-ios-config`); categories: intrusive.
   Native implementation and independent response fixtures are pending
176. `ssh-run` — pending; categories: intrusive.
   Native implementation and independent response fixtures are pending
177. `sslv2-drown` — implemented bounded; categories: intrusive, vuln.
   Native check: `native-sslv2-drown`; adapters: `native_sslv2_drown/scanner`.
178. `stuxnet-detect` — implemented bounded; categories: discovery, intrusive.
   Native check: `native-stuxnet-detect`; adapters: `native_stuxnet_detect/native_inventory`.
179. `tftp-enum` — implemented bounded; categories: discovery, intrusive.
   Native check: `native-tftp-enum`; adapters: `native_tftp_enum/native_udp/advanced/scan_policy`.
180. `tso-brute` — pending; categories: intrusive.
   Native implementation and independent response fixtures are pending
181. `vnc-title` — implemented bounded; categories: discovery, intrusive.
   Native check: `native-vnc-title`; adapters: `native_vnc_title/native_inventory`.
182. `broadcast-ataoe-discover` — implemented bounded; categories: broadcast, safe.
   Native check: `native-broadcast-ataoe-discover`; adapters: `native_broadcast_ataoe/native_local_broadcast/advanced`.
183. `broadcast-bjnp-discover` — implemented bounded; categories: broadcast, safe.
   Native check: `native-broadcast-bjnp-discover`; adapters: `native_broadcast_bjnp/native_local_broadcast/advanced`.
184. `broadcast-db2-discover` — implemented bounded; categories: broadcast, safe.
   Native check: `native-broadcast-db2-discover`; adapters: `native_broadcast_db2/native_local_broadcast/advanced`.
185. `broadcast-dhcp-discover` — implemented bounded; categories: broadcast, safe.
   Native check: `native-broadcast-dhcp-discover`; adapters: `native_broadcast_dhcp/native_local_broadcast/advanced`.
186. `broadcast-dhcp6-discover` — implemented bounded; categories: broadcast, safe.
   Native check: `native-broadcast-dhcp6-discover`; adapters: `native_broadcast_dhcp6/native_local_broadcast/advanced`.
187. `broadcast-dns-service-discovery` — implemented bounded; categories: broadcast, safe.
   Native check: `native-broadcast-dns-service-discovery`; adapters: `native_broadcast_dns_sd/native_local_broadcast/advanced`.
188. `broadcast-dropbox-listener` — implemented bounded; categories: broadcast, safe.
   Native check: `native-broadcast-dropbox-listener`; adapters: `native_broadcast_dropbox/native_local_broadcast/advanced`.
189. `broadcast-eigrp-discovery` — implemented bounded; categories: broadcast, discovery, safe.
   Native check: `native-broadcast-eigrp-discovery`; adapters: `native_broadcast_eigrp/native_local_broadcast/advanced`.
190. `broadcast-hid-discoveryd` — implemented bounded; categories: broadcast, discovery, safe.
   Native check: `native-broadcast-hid-discoveryd`; adapters: `native_broadcast_hid/native_local_broadcast/advanced`.
191. `broadcast-igmp-discovery` — implemented bounded; categories: broadcast, discovery, safe.
   Native check: `native-broadcast-igmp-discovery`; adapters: `native_broadcast_igmp/native_local_broadcast/advanced`.
192. `broadcast-jenkins-discover` — implemented bounded; categories: broadcast, discovery, safe.
   Native check: `native-broadcast-jenkins-discover`; adapters: `native_broadcast_jenkins/native_local_broadcast/advanced`.
193. `broadcast-listener` — implemented bounded; categories: broadcast, safe.
   Native check: `native-broadcast-listener`; adapters: `native_broadcast_listener/native_local_broadcast/advanced`.
194. `broadcast-ms-sql-discover` — implemented bounded; categories: broadcast, safe.
   Native check: `native-broadcast-ms-sql-discover`; adapters: `native_broadcast_mssql/native_local_broadcast/advanced`.
195. `broadcast-netbios-master-browser` — implemented bounded; categories: broadcast, safe.
   Native check: `native-broadcast-netbios-master-browser`; adapters: `native_broadcast_netbios_mb/native_local_broadcast/advanced`.
196. `broadcast-networker-discover` — implemented bounded; categories: broadcast, safe.
   Native check: `native-broadcast-networker-discover`; adapters: `native_broadcast_networker/native_local_broadcast/advanced`.
197. `broadcast-novell-locate` — implemented bounded; categories: broadcast, safe.
   Native check: `native-broadcast-novell-locate`; adapters: `native_broadcast_novell/native_local_broadcast/advanced`.
198. `broadcast-ospf2-discover` — implemented bounded; categories: broadcast, discovery, safe.
   Native check: `native-broadcast-ospf2-discover`; adapters: `native_broadcast_ospf/native_local_broadcast/advanced`.
199. `broadcast-pc-anywhere` — implemented bounded; categories: broadcast, safe.
   Native check: `native-broadcast-pc-anywhere`; adapters: `native_broadcast_pcanywhere/native_local_broadcast/advanced`.
200. `broadcast-pc-duo` — implemented bounded; categories: broadcast, safe.
   Native check: `native-broadcast-pc-duo`; adapters: `native_broadcast_pcduo/native_local_broadcast/advanced`.

## Pending queue outside the active group

- `afp-brute` — pending; categories: brute, intrusive.
- `afp-path-vuln` — pending; categories: exploit, intrusive, vuln.
- `ajp-brute` — pending; categories: brute, intrusive.
- `asn-query` — pending; categories: discovery, external, safe.
- `backorifice-brute` — pending; categories: brute, intrusive.
- `broadcast-avahi-dos` — pending; categories: broadcast, dos, intrusive, vuln.
- `broadcast-pim-discovery` — pending; categories: broadcast, discovery, safe.
- `broadcast-ping` — pending; categories: broadcast, discovery, safe.
- `broadcast-pppoe-discover` — pending; categories: broadcast, safe.
- `broadcast-rip-discover` — pending; categories: broadcast, safe.
- `broadcast-ripng-discover` — pending; categories: broadcast, safe.
- `broadcast-sonicwall-discover` — pending; categories: broadcast, safe.
- `broadcast-sybase-asa-discover` — pending; categories: broadcast, safe.
- `broadcast-tellstick-discover` — pending; categories: broadcast, safe.
- `broadcast-upnp-info` — pending; categories: broadcast, safe.
- `broadcast-versant-locate` — pending; categories: broadcast, safe.
- `broadcast-wake-on-lan` — pending; categories: broadcast, safe.
- `broadcast-wpad-discover` — pending; categories: broadcast, safe.
- `broadcast-wsdd-discover` — pending; categories: broadcast, safe.
- `broadcast-xdmcp-discover` — pending; categories: broadcast, safe.
- `cassandra-brute` — pending; categories: brute, intrusive.
- `cics-enum` — pending; categories: brute, intrusive.
- `cics-user-brute` — pending; categories: brute, intrusive.
- `cics-user-enum` — pending; categories: brute, intrusive.
- `citrix-brute-xml` — pending; categories: brute, intrusive.
- `clamav-exec` — pending; categories: exploit, vuln.
- `cvs-brute-repository` — pending; categories: brute, intrusive.
- `cvs-brute` — pending; categories: brute, intrusive.
- `deluge-rpc-brute` — pending; categories: brute, intrusive.
- `dicom-brute` — pending; categories: auth, brute.
- `dicom-slowloris` — pending; categories: dos, intrusive.
- `dicom-store-fuzzer` — pending; categories: fuzzer, intrusive.
- `distcc-cve2004-2687` — pending; categories: exploit, intrusive, vuln.
- `dns-blacklist` — pending; categories: external, safe.
- `dns-fuzz` — pending; categories: fuzzer, intrusive.
- `dns-random-srcport` — pending; categories: external, intrusive.
- `dns-random-txid` — pending; categories: external, intrusive.
- `dns-zeustracker` — pending; categories: discovery, external, malware, safe.
- `domcon-brute` — pending; categories: brute, intrusive.
- `dpap-brute` — pending; categories: brute, intrusive.
- `drda-brute` — pending; categories: brute, intrusive.
- `eap-info` — pending; categories: broadcast, safe.
- `ftp-brute` — pending; categories: brute, intrusive.
- `ftp-proftpd-backdoor` — pending; categories: exploit, intrusive, malware, vuln.
- `ftp-vsftpd-backdoor` — pending; categories: exploit, intrusive, malware, vuln.
- `hostmap-crtsh` — pending; categories: discovery, external.
- `hostmap-robtex` — pending; categories: discovery, external, safe.
- `http-adobe-coldfusion-apsa1301` — pending; categories: exploit, vuln.
- `http-avaya-ipoffice-users` — pending; categories: exploit, vuln.
- `http-awstatstotals-exec` — pending; categories: exploit, intrusive, vuln.
- `http-axis2-dir-traversal` — pending; categories: exploit, intrusive, vuln.
- `http-barracuda-dir-traversal` — pending; categories: auth, exploit, intrusive.
- `http-brute` — pending; categories: brute, intrusive.
- `http-coldfusion-subzero` — pending; categories: exploit.
- `http-dlink-backdoor` — pending; categories: exploit, vuln.
- `http-dombased-xss` — pending; categories: exploit, intrusive, vuln.
- `http-fileupload-exploiter` — pending; categories: exploit, intrusive, vuln.
- `http-form-brute` — pending; categories: brute, intrusive.
- `http-form-fuzzer` — pending; categories: fuzzer, intrusive.
- `http-google-malware` — pending; categories: discovery, external, malware, safe.
- `http-huawei-hg5xx-vuln` — pending; categories: exploit, vuln.
- `http-icloud-findmyiphone` — pending; categories: discovery, external, safe.
- `http-icloud-sendmsg` — pending; categories: discovery, external, safe.
- `http-iis-short-name-brute` — pending; categories: brute, intrusive.
- `http-joomla-brute` — pending; categories: brute, intrusive.
- `http-litespeed-sourcecode-download` — pending; categories: exploit, intrusive, vuln.
- `http-majordomo2-dir-traversal` — pending; categories: exploit, intrusive, vuln.
- `http-open-proxy` — pending; categories: default, discovery, external, safe.
- `http-phpmyadmin-dir-traversal` — pending; categories: exploit, vuln.
- `http-phpself-xss` — pending; categories: fuzzer, intrusive, vuln.
- `http-proxy-brute` — pending; categories: brute, external, intrusive.
- `http-robtex-reverse-ip` — pending; categories: discovery, external, safe.
- `http-robtex-shared-ns` — pending; categories: discovery, external, safe.
- `http-shellshock` — pending; categories: exploit, intrusive, vuln.
- `http-slowloris` — pending; categories: dos, intrusive.
- `http-stored-xss` — pending; categories: exploit, intrusive, vuln.
- `http-tplink-dir-traversal` — pending; categories: exploit, vuln.
- `http-virustotal` — pending; categories: external, malware, safe.
- `http-vuln-cve2006-3392` — pending; categories: exploit, intrusive, vuln.
- `http-vuln-cve2009-3960` — pending; categories: exploit, intrusive, vuln.
- `http-vuln-cve2012-1823` — pending; categories: exploit, intrusive, vuln.
- `http-vuln-cve2013-0156` — pending; categories: exploit, vuln.
- `http-vuln-cve2013-6786` — pending; categories: exploit, vuln.
- `http-vuln-cve2013-7091` — pending; categories: exploit, intrusive, vuln.
- `http-vuln-cve2014-3704` — pending; categories: exploit, intrusive, vuln.
- `http-vuln-cve2014-8877` — pending; categories: exploit, intrusive, vuln.
- `http-vuln-cve2017-5689` — pending; categories: auth, exploit, vuln.
- `http-vuln-wnr1000-creds` — pending; categories: exploit, intrusive, vuln.
- `http-wordpress-brute` — pending; categories: brute, intrusive.
- `http-xssed` — pending; categories: discovery, external, safe.
- `iax2-brute` — pending; categories: brute, intrusive.
- `imap-brute` — pending; categories: brute, intrusive.
- `impress-remote-discover` — pending; categories: brute, intrusive.
- `informix-brute` — pending; categories: brute, intrusive.
- `ip-geolocation-geoplugin` — pending; categories: discovery, external, safe.
- `ip-geolocation-ipinfodb` — pending; categories: discovery, external, safe.
- `ip-geolocation-map-bing` — pending; categories: external, safe.
- `ip-geolocation-map-google` — pending; categories: external, safe.
- `ip-geolocation-maxmind` — pending; categories: discovery, external, safe.
- `ipmi-brute` — pending; categories: brute, intrusive.
- `ipv6-multicast-mld-list` — pending; categories: broadcast, discovery.
- `ipv6-ra-flood` — pending; categories: dos, intrusive.
- `irc-brute` — pending; categories: brute, intrusive.
- `irc-sasl-brute` — pending; categories: brute, intrusive.
- `irc-unrealircd-backdoor` — pending; categories: exploit, intrusive, malware, vuln.
- `iscsi-brute` — pending; categories: brute, intrusive.
- `jdwp-exec` — pending; categories: exploit, intrusive.
- `jdwp-inject` — pending; categories: exploit, intrusive.
- `ldap-brute` — pending; categories: brute, intrusive.
- `llmnr-resolve` — pending; categories: broadcast, discovery, safe.
- `lltd-discovery` — pending; categories: broadcast, discovery, safe.
- `lu-enum` — pending; categories: brute, intrusive.
- `membase-brute` — pending; categories: brute, intrusive.
- `metasploit-msgrpc-brute` — pending; categories: brute, intrusive.
- `metasploit-xmlrpc-brute` — pending; categories: brute, intrusive.
- `mikrotik-routeros-brute` — pending; categories: brute, intrusive.
- `mmouse-brute` — pending; categories: brute, intrusive.
- `mongodb-brute` — pending; categories: brute, intrusive.
- `mrinfo` — pending; categories: broadcast, discovery, safe.
- `ms-sql-brute` — pending; categories: brute, intrusive.
- `mtrace` — pending; categories: broadcast, discovery, safe.
- `multicast-profinet-discovery` — pending; categories: broadcast, discovery, info, safe.
- `mysql-brute` — pending; categories: brute, intrusive.
- `mysql-enum` — pending; categories: brute, intrusive.
- `nessus-brute` — pending; categories: brute, intrusive.
- `nessus-xmlrpc-brute` — pending; categories: brute, intrusive.
- `netbus-brute` — pending; categories: brute, intrusive.
- `nexpose-brute` — pending; categories: brute, intrusive.
- `nje-node-brute` — pending; categories: brute, intrusive.
- `nje-pass-brute` — pending; categories: brute, intrusive.
- `nping-brute` — pending; categories: brute, intrusive.
- `omp2-brute` — pending; categories: brute, intrusive.
- `openvas-otp-brute` — pending; categories: brute, intrusive.
- `oracle-brute-stealth` — pending; categories: brute, intrusive.
- `oracle-brute` — pending; categories: brute, intrusive.
- `oracle-sid-brute` — pending; categories: brute, intrusive.
- `pcanywhere-brute` — pending; categories: brute, intrusive.
- `pgsql-brute` — pending; categories: brute, intrusive.
- `pop3-brute` — pending; categories: brute, intrusive.
- `qconn-exec` — pending; categories: exploit, intrusive, vuln.
- `redis-brute` — pending; categories: brute, intrusive.
- `rexec-brute` — pending; categories: brute, intrusive.
- `rlogin-brute` — pending; categories: brute, intrusive.
- `rpcap-brute` — pending; categories: brute, intrusive.
- `rsync-brute` — pending; categories: brute, intrusive.
- `rtsp-url-brute` — pending; categories: brute, intrusive.
- `shodan-api` — pending; categories: discovery, external, safe.
- `sip-brute` — pending; categories: brute, intrusive.
- `smb-brute` — pending; categories: brute, intrusive.
- `smb-flood` — pending; categories: dos, intrusive.
- `smb-vuln-conficker` — pending; categories: dos, exploit, intrusive, vuln.
- `smb-vuln-cve2009-3103` — pending; categories: dos, exploit, intrusive, vuln.
- `smb-vuln-ms06-025` — pending; categories: dos, exploit, intrusive, vuln.
- `smb-vuln-ms07-029` — pending; categories: dos, exploit, intrusive, vuln.
- `smb-vuln-ms08-067` — pending; categories: dos, exploit, intrusive, vuln.
- `smb-vuln-ms10-054` — pending; categories: dos, intrusive, vuln.
- `smb-vuln-regsvc-dos` — pending; categories: dos, exploit, intrusive, vuln.
- `smb-webexec-exploit` — pending; categories: exploit, intrusive.
- `smtp-brute` — pending; categories: brute, intrusive.
- `smtp-enum-users` — pending; categories: auth, external, intrusive.
- `smtp-open-relay` — pending; categories: discovery, external, intrusive.
- `smtp-vuln-cve2010-4344` — pending; categories: exploit, intrusive, vuln.
- `snmp-brute` — pending; categories: brute, intrusive.
- `socks-brute` — pending; categories: brute, intrusive.
- `ssh-brute` — pending; categories: brute, intrusive.
- `supermicro-ipmi-conf` — pending; categories: exploit, vuln.
- `svn-brute` — pending; categories: brute, intrusive.
- `targets-asn` — pending; categories: discovery, external, safe.
- `targets-ipv6-multicast-echo` — pending; categories: broadcast, discovery, safe.
- `targets-ipv6-multicast-invalid-dst` — pending; categories: broadcast, discovery, safe.
- `targets-ipv6-multicast-mld` — pending; categories: broadcast, discovery, safe.
- `targets-ipv6-multicast-slaac` — pending; categories: broadcast, discovery.
- `targets-sniffer` — pending; categories: broadcast, discovery, safe.
- `telnet-brute` — pending; categories: brute, intrusive.
- `tor-consensus-checker` — pending; categories: external, safe.
- `traceroute-geolocation` — pending; categories: discovery, external, safe.
- `tso-enum` — pending; categories: brute, intrusive.
- `vmauthd-brute` — pending; categories: brute, intrusive.
- `vnc-brute` — pending; categories: brute, intrusive.
- `vtam-enum` — pending; categories: brute, intrusive.
- `vulners` — pending; categories: external, safe, vuln.
- `whois-domain` — pending; categories: discovery, external, safe.
- `whois-ip` — pending; categories: discovery, external, safe.
- `xmpp-brute` — pending; categories: brute, intrusive.

## Partial queue outside the active group

None. All22 former partial entries outside the active group are included in the completed38-flow workset above. The279 remaining pending entries receive no completion credit; scope-limited results are never clean-scan evidence.
