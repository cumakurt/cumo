# Native workflow delivery and continuation ledger

Last reconciled: 2026-10-26. This file is the single current continuation record. Coverage comes from `resources/native-behavior-inventory.json`; mapping
and scope definitions come from `tools/build-behavior-inventory.py`. Read these
files together when continuing with a different coding application.

## Current verified state

- Full catalog: **276 implemented bounded, 38 partial, 305 pending**;
  619 unique behavior identifiers. Full reference parity is not asserted.
- Active 200-entry group: **63 implemented bounded, 16 partial,
  121 pending**. The numbered ledger below contains exactly these 200 IDs.
- Outside this group: 184 pending and 22 partial entries, listed below, plus
  213 implemented workflows retained in the complete catalog. The 419 entries
  outside the active group therefore divide into 213 implemented, 184 pending
  and 22 partial.
- `implemented` means a tested CUMO workflow within its explicitly recorded
  limits. It does not mean unrestricted scanning, ground-truth product/version
  identification, complete reference parity, or a clean target.
- `partial` means related working functionality exists but a core assessment
  remains incomplete. `pending` includes both unimplemented work and explicit
  deferrals. A source file or a not_assessed row is not implementation credit.

The operator's latest priority is to finish missing core behavior in existing
limited/partial workflows before starting additional workflows. Preserve that
priority. IT and OT remain in scope; keep four agents at most, with separate file
ownership and one coordinator for shared wiring and collective verification.
Do not edit registered source, UI, embedded resources, fixtures or build-watched
inputs while a compiler or validation process owns them.

## Latest completed integration and gap fixes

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

Citrix UDP enumeration is not the already implemented Citrix XML adapter and is
still pending. Existing SMB2 time metadata is not a new vulnerability assessment;
that related entry is partial. Offline target preparation is functional but stays
partial in this assessment catalog rather than receiving synthetic check IDs.

## Validation and reproducibility

The current collective code gate passed **1305 ordinary Rust tests, 0 failures,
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
2. Start with the partial entries below and read their exact limits and actual
   code. Complete real missing behavior rather than duplicating projections,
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
13. `ipmi-cipher-zero` — partial; categories: safe, vuln.
   Remaining scope: Sessionless current-channel Get Channel Cipher Suites only after v2-capability advertisement; up to eight bounded 16-byte pages on the same connected selected UDP/623 peer and original deadline, exact reply/channel/sequence/checksum and complete packed-suite framing required. Suite0 advertisement is a configuration risk indicator only. No RMCP+ Open Session, RAKP, negotiated cipher 0 session, authentication-bypass proof, privilege proof, credential, user enumeration, key or power/configuration action. Usable cipher 0 acceptance and authenticated/session behavior remain unassessed; do not promote to fully implemented vulnerability detection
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
19. `pcworx-info` — pending; categories: discovery.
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
28. `cics-info` — partial; categories: discovery, safe.
   Remaining scope: Existing successful native TN3270 initial-screen CICS marker advertisements only (native-cics-info), with no additional connection; no CEMT INQUIRE, sign-on, APPLID/version/dataset/library/user/program inventory. Markers do not establish complete CICS inventory.
29. `citrix-enum-apps` — pending; categories: discovery, safe.
   Deferral: UDP ICA browser application enumeration remains unimplemented. Existing native-citrix-apps-xml HTTP POST at explicit /scripts/wpnbr.dll is already counted by citrix-enum-apps-xml and must not be reused as a second completed workflow.
30. `citrix-enum-servers` — pending; categories: discovery, safe.
   Deferral: UDP ICA browser server enumeration remains unimplemented. Existing native-citrix-servers-xml HTTP POST at explicit /scripts/wpnbr.dll is already counted by citrix-enum-servers-xml and must not be reused as a second completed workflow.
31. `db2-das-info` — pending; categories: discovery, safe, version.
32. `dhcp-discover` — implemented bounded; categories: discovery, safe.
   Native check: `native-dhcp-offer`; adapters: `native_dhcp/native_udp/advanced`.
33. `dicom-cfind-ls` — implemented bounded; categories: discovery, safe.
   Native check: `native-dicom-cfind-ls`; adapters: `native_dicom_cfind/native_inventory`.
34. `dicom-web-enum` — implemented bounded; categories: discovery, safe.
   Native check: `native-dicom-web-enum`; adapters: `native_dicomweb/scanner`.
35. `eppc-enum-processes` — pending; categories: discovery, safe.
36. `firewalk` — pending; categories: discovery, safe.
37. `flume-master-info` — implemented bounded; categories: default, discovery, safe.
   Native check: `native-flume-master-info`; adapters: `native_flume/native_http/scanner`.
38. `freelancer-info` — implemented bounded; categories: default, discovery, safe, version.
   Native check: `native-freelancer-info`; adapters: `native_freelancer/native_udp`.
39. `ftp-bounce` — pending; categories: default, safe.
40. `http-backup-finder` — partial; categories: discovery, safe.
   Remaining scope: Check native-http-backup-container-metadata validates bounded ZIP central-directory metadata only for explicit .zip paths after HEAD200 and one GET; names/content/comments are discarded, with no decompression or extraction. Missing core backup-finding behavior: no crawl/discovered-source relation, backup filename variants or actual backup ownership. A selected public ZIP is not proof of a discovered backup.
41. `http-fetch` — implemented bounded; categories: safe.
   Native check: `native-http-fetch`; adapters: `native_http_fetch/native_http/scanner`.
42. `http-frontpage-login` — pending; categories: safe, vuln.
43. `http-malware-host` — pending; categories: malware, safe.
44. `http-method-tamper` — partial; categories: auth, vuln.
   Remaining scope: Check native-http-selected-method-policy compares one explicitly selected path whose HEAD returned401/403 with a bounded GET and records statuses/byte count only. Missing protected-GET method-tampering core: no confirmed GET401 baseline followed by HEAD/POST/unknown-method assessment, no protected-content validation or demonstrated authorization bypass. Intended routing/errors can behave identically; no credentials, cookies, overrides, mutation or redirects.
45. `http-sap-netweaver-leak` — partial; categories: discovery, safe.
   Remaining scope: Check native-http-sap-km-navigation-context performs HEAD200-gated GET only for an explicit no-query /irj/go/km/navigation path and counts at least two distinct same-route nonroot Uri-shaped link advertisements. Labels/targets/users/LDAP names/raw HTML are discarded; no returned link, script, credential or mutation. Missing core anonymous KM root listing assessment: no Uri=/ request, repository/file/directory disclosure verification or authorization/CVE proof.
46. `http-slowloris-check` — pending; categories: safe, vuln.
47. `http-traceroute` — implemented bounded; categories: discovery, safe.
   Native check: `native-http-trace-hop`; adapters: `native_http_trace/native_wire/scanner`.
48. `http-trane-info` — partial; categories: discovery, safe, version.
   Remaining scope: Check native-http-obix-about reads explicitly selected about/about.xml resources with HEAD200-gated GET and strict bounded XML scalar vendor/product/version projection; literal Trane/Tracer SC labels are unverified context. Missing Trane-specific controller inventory: no installedSummary/equipment, proprietary hardware/kernel/serial fields or confirmed controller identity. Generic oBIX About results can exist for unrelated products, so full Trane assessment remains unimplemented.
49. `http-vmware-path-vuln` — pending; categories: safe, vuln.
50. `http-vuln-cve2010-0738` — pending; categories: auth, safe, vuln.
51. `http-vuln-cve2011-3192` — pending; categories: safe, vuln.
52. `http-vuln-cve2015-1635` — pending; categories: safe, vuln.
53. `http-vuln-cve2017-1001000` — pending; categories: safe, vuln.
54. `ip-forwarding` — pending; categories: discovery, safe.
55. `ip-geolocation-map-kml` — pending; categories: safe.
56. `ipidseq` — pending; categories: discovery, safe.
57. `ipv6-node-info` — pending; categories: default, discovery, safe.
58. `irc-botnet-channels` — pending; categories: discovery, safe, vuln.
59. `ldap-novell-getpass` — pending; categories: discovery, safe.
60. `lexmark-config` — implemented bounded; categories: discovery, safe.
   Native check: `native-lexmark-config`; adapters: `native_lexmark/native_udp`.
61. `mikrotik-routeros-version` — implemented bounded; categories: default, discovery, safe, version.
   Native check: `native-mikrotik-routeros-version`; adapters: `native_mikrotik/native_inventory`.
62. `ms-sql-dac` — implemented bounded; categories: discovery, safe.
   Native check: `native-mssql-dac`; adapters: `native_sql_browser/native_udp`.
63. `ms-sql-dump-hashes` — pending; categories: auth, discovery, safe.
64. `mysql-dump-hashes` — pending; categories: auth, discovery, safe.
65. `nat-pmp-mapport` — pending; categories: discovery, safe.
66. `ncp-enum-users` — implemented bounded; categories: auth, safe.
   Native check: `native-ncp-enum-users`; adapters: `native_ncp_users/native_inventory`.
67. `netbus-auth-bypass` — pending; categories: auth, safe, vuln.
68. `netbus-info` — partial; categories: default, discovery, safe.
   Remaining scope: Only passive native-netbus-info banner projection, duplicated source read with netbus-version; original authenticated GetInfo/GetSetup/GetACL/GetApps/GetVolume host inventory is not performed, no credential or command action
69. `netbus-version` — implemented bounded; categories: version.
   Native check: `native-netbus-version`; adapters: `native_netbus/native_inventory`.
70. `omp2-enum-targets` — pending; categories: discovery, safe.
71. `ovs-agent-version` — implemented bounded; categories: version.
   Native check: `native-http-ovs-agent-document`; adapters: `native_agent_document/native_xmlrpc/native_http/observe`.
72. `p2p-conficker` — pending; categories: default, safe.
73. `path-mtu` — pending; categories: discovery, safe.
74. `qscan` — pending; categories: discovery, safe.
75. `quake3-master-getservers` — implemented bounded; categories: default, discovery, safe.
   Native check: `native-quake3-master`; adapters: `native_quake_master/native_udp`.
76. `skypev2-version` — implemented bounded; categories: version.
   Native check: `native-skypev2-version`; adapters: `native_skype/native_inventory`.
77. `smb-double-pulsar-backdoor` — implemented bounded; categories: malware, safe, vuln.
   Native check: `native-smb-double-pulsar-backdoor`; adapters: `native_smb_pulsar/native_smb/native_inventory`.
78. `smb-ls` — pending; categories: discovery, safe.
79. `smb-mbenum` — pending; categories: discovery, safe.
80. `smb-security-mode` — implemented bounded; categories: default, discovery, safe.
   Native check: `native-smb1-negotiate`; adapters: `native_smb/native_inventory`.
81. `smb-vuln-ms17-010` — pending; categories: safe, vuln.
82. `smb2-vuln-uptime` — partial; categories: safe, vuln.
   Remaining scope: Reuses already cataloged native-smb2-time system/start-time advertisements only; no distinct request/check, patch-age logic/CVE inference or installed patch verification, do not count duplicate baseline row as new implementation
83. `snmp-hh3c-logins` — pending; categories: default, discovery, safe.
84. `ssl-ccs-injection` — implemented bounded; categories: safe, vuln.
   Native check: `native-ccs-injection`; adapters: `native_ccs_injection/native_wire`.
85. `ssl-heartbleed` — implemented bounded; categories: safe, vuln.
   Native check: `native-ssl-heartbleed`; adapters: `native_heartbleed/native_wire/scanner`.
86. `ssl-known-key` — pending; categories: default, discovery, safe, vuln.
87. `ssl-poodle` — implemented bounded; categories: safe, vuln.
   Native check: `native-sslv3-cbc`; adapters: `native_sslv3_cbc/native_wire`.
88. `targets-traceroute` — partial; categories: discovery, safe.
   Remaining scope: Imports up to4 supplied native historical path JSON reports and max128 validated literal hop observations only; no live trace or automatic new target; real read-only offline prepare API mode observed_path with explicit preview/apply, exclusions/deduplication; no ResultRow or existing native-check identifier, so do not invent synthetic native IDs solely for catalog coverage
89. `targets-xml` — partial; categories: safe.
   Remaining scope: Imports bounded up-host literal addresses from supplied XML only; no source-file/network fetch or task creation; real read-only offline prepare API mode xml with explicit preview/apply, exclusions/deduplication; no ResultRow or existing native-check identifier, so do not invent synthetic native IDs solely for catalog coverage
90. `teamspeak2-version` — pending; categories: version.
91. `tls-ticketbleed` — pending; categories: safe, vuln.
   Deferral: Deferred: native-tls-ticketbleed emits an explicit not_assessed row and opens no transport. A genuine server-issued ticket from a completed handshake plus a second resumption trigger is not implemented by the current bounded adapter; no protocol assessment or completion credit.
92. `tn3270-screen` — implemented bounded; categories: discovery, safe.
   Native check: `native-tn3270-initial-screen`; adapters: `native_tn3270/native_telnet/native_inventory`.
93. `unittest` — pending; categories: safe.
94. `url-snarf` — pending; categories: safe.
95. `ventrilo-info` — implemented bounded; categories: default, discovery, safe, version.
   Native check: `native-ventrilo-info`; adapters: `native_ventrilo/native_udp`.
96. `versant-info` — implemented bounded; categories: discovery, safe.
   Native check: `native-versant-info`; adapters: `native_versant/native_inventory`.
97. `vuze-dht-info` — implemented bounded; categories: discovery, safe.
   Native check: `native-vuze-dht-info`; adapters: `native_vuze/native_udp`.
98. `http-aspnet-debug` — implemented bounded; categories: discovery, vuln.
   Native check: `native-http-aspnet-trace`; adapters: `native_aspnet_trace/native_http`.
99. `http-vuln-cve2017-5638` — pending; categories: vuln.
100. `targets-ipv6-eui64` — partial; categories: discovery.
   Remaining scope: Builds explicit modified-EUI64 candidates from supplied MAC values/prefix only; no OUI guessing, modern privacy-address prediction or scan; real read-only offline prepare API mode ipv6_eui64 with explicit preview/apply, exclusions/deduplication; no ResultRow or existing native-check identifier, so do not invent synthetic native IDs solely for catalog coverage
101. `targets-ipv6-map4to6` — partial; categories: discovery.
   Remaining scope: Builds low-order IPv4-embedded candidates from supplied IPv4/prefix only; no host discovery or implicit subnet expansion; real read-only offline prepare API mode ipv4_in_ipv6 with explicit preview/apply, exclusions/deduplication; no ResultRow or existing native-check identifier, so do not invent synthetic native IDs solely for catalog coverage
102. `targets-ipv6-wordlist` — partial; categories: discovery.
   Remaining scope: Builds supplied hexadecimal IPv6 suffix candidates only, optional left alignment; no built-in dictionary, guessing or scan; real read-only offline prepare API mode ipv6_suffixes with explicit preview/apply, exclusions/deduplication; no ResultRow or existing native-check identifier, so do not invent synthetic native IDs solely for catalog coverage
103. `domcon-cmd` — pending; categories: auth, intrusive.
104. `domino-enum-users` — pending; categories: auth, intrusive.
105. `http-config-backup` — implemented bounded; categories: auth, intrusive.
   Native check: `native-http-config-backup-metadata`; adapters: `native_http_resources/native_http/scanner`.
106. `http-domino-enum-passwords` — pending; categories: auth, intrusive.
107. `http-userdir-enum` — partial; categories: auth, intrusive.
   Remaining scope: Check native-http-userdir-context records HEAD statuses only for explicit /~name metadata paths. No username candidate enumeration, negative catch-all control or real account/home-directory verification is performed; wildcard/custom errors can match. No login, content retrieval, returned-location follow-up or account-existence conclusion.
108. `informix-query` — pending; categories: auth, intrusive.
109. `informix-tables` — pending; categories: auth, intrusive.
110. `krb5-enum-users` — pending; categories: auth, intrusive.
111. `metasploit-info` — pending; categories: intrusive, safe.
112. `mysql-empty-password` — implemented bounded; categories: auth, intrusive.
   Native check: `native-mysql-empty-password`; adapters: `native_mysql_session/auth_attempt/auth/scanner`.
113. `oracle-enum-users` — pending; categories: auth, intrusive.
114. `sip-enum-users` — pending; categories: auth, intrusive.
115. `smb-enum-services` — pending; categories: discovery, intrusive, safe.
116. `smb-enum-users` — pending; categories: auth, intrusive.
117. `ssh-publickey-acceptance` — implemented bounded; categories: auth, intrusive.
   Native check: `native-ssh-publickey-precheck`; adapters: `native_ssh_userauth/native_ssh_protected/scanner/advanced`.
118. `dicom-cmove` — pending; categories: discovery, intrusive.
119. `dicom-get` — pending; categories: discovery, intrusive.
120. `dicom-store-inject` — pending; categories: intrusive, vuln.
121. `dns-brute` — pending; categories: discovery, intrusive.
122. `dns-cache-snoop` — implemented bounded; categories: discovery, intrusive.
   Native check: `native-dns-cache-snoop`; adapters: `native_dns_cache/native_dns/native_wire`.
123. `dns-ip6-arpa-scan` — pending; categories: discovery, intrusive.
124. `dns-nsec-enum` — implemented bounded; categories: discovery, intrusive.
   Native check: `native-dns-nsec-intervals`; adapters: `native_dns_nsec/native_dns_zone/scanner/advanced`.
125. `dns-nsec3-enum` — implemented bounded; categories: discovery, intrusive.
   Native check: `native-dns-nsec3-intervals`; adapters: `native_dns_nsec/native_dns_zone/scanner/advanced`.
126. `dns-update` — pending; categories: intrusive, vuln.
127. `firewall-bypass` — pending; categories: intrusive, vuln.
128. `ftp-libopie` — pending; categories: intrusive, vuln.
129. `ftp-vuln-cve2010-4221` — pending; categories: intrusive, vuln.
130. `http-chrono` — implemented bounded; categories: discovery, intrusive.
   Native check: `native-http-request-timing`; adapters: `native_http_chrono/native_http`.
131. `http-drupal-enum` — implemented bounded; categories: discovery, intrusive.
   Native check: `native-http-drupal-manifest`; adapters: `native_drupal_manifest/native_http/scanner`.
132. `http-enum` — partial; categories: discovery, intrusive, vuln.
   Remaining scope: Check native-http-selected-paths records complete HEAD response statuses for at most eight explicit relative paths on the pinned endpoint. Missing application-directory enumeration core: no application fingerprint database/content match, generated candidate path, negative random-file/catch-all control, application/version or resource-existence proof. No crawl, path mutation, credentials or redirects.
133. `http-exif-spider` — implemented bounded; categories: intrusive.
   Native check: `native-http-selected-image-metadata`; adapters: `native_image_metadata/native_http`.
134. `http-iis-webdav-vuln` — pending; categories: intrusive, vuln.
135. `http-open-redirect` — implemented bounded; categories: discovery, intrusive.
   Native check: `native-http-open-redirect`; adapters: `native_redirect_query/native_http/scanner`.
136. `http-passwd` — partial; categories: intrusive, vuln.
   Remaining scope: Check native-http-passwd-record-shape reads only explicit passwd/passwd.txt/.passwd paths after HEAD200 and one bounded GET, requiring multiple complete seven-field records and a UID/GID-zero advertisement; only counts retained, usernames/hash/IDs/paths/body discarded. Missing core directory-traversal assessment: no traversal/encoded/query payloads, boot.ini test or filesystem-origin/unauthorized-content proof. Intended example records can match.
137. `http-put` — pending; categories: discovery, intrusive.
138. `http-rfi-spider` — pending; categories: intrusive.
139. `http-sql-injection` — pending; categories: intrusive, vuln.
140. `http-unsafe-output-escaping` — implemented bounded; categories: discovery, intrusive.
   Native check: `native-http-inert-output-context`; adapters: `native_output_context/native_html/observe`.
141. `http-vhosts` — implemented bounded; categories: discovery, intrusive.
   Native check: `native-http-explicit-vhosts`; adapters: `native_http_vhosts/native_http/scanner`.
142. `http-vuln-cve2010-2861` — pending; categories: intrusive, vuln.
143. `http-vuln-cve2011-3368` — pending; categories: intrusive, vuln.
144. `http-vuln-cve2015-1427` — pending; categories: intrusive, vuln.
145. `http-vuln-cve2017-8917` — pending; categories: intrusive, vuln.
146. `http-vuln-misfortune-cookie` — pending; categories: intrusive, vuln.
147. `http-waf-detect` — implemented bounded; categories: discovery, intrusive.
   Native check: `native-http-waf-response-filter`; adapters: `native_http_waf/native_wire/native_http`.
148. `mikrotik-routeros-username-brute` — pending; categories: discovery, intrusive.
149. `mmouse-exec` — pending; categories: intrusive.
150. `ms-sql-xp-cmdshell` — pending; categories: intrusive.
151. `mysql-vuln-cve2012-2122` — pending; categories: discovery, intrusive, vuln.
152. `ntp-monlist` — pending; categories: discovery, intrusive.
153. `pjl-ready-message` — pending; categories: intrusive.
154. `profinet-cm-lookup` — pending; categories: discovery, intrusive.
155. `puppet-naivesigning` — pending; categories: intrusive, vuln.
156. `rdp-vuln-ms12-020` — pending; categories: intrusive, vuln.
157. `rmi-vuln-classloader` — pending; categories: intrusive, vuln.
158. `samba-vuln-cve-2012-1182` — pending; categories: intrusive, vuln.
159. `sip-call-spoof` — pending; categories: discovery, intrusive.
160. `smb-enum-domains` — pending; categories: discovery, intrusive.
161. `smb-enum-groups` — pending; categories: discovery, intrusive.
162. `smb-enum-processes` — pending; categories: discovery, intrusive.
163. `smb-enum-sessions` — pending; categories: discovery, intrusive.
164. `smb-enum-shares` — pending; categories: discovery, intrusive.
165. `smb-print-text` — pending; categories: intrusive.
166. `smb-psexec` — pending; categories: intrusive.
167. `smb-server-stats` — pending; categories: discovery, intrusive.
168. `smb-system-info` — pending; categories: discovery, intrusive.
169. `smb-vuln-cve-2017-7494` — pending; categories: intrusive, vuln.
170. `smb-vuln-ms10-061` — pending; categories: intrusive, vuln.
171. `smb-vuln-webexec` — pending; categories: intrusive, vuln.
172. `smtp-vuln-cve2011-1720` — pending; categories: intrusive, vuln.
173. `smtp-vuln-cve2011-1764` — pending; categories: intrusive, vuln.
174. `sniffer-detect` — pending; categories: discovery, intrusive.
175. `snmp-ios-config` — pending; categories: intrusive.
176. `ssh-run` — pending; categories: intrusive.
177. `sslv2-drown` — pending; categories: intrusive, vuln.
178. `stuxnet-detect` — pending; categories: discovery, intrusive.
179. `tftp-enum` — pending; categories: discovery, intrusive.
180. `tso-brute` — pending; categories: intrusive.
181. `vnc-title` — pending; categories: discovery, intrusive.
182. `broadcast-ataoe-discover` — pending; categories: broadcast, safe.
183. `broadcast-bjnp-discover` — pending; categories: broadcast, safe.
184. `broadcast-db2-discover` — pending; categories: broadcast, safe.
185. `broadcast-dhcp-discover` — pending; categories: broadcast, safe.
186. `broadcast-dhcp6-discover` — pending; categories: broadcast, safe.
187. `broadcast-dns-service-discovery` — pending; categories: broadcast, safe.
188. `broadcast-dropbox-listener` — pending; categories: broadcast, safe.
189. `broadcast-eigrp-discovery` — pending; categories: broadcast, discovery, safe.
190. `broadcast-hid-discoveryd` — pending; categories: broadcast, discovery, safe.
191. `broadcast-igmp-discovery` — pending; categories: broadcast, discovery, safe.
192. `broadcast-jenkins-discover` — pending; categories: broadcast, discovery, safe.
193. `broadcast-listener` — pending; categories: broadcast, safe.
194. `broadcast-ms-sql-discover` — pending; categories: broadcast, safe.
195. `broadcast-netbios-master-browser` — pending; categories: broadcast, safe.
196. `broadcast-networker-discover` — pending; categories: broadcast, safe.
197. `broadcast-novell-locate` — pending; categories: broadcast, safe.
198. `broadcast-ospf2-discover` — pending; categories: broadcast, discovery, safe.
199. `broadcast-pc-anywhere` — pending; categories: broadcast, safe.
200. `broadcast-pc-duo` — pending; categories: broadcast, safe.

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

- `dicom-info` — partial; adapters: `native_dicom/native_inventory`. Remaining scope: Bounded selected Verification association implementation/max-length metadata only; complete SOP/transfer-syntax enumeration, actual C-ECHO and further authenticated service assessment remain pending
- `ftp-anon` — partial; adapters: `native_ftp/native_inventory`. Remaining scope: Single anonymous-only control fallback after SYST 503/530, TLS negotiation and typed USER/PASS/QUIT outcomes without supplied secrets or retries; actual directory/file listing, writable-marker interpretation and data-channel authorization remain pending; no PORT/PASV/EPSV, data connection, transfer, write or returned endpoint
- `http-cookie-flags` — partial; adapters: `native_http`. Remaining scope: Flags from bounded scoped responses; cookie values are never retained
- `http-cors` — partial; adapters: `native_http`. Remaining scope: One fixed diagnostic origin; authenticated content is not requested
- `http-cross-domain-policy` — partial; adapters: `native_http`. Remaining scope: Bounded wildcard metadata indicator
- `http-git` — partial; adapters: `native_http`. Remaining scope: HEAD metadata only; no object retrieval
- `http-methods` — partial; adapters: `native_http`. Remaining scope: Advertised methods only; method execution is not attempted
- `http-security-headers` — partial; adapters: `native_http`. Remaining scope: Header presence inventory; policy semantics require separate assessment
- `http-title` — partial; adapters: `web`. Remaining scope: Exact scoped URL title; reference redirect behavior is intentionally not reproduced
- `ike-version` — partial; adapters: `datagram_discovery/native_udp`. Remaining scope: Correlated IKEv1 Main Mode SA offers (3DES-CBC/AES-128-CBC, SHA-1, PSK, group 2) and IKEv2 SA-init observations on the selected connected UDP/500 or 4500 endpoint; exact initiator/responder cookie, exchange, length and bounded SA attribute parsing. Protocol/version/numeric transform advertisements only. Aggressive mode, other encryption/hash/auth/group profiles, policy strength, PSK/certificate validity, identity/vendor/version proof, NAT-T negotiation, fragmentation, phase 2 and key derivation remain unassessed; UDP 4500 marker is framing only
- `iscsi-info` — partial; adapters: `native_iscsi/native_inventory/service_probe`. Remaining scope: Pinned fresh discovery-only two-stage explicit None/no-digest login, correlated single final SendTargets response and best-effort logout, bounded ASCII target names/portals and partial profile preservation; no normal target login, CHAP/password, SCSI/LUN/data operation or returned target, multi-PDU negotiation/text and effective target authentication remain unassessed
- `ms-sql-info` — partial; adapters: `safe_scan`. Remaining scope: Pre-login metadata; authenticated inventory remains separate
- `nfs-showmount` — partial; adapters: `safe_scan`. Remaining scope: Bounded export metadata; no mount or file access
- `nrpe-enum` — partial; adapters: `native_nrpe/native_inventory/service_probe`. Remaining scope: Only fixed built-in _NRPE_CHECK daemon version query, complete wire v4 or explicit v2 frames and CRC32; default candidate TLS preserved with no downgrade/plaintext/anonymous-cipher fallback. Configured plugin/command enumeration and execution, system/load/process/user checks and effective command authorization remain pending; no plugin name, argument, shell expression, credential or returned target
- `rdp-enum-encryption` — partial; adapters: `safe_scan`. Remaining scope: NLA/TLS negotiation; exhaustive security-layer coverage remains pending
- `redis-info` — partial; adapters: `native_datastore`. Remaining scope: Server section only; keys, configuration and other INFO sections are not read
- `rmi-dumpregistry` — partial; adapters: `native_rmi/native_inventory`. Remaining scope: Pinned JRMP SingleOp Registry.list and strict bounded String-array response only, modified UTF-8, class/handle allowlist, no Java class loading or execution; bindings are advertised metadata, object lookup/interface/classpath/reference enumeration remains pending, no arbitrary call, mutation, DGC, callback or returned endpoint
- `smb-os-discovery` — partial; adapters: `native_smb/native_smb_ntlm/native_spnego/native_ntlm`. Remaining scope: At most one same-socket credential-free Type-1/Type-2 metadata attempt after accepted SMB2/3 negotiation explicitly advertises NTLM; correlated complete setup/SPNEGO framing and challenge redaction, names/version/time remain unverified advertisements; SMB1 NativeOS/NativeLANManager, authenticated inventory and installed-OS proof remain pending, no Type-3/share/file/returned endpoint
- `smb-protocols` — partial; adapters: `safe_scan/native_smb`. Remaining scope: Five direct-TCP SMB2/3 dialect attempts plus one NetBIOS-session SMB1 negotiation on TCP/139 with a fixed four-dialect offer, positive session confirmation and bounded NT LM 0.12 reply; selected dialect and security-mode advertisements only, no session setup, credential, tree/file access or enforcement inference. NetBIOS name resolution/called-name, down-level reply layouts and authenticated session policy remain pending
- `ssl-cert` — partial; adapters: `tls`. Remaining scope: Certificate inventory; full reference output parity is not established
- `ssl-enum-ciphers` — partial; adapters: `protocol_checks`. Remaining scope: Selected cipher profiles; exhaustive enumeration remains pending
- `xdmcp-discover` — partial; adapters: `native_xdmcp/native_udp`. Remaining scope: Pinned unicast Query only with complete expected Willing/Unwilling framing and no offered authentication names; session creation, authentication/authorization mechanism enumeration and authorization material remain unassessed; no Request/Manage/session allocation or cookie acquisition
