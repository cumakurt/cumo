# Native module reachability in the Cumo scan runtime

Date: 2026-11-07
Scope: all 384 `mod native_...;` declarations in `src/main.rs` (including 4 `#[cfg(test)]` ones).
Scan runtime path considered: `scanner.rs`, `native_inventory.rs`, `native_udp.rs`, `advanced.rs`,
`protocol_checks.rs`, `fingerprint.rs`, `service_detect.rs`, `web.rs`, `native_http*.rs`, plus
modules transitively reached from them (`safe_scan/`, `observe.rs`, `auxiliary_discovery.rs`,
`datagram_discovery.rs`, `tls.rs`, `native_local_broadcast.rs`, `native_unicast_safe.rs`,
`native_external.rs`, `native_brute.rs`, `auth_attempt.rs`, `*_broadcast_*`, `*_smb_*`, ...).

Structural fact: `observe.rs` is not a top-level module. `src/fingerprint.rs:6` declares
`#[path = "observe.rs"] mod observe;`, and `fingerprint::enrich_on` (`src/fingerprint.rs:72`,
called from `src/scanner.rs:1428`) spawns `observe::run(...)` at `src/fingerprint.rs:97`.
So observe's native calls are on the default path.

Default gating facts:

- `advanced::Options::default()` (`src/advanced.rs:197`): `extended_checks=false` (216),
  `udp=false` (202), `tcp=true` (200), `os_fingerprinting=true`, `host_liveness=true`,
  `web_scanner.enabled=false` (`src/web_scanner.rs:255`).
- `Settings::deep_analysis=true` by default (`src/model.rs:407`); `Task.assessments=true`
  (`src/model.rs:832`).

## Summary

| bucket | count | share |
|---|---:|---:|
| `scan-default` | 25 | 6.5% |
| `scan-flag` | 349 | 90.9% |
| `api-only` | 6 | 1.6% |
| `test-only` | 4 | 1.0% |
| `unreferenced` | 0 | 0% |
| **total** | **384** | **100%** |

## Scan-default (25) — reachable with `Options::default()`

| module | caller file:line | note |
|---|---|---|
| native_wire | `src/scanner.rs:1499` | shared transport/session layer |
| native_certificate | `src/scanner.rs:1437`; `src/observe.rs:939` | certificate metadata |
| native_dict | `src/service_detect.rs:76` | DICT greeting |
| native_passive | `src/service_detect.rs:116` | passive service identification |
| native_html | `src/web.rs:448`; `src/observe.rs:837` | HTML tokenizer |
| native_rdp | `safe_scan/transport.rs:241`, `protocols.rs:504`; `observe.rs:883` | X.224 negotiation |
| native_smb | `safe_scan/transport.rs:108` | SMB1 compatibility request |
| native_sql_browser | `safe_scan/transport.rs:336`, `protocols.rs:705` | SQL Browser version |
| native_banner | `src/observe.rs:290` | banner product parse |
| native_http | `src/observe.rs:420,426,551,560` | context/jsonp/feed/html helpers |
| native_http_metadata | `src/observe.rs:412` | error-page metadata |
| native_http_context | `src/observe.rs:604` | HTML context checks |
| native_json | `native_http_context.rs:255` | JSONP payload parse |
| native_feed | `src/observe.rs:552` | feed detection |
| native_directory | `src/observe.rs:562` | directory listing |
| native_forms | `src/observe.rs:571` | form detection |
| native_comments | `src/observe.rs:580` | comment detection |
| native_output_context | `src/observe.rs:589` | output context |
| native_agent_document | `src/observe.rs:594` | agent documents |
| native_web_inventory | `src/observe.rs:599` | web inventory |
| native_roca | `src/observe.rs:940` | ROCA certificate check |
| native_metadata | `advanced.rs:815`, `fingerprint.rs:32` | shared identity types only |
| native_audit_io | `tls.rs:1116` | I/O budget wrapper |
| native_tls_clock | `observe.rs:917` → `tls.rs:781` | server-random clock check |
| native_tls_params | `observe.rs:927` → `tls.rs:791` | key-exchange parameters |

## Everything else (grouped)

Every module listed below is covered; the gate names the exact reason it stays off by default.

| modules | gating field | caller file:line |
|---|---|---|
| `native_http2`, `native_http_*` (domino, fetch, legacy, resources, rfi, slowloris, sql-injection, struts, trace, vhosts, waf, wp-rest-date), `native_aspnet_trace`, `native_dicomweb`, `native_drupal_manifest`, `native_obix_about`, `native_sap_navigation`, `native_redirect_query`, `native_flume`, `native_exploit_http`, `native_sstp`, `native_iphttps`, `native_https_redirect` | `extended_checks` (some also `http_put_probe`, `http_mutation_checks`, `fuzz_checks`, `exploit_checks`, `intrusive_mutation`, `disruption_checks`, `secret_extraction`, `http_readonly_vulnerability_checks`) | `scanner.rs:1656` gate; 1681–1885 |
| `native_http_put`, `native_http_readonly_vulns`, `native_http_elasticsearch_version` | `extended_checks` + `http_put_probe` / `http_readonly_vulnerability_checks` | `scanner.rs:1691,1695,1713` |
| `native_http_api/content/extra/negotiation/chrono/devices`, `native_asa_advisory`, `native_bitcoin_rpc`, `native_citrix_xml`, `native_cms_users`, `native_couchbase`, `native_epo`, `native_hadoop`, `native_image_metadata`, `native_ipp*`, `native_mcmp`, `native_mobile`, `native_php`, `native_selected_media`, `native_svn`, `native_upnp`, `native_vim`, `native_vpn_init`, `native_webdav`, `native_xmlrpc`, `native_http_exploit_wire`, `native_xml`, `native_ntlm` | `extended_checks` | `native_http.rs:1489-1737` |
| `native_address`, `native_alpn`, `native_cipher_inventory`, `native_npn`, `native_sslv2`, `native_sslv2_drown`, `native_sslv3_cbc`, `native_heartbleed`, `native_ticketbleed`, `native_ccs_injection`, `native_starttls`, `native_datastore`, `native_der` | `extended_checks` | `scanner.rs:1544-1636,2104,2114` |
| `native_ssh*` (incl. `native_ssh_run` needing `execution_checks`) | `extended_checks` | `scanner.rs:2026-2079` |
| `native_afp_ls`, `native_afp_volumes` | `extended_checks` + `afp_guest_inventory` | `scanner.rs:2005-2014` |
| `native_known_keys` | `known_tls_fingerprints` non-empty | `scanner.rs:1440` |
| `native_netbios` | `netbios` (and `extended_checks`+`udp`) | `scanner.rs:3092` |
| `native_llmnr_resolve` | `llmnr` | `scanner.rs:3105` |
| `native_arp` | `arp_discovery` | `scanner.rs:3119` |
| `native_udp` and `native_murmur/natpmp/bacnet/coap/enip/datagrams/ntp` | `udp` | `scanner.rs:3082`; `native_udp.rs:150` |
| extended UDP set (`native_dns*`, `native_dhcp`, `native_dht`, `native_ipmi`, `native_memcached`, `native_rpc`, `native_sip*`, `native_tftp*`, `native_wsdd`, `native_xdmcp`, ...) | `udp` + `extended_checks` | `native_udp.rs:35` |
| broadcast suite (`native_local_broadcast`, `native_broadcast_*`, `native_targets_mcast*`, `native_mrinfo`, `native_mtrace`, `native_lltd_discovery`, ...) | `local_broadcast_discovery` | `scanner.rs:2957-2974` |
| `native_unicast_safe`, `native_conficker`, `native_db2_das`, `native_eppc`, `native_firewalk`, `native_firewall_bypass`, `native_ip_forward`, `native_ipidseq`, `native_ipv6_nodeinfo`, `native_natpmp_map`, `native_path_mtu`, `native_qscan`, `native_smb_mbenum`, `native_sniffer_detect` | `udp` + `extended_checks` | `scanner.rs:3124-3131` |
| `native_external*` | `external_service_queries` (+ endpoint/key) | `scanner.rs:3138` |
| `native_etcd/ignition/opcua/prometheus/rocketmq/sap_control/zookeeper` | `extended_checks` | `scanner.rs:2147,2155` |
| `native_snmp_hh3c_logins`, `native_snmp_ios_config` | `secret_extraction` + `udp` + `extended_checks` | `scanner.rs:2516-2535` |
| `native_snmp`, `native_snmp_inventory` | `udp` + `extended_checks`; audit for inventory | `datagram_discovery.rs:259`; `scanner.rs:2563` |
| `native_brute`, `native_mikrotik_user_brute`, `native_tso_brute` | `brute_force` | `scanner.rs:2743`; `native_inventory.rs:1259,1267,1281` |
| `native_mssql_session`, `native_mysql_session`, `native_informix_session` | `audit.enabled` and/or `extended_checks` | `auth_attempt.rs:1799,1275` |
| `native_execution_output` | `execution_checks` + `execution_command` | via execution modules |
| `native_dns_zone/cache`, `native_ldap_search`, `native_socks_echo`, `native_mms` | `extended_checks` + matching selector | `scanner.rs:1946-1999` |
| `native_inventory` and the ~140 protocol modules it dispatches (`native_ftp`, `native_mysql`, `native_smb_*`, `native_vnc`, `native_x11`, ...) | `extended_checks` | `scanner.rs:1899/1908` → `native_inventory.rs:1141,1181` |
| `native_smb_inventory/server/accounts/services/registry` | `extended_checks` + matching `smb_*_inventory` | `native_inventory.rs:1291-1337` |
| `native_smb_psexec/webexec`, `native_mssql_xp_cmdshell`, `native_mmouse_exec`, `native_domcon_cmd` | `extended_checks` + `execution_checks` | `native_inventory.rs:1345-1387` |
| `native_samba_cve_2012_1182`, `native_ftp_libopie`, `native_ftp_cve2010_4221`, `native_rdp_ms12_020` | `extended_checks` + `disruption_checks` | `native_inventory.rs:1400,1497,1646,1689` |
| `native_cics`, `native_netbus`, `native_nrpe`, `native_irc_channels`, `native_omp_targets`, `native_metasploit_info`, `native_kerberos_users`, `native_oracle_enum_users`, `native_domino_enum_users`, `native_dns_candidates` | `extended_checks` + matching selector/credential gate | `native_inventory.rs:1412-1623` |
| `native_mysql_dump_hashes`, `native_mssql_dump_hashes`, `native_ldap_novell_getpass`, `native_informix_tables/query` | `secret_extraction` | `native_inventory.rs:1212,1223,1234,1672` |
| `native_dicom_cmove/get/store_inject`, `native_smb_print_text`, `native_puppet_naivesigning`, `native_fuzz_checks`, `native_exploit_protocol`, `native_pjl_ready_message`, `native_pcworx` | `intrusive_mutation` / `fuzz_checks` / `exploit_checks` / `extended_checks` | `native_inventory.rs:1524-1793` |
| `native_geo_export`, `native_sap_ports`, `native_target_planner`, `native_unittest`, `native_saved_analysis`, `native_saved_states` | — | `api-only`: `api.rs:1454-1532` |
| `native_discovery_tests`, `native_management_real_tests`, `native_smb_fixture`, `native_transport_fixture` | — | `test-only` |

## Expected finding

Native modules are wired into the normal scan, and the read-only majority now runs by default.

- `extended_checks` was changed to `true` in `Options::default()` after this audit. That
  promotes the whole `extended_checks`-gated group (the largest bucket) to default once TCP
  discovery is on: the TLS/HTTP/SSH/SNMP/native-inventory blocks
  (`scanner.rs:1526,1656,1899,2147,3124`) now run without operator action.
- Still opt-in: the risk classes that mutate state or touch secrets — `intrusive_mutation`,
  `secret_extraction`, `execution_checks`, `disruption_checks`, `fuzz_checks`,
  `exploit_checks`, `brute_force` — plus `udp`, `local_broadcast_discovery`,
  `external_service_queries`, credential-gated `smb_*_inventory`, `cics`, `netbus`,
  `omp_target_inventory` and `metasploit_info_inventory`. All are checkboxes in the scan dialog.
- No module is fully unreferenced. Six are request-handler only (offline export/preparation/
  catalog) and four are test-only.

Measured effect (see `research/native-check-ledger.md`): before the change a default loopback
scan produced **1** distinct native protocol check id; after the change the same default scan
produced **38** (and **47** with the legacy read-only web suite additionally enabled).

## How to verify by hand

```bash
grep -n '^mod native_' src/main.rs | wc -l                  # 384
sed -n '197,291p' src/advanced.rs | grep -E 'extended_checks|udp:|tcp:'   # defaults
grep -n 'extended_checks' src/scanner.rs | head            # gate lines
grep -rn 'crate::native_ssh::' src | grep -v _tests.rs     # real call sites
cargo test --offline --bin cumo -- liveness                # liveness contract tests
```

## Evidence limits

- Counting is by **code reachability**, not by whether a scan opens a port that triggers a branch.
  A `scan-default` module may still need the matching service to be observed.
- `native_metadata` is counted default on type/structural use only; its helpers run through gated
  callers.
- The credential-audit sessions (`native_*_session`) are gated by `task.audit.enabled` rather than
  an `advanced::Options` field.
