# Native opt-in flag audit (`advanced::Options`)

Read-only audit. Scope: `src/advanced.rs` defaults, read sites in the normal scan path,
and reachability from `ui/`. No source, UI, or test files were modified.

## How options enter a normal scan

- `NewTask.advanced: crate::advanced::Options` (`src/model.rs:533`) is deserialized directly.
  `Options` uses `#[serde(default, deny_unknown_fields)]` (`src/advanced.rs:12-14`), so **every**
  public field is accepted by `POST /api/tasks`; there is no serde `skip`.
- Validation: `crate::advanced::validate` (`src/advanced.rs:332-730`), called from
  `src/model.rs:635` and `src/store.rs:159`.
- The web launcher does **not** enable native checks: it builds
  `Options { web_scanner: config, ..Default::default() }` (`src/api.rs:905-907`).
- The safe/surface launcher **forbids** advanced checks (`extended_checks`, UDP, ICMP, mDNS,
  UPnP, NetBIOS, LLMNR, trace, neighbor, liveness) at `src/surface_api.rs:51-63`, and builds
  TCP-only defaults at `src/surface_api.rs:113`.

UI citation shorthand: **A3214** = dynamically generated `advanced_<key>` checkboxes
(`ui/app.js:3214`); **A3134** = `nativeScanOptions()` request mapping (`ui/app.js:3134`);
**A3156** = auxiliary checkboxes/select (`ui/app.js:3156`); **A3225** = UDP/trace/coap inputs
(`ui/app.js:3225`).

## Flag table

| Flag | Default | Gated native checks (read sites; examples) | UI reachable? | Wired in ui/ | Note |
|---|---|---|---|---|---|
| `tcp` | `true` | All TCP discovery; host probe budget (`src/model.rs:580`, `src/scanner.rs:2949`) | default-on | A3214 | Also togglable |
| `udp` | `false` | UDP probe set (`src/advanced.rs:293`, `src/scanner.rs:2507`) | ui | A3214, A3225 | |
| `host_liveness` | `true` | Liveness gate/budget (`src/advanced.rs:748`, `src/scanner.rs:575`) | default-on | A3214 | Default preset sends `false` (`app.js:3214` `preset!=='Default'`) |
| `icmp_ping` | `false` | ICMP echo (`src/scanner.rs:3066`) | ui | A3214 | |
| `mdns` | `false` | Adds UDP/5353 (`src/advanced.rs:301`) | ui | A3214 | |
| `upnp` | `false` | Adds UDP/1900 (`src/advanced.rs:304`) | ui | A3214 | |
| `netbios` | `false` | NetBIOS name query (`src/scanner.rs:3092`) | ui | A3214 | |
| `llmnr` | `false` | LLMNR query (`src/scanner.rs:3105`) | ui | A3214 | |
| `os_fingerprinting` | `true` | TCP-stack inference (`src/scanner.rs:1452`, `:3680`) | default-on | A3214 | Also togglable |
| `trace_route` | `false` | Path trace (`src/scanner.rs:2851`) | ui | A3214, A3225 | |
| `local_neighbor` | `false` | Neighbor discovery (`src/scanner.rs:2843`) | ui | A3214 | |
| `arp_discovery` | `false` | `native_arp::run` (`src/scanner.rs:3119`) | ui | A3156, A3134 | Not in A3214 |
| `extended_checks` | `false` | Master gate: 45 sites (`src/scanner.rs:1407`, `:3124`; `src/native_udp.rs:35`; `src/native_inventory.rs:1661`) | ui | A3214 | Prerequisite for most risk flags |
| `sap_control` | `false` | SAPControl metadata (`src/scanner.rs:2154`) | ui | A3214, A3156 | |
| `discovery_profile` | `""` | Selection profile (`src/auxiliary_discovery.rs:14`) | ui | A3156 | |
| `local_broadcast_discovery` | `false` | Broadcast discovery (`src/scanner.rs:2940`) | ui | A3214 | |
| `external_service_queries` | `false` | External provider probes (`src/scanner.rs:3137`, `src/native_external.rs:35`) | **no — api-only** | none | Rule/mapping references exist; no control |
| `fid` | `true` | Cumo feature ID (`src/identification.rs:276`) | default-on | A3214 | Also togglable |
| `cdn_waf` | `true` | CDN/WAF headers (`src/identification.rs:280`) | default-on | A3214 | Also togglable |
| `exclude_printers` | `false` | Port retention/deep-skip (`src/advanced.rs:310`, `src/scanner.rs:1410`) | ui | A3214 | |
| `mms_identify` | `false` | MMS association/Identify (`src/scanner.rs:1946`) | ui | A3214, A3134 | Needs extended |
| `afp_guest_inventory` | `false` | AFP guest volumes (`src/scanner.rs:2005`) | ui | A3214, A3134 | Needs extended |
| `cics_inventory` | `false` | CICS CEMT (`src/native_inventory.rs:1567`) | ui | A3214, A3134 | Needs extended |
| `netbus_inventory` | `false` | NetBus inventory (`src/native_inventory.rs:1586`; gated again `src/scanner.rs:2587`) | ui | A3214, A3134 | Needs extended |
| `irc_guest_inventory` | `false` | IRC LIST (`src/native_inventory.rs:1623`) | ui | A3214, A3134 | Needs extended + channels |
| `ntp_monitor_inventory` | `false` | NTP monlist (`src/native_udp.rs:196`) | ui | A3214, A3134 | Needs UDP + extended |
| `smb_inventory` | `false` | SMB share/dir (`src/native_inventory.rs:1291`) | ui | A3214, A3134 | Needs extended + audit pair |
| `smb_server_inventory` | `false` | SMB session inventory (`src/native_inventory.rs:1307`) | ui | A3214, A3134 | Needs extended + audit pair |
| `smb_account_inventory` | `false` | SMB users/groups (`src/native_inventory.rs:1316`) | ui | A3214, A3134 | Needs extended + audit pair |
| `smb_service_inventory` | `false` | SMB services (`src/native_inventory.rs:1329`) | ui | A3214, A3134 | Needs custom pair |
| `smb_registry_inventory` | `false` | SMB registry (`src/native_inventory.rs:1337`) | ui | A3214, A3134 | Needs custom pair |
| `http_readonly_vulnerability_checks` | `false` | Legacy web vuln + ES version (`src/scanner.rs:1690`) | ui | A3214, A3134 | Needs TCP + extended |
| `http_put_probe` | `false` | Fixed PUT + DELETE (`src/scanner.rs:1712`) | ui | A3214, A3134 | Needs explicit path |
| `http_mutation_checks` | `false` | WP REST/Struts indicators (`src/scanner.rs:1720`) | ui | A3214, A3134 | Needs TCP + extended |
| `secret_extraction` | `false` | Secret workflows: 8 sites (`src/scanner.rs:1766`, `:2506`; `src/native_inventory.rs:1212`, `:1672`) | ui | A3214, A3134 | Needs TCP + extended |
| `execution_checks` | `false` | Remote exec: 7 sites (`src/scanner.rs:2060`; `src/native_inventory.rs:1345`, `:1361`, `:1374`, `:1387`) | ui | A3214, A3134 | Needs command + audit account |
| `disruption_checks` | `false` | Disruption: 8 sites (`src/scanner.rs:1759`, `:2973`; `src/native_inventory.rs:1400`, `:1646`) | ui | A3214, A3134 | Needs TCP + extended |
| `intrusive_mutation` | `false` | Mutation: 9 sites (`src/scanner.rs:1746`; `src/native_udp.rs:212`, `:274`; `src/native_inventory.rs:1762`) | ui | A3214, A3134 | Needs TCP/UDP + extended |
| `fuzz_checks` | `false` | Fuzzer: 6 sites (`src/scanner.rs:1732`; `src/native_udp.rs:266`; `src/native_inventory.rs:1740`) | ui | A3214, A3134 | Needs TCP/UDP + extended |
| `exploit_checks` | `false` | Exploit probes: 4 sites (`src/scanner.rs:1739`; `src/native_inventory.rs:1753`) | ui | A3214, A3134 | Needs TCP + extended |
| `brute_force` | `false` | Credential workflows: 5 sites (`src/scanner.rs:2745`; `src/native_inventory.rs:1259`, `:1267`, `:1281`) | ui | A3214, A3134 | Needs audit policy |

## Risk flags with no UI

**None of the 30 named risk-class flags are missing from the UI.** Each of
`extended_checks`, `http_readonly_vulnerability_checks`, `secret_extraction`,
`execution_checks`, `disruption_checks`, `intrusive_mutation`, `brute_force`, `fuzz_checks`,
`exploit_checks`, `smb_inventory`, `smb_server_inventory`, `smb_account_inventory`,
`smb_service_inventory`, `smb_registry_inventory`, `netbus_inventory`, `cics_inventory`,
`irc_guest_inventory`, `ntp_monitor_inventory`, `afp_guest_inventory`, `mms_identify`,
`os_fingerprinting`, `icmp_ping`, `mdns`, `upnp`, `netbios`, `llmnr`, `local_neighbor`,
`arp_discovery`, `trace_route`, `udp` has a control: 29 are in the A3214 checkbox array and
`arp_discovery` is added at A3156. All are forwarded by A3134.

### Other API-only native opt-ins (accepted by API, no control)

Evidence for each: present in `Options` / `nativeScanOptions`, but absent from both the A3214
checkbox keys and the literal `name="advanced_*"` inputs.

| Field | Default | Gate / read site | Evidence there is no UI control |
|---|---|---|---|
| `external_service_queries` | `false` | `src/scanner.rs:3137`, `src/native_external.rs:35` | only in rule `ui/app.js:2486` and mapping `:3134`; 42-key A3214 list omits it |
| `external_service_endpoint` | `""` | `src/native_external.rs:13` | rule `app.js:2497`, mapping `:3134`; no `name=` input |
| `external_service_api_key` | `""` | `src/native_external.rs` | rule `app.js:2497`, mapping `:3134`; no `name=` input |
| `external_service_aux` | `""` | `src/native_external.rs` | rule `app.js:2497`, mapping `:3134`; no `name=` input |
| `wake_on_lan_mac` | `""` | `src/scanner.rs:2960` | rule `app.js:2498`, mapping `:3134`; no `name=` input |
| `wake_on_lan_broadcast` | `""` | `src/scanner.rs:2966` | rule `app.js:2498`, mapping `:3134`; no `name=` input |
| `informix_instance` | `""` | `src/native_inventory.rs:1244` | rule `app.js:2487`, mapping `:3134`; no `name=` input |
| `informix_database` | `""` | `src/native_inventory.rs:1245` | rule `app.js:2487`, mapping `:3134`; no `name=` input |
| `informix_query` | `""` | `src/native_inventory.rs:1254` | rule `app.js:2487`, mapping `:3134`; no `name=` input |
| `dns_update_name` | `""` | `src/native_udp.rs:281` | 0 occurrences in `ui/` |
| `http_sql_injection_path` | `""` | `src/scanner.rs:1754` | 0 occurrences in `ui/` |

Dead wiring note: the dependency rules for `external_service_*`, `wake_on_lan_*`, and
`informix_*` reference form field names that are never rendered, so those controls silently
do nothing even when a parent checkbox is selected.

## Summary counts (all 89 `Options` fields)

- **ui**: 73 — 39 default-false booleans + 34 non-boolean parameters (including `web_scanner`
  via `native_web_*`).
- **default-on**: 5 booleans already `true` — `tcp`, `host_liveness`, `os_fingerprinting`,
  `fid`, `cdn_waf` (all also togglable in the UI).
- **api-only**: 11 — `external_service_queries` plus the 10 fields in the table above.
- **internal**: 0 — every public field is deserializable through `NewTask.advanced`.

Risk-class subset (30 named): 29 `ui`, 1 `default-on` (`os_fingerprinting`), 0 `api-only`,
0 `internal`.

## Recommendations (max 6)

1. **Expose `external_service_queries` + `external_service_endpoint`/`_api_key`/`_aux`.**
   This is the only API-only boolean native gate. Honest label: “Operator-supplied external
   provider query — explicit HTTPS endpoint; API key is sent only to that endpoint and never
   exported.” Keep it behind `extended_checks`.
2. **Expose the Informix trio** (`informix_instance`, `informix_database`, `informix_query`)
   under `extended_checks`/`secret_extraction`. Label: “Read-only Informix metadata /
   single SELECT; no writes.”
3. **Expose Wake-on-LAN fields** (`wake_on_lan_mac`, `wake_on_lan_broadcast`) under
   `local_broadcast_discovery`, or delete the dead dependency rules. Label: “Sends a WoL
   magic packet to the selected broadcast; requires local-link opt-in.”
4. **Expose `dns_update_name` and `http_sql_injection_path`** under `intrusive_mutation`.
   Label them as mutation-capable: “Creates then deletes one DNS record” and “SQL-injection
   indicator path; bounded probes, no extraction.”
5. **Add explicit acknowledgement for destructive UI flags** (`disruption_checks`,
   `fuzz_checks`, `exploit_checks`, `brute_force`, `intrusive_mutation`). They are already
   exposed; the current labels are terse and do not force confirmation before queueing.
6. **Fix the Default-preset liveness mismatch**: `Options::default()` has
   `host_liveness: true` (`src/advanced.rs:205`), but the Default preset renders it unchecked
   (`ui/app.js:3214`, `preset!=='Default'`), so the UI sends `false`. Align the preset with the
   engine default or document the intentional difference.
