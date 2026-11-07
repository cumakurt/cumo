# Native check ledger (empirical)

Run: `target/debug/cumo --port 8376 --data-dir /tmp/opencode/cumo-live2` (reused live server).
Target: `127.0.0.1` only. Ports: `22,80,443,3000,3306,5432,6379,8080,8443,9200,27017,11211,1883,5672,143,110,25,21,389,636,3389,5900,161`.
All three scans reached `status == "completed"`; the only listener found was `127.0.0.1:80` (the cumo UI itself, `HTTP`).
Task ids: A `1794032341125689995-710735-2`, B `1794032581564597536-710735-3`, C `1794032946290676322-710735-5`.

## Summary

| Task | Assets | Services | Distinct protocol-check IDs | Distinct ledger rule IDs | Findings | Notable check IDs |
|---|---:|---:|---:|---:|---:|---|
| A `ledger-baseline` | 1 | 1 | **1** | 68 | 11 | `native-http-grep` (only) |
| B `ledger-extended` | 1 | 1 | **47** | 68 | 11 | `native-http-joomla-fields-sqli`, `native-http-coldfusion-traversal`, `native-http-iis-webdav-vuln`, `native-http-vuln-cve2010-0738`, `native-http2-alpn`, `native-xmlrpc-methods`, `native-hnap-info`, `native-vmware-version` |
| C `ledger-discovery` | 1 | 1 | **47** | 68 | 11 | same as B; C-vs-B protocol-check delta = **0** |

Protocol-check status split: A = 1 observed / 0 not_assessed; B and C = 25 observed / 22 `not_assessed`.
Ledger rule evaluations are identical (68 distinct `rule_id`s) in A, B and C: enabling flags does not change the passive rule set.

## Distinct protocol-check IDs

### A — baseline (1)
`native-http-grep`

### B — extended (47)
```
native-hnap-info, native-http-ambiguous-headers, native-http-apache-range-filter, native-http-apache-status,
native-http-application-enum, native-http-authorization-boundary, native-http-backup-discovery,
native-http-cache-key-shape, native-http-coldfusion-traversal, native-http-content-negotiation,
native-http-cookie-policy, native-http-cors-policy, native-http-crossdomain-policy, native-http-date,
native-http-elasticsearch-version, native-http-favicon, native-http-frontpage-login, native-http-git-inventory,
native-http-grep, native-http-headers, native-http-host-header-handling, native-http-httpsys-range,
native-http-iis-webdav-vuln, native-http-ilo-info, native-http-internal-address, native-http-joomla-fields-sqli,
native-http-malware-host, native-http-method-tamper, native-http-method-validation, native-http-misfortune-cookie,
native-http-proxy-loopback-bypass, native-http-qnap-info, native-http-request-timing, native-http-robots,
native-http-sap-km-root-listing, native-http-security-headers, native-http-security-policy,
native-http-title-workflow, native-http-trace, native-http-trane-inventory, native-http-traversal-files,
native-http-userdir-enumeration, native-http-vmware-path-vuln, native-http-vuln-cve2010-0738,
native-http2-alpn, native-vmware-version, native-xmlrpc-methods
```

### C — discovery-heavy (delta vs B)
None. `set(C) - set(B) = ∅`; `set(B) - set(C) = ∅`. The 12 discovery flags added probe units but no `service.fingerprint.protocol_checks[].id`.

## Findings
A/B/C each produced 11 findings with 11 distinct `rule_id`s, identical across tasks:
`exposure-application-configuration`, `exposure-application-version`, `exposure-csaf-metadata`,
`exposure-jwt-public-key`, `exposure-prometheus-metrics`, `exposure-security-log-directory`,
`web-cleartext-response`, `web-cors-wildcard`, `web-csp-missing`, `web-permissions-missing`, `web-referrer-missing`.

## Analysis

- **Baseline executes one native protocol check.** With `extended_checks=false`, only `native-http-grep` is recorded even though 68 passive ledger rules are evaluated. The HTTP family is gated.
- **`extended_checks` adds 37 HTTP/identity check ids** (`native-http-*` except `native-http-grep`, plus `native-http2-alpn`, `native-vmware-version`, `native-xmlrpc-methods`). It also adds 13 `asset.discovery.host_checks` entries (3 observed: `native-firewalk`, `native-p2p-conficker`, `native-path-mtu`; 10 `not_assessed`).
- **`http_readonly_vulnerability_checks` adds 9 ids**: `native-http-apache-range-filter`, `native-http-coldfusion-traversal`, `native-http-elasticsearch-version`, `native-http-httpsys-range`, `native-http-iis-webdav-vuln`, `native-http-joomla-fields-sqli`, `native-http-malware-host`, `native-http-misfortune-cookie`, `native-http-proxy-loopback-bypass`. Several were observed on the loopback UI (`coldfusion-traversal`, `joomla-fields-sqli`, `misfortune-cookie`); the rest returned `not_assessed` for path/response reasons, not because they were skipped.
- **`os_fingerprinting` produced no check id and no OS result.** In B and C `operating_system` is `null`, `os_confidence` empty, `os_hints` empty; fingerprint errors report "No supported product signature observed".
- **Discovery flags ran but are invisible to the requested metric.** C executed 35/37 advanced discovery probes (A/B: 31 endpoint units) and populated `asset.discovery.udp` with `DNS-SD/mDNS` (5353), `netbios` (137), `LLMNR` (5355), `SSDP/UPnP` (1900) and `native-ntp-monlist` (123) records, all `unknown`/`closed`/`not_assessed`. `local_neighbor` populated `neighbor` as `unavailable` ("no on-link unicast neighbor route"). `icmp_ping` changed liveness from `responded` (A/B) to `error` (cancelled) in C. No service listener existed for these families, so no `protocol_checks` row was emitted.
- **Could an applicable flag-gated family run?** The HTTP families could and did run (25 observed HTTP rows in B/C). SSH (`native-ssh-*`) and other TCP protocol families could apply in principle but port 22 and the other requested ports were closed, so they never reached a service to assess.

## Caveats

- **Loopback-only target.** Only TCP/80 was open. Most protocol families had no listener, so the absence of a check id is **not** evidence that the family is unreachable, unsupported, or broken. It only means no service triggered it on this host/run.
- **Metric scope.** The requested `protocol_checks` union excludes `asset.discovery.host_checks` and `asset.discovery.udp` records, where firewalk/conficker/mDNS/NetBIOS/LLMNR/SSDP/NTP work actually runs. Real executed-check count is therefore higher than 47; the 47 is service-fingerprint protocol checks only.
- **C differs from the literal request in one flag.** `"netbus_inventory":true` was accepted at enqueue but the scan failed immediately (`Scan failed`, task `1794032817728031412-710735-4`) with "NetBus inventory requires credential auditing enabled and exactly one supplied password". Root cause is the scan path rebuilding `NewTask` with `audit: Default::default()` (`src/scanner.rs` ~3603) and then calling `task_endpoints`/`validate_inventory_credentials` (`src/model.rs` ~615) after passwords are intentionally not persisted. C was therefore run with `netbus_inventory=false`, everything else as specified, plus a one-user/one-password `audit` block because `cics_inventory` requires an explicit pair. This is a genuine flag/scan-path defect worth a separate report.
- **Single asset, single service.** All counts are for one loopback host and one HTTP service; per-service union is numerically equal to the task-wide union.
- **`not_assessed` is not "did not execute".** A row with status `not_assessed` means the check was scheduled but its applicability/observation precondition was unmet (e.g. no matching header, path, or protocol phase).

## Fix applied after measurement

The credential-gate defect above was real and has been fixed in the same change set:

- `src/scanner.rs` used `task_endpoints` on a rebuilt `NewTask` whose `audit` was
  `Default::default()`. Because `AuditConfig::passwords` is `#[serde(skip_serializing)]`, a
  loaded task can never carry the password, so every credential-gated inventory
  (`netbus_inventory`, `cics_inventory`, `smb_*_inventory`, `omp_target_inventory`,
  `metasploit_info_inventory`) failed at scan start even when the user enabled it and supplied
  a credential at enqueue. Scan start now uses `preview_task_endpoints`, which runs the same
  scope/limit checks without re-validating secrets that were already validated at enqueue.
- The JSON import path had the identical pattern; it now also uses `preview_task_endpoints`,
  consistent with its own comment that import never starts a scan and export omits passwords.
- Regression test: `model::tests::credential_gated_inventory_is_validated_once_and_never_again_from_persisted_state`.
- Live check after the fix: a task with `extended_checks` + `netbus_inventory` + one supplied
  password now reaches `status == "completed"` with `error == null`. It previously failed at
  start. NetBus emitted no row only because no NetBus port was open on the target.

## Change after the audit: `extended_checks` is now on by default

`advanced::Options::default()` now sets `extended_checks: true`; the dedicated Web Scan
launcher pins it back to `false` because it runs its own bounded engine, and every safe-scan
builder sets it explicitly to `false`.

Re-measured with the compiled binary and a default task (`{"tcp":true}`, loopback,
`22,80,443,3000,3306,5432,6379,8080,8443`):

| Scan | Distinct native protocol checks |
|---|---:|
| Default before the change | 1 |
| Default after the change | **38** |
| Default + `http_readonly_vulnerability_checks` | 47 |

So a normal scan now exercises the native protocol families the code already contained,
instead of only `native-http-grep`. Mutation, secret, execution, disruption, fuzz, exploit and
brute-force classes remain explicit opt-ins.
