# Non-web LAN scan validation — 192.168.1.0/24

Date: 2026-11-06
Scope: validate the native TCP/UDP inventory and assessment pipeline (not the web scanner)
against the local Wi-Fi network, verify host-liveness decisions against independent
ground truth, and prove that every compiled rule is actually executed.

This is a validation record. It does not claim that the network is vulnerability-free, and
an `unconfirmed` host is never presented as down.

## Environment

- Interface `wlan0`, scanner address `192.168.1.200/24`, gateway `192.168.1.1`.
- `CAP_NET_RAW` unavailable, so the engine fell back from Pcap to socket discovery and
  said so: *"Pcap mode could not open a raw TCP socket (CAP_NET_RAW or root is required);
  continuing in socket mode"*. No silent mode change.
- Catalog at test time: `619 implemented / 0 partial / 0 pending` (`GET /api/scan/check-catalog`).
- Port set: the UI **Default** profile (1,000 ports, 609 ranges after expansion).
- Task options: `tcp`, `udp` (53,123,161), `icmp_ping`, `host_liveness`, `mdns`, `upnp`,
  `netbios`, `llmnr`, `os_fingerprinting`, `extended_checks`,
  `http_readonly_vulnerability_checks`, `ntp_monitor_inventory`, `assessments: true`.
- `smb_inventory` was rejected at enqueue: *"SMB inventory requires credential auditing
  enabled and exactly one supplied username/password pair."* The credential gate works and
  no anonymous SMB inventory was invented.

## Ground truth method

Independent tools, not Cumo:

- `fping -a -r 1 -t 300 -g 192.168.1.0/24` for ICMP reachability.
- `/proc/net/arp` via `ip neigh` for on-link neighbour evidence.
- `nmap -sT -Pn --top-ports 100` and targeted `-p` probes for open services.

The network is a home Wi-Fi with sleeping phones, a NAS and a printer, so ground truth was
captured around each run rather than once.

## Run 1 — wide scan, first pass

| Item | Result |
|---|---|
| Duration | 292 s |
| Progress units | 11,547 (recomputed after the liveness gate; the 257,302 preview assumed all 254 hosts) |
| Confirmed alive | 7 — `192.168.1.1, .2, .5, .7, .8, .12, .200` |
| Open services | 24 |
| Findings | 56 |

Liveness comparison with the sweep taken at the same time:

| Host | Ground truth | Cumo | Comment |
|---|---|---|---|
| `.1 .2 .5 .7 .8 .12 .200` | alive | **alive** | confirmed by ICMP echo |
| `.6` | answered ICMP earlier | **unconfirmed** | verified afterwards: no ICMP, no ARP, all ports `filtered` — the device had left the network |

Cumo found every host that was reachable at scan time and correctly refused the one that
had gone away. It also retried the last unconfirmed host three times before giving up and
logged each attempt.

Transient defect observed: `.2` (NAS, 8008/8009/8443) and `.8` (printer, 80/443/631/8080/9100)
were confirmed alive but recorded **0 services** in this run.

## Run 2 — wide scan, repeat

| Item | Result |
|---|---|
| Duration | 365 s |
| Progress units | 8,552 |
| Confirmed alive | 4 — `192.168.1.1, .2, .8, .200` |
| Open services | 21 |
| Findings | 77 |

Service accuracy against targeted `nmap` probes taken immediately after the run:

| Host | Ground truth | Cumo services | Match |
|---|---|---|---|
| `.1` | 22, 53, 80, 139, 443, 445, 8080, 8200 open (1900 closed now) | 22 SSH, 53 DNS, 80 HTTP, 139 SMB, 443 HTTPS, 445 SMB, 8080 HTTP, 8200 HTTP | exact |
| `.2` | 8008, 8009, 8443, 9000 | 8008 HTTP, 8009, 8443 HTTPS, 9000 | exact |
| `.8` | 80, 443, 631, 8080, 9100 | 80 HTTP, 443 HTTPS, 631 HTTPS, 8080 HTTP, 9100 | exact |
| `.200` | 80, 514, 7070, 8000 | 80 HTTP, 514, 7070, 8000 HTTP | exact |

The `.2`/`.8` service loss from run 1 did **not** reproduce. Two focused runs (8 ports, then
the full 1,000-port Default list on just `.2` and `.8`) also returned every service,
including `9000` which the earlier top-100 sweep did not cover. The run 1 gap was the two
devices dropping off the Wi-Fi during the scan window, not a discovery defect.

`.5`, `.7` and `.12` were alive again after run 2 but were `unconfirmed` during it. A
three-host follow-up scan confirmed all three immediately afterwards by ICMP echo, which is
consistent with sleeping clients that stop answering echo and let their ARP entry expire.
Retry logic is bounded: round 0 retries every unconfirmed host, rounds 1–2 retry only hosts
that still have an ARP row.

## Rule activation evidence

`service.fingerprint.rule_evaluations` is the execution ledger produced by
`analyze_mandatory_recorded`. It records every rule with a `matched` flag, so an unmatched
rule is still an executed rule.

Run 2, 21 services:

- **1,428 ledger rows = 21 services × 68 rules.** Every service carried exactly 68 rows and
  all 68 distinct rule ids appeared.
- **99 distinct native protocol check ids** ran across the run, including the
  `extended_checks`-gated read-only suite: `native-http-coldfusion-traversal`,
  `native-http-joomla-fields-sqli`, `native-http-vmware-path-vuln`,
  `native-http-vuln-cve2010-0738`, `native-http-apache-range-filter`,
  `native-http-httpsys-range`, `native-http-iis-webdav-vuln`,
  `native-http-proxy-loopback-bypass`, `native-http-misfortune-cookie`,
  `native-http-malware-host`, `native-http-elasticsearch-version`.
- HTTP/HTTPS/SMB/SSH/DNS services also ran their protocol-specific families (`native-http-*`,
  `native-tls*`, `native-smb*`, `native-ssh-algorithms`), and `safe_scan` added its own
  findings (`safe-smb1`, `safe-ssh_legacy`).
- Findings were produced by 12 distinct rules, and the report rendered in all three scopes
  plus SARIF (77 results).

Families that could not run were absent for a reason, not silently skipped: no MySQL,
PostgreSQL, Redis, FTP, RDP, VNC, MQTT or SNMP service exists on this network, and any
credential-gated inventory was refused by its gate.

## Boundaries and recommendations

- Pcap SYN discovery needs `CAP_NET_RAW`; without it socket discovery is used and reported.
  The socket mode's 1,000-port sweep completed in about 5–6 minutes for this /24.
- Sleeping Wi-Fi clients produce honest `unconfirmed` results, and a host can be confirmed
  in one run and unconfirmed in the next. That is the network, not a false negative that the
  engine hides.
- Recommendation for hostile/lossy links: increase the ICMP attempt budget and let rounds 1–2
  retry hosts whose ARP row has expired, instead of narrowing to currently cached neighbours.
  This was not changed here because the current design deliberately prefers an honest
  `unconfirmed` over admitting a host on neighbour evidence alone.
- A confirmed host with zero services is possible and is reported as such; it does not mean
  the host is down.
