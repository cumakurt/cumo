# Two-hundred-workflow delivery group

## Portable handoff — stopped at operator request

Last updated: 2026-10-25. This file is the canonical continuation ledger for any
coding tool; the chat history or a particular agent application is not required.
The operator requested wrap-up and a stop because of the remaining usage budget.
Four-agent final review completed; no workers or validation jobs were left running.
No deployment, release promotion or system service change was performed.
The later operator-requested commit records this stopped checkpoint; it does not
mean the unfinished delivery group passed runtime validation.

Current state:

- Validated catalog: **213 implemented bounded workflows, 22 partial, 384 pending**
  out of 619. “Implemented bounded” does not mean full reference parity.
- Active delivery group: **200 unique candidates: 40 coded, 7 integrating,
  153 still planned**. The seven are not included in the forty.
- All 200 candidates still have catalog coverage `pending`. Their new runtime
  fixtures have not been run. Never report 253/260/413 validated workflows from
  the current source tree.
- Later queue outside this group: **184 pending** plus the **22 partial** entries,
  listed in this file below. Finish/review the current group before selecting the
  next group. Both IT and OT remain in scope.
- Build snapshot: the registered source, including the seven integrating entries,
  passed `cargo clippy --all-targets --target-dir target/ad-validated -- -D warnings`.
  Formatting was applied. This is compilation/static analysis, not runtime proof.

Start with “Resume checklist and concrete open work” below, then use the numbered
200-entry ledger. `coded` means source and fixtures prepared, `integration in
progress` means shared wiring exists but specific review/tests remain, and
`planned` means no credited implementation in this group. Only the collective
successful gate permits a validated catalog increment. Preserve these distinctions
when updating this file.

The workspace initially contained extensive modified and untracked source,
resources, UI and tests. The operator-requested checkpoint commit containing this
version includes those application files and this handoff. Check `git status`
before switching coding tools: any later modified or untracked work also needs a
backup. Do not run `git clean`, reset or checkout-overwrite on uncommitted work.
Ignored build outputs, local workspaces and validation logs are not included in
the commit. Build outputs can be recreated; the last validated logs under
`target/native-validation-213/` should be copied separately if that local evidence
is needed. Keep the complete source/resources/tools/fixture tree when resuming.

Operator instruction: subsequent work uses groups of 200 workflows, continuing
without confirmation between completed groups. This supersedes the incomplete
fourth twenty-workflow plan; its candidate work is included here.

Validated baseline: 213 implemented bounded workflows, 22 partial and 384 pending
entries (619 total). Target only after real integration and the combined gate:
413 implemented bounded workflows, 22 partial and 184 pending entries. Neither
placeholder code nor metadata-only planning receives coverage credit. Full
reference-script parity is not asserted. IT and OT remain in scope.

## Execution and verification

Work proceeds by protocol/provider dependency inside this single delivery group.
The first dependency is fresh authenticated SQL Server metadata. The new shared
bounded audit I/O helper also removes duplicate MySQL transport-loop code without
changing query/framing/scope policy. All new workflow fixtures are written with
their implementations. Compilation checks may catch integration mistakes during
coding; runtime tests are executed together after the 200 workflows are coded.
Then the complete ordinary Rust, static/UI/browser, local-service, release and
API/persistence gates run as one reproducible validation batch. Registered source,
UI and embedded catalogs remain frozen while each validation/build owns them.

Candidate category labels only prioritize protocol research; they do not establish
safety or authorize implicit state changes. Every workflow requires original Rust,
validated protocol facts, actual application reachability and independent bounded
fixtures before its catalog entry can become implemented. Unsupported candidates
may be replaced from the pending catalog with a documented reason, without hiding
the deferred work. Credential-bearing work uses fresh explicit audit context,
fixed read-only metadata and original cancellation/deadline; it never replays saved
credentials or dumps passwords/hashes. Session/resource allocation and cleanup are
explicit. Proxy, file-system, broadcast/multicast and third-party-bearing features
require explicit supported scope; returned advertisements never silently become
new targets. OT work excludes process control, writes, restarts and memory actions.
All development fixtures are private/local or offline; no system service is changed.

## Planned workflows

1. `ms-sql-config` — coded; collective validation pending; categories: discovery, safe.
2. `ms-sql-hasdbaccess` — coded; collective validation pending; categories: auth, discovery, safe.
3. `ms-sql-query` — coded; collective validation pending; categories: discovery, safe.
4. `ms-sql-tables` — coded; collective validation pending; categories: discovery, safe.
5. `ms-sql-empty-password` — coded; collective validation pending; categories: auth, intrusive.
6. `rusers` — coded; collective validation pending; categories: discovery, safe.
7. `rpc-grind` — coded; collective validation pending; categories: version.
8. `wdb-version` — planned; categories: default, discovery, safe, version, vuln.
9. `msrpc-enum` — integration in progress; collective validation pending; categories: discovery, safe.
10. `socks-open-proxy` — coded; collective validation pending; categories: default, discovery, external, safe.
11. `ssh-auth-methods` — integration in progress; collective validation pending; categories: auth, intrusive.
12. `tls-nextprotoneg` — coded; collective validation pending; categories: default, discovery, safe.
13. `ipmi-cipher-zero` — coded; collective validation pending; categories: safe, vuln.
14. `http-default-accounts` — coded; collective validation pending; categories: auth, discovery, intrusive.
15. `nfs-statfs` — coded; collective validation pending; categories: discovery, safe.
16. `nfs-ls` — coded; collective validation pending; categories: discovery, safe.
17. `ldap-search` — coded; collective validation pending; categories: discovery, safe.
18. `maxdb-info` — planned; categories: default, safe, version.
19. `pcworx-info` — planned; categories: discovery.
20. `iec61850-mms` — integration in progress; collective validation pending; categories: discovery, intrusive, version.
21. `acarsd-info` — planned; categories: discovery, safe.
22. `afp-ls` — planned; categories: discovery, safe.
23. `auth-owners` — coded; collective validation pending; categories: default, safe.
24. `auth-spoof` — coded; collective validation pending; categories: malware, safe.
25. `backorifice-info` — planned; categories: default, discovery, safe.
26. `bittorrent-discovery` — coded; collective validation pending; categories: discovery, safe.
27. `cccam-version` — planned; categories: version.
28. `cics-info` — planned; categories: discovery, safe.
29. `citrix-enum-apps` — planned; categories: discovery, safe.
30. `citrix-enum-servers` — planned; categories: discovery, safe.
31. `db2-das-info` — planned; categories: discovery, safe, version.
32. `dhcp-discover` — planned; categories: discovery, safe.
33. `dicom-cfind-ls` — planned; categories: discovery, safe.
34. `dicom-web-enum` — planned; categories: discovery, safe.
35. `eppc-enum-processes` — planned; categories: discovery, safe.
36. `firewalk` — planned; categories: discovery, safe.
37. `flume-master-info` — planned; categories: default, discovery, safe.
38. `freelancer-info` — planned; categories: default, discovery, safe, version.
39. `ftp-bounce` — planned; categories: default, safe.
40. `http-backup-finder` — coded; collective validation pending; categories: discovery, safe.
41. `http-fetch` — planned; categories: safe.
42. `http-frontpage-login` — planned; categories: safe, vuln.
43. `http-malware-host` — planned; categories: malware, safe.
44. `http-method-tamper` — coded; collective validation pending; categories: auth, vuln.
45. `http-sap-netweaver-leak` — integration in progress; collective validation pending; categories: discovery, safe.
46. `http-slowloris-check` — planned; categories: safe, vuln.
47. `http-traceroute` — planned; categories: discovery, safe.
48. `http-trane-info` — integration in progress; collective validation pending; categories: discovery, safe, version.
49. `http-vmware-path-vuln` — planned; categories: safe, vuln.
50. `http-vuln-cve2010-0738` — planned; categories: auth, safe, vuln.
51. `http-vuln-cve2011-3192` — planned; categories: safe, vuln.
52. `http-vuln-cve2015-1635` — planned; categories: safe, vuln.
53. `http-vuln-cve2017-1001000` — planned; categories: safe, vuln.
54. `ip-forwarding` — planned; categories: discovery, safe.
55. `ip-geolocation-map-kml` — planned; categories: safe.
56. `ipidseq` — planned; categories: discovery, safe.
57. `ipv6-node-info` — planned; categories: default, discovery, safe.
58. `irc-botnet-channels` — planned; categories: discovery, safe, vuln.
59. `ldap-novell-getpass` — planned; categories: discovery, safe.
60. `lexmark-config` — planned; categories: discovery, safe.
61. `mikrotik-routeros-version` — planned; categories: default, discovery, safe, version.
62. `ms-sql-dac` — coded; collective validation pending; categories: discovery, safe.
63. `ms-sql-dump-hashes` — planned; categories: auth, discovery, safe.
64. `mysql-dump-hashes` — planned; categories: auth, discovery, safe.
65. `nat-pmp-mapport` — planned; categories: discovery, safe.
66. `ncp-enum-users` — planned; categories: auth, safe.
67. `netbus-auth-bypass` — planned; categories: auth, safe, vuln.
68. `netbus-info` — planned; categories: default, discovery, safe.
69. `netbus-version` — planned; categories: version.
70. `omp2-enum-targets` — planned; categories: discovery, safe.
71. `ovs-agent-version` — coded; collective validation pending; categories: version.
72. `p2p-conficker` — planned; categories: default, safe.
73. `path-mtu` — planned; categories: discovery, safe.
74. `qscan` — planned; categories: discovery, safe.
75. `quake3-master-getservers` — coded; collective validation pending; categories: default, discovery, safe.
76. `skypev2-version` — planned; categories: version.
77. `smb-double-pulsar-backdoor` — planned; categories: malware, safe, vuln.
78. `smb-ls` — planned; categories: discovery, safe.
79. `smb-mbenum` — planned; categories: discovery, safe.
80. `smb-security-mode` — planned; categories: default, discovery, safe.
81. `smb-vuln-ms17-010` — planned; categories: safe, vuln.
82. `smb2-vuln-uptime` — planned; categories: safe, vuln.
83. `snmp-hh3c-logins` — planned; categories: default, discovery, safe.
84. `ssl-ccs-injection` — planned; categories: safe, vuln.
85. `ssl-heartbleed` — planned; categories: safe, vuln.
86. `ssl-known-key` — planned; categories: default, discovery, safe, vuln.
87. `ssl-poodle` — planned; categories: safe, vuln.
88. `targets-traceroute` — coded; collective validation pending; categories: discovery, safe.
89. `targets-xml` — coded; collective validation pending; categories: safe.
90. `teamspeak2-version` — planned; categories: version.
91. `tls-ticketbleed` — planned; categories: safe, vuln.
92. `tn3270-screen` — coded; collective validation pending; categories: discovery, safe.
93. `unittest` — planned; categories: safe.
94. `url-snarf` — planned; categories: safe.
95. `ventrilo-info` — planned; categories: default, discovery, safe, version.
96. `versant-info` — planned; categories: discovery, safe.
97. `vuze-dht-info` — planned; categories: discovery, safe.
98. `http-aspnet-debug` — planned; categories: discovery, vuln.
99. `http-vuln-cve2017-5638` — planned; categories: vuln.
100. `targets-ipv6-eui64` — coded; collective validation pending; categories: discovery.
101. `targets-ipv6-map4to6` — coded; collective validation pending; categories: discovery.
102. `targets-ipv6-wordlist` — coded; collective validation pending; categories: discovery.
103. `domcon-cmd` — planned; categories: auth, intrusive.
104. `domino-enum-users` — planned; categories: auth, intrusive.
105. `http-config-backup` — coded; collective validation pending; categories: auth, intrusive.
106. `http-domino-enum-passwords` — planned; categories: auth, intrusive.
107. `http-userdir-enum` — coded; collective validation pending; categories: auth, intrusive.
108. `informix-query` — planned; categories: auth, intrusive.
109. `informix-tables` — planned; categories: auth, intrusive.
110. `krb5-enum-users` — planned; categories: auth, intrusive.
111. `metasploit-info` — planned; categories: intrusive, safe.
112. `mysql-empty-password` — coded; collective validation pending; categories: auth, intrusive.
113. `oracle-enum-users` — planned; categories: auth, intrusive.
114. `sip-enum-users` — planned; categories: auth, intrusive.
115. `smb-enum-services` — planned; categories: discovery, intrusive, safe.
116. `smb-enum-users` — planned; categories: auth, intrusive.
117. `ssh-publickey-acceptance` — integration in progress; collective validation pending; categories: auth, intrusive.
118. `dicom-cmove` — planned; categories: discovery, intrusive.
119. `dicom-get` — planned; categories: discovery, intrusive.
120. `dicom-store-inject` — planned; categories: intrusive, vuln.
121. `dns-brute` — planned; categories: discovery, intrusive.
122. `dns-cache-snoop` — planned; categories: discovery, intrusive.
123. `dns-ip6-arpa-scan` — planned; categories: discovery, intrusive.
124. `dns-nsec-enum` — coded; collective validation pending; categories: discovery, intrusive.
125. `dns-nsec3-enum` — coded; collective validation pending; categories: discovery, intrusive.
126. `dns-update` — planned; categories: intrusive, vuln.
127. `firewall-bypass` — planned; categories: intrusive, vuln.
128. `ftp-libopie` — planned; categories: intrusive, vuln.
129. `ftp-vuln-cve2010-4221` — planned; categories: intrusive, vuln.
130. `http-chrono` — coded; collective validation pending; categories: discovery, intrusive.
131. `http-drupal-enum` — integration in progress; collective validation pending; categories: discovery, intrusive.
132. `http-enum` — coded; collective validation pending; categories: discovery, intrusive, vuln.
133. `http-exif-spider` — coded; collective validation pending; categories: intrusive.
134. `http-iis-webdav-vuln` — planned; categories: intrusive, vuln.
135. `http-open-redirect` — coded; collective validation pending; categories: discovery, intrusive.
136. `http-passwd` — coded; collective validation pending; categories: intrusive, vuln.
137. `http-put` — planned; categories: discovery, intrusive.
138. `http-rfi-spider` — planned; categories: intrusive.
139. `http-sql-injection` — planned; categories: intrusive, vuln.
140. `http-unsafe-output-escaping` — coded; collective validation pending; categories: discovery, intrusive.
141. `http-vhosts` — coded; collective validation pending; categories: discovery, intrusive.
142. `http-vuln-cve2010-2861` — planned; categories: intrusive, vuln.
143. `http-vuln-cve2011-3368` — planned; categories: intrusive, vuln.
144. `http-vuln-cve2015-1427` — planned; categories: intrusive, vuln.
145. `http-vuln-cve2017-8917` — planned; categories: intrusive, vuln.
146. `http-vuln-misfortune-cookie` — planned; categories: intrusive, vuln.
147. `http-waf-detect` — planned; categories: discovery, intrusive.
148. `mikrotik-routeros-username-brute` — planned; categories: discovery, intrusive.
149. `mmouse-exec` — planned; categories: intrusive.
150. `ms-sql-xp-cmdshell` — planned; categories: intrusive.
151. `mysql-vuln-cve2012-2122` — planned; categories: discovery, intrusive, vuln.
152. `ntp-monlist` — planned; categories: discovery, intrusive.
153. `pjl-ready-message` — planned; categories: intrusive.
154. `profinet-cm-lookup` — planned; categories: discovery, intrusive.
155. `puppet-naivesigning` — planned; categories: intrusive, vuln.
156. `rdp-vuln-ms12-020` — planned; categories: intrusive, vuln.
157. `rmi-vuln-classloader` — planned; categories: intrusive, vuln.
158. `samba-vuln-cve-2012-1182` — planned; categories: intrusive, vuln.
159. `sip-call-spoof` — planned; categories: discovery, intrusive.
160. `smb-enum-domains` — planned; categories: discovery, intrusive.
161. `smb-enum-groups` — planned; categories: discovery, intrusive.
162. `smb-enum-processes` — planned; categories: discovery, intrusive.
163. `smb-enum-sessions` — planned; categories: discovery, intrusive.
164. `smb-enum-shares` — planned; categories: discovery, intrusive.
165. `smb-print-text` — planned; categories: intrusive.
166. `smb-psexec` — planned; categories: intrusive.
167. `smb-server-stats` — planned; categories: discovery, intrusive.
168. `smb-system-info` — planned; categories: discovery, intrusive.
169. `smb-vuln-cve-2017-7494` — planned; categories: intrusive, vuln.
170. `smb-vuln-ms10-061` — planned; categories: intrusive, vuln.
171. `smb-vuln-webexec` — planned; categories: intrusive, vuln.
172. `smtp-vuln-cve2011-1720` — planned; categories: intrusive, vuln.
173. `smtp-vuln-cve2011-1764` — planned; categories: intrusive, vuln.
174. `sniffer-detect` — planned; categories: discovery, intrusive.
175. `snmp-ios-config` — planned; categories: intrusive.
176. `ssh-run` — planned; categories: intrusive.
177. `sslv2-drown` — planned; categories: intrusive, vuln.
178. `stuxnet-detect` — planned; categories: discovery, intrusive.
179. `tftp-enum` — planned; categories: discovery, intrusive.
180. `tso-brute` — planned; categories: intrusive.
181. `vnc-title` — planned; categories: discovery, intrusive.
182. `broadcast-ataoe-discover` — planned; categories: broadcast, safe.
183. `broadcast-bjnp-discover` — planned; categories: broadcast, safe.
184. `broadcast-db2-discover` — planned; categories: broadcast, safe.
185. `broadcast-dhcp-discover` — planned; categories: broadcast, safe.
186. `broadcast-dhcp6-discover` — planned; categories: broadcast, safe.
187. `broadcast-dns-service-discovery` — planned; categories: broadcast, safe.
188. `broadcast-dropbox-listener` — planned; categories: broadcast, safe.
189. `broadcast-eigrp-discovery` — planned; categories: broadcast, discovery, safe.
190. `broadcast-hid-discoveryd` — planned; categories: broadcast, discovery, safe.
191. `broadcast-igmp-discovery` — planned; categories: broadcast, discovery, safe.
192. `broadcast-jenkins-discover` — planned; categories: broadcast, discovery, safe.
193. `broadcast-listener` — planned; categories: broadcast, safe.
194. `broadcast-ms-sql-discover` — planned; categories: broadcast, safe.
195. `broadcast-netbios-master-browser` — planned; categories: broadcast, safe.
196. `broadcast-networker-discover` — planned; categories: broadcast, safe.
197. `broadcast-novell-locate` — planned; categories: broadcast, safe.
198. `broadcast-ospf2-discover` — planned; categories: broadcast, discovery, safe.
199. `broadcast-pc-anywhere` — planned; categories: broadcast, safe.
200. `broadcast-pc-duo` — planned; categories: broadcast, safe.

## Development checkpoint (not validated coverage)

The four fixed SQL Server metadata queries and the fresh configured empty-secret
indicator are connected to the existing credential audit and saved protocol-check
analysis pipeline. Per-audit optional public PEM CA roots preserve certificate and
DNS/IP identity verification. TDS handshake ownership, partial ciphertext writes,
complete login token framing and exact Unicode identity handling were corrected.
Independent row/error/framing/cancellation fixtures and a Python/OpenSSL loopback
TDS-wrapped TLS fixture are written. Compilation has succeeded during development;
runtime fixtures remain queued for the combined 200-workflow gate. Catalog coverage
remains at the validated 213 baseline.

Protocol facts: [Microsoft TDS negotiation](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-tds/d62e225b-d865-4ccc-8f73-de1ef49e30d4),
[Microsoft COLMETADATA](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-tds/58880b9f-381c-43b2-bf8b-0727a98c4f4c).

Fresh configured MySQL empty-secret acceptance is now a separate qualified
indicator, without an extra attempt. RPC selected-peer NULL identification uses
six fixed known program profiles, at most two known-version retries and stops on
the first confirmed program; explicit authentication rejection suppresses further
requests. Confirmed rusers version 2/3 permits one same-connection NAMES query,
with complete bounded XDR, discarded remote hostnames/times and first sixteen
session projections. Selected NFS TCP/2049 reaches this identification directly;
complete mapper discovery also adds a fresh endpoint-pinned identification.
Registrations never become new target connections. Generic application requests
are skipped on selected native TCP/111 and TCP/2049 candidate ports.

Legacy TLS NPN uses a separate completed inventory handshake with maximum TLS 1.2
and default cipher/security policy. Callback-owned bounded protocol lists survive
OpenSSL operation lifetimes; no application payload or credentials are sent.
The existing TLS analysis pipeline includes the resulting row. Parser/callback
fixtures and a real local OpenSSL NPN fixture are queued for the collective gate.

Protocol facts: [RPC v2](https://datatracker.ietf.org/doc/html/rfc5531),
[registered RPC programs](https://www.iana.org/assignments/rpc-program-numbers),
[OpenSSL NPN callbacks](https://docs.openssl.org/master/man3/SSL_select_next_proto/).

Four offline target-preparation modes are connected to the existing scan scope:
up-host literal addresses from bounded XML, explicit modified EUI-64 candidates,
low-order IPv4 embedding and explicit hexadecimal IPv6 suffixes with optional
left alignment. The read-only API applies exclusions and deduplicates without DNS,
network requests, task creation or saved state mutation. The scan form previews
results and adds them only through an explicit Apply action; stale responses and
errors cannot overwrite the scope. No built-in guess dictionary or implicit subnet
expansion is introduced. Rust/API and fully mocked browser fixtures are queued.

Address construction follows [IPv6 addressing](https://www.rfc-editor.org/info/rfc4291/)
and the modern scope qualification in [IEEE identifier guidance](https://www.rfc-editor.org/rfc/rfc9542.html).
Modified EUI-64 construction is compatibility-oriented candidate preparation;
modern privacy/stable addressing is not predicted by it.

Development checkpoint: 40 workflows coded, seven additional workflows undergoing
shared integration, and 153 untouched candidates in this 200-workflow group.
Runtime validation remains pending. Validated catalog coverage remains 213; these 40 additions have no coverage credit yet.

The optional `advanced.ldap_search_base` enables one exact-object anonymous LDAP
base search after LDAP identification. It requires TCP and extended checks and
retains twelve selected text attributes only after complete entry/result and exact
case-insensitive returned-DN validation. Other DN spellings, referrals, partial
results and denials are unassessed. No directory traversal, bind, password/hash
attribute, credential replay or returned-host request is performed. The scan form,
API/import serialization and existing saved analysis receive the field/results;
request/response/cancellation fixtures are queued.

IPMI v2 capability advertisements now gate bounded same-socket sessionless Get
Channel Cipher Suites requests (eight pages / 128 bytes maximum, same original
deadline). Complete packed standard/OEM records, unique suite identities, ordered
algorithm classes, channel and fresh six-bit sequence correlation are required.
Standard suite 0 with all three algorithms zero is explicitly a configuration
risk advertisement; usable sessions, effective privileges and authentication
bypass remain untested. No Open Session, RAKP, username, key, credential or hardware
management operation is used. A failed cipher query preserves prior capability
and device observations. Independent packed/split-record fixtures are queued.

Protocol facts: [IPMI cipher suite enumeration](https://support.hpe.com/hpesc/public/docDisplay?docId=sd00005336en_us&docLocale=en_US&page=GUID-D7147C7F-2016-0901-06CE-00000000054F.html)
and [Intel IPMI specification](https://www.intel.com/content/dam/www/public/us/en/documents/specification-updates/ipmi-intelligent-platform-mgt-interface-spec-2nd-gen-v2-0-spec-update.pdf).

HTTP chronology now measures existing complete pinned diagnostic requests with a
monotonic clock. At most sixteen scope/method groups retain count, min/max/mean
microseconds and HTTP status codes; query variants remain separate, while query
values/digests are never saved. No repeat requests, crawler, concurrency or load
is added. The measurement includes connection/TLS/transfer/local scheduling and
is explicitly not isolated server latency, throughput or benchmark evidence.
The existing 32 diagnostic-row allowance remains, with one additional bounded
timing row. Deterministic aggregate and independent two-request wire fixtures are
queued; there is no runtime validation credit yet.

Selected redirect-input correspondence compares an existing unique absolute
Location with an explicitly supplied redirect-like query value. Only parameter
names/status are retained, no input is mutated and no destination is followed.
Registered/allowlisted redirects may behave identically; arbitrary acceptance and
exploitability are not claimed. Existing complete HTML also recognizes the exact
OVSAgentServer document heading as an interface-document advertisement, with no
release inference or management call.

Fresh live HTTP factory-profile acceptance is projected into the existing native
analysis rows with public product/profile/protocol names only. It consumes the
current live audit result, does not replay saved matches or add attempts, and
retains the existing product-specific supported profile set (currently RabbitMQ
management and ActiveMQ Classic HTTP Basic profiles), caps and authorization.
Generic custom/dictionary credentials are not labelled factory profiles.

The inert output-context adapter recognizes only an operator-supplied
`<cumo-escape-probe>ALPHANUMERIC_NONCE</cumo-escape-probe>` query value actually
rendered as markup in the existing complete selected HTML. It skips comments,
quoted attributes and raw-text containers, rejects unsupported template/foreign
contexts, and saves parameter names only. It generates no payload, request,
script, crawl or browser execution. Intended rich-text features can produce the
same observation; executable XSS and arbitrary injection are not asserted.
Fixtures for positive/negative/redaction/scope behavior are queued for the single
200-workflow runtime gate. This twenty-workflow development checkpoint does not
end the two-hundred-workflow delivery group.

Subsequent work continues inside this same group. Explicitly selected JPEG URIs
now receive one exact pinned GET for complete bounded segment/scan and TIFF IFD0
metadata. Equipment make/model, image software and orientation only are retained;
people, GPS, dates, serials, maker notes, subdirectories and thumbnails are ignored.
No pixels are decoded, image links are not crawled and file ownership/device/OS
identity is not inferred. Endian, truncation, offset, privacy and exact-wire fixtures
are queued. Protocol references: [TIFF metadata](https://www.loc.gov/preservation/digital/formats/content/tiff_tags.shtml),
[CIPA metadata mappings](https://cipa.jp/std/documents/e/DC-X010-2017.pdf).

The configured explicit DNS zone also permits four-step NSEC and four-step NSEC3
interval advertisement assessments after the existing fixed diagnostics. One
NSEC3PARAM query selects a single supported parameter set; SHA-1 canonical-name
hashing is bounded to 250 additional iterations and 32 salt bytes. Next names stay
inside the explicit zone and hashes remain hashed names. Query/framing/AA flags,
owner correlation, uncompressed NSEC next names and canonical type bitmaps are
checked. Partial observations survive later failures with an explicit remainder
assessment. No signature validation, completeness claim, dictionary cracking,
address lookups or scan expansion occurs. RFC 5155's independent hash vector,
malformed fixtures and the combined fifteen-query zone wire fixture are queued.
References: [NSEC](https://www.rfc-editor.org/rfc/rfc4034.html),
[NSEC3](https://www.rfc-editor.org/rfc/rfc5155.html).

`advanced.http_metadata_paths` is an empty-by-default list of at most eight
explicit relative paths, requiring TCP and extended checks. No guess dictionary,
query, fragment or traversal syntax is accepted. Each path receives HEAD;
successful explicitly selected config/settings backup, ZIP and passwd-shaped
resources can receive one bounded GET. HEAD 401/403 may gate a same-path GET
response-policy comparison with content discarded. General path responses, /~name response
contexts, configuration-shape counts, ZIP directory metadata and passwd-record
shape counts are separate native analysis rows. Wildcards, intended public files
and examples can behave identically; these are qualified metadata observations,
not account existence, real filesystem origin, usable secrets, arbitrary access or
CVE confirmation. Config values, credential/hash fields, people, archive member
names/comments/contents and raw responses are discarded. There is no extraction,
decompression, cracking, login, write, crawl or redirect follow-up. Scope/parser/
privacy/cancellation/wire fixtures and API/UI serialization cases are queued.

The aggregate persistence boundary now preserves the existing 64-row / 64-KiB
saved assessment contract. Risk indicators precede observations and unassessed
results, stronger duplicate outcomes win, and every omitted/malformed scalar row
is counted in a dedicated limit record. Oversized detail projections remain fair
and explicit per row. Live finding evaluation occurs before persistence limits;
fresh audit evidence is no longer silently skipped just because 64 earlier rows
filled the array. The same limit projection is idempotent and has queued fixtures.
This infrastructure correction is not counted as an additional workflow.


Ident uses only the actual selected control connection's port pair, then one
fresh connection for the invalid zero-port pair after a complete valid first
reply. Returned port pairs must match exactly. Invalid-pair USERID is qualified
response-policy evidence, never malware or authentication-bypass proof. Synthetic
identifiers are discarded; only a small ASCII UNIX identifier advertisement from
the owned connection may be retained. Other encodings and identifier whitespace
are preserved semantically rather than silently normalized. No unrelated owner
lookup, finger, mail, login or mutation is sent. Parser, live dispatch, privacy
and cancellation fixtures are queued. [Protocol](https://www.rfc-editor.org/rfc/rfc1413.html).

Selected UDP DHT discovery uses one BEP 5 ping followed by one BEP 5/32 find_node
only after a valid reply, with fresh transaction IDs and a stable responder ID.
The target is the probe's own random node ID. Canonical bounded bencoding and
compact IPv4/IPv6 contact framing are checked; at most sixteen distinct contact
advertisements per family are displayed. Returned node IDs and error messages
are discarded. No bootstrap, file/user lookup, get_peers, announce_peer, token
use, torrent download or returned peer connection occurs. Ping evidence survives
later failure. Bencode, wire, malformed and cancellation fixtures are queued.
References: [BEP 5](https://www.bittorrent.org/beps/bep_0005.html),
[BEP 32](https://www.bittorrent.org/beps/bep_0032.html).

SQL Browser discovery on selected UDP 1434 validates complete ASCII records,
lengths, required ordered fields, duplicate instances/transports and optional
transport arity before preserving instance/version/cluster/port advertisements.
Server names and transport paths are discarded. The legacy count-only discovery
also uses this parser without adding DAC queries. Extended checks query at most
four freshly advertised instance names for DAC metadata on the same selected
UDP endpoint. Distinct fresh local ports prevent late cross-instance replies;
DAC's exact six-byte response uses the whole-packet length, unlike ordinary
resolution framing. No returned TCP port is contacted or added to scope, no
administrative session or login is opened, and port zero/silence is not treated
as disabled or secure DAC. Names/ports/versions are unverified advertisements;
the protocol has no authenticated identity or echoed instance/transaction.
Enumeration survives individual DAC failures. Parser, six-instance/four-query
private wire, malformed-response, privacy and cancellation fixtures are queued.
References: [Resolution responses](https://learn.microsoft.com/en-us/openspecs/windows_protocols/mc-sqlr/2e1560c9-5097-4023-9f5e-72b9ff1ec3b1),
[DAC request](https://learn.microsoft.com/en-us/openspecs/windows_protocols/mc-sqlr/20ebabbf-4664-4f36-bee0-4e3676a7aecd),
[DAC response](https://learn.microsoft.com/en-us/openspecs/windows_protocols/mc-sqlr/45b52721-7a48-45cf-9c84-e6db905ad6df).


Classic TN3270 initial display negotiation now shares the existing bounded
Telnet parser, preserving escaped IAC bytes and distinguishing EOR from data.
The explicit TN3270 protocol profile, or extended Telnet inventory, offers only
BINARY/EOR/terminal type and IBM-3278-2. A complete first Erase/Write record can
produce a 24-by-80 display projection with SBA/SF/IC/RA support. Non-display
fields are suppressed across buffer wrap; national/code-page-dependent bytes
are replaced rather than silently asserting a code page. Unknown orders,
extended profiles, partial records or incomplete negotiation remain unassessed.
No AID, Enter/PF key, terminal input, login, read-buffer reply or structured-field
query is transmitted. This opens and closes one display connection and does not
verify host identity or credentials. Parser, wrap/hidden-field/repeat, malformed,
private live dispatch and cancellation fixtures are queued.
References: [TN3270 negotiation](https://www.rfc-editor.org/rfc/rfc1576.html),
[IBM stream overview](https://www.ibm.com/docs/en/personal-communications/15.0.0?topic=support-3270-data-stream),
[IBM field attributes](https://www.ibm.com/docs/en/zos/2.5.0?topic=points-attribute-types).


Selected UDP 27950 now supports one classic protocol-68 Quake3 master query.
Only the first complete datagram is parsed, using fixed seven-byte endpoint
records and a terminal short/padded EOT marker, not delimiter splitting inside
binary addresses. At most 256 records are accepted and first 32 distinct endpoint
advertisements displayed. No returned server is probed or added to scan scope;
there is no public bootstrap, protocol sweep, registration, game session or rcon.
Because the protocol has no nonce, sequence or authenticated identity, a framed
packet does not prove completeness, freshness or endpoint reachability. Parser,
private wire and cancellation fixtures are queued. Protocol facts checked against
[the maintained client](https://github.com/ioquake/ioq3/blob/master/code/client/cl_main.c).

NFSv4.0 capacity and first-page directory workflows use two fixed anonymous
read-only COMPOUND requests on the selected TCP endpoint. Each has PUTROOTFH
followed by GETATTR or initial READDIR, a fresh RPC XID and an echoed compound tag.
Capacity requests six file-slot/byte attributes; missing supported-subset fields
remain explicit. READDIR requests only type and size, at most 8 KiB, 64 parsed
entries and sixteen displayed names. Verifiers/cookies are discarded and no
continuation occurs. The namespace root is the server's export/pseudo-filesystem
root, not an asserted local filesystem root. Exact result order, numeric statuses,
attribute subsets, name bounds, XDR padding and whole-record framing are required.
A later failure preserves earlier capacity evidence. Explicit NFS protocol
profiles reach these checks directly; a selected TCP 2049 candidate receives them
after existing RPC identification within that original deadline. No MOUNT,
client-ID/session creation, OPEN, file-content READ, child LOOKUP, filehandle,
credential, write, lock or referral/returned-host connection is used. Older NFS
versions remain outside these bounded new workflows. Parser, private live
production dispatch, malformed/denied replies and cancellation fixtures are queued.
Reference: [NFSv4 protocol](https://www.rfc-editor.org/rfc/rfc7530.html).


Explicit HTTP metadata paths whose complete HEAD returns 401/403 may now receive
one unauthenticated same-path GET. A separate response-policy comparison keeps
only the status pair and complete byte count; content, headers, cookies and
challenges are discarded. A nonempty GET 200 counterpart is an observed
method-dependent response candidate, never authorization-bypass/CVE proof.
Intentional routing, gateways, public errors and catch-all pages can behave the
same way. No method override, POST, write, path mutation, credential or redirect
follow-up occurs. Existing resource/user-directory fixtures include the extra
comparison request; a dedicated private wire/privacy case is queued.

`advanced.http_virtual_hosts` is empty by default and accepts at most eight
explicit distinct DNS names, requiring TCP and extended checks. The scan form,
API/import serialization and selected web pipeline carry this scope. One root
GET baseline and root GET per supplied name use the same pinned IP/port/interface;
Host and existing HTTPS SNI change together without DNS or transport downgrade.
Complete bounded responses are compared by status, media type and ephemeral
SHA-256 body equality; hashes/body/response names/links/cookies are not persisted.
Different responses do not prove distinct virtual hosts, ownership or a security
issue; equal responses do not rule them out. There is no hostname dictionary,
random control domain, redirect following, cookie/credential reuse, new target,
crawl or write. A failed baseline suppresses hostname requests. Scope, private
wire production helper, privacy, cancellation and API/UI round-trip fixtures are
queued. Protocol context: [HTTP semantics](https://www.rfc-editor.org/rfc/rfc9110.html),
[TLS SNI](https://www.rfc-editor.org/rfc/rfc6066.html).


Virtual-host comparisons also apply task exclusions to the selected peer IP,
original hostname and each explicit virtual name before any request. Excluded
names are counted; if the peer or all names are excluded no baseline request is
sent. Exclusion fixtures are queued.

`advanced.socks_echo_target` is empty by default. It enables a fresh no-auth
SOCKS5 CONNECT assessment only for an identified SOCKS5 endpoint and one explicitly
configured literal unicast IP/port belonging to an operator-controlled TCP echo
service. The scan form and API/import preserve this opt-in. Task exclusions apply
to both peer and destination; DNS, multicast, unspecified addresses, zero ports,
IPv6 zones and link-local IPv6 are rejected. One complete successful CONNECT reply
gates one small random nonce line and its exact echo. A success advertisement is
preserved if echo fails, without claiming actual forwarding. Only an exact echo
produces a qualified low-risk unauthenticated controlled-path indicator; identity,
public/unrestricted proxy operation and vulnerability remain unproved. Intentional
proxy policy and synthetic replies are possible, so correlate echo-service logs.
No public default destination, credential, BIND, UDP association, HTTP request,
arbitrary command, retry or returned-endpoint connection is used. Closing the
socket releases the channel. The existing validated SOCKS method row now refines
unknown service identity even when its no-auth outcome is a risk indicator, making
the configured follow-up reachable on discovered SOCKS endpoints. Private real
proxy-to-echo relay, denial/wrong-nonce, exclusion and scope fixtures are queued.
Reference: [SOCKS5](https://www.rfc-editor.org/rfc/rfc1928.html).


The existing offline target preparation API and explicit Apply UI now accept
`mode: observed_path` with one native network-path JSON report or an array of up
to four complete/partial reports. Only literal unicast hop addresses are prepared;
missing hops, parent target fields, latency, reasons and unrelated metadata add
no targets. Existing report bounds plus strictly increasing unique hop TTLs are
required. Exclusions and deduplication apply before preview, with at most 128 hop
observations; there is no route probe, DNS, task creation or automatic scan.
Imported reports are untrusted historical observations and establish neither
current reachability nor authorization, ownership or physical links. The file
loader accepts XML or native path JSON, preserving stale-preview invalidation
and explicit Apply. Rust/API privacy/bounds/exclusion cases and the fifth fully
mocked browser mode are queued for the combined gate.


Directed DHT, SQL Browser and Quake3 master profiles reject multicast, broadcast,
unspecified peers and unsupported TLS before transport. New TCP metadata profiles
also reject non-unicast peers. Failed DHT/DAC assessments carry explicit profile
status records. SQL Browser retains up to five old local UDP bindings until the
sequence ends so the OS cannot reuse a previous instance's local port; late
responses cannot become the next instance's result. Its legacy count-only helper
also detects over-limit datagrams rather than silently accepting an 8-KiB prefix.
DHT's two transaction identifiers remain distinct even if random draws collide.
These are correctness corrections within the existing workflows, with queued
scope/parser/private wire fixtures, not additional coverage credit.


## Current parallel integration checkpoint

The following seven additional workflows have original modules and queued private
fixtures. Shared Rust registration and scanner hooks compile under Clippy with
warnings denied. Final API/UI round-trip and integration review is ongoing;
these entries are recorded separately from the forty coded workflows and have
no validated coverage credit:

- `msrpc-enum`: `src/native_msrpc.rs`; endpoint-mapper v3/NDR32 on explicit MSRPC
  aliases or selected TCP135, four one-entry lookup pages and cursor cleanup.
  Interface/transport/port advertisements only; no returned endpoint follows.
- `iec61850-mms`: `src/native_mms.rs`; explicit MMS aliases or optional
  `advanced.mms_identify` for otherwise unclassified TCP102, with positive S7
  identification preventing fallback. Bounded COTP/session/presentation/ACSE,
  one Identify and Conclude/release; no process data/control operations.
- `http-drupal-enum`: `src/native_drupal_manifest.rs`; explicit selected
  `.info.yml`/legacy `.info` manifests, selected scalar metadata only, no component
  dictionary or installed-version inference.
- `http-trane-info`: `src/native_obix_about.rs`; explicit standard oBIX About
  resources, vendor/product/version advertisements only; proprietary equipment
  metadata and full vendor-script parity are not asserted.
- `http-sap-netweaver-leak`: `src/native_sap_navigation.rs`; explicit no-query KM
  navigation route, inert same-route link counts only, no repository traversal,
  labels, returned links or authorization/CVE inference.
- `ssh-auth-methods`: `src/native_ssh_userauth.rs`; explicit single username,
  verified X25519/Ed25519 exchange and AES128-CTR/HMAC-SHA256 protected none
  request, optional trusted fingerprint pin, no password or channel.
- `ssh-publickey-acceptance`: same module, one explicitly supplied canonical
  Ed25519 public key and unsigned precheck only when advertised. PK_OK is
  preliminary server policy, not signed-login or private-key possession proof.

SSH transport/key-schedule changes reuse the existing host-key exchange, preserve
its stop-before-NEWKEYS behavior for ordinary host-key inventory, and cleanse
tracked key material. New primitive fixtures include a NIST CTR vector and
independently constructed protected-packet/KDF vectors; a private real SSH daemon
case is queued in the existing collective runner. No runtime tests have run for
this group. Existing validated coverage remains 213 implemented bounded entries,
22 partial and 384 pending; the catalogs are not regenerated before the full gate.

PCWorx and Citrix UDP candidates remain pending: available examples require
unexplained engineering/session fields or opaque undocumented packets. No copied
probe, placeholder implementation or coverage increment was added. MaxDB and
Flume research was interrupted by worker usage limits before additional modules
were produced; their candidate entries remain pending.


## Resume checklist and concrete open work

1. Read this file and the applicable `AGENTS.md`; inspect working-tree changes
   before editing. The project root in the current environment is
   `/depo/cuma/projelerim/cumo`. Paths in this ledger are relative to that root.
2. Finish the seven integrating entries before treating them as coded. Their
   modules, parser/private-wire fixtures and current shared hooks already exist.
   Do not rewrite them from scratch or count them a second time.
3. In `src/api.rs`, extend
   `advanced_scope_options_and_progress_round_trip_without_starting_network`
   with `ssh_userauth_username`, `ssh_userauth_public_key`,
   `ssh_userauth_hostkey` and `mms_identify`: task creation, export and import
   assertions, plus rejected invalid scope/private key/noncanonical pin cases.
   The new settings already have defaults, validation and UI serialization in
   `src/advanced.rs` and `ui/app.js`; the API round-trip cases are still missing.
4. Route the MMS and MSRPC positive private-wire cases through
   `native_inventory::run` in addition to direct codec/module checks. In
   `src/scanner.rs`, inspect the optional MMS TCP102 fallback: it currently appends
   the result after the original identity-refinement step. A valid fallback result
   must leave service name/detection/transport consistent without trusting port
   hints. Keep positive S7 evidence as a reason not to attempt MMS fallback.
5. Complete SSH integration fixtures: an actual host-key pin mismatch must stop
   before username/public-key transmission; cover encrypted PK_OK and none-method
   SUCCESS outcomes through the production exchange path. The real daemon case
   currently covers method advertisement and unsigned-key rejection. Crypto
   primitives/protected-packet vectors are written but not executed. No password,
   private key, signature, channel or command may be introduced by these checks.
6. Review the new modules against their primary protocol facts and documented
   bounds. Protocol success never silently follows returned addresses or becomes
   installed-product/account/CVE proof. Preserve cancellation, existing TLS,
   endpoint/interface pinning, explicit scope, privacy and resource cleanup.
7. Continue the 153 numbered `planned` candidates by protocol dependency. Write
   real parsers, production reachability and independent bounded fixtures as you
   code. Do not fabricate successes, duplicate an existing capability to increase
   counts, or copy opaque captured probes. Transparently defer/replace unsupported
   candidates and keep their pending record; original category labels are not
   authorization for control operations, credential dumps or implicit state writes.
8. User instruction: runtime tests are collected **after all 200 workflows are
   coded**, rather than executed after each individual flow. Compilation, lint,
   formatting and JS syntax checks may be used during coding. This stopped
   checkpoint does not authorize bypassing the 200-workflow collective gate.
9. After all 200 implementations are concrete, freeze registered Rust, UI,
   embedded catalogs and fixtures during each build/validation command; never
   edit them while its compiler/test process owns them. Run the collective gate,
   fix actual failures, then update validated mappings/counts only for earned
   coverage. Do not claim full behavioral parity from a bounded replacement.

### Source map for existing prepared work

- Fixed fresh SQL Server metadata: `src/native_mssql_session.rs`,
  `src/native_mssql_session_tests.rs`, `src/auth_attempt.rs`, `src/tls.rs`,
  `src/native_audit_io.rs`, `tests/fixtures/native_mssql_peer.py`.
- Fresh MySQL metadata/empty-secret context: `src/native_mysql_session.rs` and its
  existing audit adapter. No extra attempt is credited as a separate login.
- Selected RPC NULL/rusers and NFSv4 root metadata:
  `src/native_rpc_programs.rs`, `src/native_rpc.rs`, `src/native_nfs4.rs`.
- NPN, Ident and directed UDP metadata: `src/native_npn.rs`,
  `src/native_ident.rs`, `src/native_dht.rs`, `src/native_bencode.rs`,
  `src/native_sql_browser.rs`, `src/native_quake_master.rs`, `src/native_ipmi.rs`.
- Offline target preparation and explicit apply: `src/native_target_planner.rs`,
  `ui/app.js`, `tests/native_target_planner_browser.cjs`; includes XML,
  EUI-64, IPv4 embedding, explicit IPv6 suffixes and imported observed-path JSON.
- Explicit LDAP/DNS: `src/native_ldap_search.rs`, `src/native_dns_zone.rs`,
  `src/native_dns_nsec.rs`; selected object/zone scope only.
- Selected HTTP evidence: `src/native_http_chrono.rs`,
  `src/native_redirect_query.rs`, `src/native_agent_document.rs`,
  `src/native_output_context.rs`, `src/native_image_metadata.rs`,
  `src/native_http_resources.rs`, `src/native_http_vhosts.rs`, `src/observe.rs`.
  Fresh factory-profile findings also use `src/auth.rs`.
- Classic initial display and controlled proxy echo:
  `src/native_tn3270.rs`, `src/native_telnet.rs`, `src/native_socks_echo.rs`.
- Seven integrating entries and their module paths are individually listed in
  “Current parallel integration checkpoint”. Each has its `_tests.rs` companion.
- Shared wiring: `src/main.rs`, `src/advanced.rs`, `src/scanner.rs`,
  `src/native_inventory.rs`, `src/native_udp.rs`, `src/service_probe.rs`,
  `src/api.rs`, `ui/app.js`, `tests/ui_contract.cjs`.
- Saved-analysis/persistence projection: `src/protocol_checks.rs`,
  `src/native_saved_analysis.rs`, `ui/surface.js`; preserve the 64-row/64-KiB
  report boundary and explicit omission/partial-assessment evidence. Existing
  Analysis consumes protocol results; do not create a separate AD navigation item.

### Reproducible checks and validation gate

Use the Rust version declared in `Cargo.toml` (currently 1.94 or compatible),
Cargo, Python3 and Node. The existing Rust crypto/TLS code links system OpenSSL;
no Cargo dependency was added by this work. Local real-service fixtures require
only the binaries selected by the runner flags. They use private temporary peers;
do not restart or reconfigure installed system services.

Allowed static checks during coding, run from the project root:

```sh
cargo fmt --all -- --check
cargo clippy --all-targets --target-dir target/ad-validated -- -D warnings
node --check ui/app.js
node --check tests/ui_contract.cjs
node --check tests/native_target_planner_browser.cjs
git diff --check
```

Full collective command for the current machine, **only after all 200 are coded**:

```sh
CARGO_TARGET_DIR=target/ad-validated \
CUMO_PLAYWRIGHT_MODULE=/depo/cuma/Postman/app/resources/app/node_modules/playwright-core \
CUMO_CHROMIUM=/usr/bin/chromium \
python3 tools/validate-native.py \
  --tls --ssh --rmi --smb --webdav --ipp --autoindex --snmp --mqtt --mysql \
  --saved-analysis-browser \
  --target-dir target/ad-validated \
  --logs target/native-validation-next
```

When moving machines, replace the Playwright module and Chromium paths with real
local installations. `CARGO_TARGET_DIR` applies to ordinary compile/test stages;
the runner's `--target-dir` currently controls the release stage. Keep both
consistent. Do not run duplicate background builds against the same registered
inputs. The real-service fixtures must remain one combined invocation with
`--test-threads=1`; ordinary Rust tests may remain parallel.

`tools/validate-native.py` already includes
`native_ssh_userauth::tests::real_ssh_daemon_returns_fresh_methods_and_unsigned_public_key_decline_without_signed_login`
in its SSH fixture selection. The last **old-baseline** logs at
`target/native-validation-213/` record 933 ordinary tests passed / 31 ignored,
28 selected local real-service cases passed, plus release/API and saved-analysis
mocked-browser success. Those results predate this delivery group and must never
be presented as testing the new 40+7 workflows. The latest new-source check was
Clippy compilation of all registered targets; no current-group runtime test,
new release or live lab result is claimed.

The catalog of all 619 IDs is `resources/native-behavior-inventory.json`.
`tools/build-behavior-inventory.py` is its mapping/generation source. Do not edit
generated coverage directly or regenerate before implementations earn coverage.
After a successful gate, update only verified mappings and regenerate with an
explicit read-only external reference-script directory:

```sh
python3 tools/build-behavior-inventory.py --source "$REFERENCE_SCRIPTS_DIR"
```

The reference directory is research input, never a runtime executable dependency.
Use primary protocol documentation and original solutions. Preserve required
copyright/license notices; do not copy an implementation and merely rename it.
All technical code/docs are English; conversation summaries may be Turkish.

## Later pending queue outside the active 200

These are the other 184 catalog-pending IDs. They are explicit future work,
not dropped from scope and not yet assigned a completed delivery group. The
numbered 200-entry ledger above takes precedence for the current group.

- `afp-brute` — catalog pending; categories: brute, intrusive.
- `afp-path-vuln` — catalog pending; categories: exploit, intrusive, vuln.
- `ajp-brute` — catalog pending; categories: brute, intrusive.
- `asn-query` — catalog pending; categories: discovery, external, safe.
- `backorifice-brute` — catalog pending; categories: brute, intrusive.
- `broadcast-avahi-dos` — catalog pending; categories: broadcast, dos, intrusive, vuln.
- `broadcast-pim-discovery` — catalog pending; categories: broadcast, discovery, safe.
- `broadcast-ping` — catalog pending; categories: broadcast, discovery, safe.
- `broadcast-pppoe-discover` — catalog pending; categories: broadcast, safe.
- `broadcast-rip-discover` — catalog pending; categories: broadcast, safe.
- `broadcast-ripng-discover` — catalog pending; categories: broadcast, safe.
- `broadcast-sonicwall-discover` — catalog pending; categories: broadcast, safe.
- `broadcast-sybase-asa-discover` — catalog pending; categories: broadcast, safe.
- `broadcast-tellstick-discover` — catalog pending; categories: broadcast, safe.
- `broadcast-upnp-info` — catalog pending; categories: broadcast, safe.
- `broadcast-versant-locate` — catalog pending; categories: broadcast, safe.
- `broadcast-wake-on-lan` — catalog pending; categories: broadcast, safe.
- `broadcast-wpad-discover` — catalog pending; categories: broadcast, safe.
- `broadcast-wsdd-discover` — catalog pending; categories: broadcast, safe.
- `broadcast-xdmcp-discover` — catalog pending; categories: broadcast, safe.
- `cassandra-brute` — catalog pending; categories: brute, intrusive.
- `cics-enum` — catalog pending; categories: brute, intrusive.
- `cics-user-brute` — catalog pending; categories: brute, intrusive.
- `cics-user-enum` — catalog pending; categories: brute, intrusive.
- `citrix-brute-xml` — catalog pending; categories: brute, intrusive.
- `clamav-exec` — catalog pending; categories: exploit, vuln.
- `cvs-brute-repository` — catalog pending; categories: brute, intrusive.
- `cvs-brute` — catalog pending; categories: brute, intrusive.
- `deluge-rpc-brute` — catalog pending; categories: brute, intrusive.
- `dicom-brute` — catalog pending; categories: auth, brute.
- `dicom-slowloris` — catalog pending; categories: dos, intrusive.
- `dicom-store-fuzzer` — catalog pending; categories: fuzzer, intrusive.
- `distcc-cve2004-2687` — catalog pending; categories: exploit, intrusive, vuln.
- `dns-blacklist` — catalog pending; categories: external, safe.
- `dns-fuzz` — catalog pending; categories: fuzzer, intrusive.
- `dns-random-srcport` — catalog pending; categories: external, intrusive.
- `dns-random-txid` — catalog pending; categories: external, intrusive.
- `dns-zeustracker` — catalog pending; categories: discovery, external, malware, safe.
- `domcon-brute` — catalog pending; categories: brute, intrusive.
- `dpap-brute` — catalog pending; categories: brute, intrusive.
- `drda-brute` — catalog pending; categories: brute, intrusive.
- `eap-info` — catalog pending; categories: broadcast, safe.
- `ftp-brute` — catalog pending; categories: brute, intrusive.
- `ftp-proftpd-backdoor` — catalog pending; categories: exploit, intrusive, malware, vuln.
- `ftp-vsftpd-backdoor` — catalog pending; categories: exploit, intrusive, malware, vuln.
- `hostmap-crtsh` — catalog pending; categories: discovery, external.
- `hostmap-robtex` — catalog pending; categories: discovery, external, safe.
- `http-adobe-coldfusion-apsa1301` — catalog pending; categories: exploit, vuln.
- `http-avaya-ipoffice-users` — catalog pending; categories: exploit, vuln.
- `http-awstatstotals-exec` — catalog pending; categories: exploit, intrusive, vuln.
- `http-axis2-dir-traversal` — catalog pending; categories: exploit, intrusive, vuln.
- `http-barracuda-dir-traversal` — catalog pending; categories: auth, exploit, intrusive.
- `http-brute` — catalog pending; categories: brute, intrusive.
- `http-coldfusion-subzero` — catalog pending; categories: exploit.
- `http-dlink-backdoor` — catalog pending; categories: exploit, vuln.
- `http-dombased-xss` — catalog pending; categories: exploit, intrusive, vuln.
- `http-fileupload-exploiter` — catalog pending; categories: exploit, intrusive, vuln.
- `http-form-brute` — catalog pending; categories: brute, intrusive.
- `http-form-fuzzer` — catalog pending; categories: fuzzer, intrusive.
- `http-google-malware` — catalog pending; categories: discovery, external, malware, safe.
- `http-huawei-hg5xx-vuln` — catalog pending; categories: exploit, vuln.
- `http-icloud-findmyiphone` — catalog pending; categories: discovery, external, safe.
- `http-icloud-sendmsg` — catalog pending; categories: discovery, external, safe.
- `http-iis-short-name-brute` — catalog pending; categories: brute, intrusive.
- `http-joomla-brute` — catalog pending; categories: brute, intrusive.
- `http-litespeed-sourcecode-download` — catalog pending; categories: exploit, intrusive, vuln.
- `http-majordomo2-dir-traversal` — catalog pending; categories: exploit, intrusive, vuln.
- `http-open-proxy` — catalog pending; categories: default, discovery, external, safe.
- `http-phpmyadmin-dir-traversal` — catalog pending; categories: exploit, vuln.
- `http-phpself-xss` — catalog pending; categories: fuzzer, intrusive, vuln.
- `http-proxy-brute` — catalog pending; categories: brute, external, intrusive.
- `http-robtex-reverse-ip` — catalog pending; categories: discovery, external, safe.
- `http-robtex-shared-ns` — catalog pending; categories: discovery, external, safe.
- `http-shellshock` — catalog pending; categories: exploit, intrusive, vuln.
- `http-slowloris` — catalog pending; categories: dos, intrusive.
- `http-stored-xss` — catalog pending; categories: exploit, intrusive, vuln.
- `http-tplink-dir-traversal` — catalog pending; categories: exploit, vuln.
- `http-virustotal` — catalog pending; categories: external, malware, safe.
- `http-vuln-cve2006-3392` — catalog pending; categories: exploit, intrusive, vuln.
- `http-vuln-cve2009-3960` — catalog pending; categories: exploit, intrusive, vuln.
- `http-vuln-cve2012-1823` — catalog pending; categories: exploit, intrusive, vuln.
- `http-vuln-cve2013-0156` — catalog pending; categories: exploit, vuln.
- `http-vuln-cve2013-6786` — catalog pending; categories: exploit, vuln.
- `http-vuln-cve2013-7091` — catalog pending; categories: exploit, intrusive, vuln.
- `http-vuln-cve2014-3704` — catalog pending; categories: exploit, intrusive, vuln.
- `http-vuln-cve2014-8877` — catalog pending; categories: exploit, intrusive, vuln.
- `http-vuln-cve2017-5689` — catalog pending; categories: auth, exploit, vuln.
- `http-vuln-wnr1000-creds` — catalog pending; categories: exploit, intrusive, vuln.
- `http-wordpress-brute` — catalog pending; categories: brute, intrusive.
- `http-xssed` — catalog pending; categories: discovery, external, safe.
- `iax2-brute` — catalog pending; categories: brute, intrusive.
- `imap-brute` — catalog pending; categories: brute, intrusive.
- `impress-remote-discover` — catalog pending; categories: brute, intrusive.
- `informix-brute` — catalog pending; categories: brute, intrusive.
- `ip-geolocation-geoplugin` — catalog pending; categories: discovery, external, safe.
- `ip-geolocation-ipinfodb` — catalog pending; categories: discovery, external, safe.
- `ip-geolocation-map-bing` — catalog pending; categories: external, safe.
- `ip-geolocation-map-google` — catalog pending; categories: external, safe.
- `ip-geolocation-maxmind` — catalog pending; categories: discovery, external, safe.
- `ipmi-brute` — catalog pending; categories: brute, intrusive.
- `ipv6-multicast-mld-list` — catalog pending; categories: broadcast, discovery.
- `ipv6-ra-flood` — catalog pending; categories: dos, intrusive.
- `irc-brute` — catalog pending; categories: brute, intrusive.
- `irc-sasl-brute` — catalog pending; categories: brute, intrusive.
- `irc-unrealircd-backdoor` — catalog pending; categories: exploit, intrusive, malware, vuln.
- `iscsi-brute` — catalog pending; categories: brute, intrusive.
- `jdwp-exec` — catalog pending; categories: exploit, intrusive.
- `jdwp-inject` — catalog pending; categories: exploit, intrusive.
- `ldap-brute` — catalog pending; categories: brute, intrusive.
- `llmnr-resolve` — catalog pending; categories: broadcast, discovery, safe.
- `lltd-discovery` — catalog pending; categories: broadcast, discovery, safe.
- `lu-enum` — catalog pending; categories: brute, intrusive.
- `membase-brute` — catalog pending; categories: brute, intrusive.
- `metasploit-msgrpc-brute` — catalog pending; categories: brute, intrusive.
- `metasploit-xmlrpc-brute` — catalog pending; categories: brute, intrusive.
- `mikrotik-routeros-brute` — catalog pending; categories: brute, intrusive.
- `mmouse-brute` — catalog pending; categories: brute, intrusive.
- `mongodb-brute` — catalog pending; categories: brute, intrusive.
- `mrinfo` — catalog pending; categories: broadcast, discovery, safe.
- `ms-sql-brute` — catalog pending; categories: brute, intrusive.
- `mtrace` — catalog pending; categories: broadcast, discovery, safe.
- `multicast-profinet-discovery` — catalog pending; categories: broadcast, discovery, info, safe.
- `mysql-brute` — catalog pending; categories: brute, intrusive.
- `mysql-enum` — catalog pending; categories: brute, intrusive.
- `nessus-brute` — catalog pending; categories: brute, intrusive.
- `nessus-xmlrpc-brute` — catalog pending; categories: brute, intrusive.
- `netbus-brute` — catalog pending; categories: brute, intrusive.
- `nexpose-brute` — catalog pending; categories: brute, intrusive.
- `nje-node-brute` — catalog pending; categories: brute, intrusive.
- `nje-pass-brute` — catalog pending; categories: brute, intrusive.
- `nping-brute` — catalog pending; categories: brute, intrusive.
- `omp2-brute` — catalog pending; categories: brute, intrusive.
- `openvas-otp-brute` — catalog pending; categories: brute, intrusive.
- `oracle-brute-stealth` — catalog pending; categories: brute, intrusive.
- `oracle-brute` — catalog pending; categories: brute, intrusive.
- `oracle-sid-brute` — catalog pending; categories: brute, intrusive.
- `pcanywhere-brute` — catalog pending; categories: brute, intrusive.
- `pgsql-brute` — catalog pending; categories: brute, intrusive.
- `pop3-brute` — catalog pending; categories: brute, intrusive.
- `qconn-exec` — catalog pending; categories: exploit, intrusive, vuln.
- `redis-brute` — catalog pending; categories: brute, intrusive.
- `rexec-brute` — catalog pending; categories: brute, intrusive.
- `rlogin-brute` — catalog pending; categories: brute, intrusive.
- `rpcap-brute` — catalog pending; categories: brute, intrusive.
- `rsync-brute` — catalog pending; categories: brute, intrusive.
- `rtsp-url-brute` — catalog pending; categories: brute, intrusive.
- `shodan-api` — catalog pending; categories: discovery, external, safe.
- `sip-brute` — catalog pending; categories: brute, intrusive.
- `smb-brute` — catalog pending; categories: brute, intrusive.
- `smb-flood` — catalog pending; categories: dos, intrusive.
- `smb-vuln-conficker` — catalog pending; categories: dos, exploit, intrusive, vuln.
- `smb-vuln-cve2009-3103` — catalog pending; categories: dos, exploit, intrusive, vuln.
- `smb-vuln-ms06-025` — catalog pending; categories: dos, exploit, intrusive, vuln.
- `smb-vuln-ms07-029` — catalog pending; categories: dos, exploit, intrusive, vuln.
- `smb-vuln-ms08-067` — catalog pending; categories: dos, exploit, intrusive, vuln.
- `smb-vuln-ms10-054` — catalog pending; categories: dos, intrusive, vuln.
- `smb-vuln-regsvc-dos` — catalog pending; categories: dos, exploit, intrusive, vuln.
- `smb-webexec-exploit` — catalog pending; categories: exploit, intrusive.
- `smtp-brute` — catalog pending; categories: brute, intrusive.
- `smtp-enum-users` — catalog pending; categories: auth, external, intrusive.
- `smtp-open-relay` — catalog pending; categories: discovery, external, intrusive.
- `smtp-vuln-cve2010-4344` — catalog pending; categories: exploit, intrusive, vuln.
- `snmp-brute` — catalog pending; categories: brute, intrusive.
- `socks-brute` — catalog pending; categories: brute, intrusive.
- `ssh-brute` — catalog pending; categories: brute, intrusive.
- `supermicro-ipmi-conf` — catalog pending; categories: exploit, vuln.
- `svn-brute` — catalog pending; categories: brute, intrusive.
- `targets-asn` — catalog pending; categories: discovery, external, safe.
- `targets-ipv6-multicast-echo` — catalog pending; categories: broadcast, discovery, safe.
- `targets-ipv6-multicast-invalid-dst` — catalog pending; categories: broadcast, discovery, safe.
- `targets-ipv6-multicast-mld` — catalog pending; categories: broadcast, discovery, safe.
- `targets-ipv6-multicast-slaac` — catalog pending; categories: broadcast, discovery.
- `targets-sniffer` — catalog pending; categories: broadcast, discovery, safe.
- `telnet-brute` — catalog pending; categories: brute, intrusive.
- `tor-consensus-checker` — catalog pending; categories: external, safe.
- `traceroute-geolocation` — catalog pending; categories: discovery, external, safe.
- `tso-enum` — catalog pending; categories: brute, intrusive.
- `vmauthd-brute` — catalog pending; categories: brute, intrusive.
- `vnc-brute` — catalog pending; categories: brute, intrusive.
- `vtam-enum` — catalog pending; categories: brute, intrusive.
- `vulners` — catalog pending; categories: external, safe, vuln.
- `whois-domain` — catalog pending; categories: discovery, external, safe.
- `whois-ip` — catalog pending; categories: discovery, external, safe.
- `xmpp-brute` — catalog pending; categories: brute, intrusive.


## Partial coverage still requiring completion review

These 22 entries have older bounded/partial behavior in the validated catalog.
Their exact remaining limits are retained below; review the actual source and
fixtures before upgrading them. They are not silently treated as complete or as
part of the current 200. The native check/adapter is a navigation hint only.

- `dicom-info` — catalog partial; adapter `native_dicom/native_inventory`; native check `unspecified`. Remaining contract: Bounded selected Verification association implementation/max-length metadata only; complete SOP/transfer-syntax enumeration, actual C-ECHO and further authenticated service assessment remain pending
- `ftp-anon` — catalog partial; adapter `native_ftp/native_inventory`; native check `unspecified`. Remaining contract: Single anonymous-only control fallback after SYST 503/530, TLS negotiation and typed USER/PASS/QUIT outcomes without supplied secrets or retries; actual directory/file listing, writable-marker interpretation and data-channel authorization remain pending; no PORT/PASV/EPSV, data connection, transfer, write or returned endpoint
- `http-cookie-flags` — catalog partial; adapter `native_http`; native check `unspecified`. Remaining contract: Flags from bounded scoped responses; cookie values are never retained
- `http-cors` — catalog partial; adapter `native_http`; native check `unspecified`. Remaining contract: One fixed diagnostic origin; authenticated content is not requested
- `http-cross-domain-policy` — catalog partial; adapter `native_http`; native check `unspecified`. Remaining contract: Bounded wildcard metadata indicator
- `http-git` — catalog partial; adapter `native_http`; native check `unspecified`. Remaining contract: HEAD metadata only; no object retrieval
- `http-methods` — catalog partial; adapter `native_http`; native check `unspecified`. Remaining contract: Advertised methods only; method execution is not attempted
- `http-security-headers` — catalog partial; adapter `native_http`; native check `unspecified`. Remaining contract: Header presence inventory; policy semantics require separate assessment
- `http-title` — catalog partial; adapter `web`; native check `unspecified`. Remaining contract: Exact scoped URL title; reference redirect behavior is intentionally not reproduced
- `ike-version` — catalog partial; adapter `datagram_discovery`; native check `unspecified`. Remaining contract: IKEv2 correlated response only; other versions/transforms remain pending
- `iscsi-info` — catalog partial; adapter `native_iscsi/native_inventory/service_probe`; native check `unspecified`. Remaining contract: Pinned fresh discovery-only two-stage explicit None/no-digest login, correlated single final SendTargets response and best-effort logout, bounded ASCII target names/portals and partial profile preservation; no normal target login, CHAP/password, SCSI/LUN/data operation or returned target, multi-PDU negotiation/text and effective target authentication remain unassessed
- `ms-sql-info` — catalog partial; adapter `safe_scan`; native check `unspecified`. Remaining contract: Pre-login metadata; authenticated inventory remains separate
- `nfs-showmount` — catalog partial; adapter `safe_scan`; native check `unspecified`. Remaining contract: Bounded export metadata; no mount or file access
- `nrpe-enum` — catalog partial; adapter `native_nrpe/native_inventory/service_probe`; native check `unspecified`. Remaining contract: Only fixed built-in _NRPE_CHECK daemon version query, complete wire v4 or explicit v2 frames and CRC32; default candidate TLS preserved with no downgrade/plaintext/anonymous-cipher fallback. Configured plugin/command enumeration and execution, system/load/process/user checks and effective command authorization remain pending; no plugin name, argument, shell expression, credential or returned target
- `rdp-enum-encryption` — catalog partial; adapter `safe_scan`; native check `unspecified`. Remaining contract: NLA/TLS negotiation; exhaustive security-layer coverage remains pending
- `redis-info` — catalog partial; adapter `native_datastore`; native check `unspecified`. Remaining contract: Server section only; keys, configuration and other INFO sections are not read
- `rmi-dumpregistry` — catalog partial; adapter `native_rmi/native_inventory`; native check `unspecified`. Remaining contract: Pinned JRMP SingleOp Registry.list and strict bounded String-array response only, modified UTF-8, class/handle allowlist, no Java class loading or execution; bindings are advertised metadata, object lookup/interface/classpath/reference enumeration remains pending, no arbitrary call, mutation, DGC, callback or returned endpoint
- `smb-os-discovery` — catalog partial; adapter `native_smb/native_smb_ntlm/native_spnego/native_ntlm`; native check `unspecified`. Remaining contract: At most one same-socket credential-free Type-1/Type-2 metadata attempt after accepted SMB2/3 negotiation explicitly advertises NTLM; correlated complete setup/SPNEGO framing and challenge redaction, names/version/time remain unverified advertisements; SMB1 NativeOS/NativeLANManager, authenticated inventory and installed-OS proof remain pending, no Type-3/share/file/returned endpoint
- `smb-protocols` — catalog partial; adapter `safe_scan/native_smb`; native check `unspecified`. Remaining contract: Five direct-TCP SMB2/3 dialect attempts plus separate legacy negotiation; NetBIOS session and complete legacy protocol coverage remain pending
- `ssl-cert` — catalog partial; adapter `tls`; native check `unspecified`. Remaining contract: Certificate inventory; full reference output parity is not established
- `ssl-enum-ciphers` — catalog partial; adapter `protocol_checks`; native check `unspecified`. Remaining contract: Selected cipher profiles; exhaustive enumeration remains pending
- `xdmcp-discover` — catalog partial; adapter `native_xdmcp/native_udp`; native check `unspecified`. Remaining contract: Pinned unicast Query only with complete expected Willing/Unwilling framing and no offered authentication names; session creation, authentication/authorization mechanism enumeration and authorization material remain unassessed; no Request/Manage/session allocation or cookie acquisition
