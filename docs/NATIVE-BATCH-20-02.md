# Second twenty-workflow delivery group

> Historical checkpoint. Superseded by the single current continuation record in
> [NATIVE-BATCH-200-01.md](NATIVE-BATCH-200-01.md); counts below are not current.

Baseline: 173 implemented bounded workflows, 22 partial, 424 pending.
Target: 193 implemented bounded workflows, 22 partial, 404 pending (619 total).
Statuses change only after actual integration and independent fixtures exist.
Bounded native behavior does not establish full reference-script parity.

1. `mysql-databases`: fresh authenticated bounded schema-name query.
2. `mysql-users`: permitted account name/host metadata, never password/hash columns.
3. `mysql-variables`: a fixed allowlist of server configuration advertisements.
4. `mysql-audit`: audit-plugin name/status metadata, not a complete compliance audit.
5. `mysql-query`: fixed read-only selected-session identity/configuration query.
6. `snmp-win32-services`: fixed LAN Manager service-name/type metadata profile.
7. `snmp-win32-shares`: fixed share-name metadata; no share/file/UNC access.
8. `snmp-win32-users`: fixed user-name advertisements; no password/credential data.
9. `dns-srv-enum`: bounded fixed SRV prefixes within an explicitly configured zone.
10. `dns-check-zone`: authoritative SOA/NS metadata consistency for that explicit zone.
11. `dns-zone-transfer`: bounded AXFR with correlated SOA boundaries and explicit
    truncation/denial; returned records never become targets.
12. `dns-client-subnet-scan`: one fixed documentation-prefix ECS diagnostic;
    no real client subnet, geographic proof or unbounded prefix enumeration.
13. `fcrdns`: selected server-address PTR then bounded forward-name confirmation
    through the same pinned DNS peer; no returned-address connection.
14. `resolveall`: explicit-zone A/AAAA advertisements only; no scan expansion.
15. `http-svn-enum`: bounded selected Depth-1 Subversion collection metadata.
16. `http-comments-displayer`: redacted bounded HTML comment inventory; secret,
    source code, path and arbitrary comment contents are not retained.
17. `daap-get-library`: selected bounded server/library DMAP advertisements;
    no track/file content, credential replay or playback action.
18. `citrix-enum-apps-xml`: fixed selected XML application-name metadata.
19. `citrix-enum-servers-xml`: fixed selected XML server-name metadata;
    advertisements do not become scan targets or sessions.
20. `http-vlcstreamer-ls`: only an explicitly selected browse-response metadata
    profile, with bounded names/types; no filesystem guess, file fetch or recursion.

Authenticated workflows use only a fresh configured successful audit's live
connection, original budget and cancellation control. Metadata failure preserves
accepted-authentication evidence. DNS zone workflows require a validated explicit
zone and stay on the selected DNS peer. Potentially mutating/exploit behavior is
not substituted for read-only metadata or silently executed by ordinary scans.

## Implemented design awaiting the combined validation gate

The MySQL profiles share the fresh accepted configured audit connection. Only
fixed queries are sent; COM_QUERY sequence numbers, canonical length-encoded
fields, column aliases, classic EOF boundaries and the no-additional-results
condition are checked. LOCAL INFILE is rejected and no response is sent to it.
The shared metadata budget is 32 KiB and two seconds within the original audit
budget. Permission errors affect only their own metadata query. Truncated or
unsupported framing suppresses subsequent queries and cleanup. Authentication
acceptance survives metadata failure. `secure_file_priv` paths are classified
and discarded; account queries never select password or hash columns.

Three additional LAN Manager SNMP profiles share the fresh accepted connected
SNMPv2c audit context. Only service names/states, share names and account names
are requested. Length-prefixed DisplayString indexes must match returned names;
indexes, share paths, comments and unrelated columns are not retained. Each
profile requests at most eight repetitions, and the original two-second metadata
budget remains shared by all seven GETBULK queries. Unsupported or timed-out
views remain not assessed. These legacy advertisements do not establish Windows
identity, current service state or effective share access.

The optional scan setting `advanced.dns_zone` defaults to empty. A nonempty value
requires extended checks and an explicit validated ASCII domain. The six DNS
profiles use selected TCP DNS endpoints only, random IDs, RD=0 and exact matching
questions. Label-preserving compression parsing rejects cycles and forward
pointers. SOA/NS comparison requires authoritative exact-owner responses. SRV
queries use four fixed prefixes; returned names are never scanned. PTR/forward
confirmation uses at most two names through the same peer. ECS uses only the
192.0.2.0/24 documentation prefix. AXFR accepts at most four frames, 128 records
and 32 KiB, and requires matching opening/closing apex SOA advertisements.
Denial, incomplete framing and budget limits never establish a complete or empty
zone. This profile currently requires TCP discovery; UDP-only results do not
silently trigger TCP or zone queries.

A supported current selected SVN property response gates a Depth-1 resourcetype
request, using the shared DAV scope/namespace parser. HTML comment inventory
retains only counts and byte measurements from existing complete HTML; comment
contents are discarded and raw-text/attribute lookalikes are excluded. DAAP
metadata requires explicitly selected `/server-info` or `/databases`; it does not
create sessions or request tracks. Broker XML metadata requires an explicitly
selected `/scripts/wpnbr.dll`; two fixed metadata requests exclude credentials,
address/ticket requests and launch actions. The exact inert `NFuse.dtd` declaration
is discarded without resolution; arbitrary DTDs and entity declarations remain
unsupported. Browse-response inspection requires an explicitly selected
`/secure?command=browse&dir=...` URL; full paths/query values are discarded, no
directory is guessed and returned entries are never requested.

Protocol references used for original implementations:

- [Classic text results](https://dev.mysql.com/doc/dev/mysql-server/latest/page_protocol_com_query_response_text_resultset.html)
- [Classic query command](https://dev.mysql.com/doc/dev/mysql-server/latest/page_protocol_com_query.html)
- [DNS zone transfer](https://www.rfc-editor.org/rfc/rfc5936)
- [DNS client subnet](https://www.rfc-editor.org/rfc/rfc7871)
- [Broker XML service context](https://support.citrix.com/external/article/CTX206063/how-citrix-xml-monitor-works-on-netscale.html)
- [DAAP provider protocol implementation](https://github.com/owntone/owntone-server)

The isolated MariaDB fixture uses a temporary data directory and foreground owned
server, a synthetic freshly generated account, a single selected loopback port,
and no changes to installed/system database instances. The metadata account lacks
`mysql.user` access so a real permission-denial result is checked independently
of accepted authentication. `tools/validate-native.py --mysql` includes this
optional fixture without adding an application runtime dependency.

## Validated checkpoint

Completed: `target/native-validation-193` passed formatting, three runner lifecycle
contracts, 887 ordinary Rust tests (31 ignored), Clippy with warnings denied,
four UI contracts, six-section fully mocked saved-analysis browser checks,
28 explicit owned local service/transport fixtures, the release build in
`target/ad-validated` and release API/persistence smoke checks. All twenty IDs
above now map to distinct integrated native workflow IDs. Coverage is 193
implemented bounded workflows, 22 partial and 404 pending (619 total), with
`full_parity=0`. No system service was changed or external/lab target scanned.
The next twenty-workflow group proceeds without a new approval checkpoint.
