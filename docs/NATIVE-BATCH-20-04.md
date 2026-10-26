# Fourth twenty-workflow delivery group

> Historical checkpoint. Superseded before delivery by the single current
> continuation record in [NATIVE-BATCH-200-01.md](NATIVE-BATCH-200-01.md); the
> candidate statuses below are not current.

Baseline: 213 implemented bounded workflows, 22 partial, 384 pending (619 total).
IT and OT remain in scope. The candidates below require protocol review, original
code, application integration and independent fixtures before coverage changes.
Unsupported candidates may be replaced with documented implementable work while
remaining pending in the complete catalog. Full reference parity is not asserted.

1. `ms-sql-config`: pending protocol review and bounded implementation.
2. `ms-sql-hasdbaccess`: pending protocol review and bounded implementation.
3. `ms-sql-query`: pending protocol review and bounded implementation.
4. `ms-sql-tables`: pending protocol review and bounded implementation.
5. `ms-sql-empty-password`: pending protocol review and bounded implementation.
6. `rusers`: pending protocol review and bounded implementation.
7. `rpc-grind`: pending protocol review and bounded implementation.
8. `wdb-version`: pending protocol review and bounded implementation.
9. `msrpc-enum`: pending protocol review and bounded implementation.
10. `socks-open-proxy`: pending protocol review and bounded implementation.
11. `ssh-auth-methods`: pending protocol review and bounded implementation.
12. `tls-nextprotoneg`: pending protocol review and bounded implementation.
13. `ipmi-cipher-zero`: pending protocol review and bounded implementation.
14. `http-default-accounts`: pending protocol review and bounded implementation.
15. `nfs-statfs`: pending protocol review and bounded implementation.
16. `nfs-ls`: pending protocol review and bounded implementation.
17. `ldap-search`: pending protocol review and bounded implementation.
18. `maxdb-info`: pending protocol review and bounded implementation.
19. `pcworx-info`: pending protocol review and bounded implementation.
20. `iec61850-mms`: pending protocol review and bounded implementation.

Authenticated database metadata must share only a fresh configured accepted
audit connection, with fixed read-only queries, original deadline/cancellation
and complete typed response framing. Metadata denial must not erase accepted
authentication. No arbitrary SQL, hash/password dump, privilege change, stored
credential replay or state-changing plugin/command substitution is included.
Dynamic RPC/service discovery requires selected-peer scope; returned endpoints
never silently become new targets. Proxy/file-system/guest-bearing work requires
explicit selected scope and documented resource allocation/cleanup. Industrial
profiles remain restricted to identity/link metadata and never process control,
write, restart, memory or automatic broadcast. Tests run as a combined group
after the twenty profiles are coded.

Superseded before delivery by the operator-requested 200-workflow group in
`docs/NATIVE-BATCH-200-01.md`. No fourth twenty-workflow completion is claimed.
