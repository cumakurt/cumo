# Active Directory implementation plan

Cumo is a Linux Rust application using serde, native sockets, system OpenSSL and an embedded HTML/CSS/JavaScript interface. Existing modules separate scanning, protocol evidence, workspace transactions and reports. Tests use Rust unit fixtures and JavaScript UI contracts. No LDAP SDK or frontend build system is present.

The AD feature therefore uses a separate typed assessment module, a bounded native DNS/LDAP/SMB transport, the existing verified TLS stream, workspace transactions and an embedded UI module. This avoids new runtime dependencies and keeps protocol tests independent of the UI.

1. Validate explicit domain/DC inputs, resolver and DC IP allowlist before any network operation. Revalidate each DNS-derived address; never follow LDAP referrals or DNS aliases outside approved names.
2. Use serial DNS SRV/A/AAAA queries and short TCP probes. Cap DCs, queries, entries, bytes, connection durations and total runtime. Send no Kerberos authentication requests or SMB session setup.
3. Read anonymous LDAP RootDSE; optionally use an ephemeral simple bind only over verified LDAPS. Use fixed LDAP search filters, requested attributes and server/client size/time limits. Keep credentials and directory objects out of persistence and logs.
4. Evaluate observed policy/account/delegation/SPN/group configuration. Distinguish verified misconfiguration, risk indicator and not assessed. Treat LDAP signing/channel binding enforcement and unreadable/incomplete directory data as unknown.
5. Add an explicit authorized-use UI, a bounded workspace report history and JSON export. Keep AD results separate from generic port/CVE assertions.
6. Verify scope, protocol parsing, access denial, truncation, timeout handling and redaction using mocked DNS/LDAP/Kerberos/SMB responses. Do not connect to a live AD environment.
