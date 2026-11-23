# Dedicated SMB scan

The SMB scan view is a self-contained share scanner. **Scan tasks** shows its
runs in a separate SMB section with progress, report access, cancellation,
resume, rerun and deletion. A rerun starts a fresh record from the saved
settings and asks for any required credential again. Every scan, its report
and its downloaded evidence live in the shared data directory:

```
<data-dir>/smb-scans/<scan-id>/scan.json
<data-dir>/smb-scans/<scan-id>/files/<host>/<share>/<path>
```

With the default `--data-dir`, this is `/usr/local/cumo/smb-scans`. Scan
directories use mode `0700`; generated files use mode `0600`.

### Evidence at rest

Downloaded evidence can contain passwords, private keys and directory
databases, so stored files are sealed with AES-256-GCM. The key is generated
once per installation at `<data-dir>/smb-scans/.evidence-key` with mode `0600`
and is never written into a report. Every scan seals with that one installation
key; the per-scan directory only holds the envelopes. Envelopes written by an
earlier build that sealed with a key inside the scan directory are still
decrypted with their own key, so existing evidence stays downloadable.
`/smb-files/...` decrypts in memory for the authenticated local operator;
`scan.json` records only the plaintext SHA-256 so a report can be verified after
decryption. Scans recorded before this protection existed keep
`encrypted: false` and are served unchanged.

## Authentication

| Mode | Behaviour |
| --- | --- |
| Guest | Connects as `guest` with an empty password. Interactive logons disabled, guest allowed or anonymous shares are usually required. |
| Password | NTLMv2 with the supplied username, password and domain (default `WORKGROUP`). |
| NT hash | NTLMv2 pass-the-hash using a 32-character hexadecimal NT hash. An `LMHASH:NTHASH` pair is accepted; only the NT half is used. |
| Kerberos | Uses the ticket-granting ticket already present in the credential cache named by `KRB5CCNAME` (FILE caches only). No password is handled: run `kinit` as the scan account first. |

Credentials stay in process memory for the duration of one scan. The scan
record stores only the authentication mode, username and domain; passwords and
hashes are never serialized, logged or included in exports.

### Kerberos authentication

Kerberos is the path for environments where NTLM is disabled. The client does
not fall back to NTLM on that mode: if the server refuses the Kerberos
mechanism the session fails, rather than authenticating with a weaker one.

Preconditions:

1. A ticket-granting ticket exists for the scan account in `KRB5CCNAME`
   (for example `KRB5CCNAME=FILE:/tmp/krb5cc_1000 kinit analyst@EXAMPLE.TEST`).
2. `krb5.conf` (`KRB5_CONFIG`, default `/etc/krb5.conf`) names a KDC for the
   realm in an explicit `[realms]` entry. DNS SRV discovery is not used, and
   `DIR:`/`KEYRING:`/`KCM:`/`API:` caches are refused with a clear error.
3. Targets resolve to the name the service principal was registered for
   (`cifs/<name>`). An IP address only works when the directory holds a
   `cifs/<ip>` principal, so name targets for Kerberos scans.

What the client does:

1. Reads the cache, requires an in-window TGT and accepts only
   aes128-cts-hmac-sha1-96 or aes256-cts-hmac-sha1-96. Older enctypes are
   refused; re-run `kinit` with a supported one.
2. If the cache already holds a valid `cifs/<host>` service ticket it is used;
   otherwise a TGS-REQ is sent to the KDC over TCP with a PA-TGS-REQ
   authenticator and the RFC 4120 body checksum (key usage 6).
3. Sends a SPNEGO NegTokenInit containing a single mechanism, Kerberos 5, with
   the AP-REQ (mutual-required) in SMB2 SESSION_SETUP.
4. Validates the server's AP-REP: it must decrypt with the service session key
   and echo the authenticator's time and microseconds, which authenticates the
   server and detects replay.
5. Signs every following SMB2 message with the GSS session key: the acceptor
   subkey from the AP-REP when present, otherwise the ticket session key. Over
   2.x a 32-byte aes256 key is used as-is (truncated to 16 bytes, as MS-SMB2
   requires); over 3.1.1 the same GSS key is the session key that the
   pre-authorization KDF uses, so Kerberos and NTLM sessions share one signing
   derivation and one signature check.

The principal and realm shown in the report are read from the ticket, not from
the form. A resume re-reads the cache and refuses to continue when the ticket
no longer belongs to the account recorded in the scan, so a report cannot mix
two identities.

Verified against Samba 4.25.1 with a private MIT KDC (`kinit` TGT only, so the
client performs its own TGS exchange): the server accepted the AP-REQ, the
AP-REP subkey validated, and signed `TREE_CONNECT` and `QUERY_DIRECTORY`
requests succeeded. That run negotiated SMB 2.1; the 3.1.1 signing derivation is
dialect-driven and is verified with NTLM against the same server, but the
Kerberos-over-3.1.1 combination could not be re-run on the machine used for this
change (no `kinit`/`krb5kdc` and no root to install them). The AP-REQ encoding is additionally checked against a token
produced by MIT `gss_init_sec_context` in the test suite.

Known limits: no PKINIT, no anonymous or delegated authentication, no
cross-realm referrals, and only FILE credential caches. Ticket renewal is left
to `kinit`/the system's credential renewal.

Connections use SMB 2.0.2, 2.1 or 3.1.1 over TCP/445 with mandatory response
signature validation, bounded framing and a 30-second per-host budget. The
dialects are offered highest first (`3.1.1`, `2.1`, `2.0.2`); the negotiated
dialect is recorded per host and shown in the report. SMB1-only servers are
rejected rather than silently downgraded.

### SMB 3.1.1

SMB 3.1.1 removes the 3.0.x signing ambiguity because both the pre-authorization
integrity algorithm and the packet-signing algorithm are negotiated explicitly.
The client offers `PREAUTH_INTEGRITY_CAPABILITIES` (SHA-512 with a fresh 32-byte
salt) and `SIGNING_CAPABILITIES` (AES-128-CMAC) and accepts only a server answer
that confirms SHA-512 and one of the algorithms it offered. The context type for
`SIGNING_CAPABILITIES` is `0x0008`; reading it as `0x0002`
(`ENCRYPTION_CAPABILITIES`) is what made an earlier implementation fall back to
HMAC-SHA256 while the server was signing with CMAC.

The signing key is derived exactly as Samba and Windows do:

```
SigningKey = KDF(SessionKey, "SMBSigningKey\0", PreAuthHash, 128)
```

The PRF is **HMAC-SHA256 in SP800-108 counter mode**, the label includes its NUL
terminator (and the KDF adds its own separator byte), and the context is the
64-byte pre-authorization hash. Deriving with CMAC as the PRF, or trimming the
label, produces a key the server rejects after authentication.

The pre-authorization transcript is a SHA-512 chain that starts at 64 zero bytes
and, for every message, becomes `SHA512(previous_hash || message)` where the
message is the SMB2 header plus body exactly as it appears on the wire (no
NetBIOS session-service length prefix):

| Step | Hashed |
| --- | --- |
| NEGOTIATE request | yes |
| NEGOTIATE response | yes |
| SESSION_SETUP request (each) | yes |
| SESSION_SETUP response while `MORE_PROCESSING_REQUIRED` | yes |
| Final `SESSION_SETUP` response (`STATUS_OK`) | **no** |

This matches Samba 4.25 `smb2cli_session_update_preauth` and the server's
`smbd_smb2_request_done_ex`, where the chain is only extended with a response
while authentication is still pending. The final response is the first message
protected by the derived key, so validating its signature both authenticates the
server and proves the transcript is byte-exact. The check is not optional: an
unsigned final reply over 3.1.1 is rejected, and after authentication every reply
must verify.

Verified end to end against Samba 4.25.1 with `server max protocol = SMB3_11`
and `server signing = mandatory`: the 3.1.1 negotiate is accepted with the
SHA-512 and AES-CMAC contexts, NTLM authentication completes, the final
`SESSION_SETUP` response signature validates with the derived key, and signed
`TREE_CONNECT`, `QUERY_DIRECTORY` and `QUERY_INFO` (share DACL) requests succeed.
The same fixture session is exercised by a dedicated regression test, and the
NTLM matrix tests that a server advertising SMB3 remains fully usable over 2.1.

### Why SMB 3.0/3.0.2 is not offered

SMB 3.0 and 3.0.2 have no field to negotiate the packet-signing algorithm, and
real servers disagree about which one they use. Measured against Samba 4.25.1
with `server max protocol = SMB3_02`:

- the session-setup reply is signed with **AES-128-CMAC** over a key derived
  with `KDF(SessionKey, "SMB2AESCMAC", "SmbSign")`;
- the very next signed message (TREE_CONNECT) is verified with **HMAC-SHA256**
  over the raw session key, and a CMAC signature is rejected with
  `STATUS_ACCESS_DENIED` (`Bad SMB2 (sign_algo_id=1) signature`).

Windows instead verifies AES-128-CMAC for the whole 3.0.x session. Offering
3.0.x therefore means guessing, and a wrong guess fails after authentication
with a permission error that looks like a credential problem. They stay
disabled; SMB 3.1.1 is the negotiated path for modern servers.

A regression test (`smb3_capable_server_still_negotiates_2_1`) proves that a
server advertising SMB3 remains fully usable over 2.1.

## Collection

1. Enumerate share advertisements through the `srvsvc` pipe. When enumeration
   is refused, an explicit share list supplied in the form is used instead.
2. Skip `IPC$`, and skip hidden/administrative shares (`*$`, `ADMIN$`,
   `PRINT$`) unless **Include administrative shares** is selected.
3. Walk each share breadth-first. Depth is limited to 8 (default 3); each share
   stops at 5,000 entries and the scan at 2,000 findings.
4. Classify each file name and path against the selected sensitive-file
   categories plus any custom keywords and extensions. Matched files are
   downloaded to the evidence store when the size limits allow it.
5. Read at most the first 64 KiB of a downloaded file for marker detection.
   Markers are stored as labels (`aws_secret_key`, `private_key_field`, …);
   matched values are never retained.

The SMB2 tree connect reply is recorded per share: advertised share type
(disk, print, pipe), share flags, capabilities and the maximal access mask for
the authenticated account. The mask is decoded into named rights (read, write,
append, execute, delete, delete-child, read-control, write-DAC, write-owner,
system-security, generic and maximum-allowed bits) and shown per share.

### Share access review

Access is reviewed from two independent sources:

| Source | Meaning | Limit |
| --- | --- | --- |
| `TREE_CONNECT` MaximalAccess | What the server grants the *current* account on the share | Describes one account only |
| Share DACL via `QUERY_INFO` | What the *configured* permissions grant every principal | Requires `READ_CONTROL`; describes share level only |

Findings produced from the session's own rights:

| ID | Trigger | Severity |
| --- | --- | --- |
| `smb-share-write-access` | granted write or append data | high for a guest session, otherwise medium |
| `smb-share-delete-access` | granted delete or delete-child | high |
| `smb-share-permission-rights` | granted write-DAC, write-owner or system-security | high |

Findings produced from the share DACL for broad principals (Everyone,
Anonymous, Authenticated Users, Users, Guests):

| ID | Trigger | Severity |
| --- | --- | --- |
| `smb-acl-permission-change` | change-permissions or take-ownership ACE | critical |
| `smb-acl-world-writable` | write/append ACE | critical, or high when inherited |
| `smb-acl-world-delete` | delete ACE without write | high |

A **null DACL** (no DACL present) is reported as Everyone `GENERIC_ALL`, which
is what it means. A denied or malformed security descriptor is reported as
`denied` or `unsupported` and never as a clean result: the absence of a finding
only means nothing was *observed*.

The DACL is share level. NTFS permissions on the underlying files and
server-side share options (for example a Samba `read only = yes` share) can
restrict access further, so a DACL finding is an exposure to verify, not proof
of successful write. Disable the review with **Review share permissions** when
the account must not read security descriptors.

Name and path rules cover private keys, SSH/GnuPG material, cloud and DevOps
credential files, registry hives, `ntds.dit`, deployment answer files,
application configuration, password databases, VPN profiles, backups and
database exports. Severity is `critical`, `high` or `medium`.

### Selecting what counts as sensitive

The scan form lists every built-in category with its rule count, highest
severity and whether it belongs to the *secrets* class. Categories are grouped as
credentials, keys and certificates, identity databases, configuration, data and
backups, and custom matches. **All categories are selected by default**; clear
any of them to stop reporting that class, use *Select all* / *Clear all*, toggle a
whole group, or pick a preset:

| Preset | Selects |
| --- | --- |
| Everything | every category |
| Credentials and keys | the credentials and keys groups |
| Identity databases | the identity group |
| Data and backups | the data group |

The backend applies the selection to the same rule tables, so a category that is
not selected cannot produce a finding. An empty selection with no custom terms is
rejected instead of silently reporting nothing, and an unknown category name is an
error rather than being ignored. `GET /api/smb-scan/categories` returns the
catalog, the group order, the accepted severity floor and download-policy values,
and the custom-term limits the form renders.

### Severity floor

`min_severity` accepts the default (`medium` and above), `high` or `critical`.
Matches below the floor are neither reported nor downloaded, so a strict review
does not accumulate noise from a lower-severity class. The chosen floor is
recorded in the scan and shown in the report.

### Download policy

Detection and download are separate decisions:

| Policy | Downloads |
| --- | --- |
| `all` (default) | every matched file within the byte limits |
| `secrets` | only categories in the secrets class: credentials, keys, identity databases and custom matches |
| `none` | nothing; findings are still recorded with size, category and markers |

`secrets` is the useful middle ground: a scan still enumerates data exports,
backups and configuration, but only actual secret material is copied to the
evidence store. The policy never changes what is detected, only what is stored,
and it is recorded in the scan.

### Exclusions

`exclude_keywords` and `exclude_extensions` (up to 32 entries each) drop noise
before anything else happens: no finding, no content read and no download.
Operators usually exclude build trees (`node_modules`), temporary folders
(`*/temp/*`) and log or lock files (`log`, `tmp`, `~$*`). Exclusions are
normalised to lower case, accept either path separator, and support wildcards.

### Custom keywords and extensions

Two optional lists extend a scan without editing the built-in rule tables:

| Field | Behaviour |
| --- | --- |
| Custom keywords | Up to 32 terms of 64 bytes, matched case-insensitively against the full share path. `*` and `?` wildcards keep `contains` semantics, so `payroll` and `payroll*` both match `finance\payroll-2026.xlsx`. |
| Custom extensions | Up to 32 extensions; a leading dot or `*.` is optional and comparison is case-insensitive. `*.kdbx` and `kdbx` are equivalent. |
| Content classification | Enabled by default. The scanner reads up to 64 KiB of every readable text file and the full text of DOCX/XLSX/PDF documents (packages capped at 8 MiB or the configured file limit; Office packages are parsed with system Python 3, PDF text comes from `pdftotext` and falls back to `mutool`, then to the document's own literal strings) and decides a finding from the content itself, so a file whose name matches no rule is still reported. A PDF with no extractable text (a scanned image) is reported as partial coverage, not as clean. File names are also matched on their own, split on separators and with Turkish letters folded: `sifre`, `sifreler`, `parola`, `parolam`, `passwort`, `kennwort`, `password`, `passwd`, `passphrase`, `passcode`, `pwd`, `credential(s)`, `creds`, `secret(s)`, `token(s)`, `hash`/`ntlm`, `api-key`/`apikey`/`accesskey` and compound spellings such as `vpn_password` or `vpn-sifresi`. Any name that mentions `vpn` is reported as a VPN profile, at `high` when it also names a user, access, config or connection concept and at `medium` for a topic-only name. Every path component is matched, so a directory named `credentials` or `vpn ayarlari` marks the files inside it.

Content checks cover labelled passwords in English and Turkish (`password`, `passwd`, `secret`, `token`, `parola`, `şifre` and their suffixed forms such as `şifresi`/`şifreler`), credential tables (CSV/TSV headers pairing identity and secret columns), cloud access keys and tokens, JWT strings, URL-embedded credentials, connection strings, NTLM/`$itunes_backup$`/crypt hashes, private-key blocks with a real key body, and a single pasted secret line in a short note. Source-code files are matched only on quoted literals, so identifier use such as `const token = getToken()` is not reported. Only markers, category and severity are stored; matched values are never retained. Content inspection is bounded per host and shares the session byte budget, and an unreadable or oversized file marks the share as partial coverage rather than clean. |

A content-only match uses the detected category, for example `credential_store`
at `high` or `cloud_credentials` at `critical`. A path rule keeps the category it
already proved and content evidence may only raise the severity, so an
`application_configuration` file that also contains an AWS key is reported as
`critical` under its existing category. Markers named `secret:<name>` record why
the content matched.

Path-only custom matches are reported as `custom_match` with `medium` severity;
a keyword confirmed from file content is reported as `high`. Markers are
recorded as `custom_keyword:<term>`, `custom_extension:<ext>` and
`custom_content:<term>` so a report shows why a file matched. Custom terms are
not persisted as rules: they are echoed in the scan record so the report stays
auditable, while the stored content still only carries labels.

## Limits

| Limit | Value |
| --- | --- |
| Targets per scan | 4,096 |
| Concurrent scans | 2 |
| Directory depth | 8 |
| Entries per share | 5,000 |
| Findings per scan | 2,000 |
| Download per file | 32 MiB (default 8 MiB) |
| Download per scan | 512 MiB (default 128 MiB) |
| Content prefix inspected | 64 KiB (whole text for DOCX/XLSX up to 8 MiB) |
| Custom terms | 32 keywords + 32 extensions |
| Exclusions | 32 paths + 32 extensions |
| Content reads | max(500, plan bytes / 64 KiB), ceiling 5,000 files per host |
| Retention bounds | age 0–3650 days, keep 0–1000 |

Reaching a limit marks the affected share `truncated`; an incomplete report is
never presented as exhaustive.

## Review

- Scan list with status, target/share/finding/download totals and elapsed state.
- Server-side query filters: free text, host, share, severity, category and
  extension.
- Aggregations by severity, category, host, share and extension.
- Per-host and per-share detail with paths, sizes, categories and markers.
- Standalone HTML and PDF reports, deterministic SARIF 2.1.0 export and
  cross-scan comparison, in addition to JSON and CSV.
- Evidence download per finding, including SHA-256 of the stored bytes.

Polling is limited to the SMB view; the rest of the interface is unaffected.

### Resume

A scan that stopped early (cancelled, interrupted by a restart, or failed) can
continue without redoing finished work:

- `POST /api/smb-scan/resume` takes the scan id plus the secret.
- Every configuration input — targets, shares, depth, filters, categories,
  custom terms, exclusions, severity floor, download policy, byte limits and the
  account — is rebuilt from the stored record, never from the request. A
  `config_fingerprint` over that non-secret configuration is stored with the
  scan and re-checked before resuming, so a drifted or hand-edited record is
  refused instead of producing a report that mixes two different scopes.
- Only targets without a recorded result are revisited; the original target
  order is preserved. `remaining_targets` in the scan list reports that count,
  Resume is only offered while it is non-zero, and a request when every target
  already has a result is rejected rather than starting an empty run.
- `retry_recorded: true` clears the recorded hosts and re-scans everything, for
  example after a network or account fix.
- Passwords and NT hashes are never stored, so they must be supplied again.
  A guest scan needs no secret, and a Kerberos scan re-reads the ticket cache
  and refuses to continue if it belongs to a different account.
- `resumed_at` records each resume attempt, and the original `started_at` is
  kept so elapsed time stays honest.

### Retention

`Prune evidence` removes old scans together with their downloaded files. It
always keeps the newest *N* scans, then removes anything older than the age
window. An age of `0` disables the age bound so only the keep count applies; an
empty request (`0` days and `keep 0`) is rejected, so pruning can never mean
"delete everything" by accident. Prune previews the removal list first and
never touches a running scan.

### Operations work queue

Selected findings can be opened as persistent Operations cases without
turning them into scan tasks, assets or workspace findings. Select file
findings and/or share-permission findings in the scan view and use
"Send selected findings to workflow".

- A case identity is host + share + path for a file finding and host + share +
  rule id for an access finding. Scan ids and internal finding ids are not part
  of it, so a later scan that observes the same finding updates the same case
  instead of creating a duplicate. Host, share and path are compared
  case-insensitively, matching the report comparison rules.
- A new case records the severity, host, port 445, evidence class, the scan id
  and the stable finding key. Owner, due date, decision, rationale, ticket and
  the shared change label are then managed in Operations; SLA deadlines follow
  the severity policy.
- Re-opening a finding from another scan refreshes the evidence fields and the
  scan reference while keeping the operator's decision and history.
- Deleting or pruning a scan keeps its cases. Operations marks the reference as
  removed ("SMB source removed") and retains the stable finding key.
- The bridge creates no task, asset or finding in the workspace assessment
  model, and never copies file content, credentials or downloaded evidence into
  a case. Share-permission findings with the same rule on the same share
  resolve to one case even when several principals trigger them.

### Scheduled comparisons

A finished scan can be scheduled from the scan view as an Operations monitor.
Each run starts a fresh scan from the stored template, then compares it with the
previous completed run (the template is the initial baseline). Only findings in
`added` and `added_access` open cases, using the same stable identity as the
manual bridge, so repeated observations update one case instead of creating
duplicates.

- Removed files and resolved access findings are reported in the comparison
  summary and never close a case automatically; an operator makes that decision.
- If either scan reached a collection limit, the comparison is marked
  incomplete. Removed and resolved entries are then not used, and the monitor
  records why in its error field instead of reporting false deletions.
- Only guest and Kerberos templates can be scheduled. Password and NT hash
  secrets are never stored, so a scheduled password/hash scan could not
  reproduce the authenticated context; monitor creation is rejected with an
  explicit error instead of silently producing failed scans.
- Scheduled SMB runs do not create workspace tasks, assets or findings. The
  monitor only starts the scan and opens cases.

## API

| Method | Path | Purpose |
| --- | --- | --- |
| GET | `/api/smb-scan/scans` | List stored scans and the evidence root |
| GET | `/api/smb-scan/categories` | Selectable sensitive-file categories |
| GET | `/api/smb-scan/scan?id=<id>` | Full stored scan |
| POST | `/api/smb-scan/start` | Start a scan |
| POST | `/api/smb-scan/query` | Filtered findings and aggregations |
| POST | `/api/smb-scan/cancel` | Request cancellation |
| POST | `/api/smb-scan/delete` | Delete a finished scan and its evidence |
| POST | `/api/smb-scan/prune` | Remove scans beyond the retention bounds (`dry_run` previews) |
| POST | `/api/smb-scan/resume` | Continue a stopped scan (`id`, secret, optional `retry_recorded`) |
| GET | `/api/smb-scan/report.html?id=<id>` | standalone HTML report document |
| GET | `/api/smb-scan/report.pdf?id=<id>` | PDF rendered from the same HTML report through Chromium |
| GET | `/api/smb-scan/report.sarif?id=<id>` | SARIF 2.1.0 document |
| POST | `/api/smb-scan/compare` | diff two finished scans |
| POST | `/api/smb-scan/cases` | Open selected findings as Operations cases (`id`, `files`, `access`) |
| GET | `/api/smb-scan/cases?id=<id>` | Work items opened from one scan, with priority, SLA and source state (omit `id` for all SMB cases) |
| GET | `/smb-files/<scan-id>/<finding-id>` | Download stored evidence |

`POST` requests require the local session token and `Content-Type:
application/json`. Scan identifiers are restricted to ASCII alphanumerics and
hyphens; evidence paths are resolved only inside that scan's `files` directory.

## Reports and comparison

The HTML report is one self-contained document with no external assets and a
`default-src 'none'` policy. It states the authentication mode, account, totals,
per-host status, per-share rights and DACL status, access findings and sensitive
file findings with their SHA-256 digests. Absent findings are worded as
"nothing was observed", never as "safe". A host that could not be reached is
called out as a coverage gap in both the report and the scan view, with the
stored failure reason, so an unreachable server is never read as a clean one.

SARIF 2.1.0 output is derived only from the stored record, so repeated exports
of one scan are byte-identical. Access findings keep their own rule identifiers
(`smb-acl-*`, `smb-share-*`); file findings use `smb-file-<category>`.

The PDF report is rendered from the exact HTML document above through
Chromium, so both formats always carry the same content. PDF rendering requires
Chromium; when it is unavailable the endpoint returns
`PDF rendering requires Chromium.`, while the HTML and SARIF reports continue to
work.

Comparison matches files by host, share and path (case-insensitive) and access
findings by their rule id. A file finding appears under **File findings no longer observed** when
both scans finished without truncation, used the same authentication mode,
account, domain, depth and file selection, and successfully assessed the share
in the current scan. An access finding appears under **Resolved access findings**
when the same account reassesses the share and the current scan records its
DACL. The comparison reports coverage gaps when those conditions are unmet.
Missing observations establish what the current report contains. Individual
read failures can still limit the underlying scan record.

## Safety notes

- Only scan systems you are authorized to assess. Guest access can be
  read-only, but the scan still enumerates share content.
- Pass-the-hash is destructive to credential hygiene assumptions; use a
  dedicated, authorized account.
- Download policy is content-based selection, not a data classification
  guarantee. Unknown or unlabelled sensitive data can be missed, and a clean
  report does not prove that a share is free of sensitive content.
- Access decisions are made by the remote server. A directory that cannot be
  opened is skipped; it does not establish that the path is empty.
