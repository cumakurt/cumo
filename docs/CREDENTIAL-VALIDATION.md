# Credential auditing and factory defaults

Credential auditing is an independent, opt-in scan option. When enabled, manufacturer-documented defaults for identified products are checked automatically before the selected bundled/custom dictionary. Factory checks are enabled by default (`audit.factory_defaults: true`). Disabling the overall audit prevents every factory and dictionary attempt. There is no per-profile selection interface.

## Automatic factory checks

The Rust catalog in `src/factory_credentials.rs` contains eight product-family profiles and ten public default pairs. The catalog is intentionally finite; unsupported products are not represented as tested. Profiles require an explicit product identity from the fingerprint's product or evidenced technology fields. An open port, OUI/hardware vendor, software vendor alone, page text mentioning a product, or generic Cisco/Dell branding does not select a profile.

The shipped profiles and their primary sources are:

- Fortinet FortiGate/FortiOS: the [documented default administrator](https://docs.fortinet.com/document/fortigate/7.6.6/administration-guide/99980/default-administrator-password), checked through SSH. Required initial password changes are not performed.
- MikroTik RouterOS: the [legacy blank default](https://help.mikrotik.com/docs/spaces/RKB/pages/285147143/Default%20password), checked through SSH. New device-specific printed passwords cannot be inferred.
- UniFi network devices, and a separate console/gateway profile: [documented pre-setup defaults](https://help.ui.com/hc/en-us/articles/204909374-Connecting-to-UniFi-with-Debug-Tools-SSH). Current and legacy pairs are bounded by the same attempt budget. Adopted devices use configured/random credentials; console SSH can be disabled. Generic UniFi branding does not determine the device class.
- Dell iDRAC8: the [legacy iDRAC8 default](https://www.dell.com/support/manuals/en-ie/dell-idrac-service-module-2.0/idrac8_ug_pub-v1/logging-into-idrac?guid=guid-8675f9a5-e8be-470b-8d4d-47df4ff6f83e&lang=en-us), checked through SSH. iDRAC9 and unique system-label credentials do not match this profile.
- Cisco CBS350: the [documented factory credentials](https://www.cisco.com/c/en/us/td/docs/switches/lan/csbms/CBS_250_350/Administration-Guide/cbs-350/cbs_350_chapter_01.html), checked through SSH. The adapter does not change first-login passwords.
- RabbitMQ management: the [documented default guest](https://www.rabbitmq.com/docs/access-control), checked with HTTP(S) Basic against the read-only [`GET /api/whoami`](https://www.rabbitmq.com/docs/http-api-reference#whoami) endpoint. The default guest is normally restricted to loopback; a public page or rejected remote guest is not a match. AMQP authentication is not implemented.
- Apache ActiveMQ Classic: [documented web-console defaults](https://activemq.apache.org/components/classic/documentation/web-console), checked with HTTP(S) Basic at `/admin/`. ActiveMQ Artemis is excluded.

Service discovery and fingerprinting finish before credential auditing. Device identities observed on sibling ports of the same scoped asset may select the appropriate SSH factory profile. Application profiles are never copied to other web ports. Stored service fingerprints remain specific to their own ports. Explicit HTTP header/page product claims are recorded separately from authentication results; they do not prove the credentials will work.

Factory candidates run before dictionary pairs, are deduplicated by username/password/path and consume the existing per-service attempt cap and delay. There is no extra attempt budget. Conservative defaults remain three attempts with a minimum two-second delay. Protocol selection, pause/stop and certificate/host-key requirements continue to apply. Only the already selected host and discovered service port are used. Factory HTTP probes stay on that origin, use documented read-only paths and do not follow redirects.

In **Accounts / Hesaplar**, accepted defaults have a **Factory default / Fabrika varsayılanı** label, product/profile and separate count. Other results are labeled bundled dictionary or custom credentials. The catalog and manufacturer references are visible below the accepted accounts. Product/profile fields are searchable. Matching a candidate is not proof that the entire device is in its factory configuration.

Successful matches persist the username, protocol, candidate index and immutable factory profile ID. Passwords are excluded from account responses, workspace JSON, logs and reports. The factory catalog API metadata also omits passwords; only public documented defaults live in the compiled Rust catalog. Report exports retain the profile ID, and imported factory results are validated against known profile/protocol/username/index combinations. Imported records remain imported observations, not a new authentication run.

## Protocol review and regression coverage

The production protocol login stages are tested with fragmented in-memory peers; these fixtures do not open sockets and do not contact devices. The fixture transport exists only in test builds. Tests cover accepted, rejected, incomplete, malformed, unsupported and no-authentication responses where applicable.

- SMTP STARTTLS/SMTPS: PLAIN, LOGIN and CRAM-MD5 authentication stages, PLAIN continuation, bounded multiline replies and unsupported mechanisms. Unencrypted SMTP credential submission stays disabled.
- FTP/FTPS: USER/PASS success, rejection, incomplete replies and valid FTP multiline banners. A USER response that never requests a password is not a password match. Explicit FTPS uses AUTH TLS; port 990 uses implicit TLS.
- HTTP/HTTPS Basic: an unauthenticated Basic challenge is required. Multiple header challenges are supported; challenge text in a body is ignored. Headers are bounded and need not wait for a response body/connection close. Only a completed 2xx authentication response accepts credentials; rejection and service errors are distinct. After acceptance, a same-origin follow-up may GET the landing path and up to seven linked paths (total ≤8, depth 1) for authenticated page capture; Set-Cookie names may be recorded on the match, cookie values stay in process memory only for that follow-up.
- HTTP/HTTPS form (`http-form` / `https-form`): unauthenticated GET of the configured relative path must return a usable status and expose the configured username field inside a `<form>`; then POST `application/x-www-form-urlencoded` with the configured username/password field names (defaults `username` / `password`). Success is HTTP 2xx or a redirect whose `Location` does not still contain the login path. Redirects back to the login path, 401/403 and missing form fields are not accepted. CSRF tokens, hidden multi-field SPA sessions, captchas and JavaScript-only logins are unsupported. Field names are limited to 1–64 ASCII letters, digits, `_` or `-` and must differ. Paths follow the same relative-path rules as HTTP Basic. Offline loopback fixtures cover accept, reject and missing-form paths without retaining secrets in errors.
- MySQL: corrected HandshakeV10 offsets, native/SHA2 token stages, auth switches, sequence validation and complete OK packets. TLS starts through the protocol SSLRequest rather than guessing from a packet-length byte. Full caching-SHA2 password transmission requires trusted TLS; unsupported plugins and incomplete exchanges fail explicitly.
- PostgreSQL: cleartext-password, MD5 and SCRAM-SHA-256 login stages, nonce validation, exact MD5 salt length and a verified SCRAM server-final signature. Trust/no-password startup and premature ReadyForQuery do not match supplied passwords. Malformed MD5 data no longer panics. Credentials requiring SASLprep receive an explicit unsupported error. Server error messages are not copied into audit output.
- MSSQL: complete LOGINACK/error/DONE token parsing, bounded PRELOGIN options and TLS policy. Full TLS is requested; login-only/no-TLS replies do not receive credentials. Login-only TLS transitions and TDS 8.0 are not implemented.
- SMB2: NTLMv2 primitive vectors, fragmented negotiate/session exchanges, message/session correlation, rejection, guest/null session exclusion and port-139 setup. Session packet fixtures do not establish real Samba/Windows interoperability or every NTLM negotiation variant.
- SNMP: connected UDP restricts the response peer; version, community, request ID, PDU/error status and BER bounds are checked. Decoder fixtures test valid/invalid packets; no live UDP exchange passed in this environment. The adapter uses SNMPv2c, not SNMPv3.
- MQTT: exact CONNACK length/flags/status, rejection and clean disconnect. A separate no-credentials control connection prevents public brokers from validating arbitrary supplied credentials. Client IDs are unique. The control is not a password guess and does not increase the credential-candidate budget.
- VNC: classic password challenge/response for RFB 3.3, 3.7 and 3.8, rejection and no-password security exclusion. Classic VNC uses the protocol's eight-byte password semantics; alternative security mechanisms are unsupported.
- SSH: requires a known host key and a locally generated OpenSSH log proving the password method. Server banners on stderr, partial success, none/public-key authentication and exit status alone cannot produce a match. The client runs with `-N -T`, no remote command, forwarding or user-config command hooks. The native OpenSSH askpass invocation passes the prompt directly; the Cumo helper accepts that exact call, rejects password-change prompts with a nonzero exit, and bounds input reads. Owner-only temporary askpass/log files are removed. The actual SSH server exchange remains unverified here.
- RDP: installed FreeRDP must advertise stdin and authentication-only options. Passwords are supplied through stdin; certificate denial and NLA remain mandatory. Result classification requires successful auth-only exit evidence. The capability check and auth process have deadlines. An actual NLA server exchange remains unverified here.

Child processes are drained with bounded retained output and reaped through their owned handles; detached delayed PID kills were removed. Entropy errors stop authentication instead of emitting zero nonces. Audit orchestration tests cover exact bundled pairs, URL host normalization, caps, cancellation before subsequent attempts, transport failures, factory priority/deduplication, provenance and password redaction.

## Validation boundary

The current full run contains 181 tests: 174 passed, six failed, one ignored. Twenty new protocol regression tests and factory/orchestration/API tests passed. UI contracts passed all 24 empty/populated view checks plus factory-account classification, profile display and Turkish labels. Formatting and Clippy with warnings denied passed.

The six failures are the existing four loopback socket fixtures (UDP discovery, HTTP Basic, banner fingerprinting and HTTP exposures) and two Chromium/PDF fixtures. The runtime returns `Operation not permitted` for local socket setup; Chromium cannot keep its DevTools pipe open. The optional official NVD archive fixture remains ignored by default. No lab accounts were tested and no actual default-password finding is claimed.

Installed `ssh` and FreeRDP binaries were found; FreeRDP help advertises `from-stdin` and `auth-only`. This establishes dependency presence only. Positive certificate-trust/TLS negotiations, actual SSH/RDP servers and complete device interoperability still need an environment that permits controlled local listeners. In-flight adapter interruption is not claimed to be instantaneous; orchestration stops subsequent attempts and enforces its existing worker deadline.

## Repeating local checks

```sh
cargo test --locked protocol_tests
cargo test --locked factory
cargo fmt -- --check
cargo clippy --locked --all-targets -- -D warnings
cargo build --release --locked
node tests/ui_contract.cjs
python3 tests/credential_cli_smoke.py
```

The CLI smoke test exercises the compiled binary's native OpenSSH helper call shape, rejects password-change prompts and oversized helper input, checks redacted profile metadata and creates a queued task using stdio. It starts no network workers. The release build and this CLI smoke passed in the current environment; live server authentication remains outside that result.
