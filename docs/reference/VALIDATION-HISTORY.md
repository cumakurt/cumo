# Historical validation — not current verification

This record predates the current Windows-artifact task. Its live browser/network outcomes were not reproduced in the restricted sandbox. Current results are in `../VALIDATION.md`.

# Cumo validation record

Date: 2026-10-15. Linux x86-64 (Kali/Debian family), Rust/Cargo 1.94.1, system Chromium 150.0.7871.181. This record supersedes the initial restricted-environment validation; network and real browser checks became available during subsequent development. Earlier helper checks used temporary Python workers that are no longer part of the runtime.

## Passing checks

- Rust formatting and Clippy with `-D warnings`.
- 14 Rust unit tests: scope/port/CIDR/range validation, complete 1–65535 range, exclusion handling, lifecycle/worker-drain safeguards, atomic persistence/rollback, exclusive locks, import validation, independent audit/vulnerability settings, secret serialization/Debug redaction and clearing on stop, filename/header validation and evidence-based assessment behavior.
- Debug and optimized release builds.
- JavaScript syntax check and 19 empty/populated view contracts, plus dialog/report/CSV escaping, filters, all-port preset, audit option markup, license/developer links and CSS parsing.
- Compiled stdio API smoke: task creation/import/validation, annotations, triage, settings, queue/stop/rerun/delete, export and process restart persistence.
- Live loopback smoke: actual HTTP serving, Host/Origin/session restrictions, path rejection, TCP discovery and SSH banner recognition.
- Eight fingerprint helper tests: real local HTTP, SMTP, FTP, SSH banner and RDP negotiation fixtures; port-label false-positive prevention; observed neighbor-cache MAC/OUI parsing and registry semantics. No external discovery targets were used.
- Seven credential-helper tests: accepted/denied Basic authentication, public-page false-positive rejection, safe RDP stdin/argv handling and conservative success markers, missing dependencies and secret redaction.
- Compiled audit scan integration: credential-only mode with vulnerability analysis disabled; actual rejected/accepted HTTP Basic and trusted local SMTP STARTTLS logins; correct protocol evidence, authenticated web capture and password omission from state/export/storage.
- Real browser/web integration: HTTP and self-signed HTTPS on arbitrary ephemeral ports; HEAD 405 with a rendered GET interface; JavaScript page titles, genuine 1280×800 PNGs, image serving, port selection/tabs/re-analysis, All 1–65535 creation, independent audit option submission, developer links, source archive integrity and screenshot cleanup after task deletion.
- General browser smoke: imported sample navigation, asset notes, finding triage, report download, mobile navigation and no page errors at 1440/1000/700/390 px. Screenshots saved as `docs/workspace-{width}.png`; sample data is explicitly synthetic.
- Installer: executable bit, `bash -n`, ShellCheck and actual Kali distribution/dependency detection in `--dry-run` mode. The preview targets `/usr/local/bin/cumo`, creates `/usr/local/cumo` as the default workspace, and removes a previous `/usr/local/lib/cumo` directory without modifying the live system during dry run.
- Original reference distribution: all 134 original file hashes match `docs/reference/original-manifest.json`; no original files were added, removed or changed.

## Boundaries and unverified paths

- RDP authentication-only integration uses an installed FreeRDP client with verified `/help` support plus mocked process/stdin/result tests. No live Windows RDP account was tested. SSH/FTP/FTPS/SMTPS adapters exist, but live end-to-end authentication of those adapters was not performed in this environment; protocol identification and selected helper paths were tested separately. MySQL, PostgreSQL, MSSQL, SMB, SNMP, MQTT and VNC adapters have offline packet and cryptographic self-tests, including a connection refusal on a closed loopback port. No live login against those services was performed.
- SMTP and Basic authentication integration used only controlled loopback fixtures with supplied fake credentials. Test certificate trust was configured through the test environment; production trust checks were not disabled to pass tests.
- A 65,535-port task was validated and created through the UI with a future schedule, then stopped; an exhaustive 65,535-port live scan was not run. Lazy bounded pair indexing and range limits are covered by implementation/unit checks.
- The default privileged installation to `/usr/local` and other distribution package-manager branches were not executed. The installer was checked statically and with a real dry run on this host. Unsupported platforms/package repositories can still require operator configuration; musl-only platforms are rejected.
- No full WCAG/screen-reader audit or exhaustive cross-browser testing is claimed. Screenshots/rendering were visually inspected at desktop and mobile widths; production captures retain the Chromium sandbox.
- The original application's identification and brute-force flow is backed by fresh REA MCP evidence in `reference/IDENTIFICATION-ASSESSMENT.md`. Native string/module clues do not establish a complete native call graph. Proprietary product/PoC rules, complete CVE behavior, original SMTP brute-force support and licensing-gated runtime paths remain unresolved.
- No original application credential attempts, remote third-party login attempts or exploitation were performed. The original runtime/database is not used by Cumo.

## Runtime update

The application runtime no longer starts Python. Credential attempts, fingerprinting, screenshots and PDF rendering are implemented in Rust. Chromium is launched directly, and SSH checks use the OpenSSH client. The checks above describe the earlier Python workers and were not repeated as a full browser campaign after this change. An installer run removes a previous `/usr/local/lib/cumo` Python environment.

## Reproduction

The README lists all commands. Screenshot and PDF checks use the system Chromium binary through the Rust DevTools client. A complete workspace backup includes both JSON state and the screenshots directory; JSON task exports intentionally omit PNG bytes and all supplied passwords.
