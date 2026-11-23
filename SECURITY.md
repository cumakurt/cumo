# Security policy

Cumo is a local network inventory and security assessment workbench. It performs
active testing, so the security of the tool itself and the safety of the systems
it is pointed at matter.

## Authorized use

Run Cumo only against systems you own or have explicit written permission to
assess. The application binds to loopback and is intended for one local user;
it is not a multi-tenant service.

## Reporting a vulnerability in Cumo

Do **not** open a public issue for a security defect in Cumo itself.

Send a private report to the maintainer at the address in `Cargo.toml`
(`authors`), including:

- affected version or commit,
- a minimal reproduction (command, configuration, and the smallest input that
  shows the problem),
- the impact you believe it has,
- whether the issue requires a hostile scanned target (most do — Cumo processes
  attacker-controlled responses by design).

Please allow reasonable time for a fix before public disclosure. Reports about
the *targets* you scanned are out of scope here; those belong to the owner of
the target system.

## What counts as a Cumo vulnerability

In scope:

- escaping, rendering or export defects that let scanned-target content execute
  code in the Cumo UI or in generated reports,
- scope-policy bypasses (a request leaving the authorized target set),
- credential or secret disclosure through state, logs, reports or exports,
- browser-isolation escapes (network, filesystem, process),
- privilege or path-traversal issues in import, backup or file download.

Out of scope:

- findings produced *about* a scanned target,
- behaviour that requires an operator to deliberately misconfigure the tool in a
  way the documentation warns against,
- denial of service against your own machine while you are scanning.

## Handling of scan data

Workspace data, retained evidence and encrypted backups are stored locally under
the chosen `--data-dir`. Credential headers are redacted in retained evidence;
authenticated response bodies are not persisted by default. Review
`docs/audit/04-evidence-and-logging-report.md` for the current, measured state of
masking rather than assuming completeness.

## Supported versions

The project is pre-1.0 (`0.1.0`). Security fixes target the current `main`
branch; there are no maintained release branches yet.
