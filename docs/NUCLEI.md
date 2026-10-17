# Nuclei web assessment

Cumo orchestrates Nuclei from Rust without a shell. Nuclei remains an external
ProjectDiscovery engine and uses its native YAML templates; these templates are
not translated to Rust. The existing inventory, exposure and credential engines
remain available independently.

## Re-running the installer

`./install.sh` detects the existing installation. Cumo is rebuilt incrementally and
its installed executable is replaced only when the bytes differ. Existing workspace
ownership and data are retained. Missing dependencies are still installed as needed.

The Nuclei helper checks official engine and template release metadata separately.
An installed, working static engine at the same or a newer version is not downloaded
or replaced. A catalog with matching/newer recorded template version is left intact;
only release metadata is fetched. No downgrade is performed.

When templates need an update, the existing catalog is copied to isolated staging,
updated with the official updater, and activated only after success. Community files
and repository metadata are retained. A failed updater leaves the previous catalog
available; engine archive checksum failures leave the installed executable untouched.

Older catalogs without a recorded version undergo one staged update to obtain the
actual installed version. The updater-reported version is stored as `template_version`
in `.cumo-update.json`. Version discovery uses Nuclei's
[official configuration schema](https://github.com/projectdiscovery/nuclei/blob/v3.11.1/pkg/catalog/config/nucleiconfig.go).

Offline regression checks: `python3 tests/installer_update.py` (local release fixtures,
no target traffic, downloads, sudo or system installation).

## Installation and paths

Run `./install.sh` from the Cumo directory, then restart Cumo. The installer adds
`jq`, `unzip`, `file`, `coreutils` and `git` when needed. It resolves the latest stable
release from the official GitHub release API, downloads the matching Linux amd64
or arm64 archive, verifies its SHA-256 against the official checksum manifest and
requires a statically linked executable before installing it.

- Executable: `/usr/local/cumo/nuclei/nuclei`
- Managed official templates: `/usr/local/cumo/nuclei/templates`
- Managed community repositories: `templates/community/OWNER--REPOSITORY`
- Release version and checksum manifest: `version.txt` and `release-checksums.txt`
  beside the executable.
- Successful template update metadata: `templates/.cumo-update.json`
- Findings and per-task Nuclei statistics: the existing `workspace.json`.

These Nuclei paths are fixed independently of Cumo's `--prefix` and `--data-dir`.
The managed directory belongs to the installing user so later template updates
can run without sudo. The application does not install system packages or elevate
privileges from its web interface. Other architectures stop with an explicit error.
Installer downloads require access to GitHub and the official template distribution.

## Settings and task selection

Open **Settings → Nuclei web assessment** (Turkish: **Ayarlar → Nuclei web zafiyet
taraması**). Configure the executable path, managed template directory, additional
local template paths and public GitHub repository URLs. Paths are on the Cumo
server, not on the browser's computer. Each additional path can name a template
file or directory. Paths are passed as separate process arguments, never shell text.

Nuclei is selected by default for new tasks. The new-task checkbox can disable it
independently of built-in vulnerability analysis and credential auditing. Historical
and imported tasks do not silently acquire executable configuration. Each new task
snapshots the saved configuration. A rerun keeps this snapshot. Imported results
retain evidence and statistics but discard executable configuration; create a new
scan to run Nuclei with local settings.

After service identification and web capture, Cumo submits deduplicated, observed
HTTP/HTTPS endpoints to Nuclei. All eligible severities and applicable HTTP/TLS
templates are considered, without individual rule selection. Template paths can
probe other paths on a discovered web origin; the target URL is the starting input,
not a URL-path sandbox. Nuclei's default template exclusions still apply.

Balanced defaults: 100 requests/second, 25 concurrent templates, 25 hosts per
template (bulk), 7-second request timeout, one retry, skip a host after 15
errors, 2 MiB response-read limit, 60-minute total wall-clock deadline. A **Fast**
UI preset raises rate/concurrency/bulk and uses zero retries with a shorter
timeout; it does not enable OAST, unsigned templates, DAST or headless. Settings
expose these knobs within fixed bounds. The deadline includes paused time.

Cumo always passes `-nh` (no httpx) because targets are already observed HTTP(S)
pages, and `-dr` (disable redirects) to keep follow-on requests on-scope. DoS and
brute-force tags stay excluded; fuzz tags stay excluded unless DAST is enabled.

Advanced options are explicit:

- Headless browser templates use an installed Chrome/Chromium, with two concurrent
  browser templates/hosts. No automatic browser download is requested.
- DAST/fuzzing enables Nuclei's `-dast` mode.
- OAST enables Interactsh callbacks only when an explicit Interactsh server URL is
  configured (`-iserver`). The public Interactsh service is never selected by
  default; OAST stays off unless both the checkbox and server URL are set.
- Minimum template severity (`info` by default) maps to Nuclei's `-severity` filter
  so operators can drop noisy info/low template matches before execution.
- Unsigned local/community templates can be enabled explicitly. By default,
  `-dut` rejects unsigned or signature-mismatched templates.

Code, JavaScript, file, raw network/DNS/workflow template execution, DoS and
brute-force tags are not enabled by this web integration. Arbitrary CLI fragments,
cloud upload, custom authentication headers and engine self-update from the UI are
not implemented. There is no claim that every Nuclei feature or every public
repository is supported. Templates are trusted executable scanning definitions:
protocol/tag filters and output scope validation are not an operating-system
sandbox for a custom engine or malicious templates. HTTP redirects are disabled.

## Template updates

Save settings, stop queued/active scans, then click **Update official and community
templates**. The panel polls status every two seconds without replacing edited
form fields. It shows phases, a bounded event log, errors and the last successful
update time. The button downloads the complete official collection and the latest
default branch of each configured public GitHub repository. There is no universal
catalog of all open-source rules; additional providers can be maintained locally
and referenced through additional paths. Private repositories and Git credentials
are not supported by this updater.

Downloads are staged on the destination filesystem. Existing nonempty directories
must have a Cumo management marker; custom template directories are not overwritten.
Official HTTP templates must exist before activation. Community clones use HTTPS,
no credential prompts, no hooks, no submodule execution and no local-file Git
transport. Failed downloads retain the previous catalog. The application uses Linux
`RENAME_EXCHANGE` for atomic activation of an existing catalog; filesystems without
that support fail without replacing the previous directory. Installer activation
uses a separate backup/restore sequence for command failures. Additional template
paths are never updated or deleted.

Runtime updates and Cumo scans cannot overlap. External modifications by other
programs are not locked. A scan records the managed catalog update timestamp;
configuration changes, partial reports or different catalog timestamps prevent
misleading absence comparisons. Changes to external local templates are not versioned.

## Evidence, progress and failure handling

Task details and the live task log show requests, matches, templates, engine errors
and progress, including the **last matched template id** (and host when present) as
matches arrive. Nuclei does not stream “currently executing template” in JSONL stats
mode; the last match is the live signal operators can follow. The Settings update
panel lists configured community repositories and additional local paths with
on-disk presence. Pause/resume signal the Cumo-owned process group; stop/deadline kills
and reaps that group. Stdout/stderr are drained concurrently through a bounded
queue; individual records are capped at 256 KiB. Child environment/config/cache
are isolated from ambient Nuclei profiles and credentials.

JSONL matches are validated against discovered web origins and classified in
**Findings & exposure** as `nuclei_template_match` / `template_match`. They include
severity, template/matcher identity, endpoint, available CVE/CVSS and advisory links.
Duplicate identities are collapsed. They are observations requiring review, not
unconditional claims of exploitability. Raw requests/responses, extracted values,
query strings and curl commands from result output are not retained in findings.
Credential validation still has its separate Accounts workflow.

Missing dependencies, nonzero exits, oversized output and deadlines are explicit
failures with partial evidence retained. Warnings/errors, rejected records, missing
statistics or zero executed requests produce a partial Nuclei report, even after
exit code zero. Zero web targets is reported separately. Diagnostic text is not
stored because it can contain sensitive URLs; bounded phase/counter logs are kept.
HTML/PDF task sections include the Nuclei report and findings.

## Validation and local reproduction

- Six Rust integration/fixture tests cover arguments, bounds, HTTP/TLS origin
  checks, redaction, deduplication, output limits, cancellation/deadline, both pipes,
  update rollback/activation, default task snapshots, imports and partial results.
- A comparison regression covers disabled/partial Nuclei and catalog changes.
- UI contracts cover settings, default-on selection, translations, status and escaping.
- The actual official v3.11.1 Linux amd64 binary was checksum-verified and identified
  as static. Its CLI options and a synthetic template validated offline.
- The local HTTP end-to-end test is blocked in this environment by socket EPERM.
  Full official/community downloads, privileged installation, headless, OAST and
  real target matching were not validated here.

```sh
cargo test --locked nuclei::tests
node tests/ui_contract.cjs
python3 tests/nuclei_smoke.py /usr/local/cumo/nuclei/nuclei
# On a machine that permits local sockets; synthetic loopback fixture only:
python3 tests/nuclei_smoke.py /usr/local/cumo/nuclei/nuclei --loopback
./install.sh --dry-run --no-system-packages
```

Primary references: [Nuclei CLI](https://github.com/projectdiscovery/nuclei),
[official releases](https://github.com/projectdiscovery/nuclei/releases),
[official templates](https://github.com/projectdiscovery/nuclei-templates),
[v3.11.1 result schema](https://github.com/projectdiscovery/nuclei/blob/v3.11.1/pkg/output/output.go).
