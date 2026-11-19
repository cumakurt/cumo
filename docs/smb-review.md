# SMB review

Open **Investigate → SMB review**. The recorded posture view filters saved SMB negotiation observations by IP, subnet or source scan. A blank scope includes every recorded endpoint. The latest recorded check for each endpoint is shown unless a source scan is selected. A timeout or an unassessed negotiation does not establish that a protocol or dialect is disabled.

The SMB posture report is available in HTML, CSV and JSON from this page. It records the source scan and endpoint, dialect observations, advertised capabilities and signing evidence. Active Directory assessments have their own report history and exports under **Active Directory scan**.

## Inspect selected local files

Choose up to 20 UTF-8 text files, with at most 256 KiB per file and 1 MiB across the batch. Enter a literal phrase for case-insensitive matching, or a comma-separated extension list such as `txt, .log, csv` to restrict the selection. Advanced settings let you include any combination of the three default marker categories. The categories count private-key labels, credential field labels and contact field labels. They are indicators that can also match sample data.

The Rust service processes the submitted files in memory. The page and its separate downloadable JSON summary contain filenames and counts. The feature does not save file contents, excerpts or matched values.

## Integration scope

Jesur separates its connection pool in `core/connection.py`, directory walking in `core/scanner.py` and `core/process_scanner.py`, collection budgets in `core/budget.py`, file analysis in `core/analyzer.py` and output generation in `reporting`. Cumo implements the supported workflows independently.

- `src/smb_posture.rs` projects the recorded negotiation rows by workspace, scope and source task. Selection never infers a verified SMB service solely from its port.
- `src/smb_local_review.rs` validates the supplied filenames, extensions, category identifiers and byte budgets. It performs literal matching and records category counts without extracting matching values.
- `ui/smb-review.js` renders the two workflows and generates reports from their returned snapshots. Jesur's evidence manifests apply to retained downloads, while Cumo's local review reports aggregate counts.

Remote share enumeration, file retrieval, guest sessions, NTLM hash authentication and document/archive extraction are outside this scope.

## API

- `POST /api/smb/posture` accepts an optional `scope` string and `task_id`. It reads recorded observations from the selected workspace.
- `POST /api/smb/local-review` accepts `files` as `{name, text}` entries, plus optional `keyword`, `extensions` and `categories`. The supported categories are `private_key_labels`, `credential_field_labels` and `contact_field_labels`. An omitted category list selects all three. An empty list turns marker classification off.
