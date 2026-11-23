# AUD-0010 — Independent verification of the export-boundary fix

- Date: 2026-11-14
- Verifier: independent adversarial pass (no product-code edits)
- Repo: `/depo/cuma/projelerim/cumo` (HEAD `cf7155f`, fix present only as uncommitted working-tree changes)
- Scope: `Advanced::Options::external_service_api_key` escaping into HTML/PDF report configuration and the versioned task JSON export (`GET /api/export`)

## V1 — Fix location and shape (confirmed)

```
$ grep -rn "redact_export_secrets" src/
src/api.rs:1987:                            crate::advanced::redact_export_secrets(advanced);
src/api.rs:2669:        crate::advanced::redact_export_secrets(advanced);
src/advanced.rs:321:pub(crate) fn redact_export_secrets(value: &mut serde_json::Value) {
src/report.rs:1036:    crate::advanced::redact_export_secrets(&mut value);
```

Helper (`src/advanced.rs:321-325`) replaces only the top-level
`external_service_api_key` member with `""`, leaving the field present so the
exported schema still decodes.

Call sites relevant to this finding:

- `src/report.rs:1034-1041` — `advanced_report_config`, used at `src/report.rs:1905`
  for the "Advanced discovery options" table cell in HTML. `pdf_report`
  (`src/report.rs:64-71`) renders the *same* HTML string through
  `crate::chromium::render_pdf`, so there is no separate PDF serializer.
- `src/api.rs:1985-1994` — `GET /api/export`, immediately after serializing each
  task and before the `http_proxy` redaction.

Note: `git show HEAD:src/report.rs | grep -c provider_key_is_omitted` → `0`, so
the helper, call sites and regressions are all uncommitted. The evaluation is of
the working tree.

## V2 — Claimed regression tests on current source (all pass)

```
$ cargo test --bin cumo report::tests::provider_key_is_omitted_from_html_configuration -- --exact --nocapture --test-threads=1
test report::tests::provider_key_is_omitted_from_html_configuration ... ok
test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 3213 filtered out; finished in 0.05s

$ cargo test --bin cumo report::tests::provider_key_is_omitted_from_json_export -- --exact --nocapture --test-threads=1
test report::tests::provider_key_is_omitted_from_json_export ... ok
test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 3213 filtered out; finished in 0.05s

$ cargo test --bin cumo report::tests::provider_export_preserves_schema_and_decodes_without_credentials -- --exact --nocapture --test-threads=1
test report::tests::provider_export_preserves_schema_and_decodes_without_credentials ... ok
test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 3213 filtered out; finished in 0.05s
```

The third test additionally proves schema preservation: the export decodes into
`Task`, passes `advanced::validate`, and every non-secret option equals the live
serialization with only the credential blanked.

## V3 — Mutation / fault injection (tests are causally tied to the fix)

Performed only in a throwaway copy (`rsync --exclude target --exclude .git` to
`/tmp/opencode/aud0012`, `CARGO_TARGET_DIR=/tmp/opencode/aud0012-target`).
The real repository was never reverted.

Removing only `crate::advanced::redact_export_secrets(&mut value);` from
`advanced_report_config`:

```
test report::tests::provider_export_preserves_schema_and_decodes_without_credentials ... ok
test report::tests::provider_key_is_omitted_from_html_configuration ... FAILED
test report::tests::provider_key_is_omitted_from_json_export ... ok
test result: FAILED. 2 passed; 1 failed; 0 ignored; 0 measured; 3212 filtered out
  panicked at src/report.rs:2227:9
```

(Expected: the JSON-export test does not traverse the HTML renderer.)

Removing only the `advanced` redaction inside `GET /api/export`
(`src/api.rs`, export arm):

```
test report::tests::provider_export_preserves_schema_and_decodes_without_credentials ... FAILED
test report::tests::provider_key_is_omitted_from_html_configuration ... ok
test report::tests::provider_key_is_omitted_from_json_export ... FAILED
test result: FAILED. 1 passed; 2 failed; 0 ignored; 0 measured; 3212 filtered out
  panicked at src/report.rs:2263:9 and src/report.rs:2252:9
```

Both independently removed call sites produce a red result, and neither test
depends on the other path.

## V4 — Root cause addressed

Root cause was general `serde_json::to_value(...)` used as the operator-facing
projection. The fix classifies the credential field at the serialization
boundary instead of removing it from live state: field name is exactly
`external_service_api_key` (`src/advanced.rs:167-170`, no serde rename), so the
top-level match is complete for this type. Persistence/backup and live values
are intentionally unchanged; no other serializer of `Task.advanced` exists (V5).

## V5 — Bypass hunt (whole-`Task`/`Workspace` serializers)

Enumeration command:

```
$ grep -rn "to_value(task\|to_value(&task\|to_value(&db.workspace\|json!(task)\|json!(db.workspace" src/
```

Non-test hits are only `src/api.rs:1985` (`/api/export`) and `src/api.rs:2602`
(`workspace_task_value_page`); all other hits are assertions inside
`#[cfg(test)]` modules (`assurance_tests.rs`, `operations_tests.rs`,
`task_commands.rs`, `web_coverage.rs`, `web_findings.rs`, `report.rs`,
`surface_api.rs`). There is exactly one HTTP dispatch entry
(`api::dispatch`, reached from `main.rs:resolve_and_dispatch`), so no parallel
response builder exists.

An additional adversarial probe was compiled **only inside the sandbox copy**
(not added to the repo) and exercised 17 API paths plus 5 report templates with
a live canary key in both of two completed tasks:

The module was appended after the repository file was copied, so the only
difference from the repo source is the extra `#[cfg(test)] mod verifier_probe`.

```
$ CARGO_TARGET_DIR=/tmp/opencode/aud0012-target cargo test --bin cumo api::verifier_probe::verifier_scans_every_workspace_read_path_for_provider_key -- --exact --nocapture --test-threads=1
test api::verifier_probe::verifier_scans_every_workspace_read_path_for_provider_key ... ok
test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 3214 filtered out
```

## V6 — Neighbouring suites

```
$ cargo test --bin cumo api::tests -- --test-threads=4
test result: ok. 72 passed; 0 failed; 0 ignored; 0 measured; 3142 filtered out; finished in 1.75s

$ cargo test --bin cumo report::tests -- --test-threads=4
test result: ok. 18 passed; 0 failed; 0 ignored; 0 measured; 3196 filtered out; finished in 1.07s
```

## V7 — Test integrity

- All three regressions are new (`HEAD` contains none), use a distinctive
  canary (`"CANARY" * 4`), and are not `#[ignore]`d.
- Each contains a positive control (report renders the live task; export shows
  the task name and the ordinary provider endpoint) and an in-memory control
  (`external_service_api_key` still equals the canary after the export).
- `git diff src/report.rs | grep '^-'` shows one unrelated deletion (a web
  finding "no finding recorded" table row, replaced by expanded markup), not a
  weakened assertion. No test or ground truth was relaxed.

## V8 — Positive controls (redaction is selective, live state preserved)

From the sandbox probe:

- `/api/export` → `tasks[0].advanced.external_service_api_key == ""`,
  `external_service_queries == true`,
  `external_service_endpoint == "http://127.0.0.1/provider/{ip}"`.
- `/api/state` → same two non-secret fields present.
- After every probe, the live `workspace.tasks[0].advanced.external_service_api_key`
  still equals the canary.
- pdftotext extraction of a real `pdf_report` output: canary count `0`,
  `127.0.0.1/provider` count `1`, `Advanced discovery options` present — so the
  absence is not "everything is empty" and text extraction demonstrably works.

```
$ pdftotext /tmp/cumo-verify-1794681273817568817-3009412-3-v.pdf /tmp/opencode/aud0010-pdf.txt
$ grep -c "VERIFIER-PDF-CANARY" /tmp/opencode/aud0010-pdf.txt   -> 0
$ grep -c "127.0.0.1/provider" /tmp/opencode/aud0010-pdf.txt     -> 1
```

(PDF fixture generated by a second sandbox-only test,
`api::verifier_probe::verifier_pdf_text_has_no_provider_key`, `1 passed;
0 failed; 3215 filtered out`.)

## V9 — Endpoint leak / no-leak table

| Endpoint | Leak? | Why |
| --- | --- | --- |
| `GET /api/export` | No | Explicit `redact_export_secrets` before proxy masking; schema kept |
| `GET /api/report.html` (default, technical) | No | `advanced_report_config` redacts; endpoint text still rendered |
| `GET /api/report.html?template=executive\|remediation\|web` | No | Templates do not emit the advanced config at all |
| `GET /api/report.pdf` | No | `pdf_report` = same HTML string → `chromium::render_pdf`; pdftotext shows 0 canary |
| `GET /api/report/{developer,executive,compliance}` | No | `render_scope` builds documents from findings/assets; no whole-task serialization |
| `GET /api/export/sarif`, `/api/export/sarif/{id}` | No | SARIF projection contains locations/rules only; no `advanced` |
| `GET /api/state`, `?view=workspace` | No | Workspace projection redacts (see AUD-0012) |
| `GET /api/state?view=summary` | No | Summary whitelist has no `advanced` member |
| `GET /api/tasks/{id}/workspace` (`?offset&limit`) | No | Same projection; pagination applied after redaction |
| `GET /api/tasks/{id}/logs` | No | `task_log::reply` whitelists id/name/status/counters only |
| `GET /api/tasks/compare`, `/remediation` | No | `ScanComparison` / remediation structs contain findings deltas only |
| `GET /api/assurance`, `/api/operations` | No | Workspace-level snapshots; no `task.advanced` |
| `POST /api/tasks`, task command actions | No | Return `{"id":...}` / `{"ok":true}` only |
| `POST /api/backups/preview` | No (encrypted by design) | Returns counts/hash; the backup blob is AES-256-GCM and intentionally retains secrets |
| `X-Cumo-Workspace` header / `?workspace=` | No | `engine::resolve` only selects the store; same `api::dispatch` serializer |

Code-only results for rows not exercised by the probe are marked by reasoning:
the only two whole-`Task` serializers both redact, and the remaining endpoints
use explicit field whitelists.

## Caveats

- The fix and tests are uncommitted working-tree changes; nothing was verified
  against a commit or CI gate.
- The `X-Cumo-Workspace` / `?workspace=` variants were code-inspected, not run
  over a live HTTP socket; they cannot alter the response shape.
- Pre-existing exported files and encrypted backups are not retroactively
  rewritten; key rotation for already-exported files remains an owner action.

## V9 verdict

**PASS** — the key is absent from HTML/PDF report configuration and `/api/export`,
the regressions fail when either call site is removed, schema/decode and live
credentials are preserved, and no other read path serializes `Task.advanced`.
