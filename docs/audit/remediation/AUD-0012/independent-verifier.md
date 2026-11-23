# AUD-0012 — Independent verification of the workspace-projection fix

- Date: 2026-11-14
- Verifier: independent adversarial pass (no product-code edits)
- Repo: `/depo/cuma/projelerim/cumo` (HEAD `cf7155f`, fix present only as uncommitted working-tree changes)
- Scope: `Advanced::Options::external_service_api_key` disclosed by `workspace_task_value_page`, i.e. `/api/state`, `/api/state?view=workspace`, `/api/tasks/{id}/workspace` (the GUI data source)

## V1 — Fix location and shape (confirmed)

`src/api.rs:2665-2670`, immediately after the `http_proxy` masking inside
`workspace_task_value_page`:

```rust
    // Workspace projections are read-only views served without the mutation token.
    // Provider credentials remain in the live runtime configuration and encrypted
    // backups; they must never be echoed back to any workspace reader.
    if let Some(advanced) = value.get_mut("advanced") {
        crate::advanced::redact_export_secrets(advanced);
    }
    if let Some(page) = page {
        apply_workspace_page(&mut value, page);
    }
```

- `workspace_task_value_page` is the single source for `/api/state`,
  `/api/state?view=workspace` (`src/api.rs:1893`) and `/api/tasks/{id}/workspace`
  (`src/api.rs:1693`).
- Redaction runs **before** `apply_workspace_page`, so pagination cannot
  reintroduce the field; the result object is the one that is returned.
- `workspace_summary_task_value` (`src/api.rs:2553`) never copies `advanced` at all.

## V2 — Claimed regression test on current source (passes)

```
$ cargo test --bin cumo api::tests::workspace_state_omits_provider_credentials_but_keeps_other_advanced_options -- --exact --nocapture --test-threads=1
test api::tests::workspace_state_omits_provider_credentials_but_keeps_other_advanced_options ... ok
test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 3213 filtered out; finished in 0.06s
```

The test covers `/api/state`, `/api/state?view=workspace`,
`/api/tasks/{id}/workspace` and `?offset=0&limit=1`, asserts the canary is
absent from the serialized response, asserts non-secret options survive, and
asserts the summary view has no `advanced` object.

## V3 — Mutation / fault injection (test is causally tied to the fix)

Performed only in a throwaway copy (`/tmp/opencode/aud0012`,
`CARGO_TARGET_DIR=/tmp/opencode/aud0012-target`). Only the four-line redaction
block above was deleted; the rest of the file was byte-identical.

```
$ diff -u /depo/cuma/projelerim/cumo/src/api.rs src/api.rs
@@ -2662,12 +2662,6 @@
     if let Some(proxy) = value.get("http_proxy").and_then(|v| v.as_str()) {
         value["http_proxy"] = json!(crate::net_policy::redact_http_proxy(proxy));
     }
-    // Workspace projections are read-only views served without the mutation token.
-    // Provider credentials remain in the live runtime configuration and encrypted
-    // backups; they must never be echoed back to any workspace reader.
-    if let Some(advanced) = value.get_mut("advanced") {
-        crate::advanced::redact_export_secrets(advanced);
-    }
     if let Some(page) = page {
         apply_workspace_page(&mut value, page);
     }

$ CARGO_TARGET_DIR=/tmp/opencode/aud0012-target cargo test --bin cumo api::tests::workspace_state_omits_provider_credentials_but_keeps_other_advanced_options -- --exact --nocapture --test-threads=1
test api::tests::workspace_state_omits_provider_credentials_but_keeps_other_advanced_options ...
thread '...' panicked at src/api.rs:3312:13:
/api/state disclosed the configured provider credential
test result: FAILED. 0 passed; 1 failed; 0 ignored; 0 measured; 3213 filtered out
```

The real repository was never reverted.

## V4 — Root cause addressed

Root cause was the workspace projection serializing a whole `Task` and only
masking `http_proxy`. The fix applies the same credential classifier used by
AUD-0010 at that single projection function, after the whole-task
serialization and before pagination. Because `Task` has exactly one `advanced`
field (`src/model.rs:449`) with the serialized name
`external_service_api_key`, one top-level match covers the leak. No change is
made to live state, disk persistence or encrypted backups, so scans that use
the provider keep working.

## V5 — Bypass hunt (whole-`Task`/`Workspace` serializers)

Enumeration:

```
$ grep -rn "to_value(task\|to_value(&task\|to_value(&db.workspace\|json!(task)\|json!(db.workspace" src/
```

Non-test hits: `src/api.rs:1985` (`/api/export`, redacted) and
`src/api.rs:2602` (`workspace_task_value_page`, redacted). Everything else is
inside `#[cfg(test)]` modules. Additional explicit checks:

- `main.rs:834-841` calls `api::dispatch` and only adds workspace metadata
  (`id`/`name`/`slug`); it never re-serializes tasks.
- `engine::resolve` (`src/engine.rs:126-153`) turns the `X-Cumo-Workspace`
  header or `?workspace=` into a *store selection*; the response is then built
  by the same `api::dispatch`.
- `task_log::reply` (`src/task_log.rs:28-36`) returns a whitelist (id, name,
  status, counters, nuclei report) with no `advanced`.
- Provider errors (`src/native_external_contract.rs:135-196`) never include the
  key; they only quote HTTP status / generic transport failures, so `task.error`
  and workspace events cannot carry it.

Adversarial probe compiled **only in the sandbox copy** (not added to the repo):
two completed tasks with canary keys, 17 API paths, plus 5 HTML template
variants, plus an in-memory control:

```
$ CARGO_TARGET_DIR=/tmp/opencode/aud0012-target cargo test --bin cumo api::verifier_probe::verifier_scans_every_workspace_read_path_for_provider_key -- --exact --nocapture --test-threads=1
test api::verifier_probe::verifier_scans_every_workspace_read_path_for_provider_key ... ok
test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 3214 filtered out
```

The probe fails (`probe failures: [...]`) if any of the 22 responses contains
the canary, and it also fails if `/api/export`, `/api/state` or the default /
technical HTML lose `external_service_queries` / `external_service_endpoint`,
or if the live key disappears.

## V6 — Neighbouring suites

```
$ cargo test --bin cumo api::tests -- --test-threads=4
test result: ok. 72 passed; 0 failed; 0 ignored; 0 measured; 3142 filtered out; finished in 1.75s

$ cargo test --bin cumo report::tests -- --test-threads=4
test result: ok. 18 passed; 0 failed; 0 ignored; 0 measured; 3196 filtered out; finished in 1.07s
```

## V7 — Test integrity

- The regression is new (`git show HEAD:src/api.rs | grep -c workspace_state_omits_provider` → `0`),
  uses a distinctive canary, and is not `#[ignore]`d.
- It asserts both directions: canary absence on four read paths (including the
  paged variant), positive retention of `external_service_queries` and
  `external_service_endpoint`, absence of an `advanced` object in the summary
  view, and the live in-memory key still present.
- No deletions exist in `git diff src/api.rs` (`grep '^-'` returns nothing), so
  no assertion or fixture was weakened to make the fix pass.

## V8 — Positive controls (redaction is selective, live state preserved)

Probe assertions that passed:

- `/api/state` and `/api/tasks/{id}/workspace`: `advanced.external_service_queries == true`
  and `advanced.external_service_endpoint == "http://127.0.0.1/provider/{ip}"`.
- `/api/export`: key is `""` while the same two fields remain.
- After all 22 responses, `store.workspace.tasks[0].advanced.external_service_api_key`
  still equals `VERIFIER-CANARY-KEY-9f3a` — the live runtime configuration keeps
  the credential, so authorized scans are unaffected.
- Real `pdf_report` + `pdftotext` on the sandbox fixture: canary count `0`,
  endpoint count `1`, "Advanced discovery options" present (not an empty render).

## V9 — Endpoint leak / no-leak table

| Endpoint | Leak? | Why |
| --- | --- | --- |
| `GET /api/state` | No | `workspace_task_value_page` redacts `advanced` before return |
| `GET /api/state?view=workspace` | No | Same function, `preview=true`; redaction is after serialization |
| `GET /api/state?view=summary` | No | Summary whitelist has no `advanced` member |
| `GET /api/state/revision` | No | Counts only |
| `GET /api/tasks/{id}/workspace` | No | Same projection |
| `GET /api/tasks/{id}/workspace?offset=0&limit=1` | No | Pagination applied after redaction |
| `GET /api/tasks/{id}/logs` | No | `task_log::reply` whitelist |
| `GET /api/export` | No | AUD-0010 redaction at the export boundary |
| `GET /api/export/sarif`, `/api/export/sarif/{id}` | No | SARIF projection has no `advanced` |
| `GET /api/tasks/compare` | No | `ScanComparison` struct fields only |
| `GET /api/tasks/remediation` | No | Remediation classification only |
| `GET /api/assurance` | No | `assurance::snapshot(&Workspace)`; no `task.advanced` |
| `GET /api/operations` | No | `operations::snapshot` cases/certificates; no `task.advanced` |
| `GET /api/report/{developer,executive,compliance}` | No | `render_scope` documents; technical config redacted |
| `GET /api/report.html` (5 templates) | No | Redacted config; executive/remediation/web omit it |
| `GET /api/report.pdf` | No | Same HTML string into `chromium::render_pdf` |
| `POST /api/tasks` / task commands | No | Return `{"id":...}` / `{"ok":true}` |
| `POST /api/backups/preview` | No (encrypted by design) | Counts/hash only; AES-256-GCM backup intentionally retains secrets |
| `X-Cumo-Workspace` header / `?workspace=` | No | Store selector only; same `api::dispatch` serializer |

## Caveats

- Fixes and tests are uncommitted (`HEAD` is clean of them); this verifies the
  working tree, not a commit or CI run.
- The header/query workspace selector was code-inspected, not exercised over a
  live HTTP socket; it selects the store and cannot change the projection.
- Pre-existing exports/logs created before the fix are not rewritten and any
  credential already distributed requires rotation; out of fix scope.
- `GET /api/report.pdf` was verified end-to-end only in the sandbox fixture
  (real chromium + pdftotext); the in-repo PDF test also passed within
  `report::tests`.

## V9 verdict

**PASS** — the provider key no longer appears in any workspace projection
(including the paged and `X-Cumo-Workspace` variants), the regression fails when
the four-line redaction block is removed, ordinary advanced options and the live
credential are both preserved, and no other whole-task serializer exists.
