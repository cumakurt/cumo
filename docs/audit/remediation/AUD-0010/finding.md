# AUD-0010 Round8 current verification — 2026-11-13

[DOĞRULANDI] Current lifecycle: fix_proposed. Current verification: ../../artifacts/round8-20261113/verification-matrix.json. Earlier snippets/line numbers below describe saved pre-fix or original finding evidence, not necessarily current code. No new finding or product edit this round.

## Historical package retained

# AUD-0010 — provider credential export boundary

[DOĞRULANDI] Phase1; S-03/S-07; P1; confidence DOĞRULANDI; effortS; automationB; attempts2/3. fix_proposed, not verified_closed.

[DOĞRULANDI] Original source: src/report.rs:1034–1041 and src/api.rs:1985; provider field declaration src/advanced.rs:169 explicitly says not retained in exports. Saved dirty baselines ../../artifacts/round4-20261113/src__report.rs.before, src__api.rs.before and src__advanced.rs.before. ≤10-line original evidence:

```rust
fn advanced_report_config(options: &crate::advanced::Options) -> String {
    let mut value = serde_json::to_value(options).unwrap_or_default();
    if let Some(web_scanner) = value.get_mut("web_scanner") {
        sanitize_web_scanner_value(web_scanner);
    }
    serde_json::to_string_pretty(&value).unwrap_or_default()
}
```

[DOĞRULANDI] Description: The typed external_service_api_key, documented as excluded from exports, is serialized unchanged in advanced configuration. Valid synthetic provider Options reach HTML technical reports, versioned task JSON and the PDF derived from HTML. Actual pre-fix source replay fails3 current regression assertions; original PDF text extraction independently demonstrates the canary while ordinary task/provider text remains live. Impact: A configured provider credential can be unintentionally distributed to recipients of exported assessments/task files. Requires a nonempty configured key and an export action; this is not a demonstrated remote unauthenticated read or arbitrary secret classifier.

[DOĞRULANDI] Reproduce: Use the recorded isolated build/run arrays in provider-original-build.log and provider-original-replay.log. Snapshot original production sources from saved dirty baselines and insert identical current tests with extended_checks enabled and Options::validate positive control. Synthetic task has a provider key, ordinary endpoint and active provider configuration. Call real html_report and api::dispatch(GET /api/export). Ordinary data and unchanged live credentials are positive controls; canary absence fails on original output. Run pdf-original.log fixture: generate PDF with actual report::pdf_report, extract locally using pdftotext, observe live ordinary task/config text and provider_key_leaked=true. Actual commands, child exits and raw outputs: ../../artifacts/round4-20261113/checks.json. No external request or real credential was used; only owned synthetic task/provider fixtures.

[DOĞRULANDI] Root cause: General serialization was used as the public advanced-configuration projection. Password/session/web-fixture sanitization did not classify the distinct provider API key field. Small fix: Add advanced::redact_export_secrets and apply it to advanced_report_config and /api/export. Keep external_service_api_key present as an empty string so exported task schema remains compatible. No live Options, on-disk/backup encoding, state endpoints, auth/scope controls or migrations are changed. Three changed source files; exact reviewable patch ../../artifacts/round4-20261113/audit-only.diff. All original assertions/user source edits preserved. An alternative skip_serializing/persistence change was not applied because this finding is at the export boundary; changing live/storage policy would broaden scope. Initial proposed field removal protected secrets but failed a new schema-preservation test; blanking the known string preserves existing ordinary fields and decode compatibility. No unsafe opt-out flag was added.

[DOĞRULANDI] Permanent regressions: report::tests::{provider_key_is_omitted_from_html_configuration,provider_key_is_omitted_from_json_export,provider_export_preserves_schema_and_decodes_without_credentials}; audit-only provider_pdf_text_contains_no_api_key. Initial source canary tests failed2/2; the early fixture lacked explicit extended_checks validation, so final reachable-configuration proof uses a corrected valid fixture and original-source replay:3 tests actually fail. Three final tests pass, checking ordinary data, every nonsecret option, schema/decode and unchanged in-memory key. Original production plus identical final regressions is built in a temporary copy; working-tree source was never reverted.

[DOĞRULANDI] Different downstream verification method: actual PDF → local pdftotext. Original1 test fails with provider_key_leaked=true and valid ordinary data; fixed1 passes with provider_key_leaked=false and the same live controls. Outputs ../../artifacts/round4-20261113/provider-original.pdf(.txt) and provider-fixed.pdf(.txt); test source pdf-secret-variant.rs, commands pdf-original.log/pdf-fixed.log. This is separately executed same-session verification, not an independent external fresh audit. No absence claim from unread compressed PDF bytes.

[DOĞRULANDI] Final complete offline isolated Rust3126/0/87 and dev5/5; Clippy -D warnings/fmt/diff pass. Current-code oracle50/50 expected decisions across10 unchanged synthetic fixtures, five repeats; TPR/FPR/precision delta0 only within this narrow set. CSV10 actual encoder variants/full download and UI183 empty/populated-view contract pass; these are not spreadsheet-execution, full WCAG or exploit/class precision. Narrow source SAST still56 review hints and3 existing masked secret alerts; no clean universal SAST/SCA gate claimed.

[DOĞRULANAMADI] Remaining risk: Existing saved exports are not retroactively rewritten. Authorized state/persistence/encrypted-backup policy and arbitrary secrets in free text were not changed or comprehensively assessed. Exported provider configurations require the credential supplied again for later execution. Full independent V1–V9/CI/class benchmark gates remain incomplete. Prior exported files/keys require owner assessment; no user file cleanup/key rotation/external contact performed. Formal V1–V9/hosted CI/full acceptance remains pending. Decision local successful; overall INCONCLUSIVE. Rollback only this saved audit diff, preserving prior user work; it reintroduces the demonstrated leak and is not executed. No commit/merge/deployment.
