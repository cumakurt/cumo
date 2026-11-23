# AUD-0007 Round8 current verification — 2026-11-13

[DOĞRULANDI] Current lifecycle: fix_proposed. Current verification: ../../artifacts/round8-20261113/verification-matrix.json. Earlier snippets/line numbers below describe saved pre-fix or original finding evidence, not necessarily current code. No new finding or product edit this round.

## Historical package retained

# AUD-0007 — confirmed finding and fix, 2026-11-13

[DOĞRULANDI] Phase1; controls S-01, S-06, S-16; P1; confidence DOĞRULANDI; effortS; automationB; attempt1/3. Status fix_proposed, not verified_closed.

[DOĞRULANDI] Location before fix: src/web.rs:182; exact saved source ../../artifacts/followup-20261113/src__web.rs.before. Evidence (abridged, ≤10 lines):

```text
let mut command = Command::new("curl");
resolve_target(&mut command, host, address);
command.args([
    "--disable",
    "--silent",
    "--show-error",
    "--head",
    "--http1.1",
]);
```

[DOĞRULANDI] Description: On hostname targets, discover/http_get prepend --resolve before --disable, so real curl reads default .curlrc. Both probes sent an extra request to an unselected owned loopback origin from an ambient url entry; the selected request remained live. IPv4-literal positive control sent no extra request. Three adjacent feed/enrichment constructors omitted --disable entirely; actual mocked function calls captured their first arguments and failed the same invariant.

[DOĞRULANDI] Impact: Operator target selection can be expanded by pre-existing local curl configuration. Requires ambient local curlrc configuration; remote page write access to that file or remote code execution is not established. All demonstrated requests were owned loopback fixtures.

[DOĞRULANDI] Reproduction: Use the recorded isolated cargo command in artifacts/followup-20261113/curlrc-red.log with the pre-fix src/web.rs snapshot and permanent curlrc_tests.rs. Tests set a temporary CURL_HOME only in a subprocess; default curlrc contains a second owned loopback URL and synthetic header. Observe selected_requests=1 and ambient_extra_requests=1 for localhost in both real probe tests, then exit101. Compare three mocked optional transport tests in curl-variants-red.log: production functions execute a fake curl, never official services; initial argv lacks leading --disable.

[DOĞRULANDI] Root cause: curl only suppresses its default config when --disable is the first argument. DNS pinning flags were added before it in two probes; three optional constructors lacked it.

[DOĞRULANDI] Applied correction: Move --disable before resolve_target in two probes; add it first in EPSS/intelligence/enrichment. Existing correctly ordered auth/OSV/NVD/webhook constructors preserved. Changed files: src/web.rs, src/web/curlrc_tests.rs, src/main.rs, src/curl_config_tests.rs, src/epss.rs, src/vuln_intel.rs, src/integrations.rs. Regression: web::curlrc_tests::{discovery_ignores_ambient_curlrc_for_names_and_addresses,exposure_get_ignores_ambient_curlrc_for_names_and_addresses}; curl_config_tests::*. RED: ../../artifacts/followup-20261113/curlrc-red.log; GREEN: ../../artifacts/followup-20261113/curlrc-green.log. Actual commands/child statuses: ../../artifacts/followup-20261113/checks.json. Positive controls remain enabled; a missing runtime is not counted as a pass.

[DOĞRULANDI] Full offline isolated suite3123/0/87 plus dev5/0; Clippy/fmt/diff check pass. Benchmark delta ../../benchmarks/oracle-delta.json is narrow and excludes general exploit accuracy; no full CI gate claimed. Patch against dirty user baseline ../../artifacts/followup-20261113/audit-only.diff; source preservation/hash records in the same directory. Existing test expectations, fixtures and ground truth preserved. No commit, merge or deployment.

[DOĞRULANAMADI] Remaining risk: Existing user curl defaults intentionally no longer affect these operations. Live official feed/FOFA requests were not made; adjacent constructors have hermetic argument/response controls. This does not establish universal scope/redirect/egress correctness. Complete independent V1–V9 is not established; verdict INCONCLUSIVE. Rollback must reverse only this audit diff and its new tests, preserving user changes; it restores the demonstrated defect and is not performed. No opt-out flag was added to re-enable unsafe default curl configuration. No external acceptance was invented. Full run covers all semantic changes; one final formatting-only array collapse is separately bound by format-only-proof.json and passing targeted tests/Clippy.
