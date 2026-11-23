# AUD-0009 Round8 current verification — 2026-11-13

[DOĞRULANDI] Current lifecycle: fix_proposed. Current verification: ../../artifacts/round8-20261113/verification-matrix.json. Earlier snippets/line numbers below describe saved pre-fix or original finding evidence, not necessarily current code. No new finding or product edit this round.

## Historical package retained

# AUD-0009 — browser fixture contract repair

[DOĞRULANDI] Phase9, T-01, P3, confidence DOĞRULANDI, effortS, automationA, attempts2/3. Status fix_proposed; no formal closure. This is test quality, not a product vulnerability.

[DOĞRULANDI] Original locations: tests/native_target_planner_browser.cjs:29–37 and tests/native_inventory_options_browser.cjs:26–51. Original snapshots: ../../artifacts/round3-20261113/tests__native_target_planner_browser.cjs.before and tests__native_inventory_options_browser.cjs.before. Short evidence:

```js
const result=nativeScanOptions(new FormData(form));
```

[DOĞRULANDI] Description/impact: Planner fixture marks initially disabled options without audit prerequisites and uses raw FormData instead of production scanFormData, so its first inventory assertion fails before later planner checks execute. A nearby inventory-options fixture selects gated inventory before enabling audit, clears factory defaults too late and selects UDP children before UDP, causing an actual timeout. Valid-context diagnostic shows product gating/serialization works; this is a test fixture defect, not a demonstrated valid-UI vulnerability. Two offline browser contracts fail for invalid setup and cannot reach their later serialization, planner, defensive-submit and error-rendering assertions. Disabling product prerequisites to satisfy them would be an incorrect repair.

[DOĞRULANDI] Reproduction: Run tests/native_target_planner_browser.cjs using the recorded owned namespace and Playwright: selected SMB/OMP fields return false because audit is absent and raw FormData excludes disabled controls; actual assertion exit1. Run original tests/native_inventory_options_browser.cjs: checking gated SMB service inventory before enabling audit times out, exit1. Independent diagnostic reviewer/diagnostic.cjs verifies valid audit/custom-account context produces all4 inventory positives; absent/revoked audit keeps all4 false. Real command arrays and child exits: ../../artifacts/round3-20261113/checks.json.

[DOĞRULANDI] Root cause: Fixtures were not aligned with the existing dependency-lock contract: prerequisites must be supplied before dependents, and locked checked prerequisites must use production scanFormData. The original invalid factory-default test depended on reaching a checkbox state the UI now prevents.

[DOĞRULANDI] Change: Planner supplies and restores audit/custom-account context, refreshes dependencies, uses scanFormData and adds8 absent/revoked-audit checks. Inventory fixture enables audit and clears factory defaults before inventory selection, enables UDP before UDP children, retains the original defensive-submit negative case via explicit owned DOM-state tampering and restoration, and adds an audit-enabled positive assertion across4 task cases. No production code changed. Saved dirty-baseline diff: ../../artifacts/round3-20261113/audit-only.diff. Changed files: tests/native_target_planner_browser.cjs, tests/native_inventory_options_browser.cjs. Existing assertion source lines are byte-identical and in the same relative order: ../../artifacts/round3-20261113/assertion-preservation.json. No expected value/threshold/GT label, product gate or suppression changed; setup now meets the original documented prerequisite contract. The explicit invalid-state injection is confined to the mocked test page and must still be rejected with no task POST; it does not disable a product guard.

[DOĞRULANDI] RED planner exit1 / GREEN0: ../../artifacts/round3-20261113/native-planner-red.log and native-planner-green.log. RED inventory timeout exit1 / GREEN0: inventory-options.log and inventory-options-final.log. Saved original planner bytes replayed after correction still fail the same assertion: native-planner-original-replay.log. Existing scan-selection, scan-focus and both syntax/diff checks pass. Additional8 absent/revoked checks and4 posted-audit positive checks run; ordinary/default and all original negative submit/error assertions remain.

[DOĞRULANDI] Separate reviewer diagnostics/proposed planner fixture pass, with all original assertions retained. Reviewer inventory proposal stopped at a UDP prerequisite and the agent hit a usage limit; no completed independent inventory verdict is claimed. Parent moved UDP setup before dependent flags and ran all4 inventory scenarios to GREEN. No claim of external independent verification.

[DOĞRULANDI] No production/Rust/dependency changes this round: source-preservation.json proves every pre-round source hash unchanged except these two tests. Previous complete Rust3123/0/87 +dev5/5, Clippy and synthetic oracle results are retained historical evidence, not rerun this round. A new broad Rust/benchmark run was unnecessary for fixture-only edits and is not presented as executed. Relevant browser tests actually ran.

[DOĞRULANAMADI] Remaining risk: Only two demonstrated fixture paths repaired. Whole frontend suite/hosted CI and complete T-01 coverage remain unverified. One reviewer completed planner diagnostics/proposal but hit usage limit during adjacent inventory work; its incomplete inventory attempt is not an independent GREEN verdict. Full plan/CI/release acceptance and independent closure remain incomplete. Rollback only the saved test diff, preserving prior user changes; it reintroduces broken fixture setup and is not performed. No commit, merge, deploy, external request or actual scan worker.
