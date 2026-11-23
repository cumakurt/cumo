# AUD-0008 Round8 current verification — 2026-11-13

[DOĞRULANDI] Current lifecycle: fix_proposed. Current verification: ../../artifacts/round8-20261113/verification-matrix.json. Earlier snippets/line numbers below describe saved pre-fix or original finding evidence, not necessarily current code. No new finding or product edit this round.

## Historical package retained

# AUD-0008 — confirmed finding and fix, 2026-11-13

[DOĞRULANDI] Phase5; controls G-20; P3; confidence DOĞRULANDI; effortS; automationA; attempt1/3. Status fix_proposed, not verified_closed.

[DOĞRULANDI] Location before fix: ui/app.js:3276; exact saved source ../../artifacts/followup-20261113/ui__app.js.before. Evidence (abridged, ≤10 lines):

```text
setScanStep(0,false);
initializeNativePreflight(form);
```

[DOĞRULANDI] Description: After opening New Scan, its autofocus input is moved into wizard sections. document.activeElement becomes BODY while the modal and first field remain visible. Desktop keyboard, desktop mouse and mobile keyboard cases reproduce it; a finding dialog receives focus normally and Escape works.

[DOĞRULANDI] Impact: Keyboard users lose the expected initial entry point and must Tab back into the modal. No keyboard deadlock, background-control escape or measured screen-reader impact is established.

[DOĞRULANDI] Reproduction: Run unchanged tests/new_scan_focus_browser.cjs with local Playwright/Chromium in the recorded namespace using the pre-fix app.js asset. The existing finding dialog is a focused positive control. Open New Scan via three activation/viewport cases and wait for visible field/two animation frames. Observe activeTag=BODY, inside=false in all3; security/UI assertion exits1.

[DOĞRULANDI] Root cause: showModal initially focuses the autofocus field; initializeScanFlow reparents it and setScanStep(0,false) skips the focus branch.

[DOĞRULANDI] Applied correction: Restore focus to the existing autofocus element after initializeNativePreflight; no submission, validation, scope, native option or unrelated dialog behavior change. Changed files: ui/app.js, tests/new_scan_focus_browser.cjs. Regression: tests/new_scan_focus_browser.cjs (three activation/viewport cases plus live finding-dialog and Escape controls). RED: ../../artifacts/followup-20261113/scan-focus-red-executed.log; GREEN: ../../artifacts/followup-20261113/scan-focus-green-final.log. Actual commands/child statuses: ../../artifacts/followup-20261113/checks.json. Positive controls remain enabled; a missing runtime is not counted as a pass.

[DOĞRULANDI] Full offline isolated suite3123/0/87 plus dev5/0; Clippy/fmt/diff check pass. Benchmark delta ../../benchmarks/oracle-delta.json is narrow and excludes general exploit accuracy; no full CI gate claimed. Patch against dirty user baseline ../../artifacts/followup-20261113/audit-only.diff; source preservation/hash records in the same directory. Existing test expectations, fixtures and ground truth preserved. No commit, merge or deployment.

[DOĞRULANAMADI] Remaining risk: Limited modal focus repair; complete WCAG/screen-reader and all keyboard journeys remain unmeasured. Existing native target-planner contract separately fails identically on the saved pre-follow-up UI; it is not hidden or relaxed. Complete independent V1–V9 is not established; verdict INCONCLUSIVE. Rollback must reverse only this audit diff and its new tests, preserving user changes; it restores the demonstrated defect and is not performed. No opt-out flag was added to re-enable unsafe default curl configuration. No external acceptance was invented. Full run covers all semantic changes; one final formatting-only array collapse is separately bound by format-only-proof.json and passing targeted tests/Clippy.
