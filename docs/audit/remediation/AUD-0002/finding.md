# AUD-0002 Round8 current verification — 2026-11-13

[DOĞRULANDI] Current lifecycle: fix_proposed. Current verification: ../../artifacts/round8-20261113/verification-matrix.json. Earlier snippets/line numbers below describe saved pre-fix or original finding evidence, not necessarily current code. No new finding or product edit this round.

## Historical package retained

# AUD-0002 — Process-wide screenshot worker shares browser authentication state

- Phase / control IDs: 1 / S-07, S-15, A-05.
- Priority / confidence: P0 / [DOĞRULANDI].
- Location (current source): `src/chromium.rs:230`; earlier evidence may refer to saved pre-fix source.
- Evidence output: `artifacts/session-20261112/red.log`.
- Code/document evidence (<=10 lines):

```text
        let (target_id, session) = self.attach("about:blank")?;
        self.allow_local = false;
        let result = self.capture_session(&session, url, &host, output, username, password);
        let _ = self.call(None, "Target.closeTarget", json!({"targetId": target_id}));
        result
```

[DOĞRULANDI] Description: Two loopback services on the same hostname but different ports receive the same host cookie when captured sequentially by the shared browser. Workspace/task isolation is not enforced by cookie origin rules.

[DOĞRULANDI] Impact: Authentication state from one workspace or task can reach another capture service on the same host.

[DOĞRULANDI] Reproduction:

1. Compile audit regression wrapper with session run.py compile.
2. Run session run.py red inside the authorized loopback namespace.
3. Expected no leak assertion fails with exit 101 and workspace_a_cookie_received_by_b=true.

[DOĞRULANDI] Root cause: A process-wide screenshot browser creates targets in its persistent default context. Closing a target does not clear that context cookies/storage/auth cache.

[DOĞRULANDI] Applied fix / unresolved reason: Create and dispose a fresh incognito BrowserContext for every capture, including error paths; never fall back to the default context. Local implementation: applied and executed RED/GREEN.

- RED/equivalent proof: `remediation/AUD-0002/red.txt`.
- GREEN: `remediation/AUD-0002/green.txt`.
- Regression: `src/chromium/capture_tests.rs::screenshot_shared_browser_retains_cookie_between_distinct_origins`.
- Verification: `remediation/AUD-0002/verification.md`.
- Decision: başarılı (yerel düzeltme testleri); insan incelemesi gerekli; lifecycle `needs_human`, not verified_closed.
- Residual risk: Await GREEN, bypass variants and quality gates. AUD-0001 is a separate unresolved scope issue.
- Effort: S; automation C; implementation attempts 1 (maximum 3).
