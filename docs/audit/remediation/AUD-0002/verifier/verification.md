# AUD-0002 independent verifier evidence

Verdict: **INCONCLUSIVE for closure; focused security regression PASS.** Do not mark verified_closed from this package.

Verifier identity: delegated `/root/capture_verifier` in the same parent session, 2026-11-12. I did not read the Fix Record or parent reasoning. This is separate agent work, not the fresh external conversation required by Section 17. All production source was read-only to this verifier. Added files are confined to this directory and `/tmp`.

## Independent review scope

Compared `src/chromium.rs` with saved `docs/audit/artifacts/session-20261112/src__chromium.rs.before`, not HEAD. Read the current capture implementation, attach/DevTools handling, screenshot worker and call sites in `src/web.rs`, discovery context initialization, and the new capture regression test. See `reviewed-final.patch`, `variant-sweep.log`, and `final-hashes.json`. This is a targeted review, not a repository-wide security certification.

The patch creates a browser context before each screenshot, creates its target in that context, closes its target, clears Rust-side authorization/origin state, and disposes the context before returning. Failures inside attach/capture flow still reach disposal; context-creation failure propagates without falling back to default context. The default-context attach remains used for print_html; that code creates its own Browser through render_pdf. Discovery already creates its own context. No additional shared screenshot entry point bypassing Browser::capture was found in the inspected sweep. Runtime failure-path disposal was not established by the invalid auxiliary fixture described below.

## Actual evidence

- `baseline-original-escalated.log`: original pre-fix binary `/tmp/cumo-phase1-canaries` reproduces cookie delivery to a different origin port (`workspace_a_cookie_received_by_b=true`). This PoC expects vulnerable behavior and passes, exit 0.
- `baseline-valid.log`: independently built wrapper against a `/tmp` copy of source with chromium.rs replaced by the saved baseline. The identical security assertions fail: cross-port cookie=true, same-origin repeated cookie survives, storage title becomes LEAKED. **0/3 pass, exit 101, 7.492 seconds.** Workspace source was never reverted.
- `fixed-valid.log`: independently built wrapper against actual fixed source. **3/3 pass, exit 0, 10.549 seconds.** Cross-port cookie=false; three captures at identical origin start without previous cookies; localStorage and sessionStorage start empty on all three captures while in-page writes succeed; cookie-bearing image subrequests within each capture remain functional; screenshots have PNG signatures.
- Valid commands: `python3 docs/audit/remediation/AUD-0002/verifier/run-valid.py baseline-valid` and the same command with `fixed-valid`. Exact rustc commands and exit codes are in `baseline-build-retry.log` and `build-retry.log`.

Every runtime above used a new user/network namespace with only loopback enabled, then dropped capabilities before launching the test binary. Fixtures bind only 127.0.0.1. No external target requests were made. Sandbox netlink setup initially failed (`baseline-original.log`), then approved escalation allowed the same isolated fixture. Namespace isolation limits exposure; these tests do not certify production scope enforcement or produce a production audit-log scope proof.

## V1–V9 assessment

- **V1 PASS:** independently reran original vulnerable binary and observed cookie leak.
- **V2 PASS (focused):** same cross-port security assertion passes on the actual fixed source.
- **V3 PASS (saved-baseline equivalent):** identical security tests fail against a temporary source copy with only chromium.rs restored to its pre-fix snapshot. Neither a commit checkout nor workspace rollback was used.
- **V4 PARTIAL:** inspected shared worker entry points and browser context creation throughout src; no additional instance of this screenshot context reuse pattern found. A permanent architectural/CI guard and a complete repo-wide custom-rule result are not demonstrated by this package.
- **V5 PASS (bounded):** same-origin repeated cookies, same-origin localStorage, and same-origin sessionStorage checked; no persistence observed on fixed source. Original cross-port reproduction is additionally green. HTTP-only cookie transport and executable JS storage writes are controls. This does not cover service workers, IndexedDB, HTTP authentication cache, or every browser storage mechanism.
- **V6 INCOMPLETE:** this verifier ran focused tests, not full suite, benchmark delta, performance budgets, GUI E2E, or GUI accessibility. No quantitative benchmark or a11y claim is made.
- **V7 PARTIAL:** targeted S-15 state-isolation rereview and runtime variants passed, and the serialized CAPTURE_QUEUE was read. Complete S-05/S-07/S-15 re-audit, concurrency/workspace end-to-end testing, and scope audit-log proof remain outstanding.
- **V8 PASS (focused):** original vulnerable binary still detects leakage; identical security tests go RED on restored source; within-capture HTTP-only cookies reach image subrequests; storage scripts successfully write state; screenshots are actual PNGs. A dead browser or unreachable fixture cannot explain the GREEN assertions.
- **V9 INCONCLUSIVE:** this evidence package is written, but closure gates are incomplete. A fresh external verifier session and the missing V4/V6/V7 gates are still needed. No ledger/finding lifecycle change performed.

## Preserved unsuccessful work

`build.log` records an actual initial production test compilation error (missing TcpListener import). Parent corrected source; subsequent `build-retry.log` exits 0. `baseline-build.log` records missing include resources in the temporary source copy; the retry used read-only symlinks for resources and succeeded.

`fixed.log` records 3 passing security tests and one invalid auxiliary fixture. That fixture expected a missing output parent to cause write failure, but `write_private` deliberately creates parent directories, so capture succeeded. This is an incorrect verifier test assumption, not evidence of a product regression or failure-path isolation. The invalid test remains preserved in `independent.rs` and is explicitly excluded by `run-valid.py`. It was never silently treated as passing. It should be corrected to use an unwritable/invalid output target before failure cleanup is claimed verified.
