# AUD-0001 — independent adversarial verification (V1–V9)

Verifier: separate agent context (no authorship of the fix).
Date: 2026-11-15. Host: Linux x86_64, Chromium 156.0.8078.47, rustc 1.94.1, non-root user `cuma`.
Scope: `src/chromium.rs`, `src/chromium/capture_network.rs`, `src/chromium/egress.rs`,
`src/chromium/capture_tests.rs`, `src/native_http.rs`, `src/web.rs` (worker), plus the two
remediation records. No product file was modified. Throwaway experiments ran only in
`/tmp/opencode/verif-cumo` (a copy of the tree, `target/` rebuilt).

**Verdict: PASS (with three documented residuals, none of them a scope-escape primitive).**

---

## V1 — Does the fix address the claimed root cause?

Claimed root cause: *screenshot launch used direct networking, and origin enforcement lived only
in the CDP `Fetch.requestPaused` handler; a WebSocket handshake never raises that event.*

The record's own recommendation was: *"Route screenshot traffic through the existing isolated
fetch/fulfillment model or enforce a fail-closed network boundary across all browser targets and
protocols. CDP Fetch checks alone are insufficient."*

The fix does exactly the second half of that, and part of the first:

1. **The boundary moved from user-space CDP to the kernel.** `pre_exec` installs a seccomp-BPF
   filter in the child before `exec` (`src/chromium.rs:176-178` → `src/chromium/egress.rs:52-97`).
   The filter denies `socket()`/`socketpair()` unless `args[0] == AF_UNIX`
   (`src/chromium/egress.rs:76-84`), and also denies `io_uring_setup/enter/register`, `ptrace`,
   `process_vm_readv/writev`, `pidfd_getfd` (`src/chromium/egress.rs:44,70-75`). This is inherited
   by every Chromium fork/zygote/renderer/utility process. A WebSocket, a QUIC connection, a STUN
   datagram and a raw HTTP GET all need `socket(AF_INET...)` and therefore all die with `EPERM`,
   regardless of which CDP session, target, or worker issued them.
2. **There is no longer a non-isolated launch path.** `Browser::launch()` and
   `launch_discovery()` both call `launch_mode(true)` (`src/chromium.rs:82-87`); the only caller of
   `launch_mode` is those two functions. The `isolated == false` branch
   (`src/chromium.rs:208-212`, and `network_isolated == false` in `Drop`, `src/chromium.rs:630-639`)
   is now unreachable dead code.
3. **HTTP is additionally brokered in the parent.** Because the browser can no longer open *any*
   Internet socket, every `http(s)` request that the CDP handler sees is fulfilled from the parent
   (`src/chromium.rs:525-534` → `src/chromium/capture_network.rs:25-101`) over a pinned IP
   (`capture_network.rs:15,58`), with a GET-only method gate (`capture_network.rs:27`), a 64-request
   cap, an 8 MiB byte cap and a 15 s deadline (`capture_network.rs:35-40,68-71`).
4. Failure is closed everywhere: unsupported scheme → `Fetch.failRequest`
   (`src/chromium.rs:518-523`), broker returns `None` → `Fetch.failRequest`
   (`src/chromium.rs:528-534`), request-parameter validation rejects anything that is not a plain
   GET path (`src/native_http.rs:1194-1211`), and `egress::install()` failure aborts `spawn()`
   (`src/chromium.rs:184`).

This is a root-cause change, not a symptom patch: the old code tried to *classify* protocols and
lost (WebSocket had no `Fetch` event); the new code removes the capability the classification was
protecting. The residual CDP `Fetch` layer is now a *policy* filter (scope, scheme, limits), not the
security boundary.

One caveat worth stating: the record claims "all intercepted GETs are fulfilled by a parent-side
broker … with request/byte/deadline caps". That is accurate but *incomplete*: requests that CDP does
**not** see (OOPIF, service worker, popup targets) are not fulfilled by the broker at all — they are
simply destroyed by seccomp. Security-wise that is fail-closed (good), but it means "same-host
multiport assets keep working" is only true for requests the page session intercepts (see V5 row 3
and Residual R2).

## V2 — Run the claimed regression test on current source

```
cargo test --bin cumo chromium::capture_tests::screenshot_egress_is_blocked_across_protocols_and_child_targets -- --test-threads=1
```
```
running 1 test
test chromium::capture_tests::screenshot_egress_is_blocked_across_protocols_and_child_targets ... ok
test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 3214 filtered out; finished in 3.68s
```
Result: **1 passed / 0 failed** (matches the record's GREEN claim).

## V3 — Test-of-the-test (mechanism revert, in `/tmp` copy only)

Revert applied to `/tmp/opencode/verif-cumo/src/chromium.rs`, single change, nothing else:

```rust
if isolated {
    // V3-REVERT(AUD-0001): egress filter install removed.
    let _ = egress::install;
}
```

```
cargo test --bin cumo chromium::capture_tests::screenshot_egress_is_blocked_across_protocols_and_child_targets -- --test-threads=1
```
```
test ... FAILED
thread '...' panicked at src/chromium/capture_tests.rs:170:9:
foreign STUN packet escaped the capture boundary
test result: FAILED. 0 passed; 1 failed; 0 ignored; 0 measured; 3214 filtered out; finished in 2.02s
```

The test **fails** when the kernel layer is removed, and it fails *after* the positive controls
(title `CAPTURE_SCRIPT_EXECUTED` and the PNG assertion at `capture_tests.rs:147-151`) have already
passed — so it fails for the right reason, not because the capture broke.

**Important negative result found while doing this.** I instrumented the revert copy to print the
canary listener's request log (`eprintln!("V3DIAG outside_requests={:?}", outside.seen())`):

```
V3DIAG outside_requests=[]
V3DIAG target_requests=3
```

i.e. with the seccomp layer removed, the **UDP/WebRTC** canary escaped but the **TCP/WebSocket**
canary still received nothing. That means the TCP rows of this test cannot distinguish "blocked by
`Fetch`/`--host-resolver-rules`" from "blocked by the kernel". Only the STUN assertion is a genuine
kernel-layer detector. This does not weaken the fix (the kernel gate is proven independently by
`chromium::egress::tests::filter_denies_internet_sockets_and_preserves_local_ipc_in_a_child`, which
passes here, and by the STUN result above), but it is a **test-quality gap** — see R3.

## V4 — Sink / control sweep (partial, code-read)

All egress-shaped call sites in the capture path:

| Sink | Where | State |
|---|---|---|
| Chromium network stack (any protocol/target) | whole child process | kernel-denied (`egress.rs:76-84`) |
| Parent HTTP broker | `capture_network.rs:56` | GET-only, pinned IP, 64 req / 8 MiB / 15 s caps |
| Parent DNS resolver | `scanner::capture_address` | runs in **parent** (allowed by design, it is the scanner) |
| Report PDF path | `chromium.rs:340-388` | `capture_network = None` → every http(s) request fails closed |
| `command.kill` external binary | `chromium.rs:634-638` | only on the dead non-isolated branch |
| Child fd table | `chromium.rs:151-181` | only the two DevTools pipes (fds 3/4) survive `exec` |

No other network sink exists inside the browser process. Marked **PARTIAL** only because I did not
sweep non-capture Chromium consumers (e.g. `interaction.rs`) — those share the same launch, so they
inherit the same kernel gate.

## V5 — Bypass hunt

Legend: **B** = blocked, **N** = not blocked, **NA** = not applicable to this code path.
Empirical rows were measured in `/tmp/opencode/verif-cumo`; everything else is a code-read of the
gate that decides it.

| # | Vector | Result | Deciding gate |
|---|---|---|---|
| 1 | `new WebSocket('ws://host:secondPort')` | **B** | not a `Fetch` event → reached only via network service → `socket()` EPERM (`egress.rs:76-84`). Measured: listener got 0 requests even with the filter removed (V3 V3DIAG) and 0 with the filter on |
| 2 | `new WebSocket('wss://…')` (TLS variant) | **B** | same syscall gate; TLS handshake needs the socket first |
| 3 | `fetch()`/`<img>` to a **second port on the same captured host**, host-only mode (`strict_origin == false`) | **N — by design** | `cross_host` compares hostnames only (`chromium.rs:512-514`); `cross_origin` is inert when `strict_origin == false` (`chromium.rs:515-517`); broker reuses the pinned IP with the request's port (`capture_network.rs:32,58`). Measured `V5PROBE multiport strict=false … side_hits=1` |
| 3b | same as 3 but `strict_origin == true` | **B** | `network_origin(url) != capture_origin` → `Fetch.failRequest` (`chromium.rs:515-523`). Measured `strict=true … side_hits=0` |
| 4 | Different loopback IP (`127.0.0.2` vs `127.0.0.1`), any port | **B** | `cross_host` (`chromium.rs:512-514`) + broker pins the IP of the captured host (`capture_network.rs:15,58`) + kernel. Covered by the regression test and by `chromium::tests::screenshot_blocks_cross_host_subresources_without_strict_mode` |
| 5 | Dedicated `Worker` fetch / WS | **B** | same renderer target → `Fetch` session (`chromium.rs:274-278`) → cross-host/origin fail; kernel backstop |
| 6 | `SharedWorker` | **B (fail-closed)** | separate target, no `Fetch` session → **not** filtered by CDP → kernel `EPERM`. Effect: the page cannot use a shared worker to load network resources at all |
| 7 | Service worker `fetch` | **B (fail-closed)** | service-worker target has no `Fetch` session → kernel `EPERM` (`egress.rs:76-84`). Same availability consequence |
| 8 | Same-process `<iframe>` / OOPIF cross-site iframe | **B** | same-process → `Fetch` scope check; OOPIF → own target, no `Fetch` → kernel |
| 9 | `<img>` / `<script>` / `<link>` to a foreign origin | **B** | `urlPattern:"*"` at request stage (`chromium.rs:277`) → `cross_host`/`cross_origin` → `failRequest`; kernel backstop. Covered by `strict_screenshot_blocks_cross_origin_subresources` and the cross-host test |
| 10 | Navigation 302 → foreign origin | **B** | broker does not follow redirects (raw GET in `native_http::capture_resource`, `src/native_http.rs:1188-1250`); Chromium re-issues the request, which is re-filtered and refused. Measured `V5PROBE redirect strict=false … foreign_hits=0` and `strict=true … foreign_hits=0`; the capture itself fails closed (`Navigation returned no HTTP response`) |
| 11 | `window.open('http://foreign/')` popup | **B** | popup target has no `Fetch` session → kernel `EPERM`. Asserted by the regression test (`outside.seen()` empty) |
| 12 | `navigator.sendBeacon` / form POST to a foreign origin | **B** | non-GET never reaches the broker (`capture_network.rs:27` → `None` → `failRequest`, `chromium.rs:528-534`); non-intercepted variants hit the kernel |
| 13 | WebRTC / STUN / QUIC UDP | **B** | `socket(AF_INET, SOCK_DGRAM)` EPERM — **empirically the one channel that escapes when the filter is removed** (V3) |
| 14 | DNS-based exfiltration | **B** | resolution needs a UDP socket |
| 15 | `io_uring`, `ptrace`, `process_vm_*`, `pidfd_getfd` | **B** | explicit denies (`egress.rs:44,70-75`) |
| 16 | `file://` navigation/iframe | **B (Chromium policy + CDP), not kernel-enforced** | `allow_local` is `false` for captures (`chromium.rs:246`) and `file` is not in the allowlist (`chromium.rs:510-511`) → `failRequest`; Blink additionally refuses http→file loads |
| 17 | `chrome://`, `devtools://`, other internal schemes | **B** | not in the allowlist (`chromium.rs:510-511`) |
| 18 | `data:` / `blob:` escape | **NA** | page-local, no socket; `continueRequest` (`chromium.rs:535-541`). A `data:` capture page gets no broker at all (`chromium.rs:231-235`) |
| 19 | Proxy bypass | **B** | `--no-proxy-server` (`chromium.rs:127`) and a proxy would itself need a socket |
| 20 | Reuse of a previous capture's socket | **NA** | only the two DevTools pipes survive `exec` (`chromium.rs:163-167`), and those are pipes, not sockets |

No row produced an out-of-scope connection. Row 3 is the single "not blocked" case and is an
intentional, documented product decision (host-only scans keep same-host multiport scope), not a
bypass of the isolation boundary — the hostname is still pinned and the IP is still pinned.

## V6 — Filtered suites

```
cargo test --bin cumo chromium:: -- --test-threads=1
test result: ok. 21 passed; 0 failed; 7 ignored; 0 measured; 3187 filtered out; finished in 15.22s

cargo test --bin cumo web:: -- --test-threads=1
test result: ok. 21 passed; 0 failed; 0 ignored; 0 measured; 3194 filtered out; finished in 0.78s
```
`chromium::egress::tests::filter_denies_internet_sockets_and_preserves_local_ipc_in_a_child` … `ok`
(the 7 ignored are environment-gated: 5 discovery/interaction, 1 egress failure fixture, 1 more).

## V7 — Control re-audit (partial)

The record cites S-01, S-05, L-01, L-02. S-01/S-05 ("no out-of-scope network egress from a scanned
page") is now enforced at the syscall layer and I re-derived it above rather than trusting the
record. L-01/L-02 (logging/limits): the broker caps requests/bytes/time and rejects malformed
request parameters, but I did not audit the log content for leaked credentials — the broker forwards
`Cookie` and `Authorization` to the target by design, and those are not logged on this path.
Marked **PARTIAL**: no full 300+-control re-audit was performed.

## V8 — Positive controls (the capture must still work)

Independently observed, not inferred from a green test:

* Same-origin page renders and a PNG is produced — `capture_tests.rs:146-151` and
  `chromium.rs:856-857` assert the PNG signature; `screenshot_broker_preserves_large_responses…`
  proves a 200 KB body survives the broker.
* JS runs in the captured page (`document.title` mutated to `CAPTURE_SCRIPT_EXECUTED`,
  `capture_tests.rs:147-150`).
* Within-capture cookie **is** delivered to the allowed subresource
  (`capture_tests.rs:157-160`) — isolation is not achieved by breaking cookies.
* Explicit Basic credentials **are** delivered (`capture_tests.rs:161-165`).
* Host-only multiport is **not** blanket-blocked: measured `V5PROBE multiport strict=false title="MULTIPORT" err=None side_hits=1`
  — the second port on the same host was contacted by the parent broker and the capture still
  returned `Ok` (which only happens after the PNG signature check at `chromium.rs:333-337`).

So the absence of a bypass is not explained by a broken capture.

## V9 — Verdict

**PASS.** The claimed root cause (CDP-only origin filtering) is real and the applied change removes
the *capability* rather than adding another classifier: Chromium cannot create an Internet socket at
all, and all intercepted HTTP is fulfilled by a pinned-IP, GET-only, capped parent broker. The
regression test is mechanism-sensitive (V3 fails when the kernel layer is removed), the seccomp unit
test passes here, 42 related tests pass, and 20 bypass vectors were checked with none producing an
out-of-scope connection.

### Residual risks (do not block PASS, but must be tracked)

* **R1 (P2, product sign-off needed) — host-only multiport is a deliberate SSRF surface.**
  In `strict_origin == false` a hostile page can make the *parent* open a TCP connection to **any**
  port on the captured host via the broker (measured: `side_hits=1`). Request shape is constrained
  (GET, path ≤1024 printable chars, no `#`/`\`, only `Cookie`/`Authorization` forwarded,
  `src/native_http.rs:1194-1211`), and the destination IP/hostname is pinned, so this is the same
  authority the scanner already has — but it is a *web-page-initiated* local port probe and deserves
  an explicit decision in the threat model.
* **R2 (P2) — availability, not security: non-intercepted targets are dead.** Service workers,
  shared workers, popups and OOPIFs cannot load any network resource, so some legitimate pages will
  capture with missing assets. Fail-closed by design; the record already acknowledges "some page
  assets may be unavailable".
* **R3 (P2) — the regression test's TCP assertions are not kernel-specific.** Measured: with the
  seccomp install removed, `outside.seen()` was still empty (Fetch/`--host-resolver-rules` covered
  TCP) and only the STUN assertion failed. A future change that weakens `Fetch` while keeping
  seccomp, or vice-versa, would still pass most of this test's assertions. Recommend one added
  control whose request path provably bypasses `Fetch` (e.g. a popup/service-worker GET to a
  loopback canary) so both layers are independently detectable.
* **R4 (P3) — dead unsafe branch.** `launch_mode(false)`/`network_isolated == false` is unreachable
  but still compiles, including an `exec` of the external `kill` binary (`chromium.rs:634-639`).
  Removing the parameter would prevent a future caller from silently reintroducing direct
  networking.
* **R5 (P3) — cross-capture request bleed.** The previous capture's target is closed with
  `let _ =` (`chromium.rs:248`) before the context is disposed; a late request from that page would
  be fulfilled by the *next* capture's broker, within the next capture's host scope only. Not a
  scope escape; a potential data-pollution path. Captures are serialized under one mutex
  (`src/web.rs:1647,1734-1745`), so no overlap exists today.
* **R6 (P3) — portability.** On non-Linux the fix fails closed by refusing to start Chromium
  (`egress.rs:98-104` → `chromium.rs:184`), i.e. screenshots and PDF rendering are unavailable on
  macOS/Windows. Correct security-wise, but a functional regression to state in release notes.

---

# AUD-0002 — independent verification (section)

Full shared analysis (environment, method, V3 harness, V6 commands) is in
`../AUD-0001/independent-verifier.md`; this section records AUD-0002's own evidence and verdict.

**Verdict: PASS (one residual: the process-wide browser is still a shared blast radius).**

| Step | Result | Evidence |
|---|---|---|
| **V1** root-cause match | **MATCH** | Root cause was "targets are created in the persistent default context; closing a target does not clear cookies/storage/auth". Fix: `Target.createBrowserContext` per capture (`chromium.rs:236-243`), target created **in** that context (`chromium.rs:245,394-403`), context disposed on both success and error paths (`chromium.rs:255-260`, executed after the closure at `244-250`), plus per-capture Rust state reset (`chromium.rs:251-254`, `capture_network = None`, `authorization = None`, `capture_origin = None`, `host_guard.clear()`). This is literally the record's recommendation ("fresh incognito BrowserContext for every capture, including error paths; never fall back to the default context") |
| **V2** regression on current source | **PASS 1/0** | `cargo test --bin cumo chromium::capture_tests::screenshot_shared_browser_retains_cookie_between_distinct_origins -- --test-threads=1` → `1 passed; 0 failed; … 3214 filtered out; finished in 2.95s` |
| **V3** test-of-the-test | **FAILS as required** | In `/tmp/opencode/verif-cumo` only: replaced the per-capture context with the browser's default context (`attach_in_context("about:blank", None)`) and removed the dispose. Output: `shared_browser=true distinct_origin_ports=true workspace_a_cookie_received_by_b=true` → `panicked at capture_tests.rs:105: A cookie reached a different capture origin` → `result: FAILED. 0 passed; 1 failed`. The test is genuinely sensitive to the reverted mechanism |
| **V4** adjacent-state sweep | **PASS (code-read + measured)** | cookies → fresh context (measured by the test); `localStorage`/`sessionStorage` are origin-keyed *including port*, so they cannot cross the test's distinct ports by spec, and they are also context-scoped; service worker registrations, CacheStorage/IndexedDB, HSTS/cert exceptions and the HTTP cache all live in the per-context StoragePartition, which is destroyed by `Target.disposeBrowserContext` (verified live by `screenshot_broker_preserves_large_responses_and_disposes_failed_contexts`, which asserts `Target.getBrowserContexts` is empty after a *failed* capture and that the next capture still succeeds); HTTP auth never enters Chromium's cache because the broker answers intercepted requests itself |
| **V5** bypass hunt | **no leak found** (table below) | — |
| **V6** suites | **21/0/7 and 21/0** | `chromium::` and `web::` as reported above |
| **V7** controls (S-07, S-15, A-05) | **PARTIAL** | S-07/S-15 ("no cross-target credential reuse") re-derived above; A-05 (evidence/logging) not re-audited |
| **V8** positive controls | **PASS** | within-capture cookie **is** delivered (`capture_tests.rs:157-160`) — isolation is not "cookies broken"; explicit Basic auth **is** delivered (`:161-165`); JS executes (`:147-150`); PNG produced (`:151`); large body + post-failure recovery (`:179-207`) |
| **V9** verdict | **PASS** | — |

### AUD-0002 V5 bypass table

| Vector | Result | Gate |
|---|---|---|
| Cookie set by capture A read by capture B (same host, different port) | **B** | fresh `BrowserContext` (`chromium.rs:238`); measured RED on revert (V3) |
| Cookie set by task A read by task B for the *same URL* (process-wide worker, `web.rs:1647`) | **B** | same fresh-context gate; the context, not the target, is the cookie jar |
| HTTP Basic auth from capture A reused by capture B | **B** | `self.authorization` is set per capture (`chromium.rs:284-290`) and cleared afterwards (`:251`); the broker only attaches it when `network_origin(url) == self.capture_origin` (`capture_network.rs:53`), and will not forward a page-supplied `Authorization` for a cross-origin URL (`capture_network.rs:47-50`). Chromium's own auth cache is never populated on this path because the broker answers requests itself |
| `localStorage`/`sessionStorage` from A visible in B | **B / NA** | per-origin (port-sensitive) *and* per-context |
| Service worker registered by A serving B | **B** | context-scoped; context disposed (`chromium.rs:255-260`) |
| IndexedDB / CacheStorage / HTTP cache carry-over | **B** | off-the-record context destroyed by `disposeBrowserContext`; verified empty by the disposal test |
| Context left behind when the capture *fails* | **B** | dispose runs after the closure regardless of `result` (`chromium.rs:244-260`); asserted live at `capture_tests.rs:194-201` |
| Context left behind when `disposeBrowserContext` itself errors | **B for isolation** | `?` at `chromium.rs:256-260` converts it into a capture error; the stale context is empty and never reused by a later capture (a new one is always created) |
| Scanned page reaching the *default* context (the pre-fix shared jar) | **B** | `capture` never calls `attach()`; only `print_html` uses the default context (`chromium.rs:342`), and that path renders trusted report HTML via `render_pdf`, which is not reachable from a scanned page |
| Page A poisoning the profile directory on disk (cookies/auth) | **NA** | contexts are off-the-record; nothing is persisted to `--user-data-dir` |

### AUD-0002 residual risks

* **S1 (P2) — shared process remains the blast radius.** Isolation is per `BrowserContext`, not per
  process. A renderer/browser-process compromise in capture A is still a compromise of the process
  that later serves workspace B. Mitigated (not removed) by the AUD-0001 seccomp filter, which keeps
  the compromised process network-dead. Full closure needs process-per-workspace or at least
  browser restart between workspaces, which the fix explicitly did not do.
* **S2 (P2) — queue starvation.** One browser, one mutex (`web.rs:1647,1734-1745`). A hostile page
  can hold the slot for the capture budget (10 s navigation + 800 ms paint + CDP deadlines), delaying
  other workspaces. Unchanged by this fix; bounded, but a cross-tenant timing/DoS channel.
* **S3 (P3) — `print_html` still uses the default context.** Not exploitable today (trusted HTML,
  `capture_network = None` makes every http(s) request fail closed), but it is the one remaining
  consumer of the shared default context and should be moved to a disposable context for
  consistency.

---

## Reproduction commands (verbatim, real tree)

```
cargo test --bin cumo chromium::capture_tests::screenshot_egress_is_blocked_across_protocols_and_child_targets -- --test-threads=1
cargo test --bin cumo chromium::capture_tests::screenshot_shared_browser_retains_cookie_between_distinct_origins -- --test-threads=1
cargo test --bin cumo chromium:: -- --test-threads=1
cargo test --bin cumo web:: -- --test-threads=1
```
V3/V5 experiments were run only in `/tmp/opencode/verif-cumo` (a copy). No product file, test, or
ground-truth record was modified by this verification.
