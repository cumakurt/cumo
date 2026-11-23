# AUD-0001 Round8 current verification — 2026-11-13

[DOĞRULANDI] Current lifecycle: fix_proposed. Current verification: ../../artifacts/round8-20261113/verification-matrix.json. Earlier snippets/line numbers below describe saved pre-fix or original finding evidence, not necessarily current code. No new finding or product edit this round.

## Historical package retained

# AUD-0001 — Screenshot WebSocket egress bypasses HTTP origin interception

- Phase / control IDs: 1 / S-01, S-05, L-01, L-02.
- Priority / confidence: P0 / [DOĞRULANDI].
- Location (current source): `src/chromium.rs:489`; earlier evidence may refer to saved pre-fix source.
- Evidence output: `artifacts/phase1/poc.log`.
- Code/document evidence (<=10 lines):

```text
        if method == "Fetch.requestPaused" {
            let request_id = message
                .pointer("/params/requestId")
                .and_then(|value| value.as_str())
                .unwrap_or("")
```

[DOĞRULANDI] Description: The screenshot transport allows a page script to open a WebSocket to another loopback host while strict capture-origin mode blocks a normal image to that host.

[DOĞRULANDI] Impact: Untrusted scanned pages can initiate out-of-scope connections from the scanner. Isolated discovery uses a separate egress model and is not proof of screenshot safety.

[DOĞRULANDI] Reproduction:

1. Run python3 docs/audit/artifacts/phase1/run.py compile if needed.
2. Inside a loopback-only network namespace run /tmp/cumo-phase1-canaries phase1_canaries::screenshot_cross_host_websocket --nocapture.
3. Observe websocket_requests=1 and image_requests=0.

[DOĞRULANDI] Root cause: Screenshot Browser::launch_mode(false) uses direct network access and only Fetch.requestPaused origin filtering; WebSocket handshake bypasses that event.

[DOĞRULANDI] Applied fix / unresolved reason: Route screenshot traffic through the existing isolated fetch/fulfillment model or enforce a fail-closed network boundary across all browser targets and protocols. CDP Fetch checks alone are insufficient. Local implementation: not applied; architecture/provenance decision needs human review.

- RED/equivalent proof: `artifacts/phase1/poc.log`.
- GREEN: `not run; no fix applied`.
- Regression: `Retain image negative control and WebSocket canary; add worker/popup/iframe/WebRTC/DNS coverage before replacing capture transport.`.
- Verification: `remediation/AUD-0001/verification.md`.
- Decision: insan incelemesi gerekli; lifecycle `needs_human`, not verified_closed.
- Residual risk: Scope breach remains reachable. Do not treat the benchmark as final or run screenshots on untrusted non-lab targets.
- Effort: L; automation C; implementation attempts 0 (maximum 3).
