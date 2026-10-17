# Host liveness + screenshot-first

- [x] Add host_liveness option + liveness evidence types in advanced.rs
- [x] Multi-method host gate in scanner before discover_open
- [x] Capture web pages as soon as discovered; shared Chromium queue; gap-fill later
- [x] UI copy/checkbox + ADVANCED-DISCOVERY/FEATURES/README/VALIDATION
- [x] Unit/loopback tests + fmt/clippy/cargo test / ui_contract
- [x] Tighten liveness: ICMP-first, open TCP only; refuse/ARP evidence-only; no unconfirmed inventory
- [x] Parallelize liveness gate (bounded workers, short timeouts)

## Review

- Host liveness (default on): ICMP-first, then open TCP only; refuse/ARP never invent hosts;
  unconfirmed addresses skip port sweep and stay out of inventory; parallel workers + 120–350 ms probes
- Screenshot-first on web detect via shared Chromium queue; gap-fill after audit
- Validation: cargo fmt/clippy (-D warnings), 241 passed / 1 ignored, ui_contract passed
