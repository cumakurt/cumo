# Host liveness + screenshot-first

- [x] Add host_liveness option + liveness evidence types in advanced.rs
- [x] Multi-method host gate in scanner before discover_open
- [x] Capture web pages as soon as discovered; shared Chromium queue; gap-fill later
- [x] UI copy/checkbox + ADVANCED-DISCOVERY/FEATURES/README/VALIDATION
- [x] Unit/loopback tests + fmt/clippy/cargo test / ui_contract

## Review

- Host liveness (default on): ICMP + TCP connect/refuse + ARP best-effort; skip unconfirmed
- Screenshot-first on web detect via shared Chromium queue; gap-fill after audit
- Validation: 241 passed, 1 ignored; ui_contract passed; clippy clean
