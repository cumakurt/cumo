# Cumo UX feature sprint plan

- [x] Sprint A: Overview today-queue (attentionPanel)
- [x] Sprint A: Bulk finding triage API + UI + keyboard
- [x] Sprint A: Scan review risk summary
- [x] Sprint A: Command palette Ctrl/Cmd+K
- [x] Sprint A: Empty workspace onboarding
- [x] Sprint B: Typography, focus mode, severity age cues
- [x] Sprint B: Web finder gallery + saved views
- [x] Sprint C: HTTP(S) form login adapter
- [x] Sprint C: Append/merge scan API + UI
- [x] Sprint C: TLS cert actions, report templates, PoC UX
- [x] Update docs + run fmt/test/clippy/UI contracts

## Review

Delivered Sprint A–C on the existing embedded UI + Rust API stack without marketplace/AI/remote Cumo.

### Backend
- `POST /api/findings/bulk` (max 100) with Rust coverage
- `POST /api/tasks/{id}/append` preserves assets/findings and sets `append_mode` upsert behavior
- `http-form` / `https-form` credential adapter with offline loopback fixture
- Report `template=technical|executive|remediation`

### Frontend (`ui/ux.js` + style/app hooks)
- Today queue, onboarding, command palette, focus mode, bulk triage + keyboard
- Scan risk summary, severity age, gallery filters, saved views
- Append scan, form field names, cert expiry filter, report template downloads, PoC supported-only

### Docs
- `docs/INTERFACE.md`, `docs/FEATURES.md`, `docs/CREDENTIAL-VALIDATION.md`,
  `docs/VALIDATION.md`, `README.md` updated for the new surface

### Validation
- `cargo fmt --check`
- `cargo test --offline --bin cumo -- --test-threads=1` → 237 passed, 1 ignored
- `cargo clippy --offline --bin cumo -- -D warnings`
- `node --check ui/app.js ui/operations.js ui/ux.js`
- `node tests/ui_contract.cjs`
- `node tests/analysis_contract.cjs`
