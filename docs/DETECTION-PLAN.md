# Detection expansion implementation plan

The implementation extends the existing local Rust engine and embedded UI. Existing task snapshots and review decisions remain authoritative; retrospective evaluation records its source observation time and never silently confirms or resolves a CVE.

1. Add bounded retrospective evaluation against an immutable current catalog, deduplication, provenance and operator-visible results.
2. Add independent persisted feed schedules, retries, freshness/error status and automatic evaluation after catalog changes. Background work releases the workspace mutex during network I/O and defers incompatible mutations during scans.
3. Add validated CycloneDX/SPDX JSON import, ecosystem-aware package assessment. Add explicit authenticated SSH/WinRM collectors with fixed read-only scripts, pinned observed endpoints and optional whitelisted configuration reads. Inventory sources and timestamps remain visible.
4. Extend CPE applicability with bounded Boolean conditions and exact inventory attributes. Missing evidence yields an indeterminate result.
5. Connect CVE candidates to explicit evidence rules and existing verification operations, recording detector revision, evidence and outcome separately from version matching.
6. Add explicit same-origin authenticated API checks with OpenAPI JSON route import and role comparisons. Secrets exist only in the submitted request; responses and credentials are not persisted.
7. Add detection coverage/results to the UI and regression fixtures for positive, negative, unsupported and error outcomes. Run Rust, JavaScript, formatting and lint validation.

Each stage includes compatibility defaults, validation and documentation. Network tests use local fixtures; remote installations are not required for offline tests.
