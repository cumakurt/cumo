# REA-informed Cumo profile and detection implementation

## Evidence and interpretation

The supplied Acunetix catalog contains 16 named profile declarations. MCP REA evidence `ev_bd54c0e8f45ee8c41984a71d5ee0d92e60493ab915766ff3271c6ac07bef908b` inspected the complete `profile` table (20-row allowance, 16 returned). The database identity is SHA-256 `f99f506558bc7fd761c302c0eb3161300274c8307ca58a348a8a4dfc822ed823`. Complete local evidence was exported to `/tmp/cumo-acunetix-analysis/profiles-evidence.json`. Third-party profile text is not loaded by the Cumo application.

These declarations motivate independent presets; they do not establish executable equivalence. Native `ax.node` observations in [the artifact investigation](acunetix-25.11-methods.md) establish typed response-comparison and URL-discovery interfaces. JWT audit declarations in the catalog establish an intended family, not the vendor algorithm; Cumo's JWT implementation described below is an independent passive metadata inspection.

## Profiles implemented in Cumo

The existing `full`, `discovery`, `headers` and focused injection profiles remain available. Four additional presets are selectable in the web launcher and are described by the read-only `GET /api/web-scan/profiles` endpoint. Preparation reports effective families, execution mode, limits and capability limitations before a task is created.

- `passive`: discovery plus observed response policies. It selects no query-injection families. Normal discovery requests and passive API/OAuth/JWT observations remain possible.
- `api`: passive response checks, SQL errors and boolean differential, NoSQL, SSRF, command and CRLF checks on eligible discovered inputs. Existing contract discovery can enqueue concrete, same-origin GET operations whose required inputs are bound. Methods with request bodies, invented identifiers and cross-origin operations are not replayed.
- `quick`: reflection, SQL-error and CRLF checks, bounded to 32 pages, 256 requests, depth 4, 16 MiB and 120 seconds, with two query variants and eight path probes. These values are Cumo design choices, not recovered Acunetix defaults. Limits apply to the native web stage; preliminary identification/screenshots and optional Nuclei retain their own limits. Exhausted work is unassessed.
- `owasp`: a thematic review using implemented passive, reflection, markup, SQL, traversal, template, NoSQL, SSRF, browser XSS, command and CRLF families. It is not a complete OWASP Top 10 assessment or compliance certification.

Acunetix's Crawl/Default/SQL/XSS profile categories correspond to existing Cumo discovery/full/focused capabilities. Its continuous-quick and API/OWASP categories motivated the new presets above. Credential checks remain in Cumo's separately configured credential subsystem. Stored XSS, XXE and role/object/function authorization require their existing explicit fixtures, sessions and expectations. No automatic account creation, malware classification, LLM audit, fixture-specific benchmark tuning, PCI/SANS certification or complete business-logic testing is advertised through these presets.

## Response-comparison improvement

New SQL differential observations retain a digest of normalized media type, redirect status and redirect destination. Raw redirect values are discarded. Metadata ambiguity is explicitly represented as unavailable and cannot confirm a differential. Switching from JSON to an HTML error renderer or to a login redirect does not establish SQL boolean separation. Timing checks also require consistent response status/context so a slow gateway error cannot become a confirmed timing differential.

Legacy observation envelopes remain deserializable with absent metadata, and their original evidence hashing is preserved. New live observations always carry the metadata envelope, so unavailable context cannot masquerade as legacy evidence. Stricter response-class rules still apply when evidence is recomputed.

## Passive JWT inspection

Complete, unambiguous successful responses are inspected for JWT-shaped values in cookies, bearer response headers and recognized JSON token fields. The parser requires canonical base64url segments, unambiguous JSON objects, `alg=none` and an empty signature. Bounds cover token size, decoded JSON complexity, cookie count and JSON traversal. Signed, malformed, ambiguous, oversized or unrelated documentation strings do not become unsigned-JWT findings.

A finding is an observed risk indicator. It does not prove server acceptance, signature-verification bypass or an authorization failure. Tokens, decoded claim values and redirect secrets are not retained; no token is replayed or modified.

## Verification and remaining limits

Initial validation used `/tmp/cumo-js-validation-BZxBaT` with archived compile-time documentation inputs. The existing embedded reference inventory was then preserved byte-for-byte under `resources/cumo-reference-inventory.json` and its two runtime include paths and UI contract reader were updated. This removes the build dependency on deleted documentation without restoring those deletions. The resource SHA-256 is `b864e64cb1a2b6a010674cf0e0d81a22a3f33729af2ddfcad905257df89f7c87`; this is existing Cumo data, not a newly imported Acunetix signature database. Final verification runs in the actual working tree.

Final working-tree checks passed:

- `cargo test --offline --bin cumo web_scan_ -- --test-threads=1`: 15 tests.
- `cargo test --offline --bin cumo sql_diff -- --test-threads=1`: 30 tests, including live response-class false-positive fixtures.
- `cargo test --offline --bin cumo web_scanner::modern -- --test-threads=1`: seven tests, including the live JWT metadata fixture.
- `node tests/ui_contract.cjs`: 154 reported UI contract checks.
- `node --check ui/app.js`, `cargo clippy --offline --bin cumo -- -D warnings` and `git diff --check` passed.

The complete application test suite and a comparative Acunetix benchmark were not run. `cargo build --release --offline --locked` passed. The resulting `target/release/cumo` also passed a stdio smoke test covering the profile catalog, all four new preset preparations, quick limits, API GET selection and the embedded reference inventory. The smoke test created no tasks and sent no requests to scan targets.

The main scanner's named-procedure inventory completed using REA/Ghidra after raising the isolated analysis process's startup allowance to 900,000 ms. Evidence `ev_74125d5c859381931d546d2b3952dff8c079481799220394b4f7ada0d330aa9a` is saved in `/tmp/cumo-acunetix-analysis/wvsc-procedures-extended.json`; the immutable query snapshot is `/tmp/cumo-acunetix-analysis/wvsc-native.snapshot.json`. The selected name search returned only four runtime/import helpers. It did not recover named crawler or detection functions and does not prove those capabilities absent. Complete scanner algorithms, proprietary applicability conditions and behavior equivalence remain unresolved. No Acunetix runtime scan or comparative detection benchmark was performed.
