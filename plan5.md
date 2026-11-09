# Plan 5 — Sensitive file, backup and directory discovery

## Scope and status

- Requested: 2026-11-08.
- Baseline: current working tree (plan4 phases and live integrations; `web_scanner/paths.rs` built-in corpus; soft-404 controls; pinned transport/policy/budget gates).
- Deliverable: architecture, pattern-generation algorithm, soft-404/status classification, evidence standards, JSON report schema, risk mapping and a phased test plan.
- Implementation status: **plan only** until the phases below are approved and delivered.
- Language: technical content is English.

## Safety envelope

1. Discovery is ordinary scoped GET/HEAD. No write, upload, delete or state-changing method.
2. Every candidate goes through the existing scope, exclusions, robots, path policy, redaction, pacing, cancellation and request/body/time budgets.
3. A listed-but-absent path is not evidence of absence; a 200 response is not, by itself, evidence of a sensitive file.
4. Evidence never stores full sensitive file contents, credentials, tokens or private keys. Text files keep only a bounded, redacted prefix plus a digest; binaries keep a digest, size and detected media type.
5. Responses that match the soft-404 control signature are never reported as findings.
6. Redirects are never followed automatically for classification; the `Location` target is evaluated but not fetched beyond normal in-scope crawling.
7. Coverage limitations (budget stop, truncation, unresolved soft-404) are explicit in the report; `complete` is never claimed after a resource stop.

## Current implementation audit

| Area | File | Present | Gap |
|---|---|---|---|
| Built-in path corpus | `web_scanner/paths.rs` | ~200 fixed app/admin/API/vcs/config paths; `MAX_DISCOVERY_PATHS=512`; `under()` joins to directories | No backup extensions, archive formats, log/dump templates, DB files, OS/server files beyond a few, no dynamic naming |
| Discovery scheduling | `web_scanner/engine.rs` (`discover_paths`, `max_path_probes`) | Candidates seeded into the bounded frontier; policy/robots/budget gates | No per-template accounting, no extension expansion, no directory-scoped dynamic variants |
| Soft-404 controls | `engine.rs` (`soft404_checks`, `Kind::Control`) | Two nonce paths; catch-all when both controls match and the response matches | No similarity/ratio model, no status/redirect-aware control comparison, no per-directory control |
| Status handling | `engine.rs` | 404/410 handled; redirects parsed by native HTTP | No explicit 403 “exists but restricted” classification, no directory-vs-file redirect semantics |
| Evidence | `http_evidence.rs`, report exchanges | Bounded exchanges; no body retention by default | No content-length/content-type/snippet/hash evidence per discovery finding |
| Report | `Report` | pages/surfaces/coverage | No sensitive-discovery section, risk level or remediation text |

## Architecture

```
Corpus sources ─┬─ static patterns (app/config/vcs/db/log/server)
                ├─ extension matrix (.bak,.old,.zip,...)
                ├─ directory/seed-derived tokens (domain, segments, app names)
                └─ observed link/file stems (index, config, admin, api)
                        │
                        ▼
            Candidate generator (bounded, deduplicated, deterministic)
                        │
                        ▼
        Scope/policy/robots/exclusion/redaction gates
                        │
                        ▼
        Scheduled GET/HEAD through pinned transport + budgets
                        │
                        ▼
        Response classifier: status → redirect target → soft-404 match
                        │
                        ▼
        Evidence collector (headers, length, type, redacted snippet, digest)
                        │
                        ▼
        Verdict + risk + remediation → JSON report rows
```

Proposed module layout:

| Module | Responsibility |
|---|---|
| `web_scanner/paths.rs` (extend) | Static corpus, extension matrix, `valid()`, `under()` |
| `web_scanner/sensitive.rs` (new) | Dynamic candidate generation, directory scoping, dedup, request planning |
| `web_scanner/soft404.rs` (new) | Control collection, similarity/ratio model, per-directory controls |
| `web_scanner/evidence.rs` (extend `http_evidence`) | Redacted prefix, digest, headers, media classification |
| `web_scanner/engine.rs` | Scheduling, classification integration, report rows |
| `web_scanner.rs` | `Report.sensitive` section and validation |

## Candidate generation

### Static pattern classes

| Class | Example patterns | Notes |
|---|---|---|
| Backup suffix | `index.php.bak`, `.bak`, `.backup`, `.old`, `.orig`, `.copy`, `.tmp`, `.swp`, `~` | Applied to observed file stems and to index/config names |
| Archives | `backup.zip`, `site.tar.gz`, `.tgz`, `.rar`, `.7z`, `.bz2` | Extension matrix over stems |
| Config/env | `.env`, `.env.local`, `.env.production`, `config.json`, `settings.py`, `web.config`, `appsettings.json` | Fixed names per platform |
| Database dumps | `dump.sql`, `backup.sql`, `db.sqlite`, `users.db`, `*.sql.gz` | Fixed + stem-derived |
| Logs | `error.log`, `access.log`, `debug.log`, `laravel.log` | Fixed + stem-derived |
| VCS/server | `.git/HEAD`, `.git/config`, `.svn/entries`, `.DS_Store`, `Thumbs.db`, `Dockerfile`, `docker-compose.yml`, `server-status` | Fixed names |
| Directory variants | `admin/`, `backup/`, `old/`, `api/v1_bak/` | Trailing slash indicates directory probe |

### Dynamic generation algorithm

```
inputs:
  seed_path            # canonical scoped path, e.g. /app/index.php
  observed_dirs[]      # directories seen in the crawl, e.g. /app/, /api/
  observed_stems[]     # file stems without extension: index, config, admin, api
  host_tokens[]        # domain labels and first labels: example, example_com
  limits               # max_candidates, max_per_dir, max_len, max_bytes

1. normalize seed: route = path_without_query; dir = parent(route) or "/"
2. emit static corpus entries (paths::candidates) joined to dir when dir != "/"
3. for each stem in stems ∩ {index, config, settings, admin, api, backup, db, users, app}:
     for each suffix in suffix_matrix:
        emit dir + stem + suffix
4. for each dir in observed_dirs (bounded, canonical):
     emit dir + each short directory variant ("backup/", "old/", "bak/", "admin/")
5. for each token in host_tokens:
     emit dir + token + suffix_matrix subset (e.g. "_backup.zip", "-backup.tar.gz", "_old/")
6. emit fixed critical files (env/config/db/log/vcs/server) under dir and under "/"
7. filter: valid() + scope + exclusions + policy + max_len; deduplicate by exact path
8. sort deterministically (class order, then path) and truncate to limits
9. mark directory candidates (trailing "/") with Kind::Directory candidate metadata
```

Determinism rules: no randomness, no time-dependent tokens, stable sort; the same inputs and corpus version produce the same candidate set. The nonce used for soft-404 controls is per-run and is never a finding.

Bound suggestions:

| Bound | Default | Ceiling |
|---|---|---|
| Candidates per scan | 512 | 2048 |
| Candidates per directory | 64 | 256 |
| Suffix matrix per stem | 16 | 32 |
| Dynamic stem tokens | 8 | 32 |
| Host tokens | 4 | 8 |
| Candidate path length | 128 | 512 |
| Directory probes per scan | 64 | 256 |

## Request scheduling and method policy

- Directory probes use GET with `Accept: */*`; file probes may use HEAD first when the server supports it, then GET for evidence when HEAD is inconclusive.
- HEAD is not assumed equivalent; a HEAD-only 200 is recorded as `unconfirmed` unless GET confirms.
- Requests reuse the pinned endpoint, interface, proxy policy, TLS verification and pacing controller exactly like link discovery.
- Redirects are not followed; `Location` is classified.
- The scan budget counts every probe; a budget stop marks the section `partial`.

## Response classification

### Status and redirect rules

| Observation | Classification | Evidence |
|---|---|---|
| 200 with body and control mismatch | Candidate file/directory | status, length, content-type, redacted prefix digest |
| 200 matching soft-404 control (≥ threshold) | Soft-404 (suppressed) | control similarity, control status |
| 204/206 | Candidate (explicit content) | headers, length |
| 301/302/307/308 to same host without trailing-slash-only change | Candidate redirect; do not follow | status, redacted `Location` path |
| 301/302 to same path with trailing `/` only | Directory exists (restricted candidate) | status, `Location` |
| 301/302 to login/auth path | Exists but access-controlled | status, auth target class |
| 403 | Exists but access restricted | status, headers |
| 401 | Authentication required | status, WWW-Authenticate scheme |
| 404/410 | Absent | suppressed unless control mismatch proves otherwise |
| 5xx | Inconclusive/error | status; never a finding |

### Soft-404 detection

Two nonce control paths are requested under the same directory before candidate classification. The classifier compares a candidate against the control model:

```
signature(response) = {
  status,
  content_type_class,        # html/text/json/empty/other
  normalized_body_hash,      # hash of body with dynamic markers removed
  length_bucket,             # bucketed length, e.g. round to 64 bytes
  title_text_hash,           # bounded <title> extraction for HTML
  location_class             # none / same-host / cross-host / login
}

soft404(candidate, controls):
  if controls < 2 or controls differ → soft404 unknown (candidate may be reported as unconfirmed)
  for each control:
      similar = status_equal
             and content_type_class_equal
             and (normalized_body_hash_equal or length_ratio within 0.02)
             and title_text_hash_equal
  count exact/similar matches
  if matches >= 2 → suppress as soft-404
  if matches == 1 → report as soft-404 candidate with low confidence, not a finding
  if matches == 0 → proceed to content validation
```

Per-directory controls: when the scan probes multiple directories, controls are requested per directory (bounded) so a catch-all under `/api/` does not suppress findings under `/app/`.

Additional guards:
- Dynamic nonce-like sequences in the body (request IDs, timestamps) are normalized before hashing.
- Bodies with `Vary`, `Cache-Control: no-store` and highly variable length are marked unstable; the classifier requires an explicit second control sample before confirming.
- A candidate with `Content-Type` distinct from the control (e.g. `application/zip` vs `text/html`) is never suppressed as soft-404.
- Content validation: for known file types, require a plausible signature/prefix (`PK\x03\x04` for zip, `SQLite format 3`, `-----BEGIN` for PEM/keys, `<?xml`, JSON parse, SQL keywords, log timestamp patterns). A 200 HTML page that merely contains “not found” is suppressed.

## Evidence standard

For each candidate that passes classification:

| Field | Rule |
|---|---|
| `request_method`, `url` (redacted path) | Stored; query strings are never sent for this module |
| `request_headers` | Allow-list only (User-Agent, Accept, Range if used); cookies/authorization never stored |
| `response_status` | Exact |
| `response_headers` | Allow-list (`content-type`, `content-length`, `last-modified`, `etag`, `location`, `server` if safe); sensitive values redacted |
| `content_type`, `content_length` | Exact or null |
| `body_prefix` | First ≤ 256 bytes for text-like types, control characters escaped, secrets redacted; null for binary |
| `body_sha256` | Full body digest; never the body |
| `content_signature` | `zip`/`sqlite`/`pem`/`json`/`xml`/`sql`/`log`/`html`/`unknown` |
| `risk` | Derived from class + exposure (see risk map) |
| `soft404` | `suppressed`, `candidate`, `not_matched`, `unknown` |

Sensitive values are never written: keys, tokens, passwords, connection strings, private key bodies and cookie values are redacted before any snippet is stored.

## Risk mapping

| Class | Default severity | Rationale |
|---|---|---|
| `.env`/env with secrets, PEM/private keys, cloud credentials | critical | Direct credential exposure when body confirms |
| SQL dumps, database files, password files | critical | Direct data exposure |
| Backup archives containing source/config, `.git/config` with remote URLs | high | Source/config leakage; may include secrets |
| Logs with auth tokens, request data | high | Session/credential leakage |
| VCS metadata (`.git/HEAD`, `.svn/entries`) | medium/high | Source reconstruction potential |
| `server-status`, `phpinfo`, debug endpoints | medium | Information disclosure |
| Directory existence (403/redirect) | low/medium | Reconnaissance value |
| Soft-404 candidates | info | Not a finding |

Severity is reduced when the response is access-controlled (401/403) and raised when the body signature confirms actual content.

## JSON report template

```json
{
  "schema": "cumo-sensitive-discovery-v1",
  "origin": "https://example.test",
  "scanned_at": 1794000000,
  "status": "partial",
  "limits": {
    "candidates": 512,
    "tested": 498,
    "omitted": 14,
    "soft404_controls": 6
  },
  "findings": [
    {
      "id": "sd-<digest>",
      "url": "/app/config.php.bak",
      "method": "GET",
      "class": "backup_source",
      "detection": "content_signature",
      "risk": "high",
      "confidence": "confirmed",
      "soft404": "not_matched",
      "evidence": {
        "status": 200,
        "content_type": "text/plain",
        "content_length": 812,
        "content_signature": "php_source",
        "body_sha256": "<64 hex>",
        "body_prefix": "<?php\n$db = ['host' => '***', 'password' => '<redacted>']...",
        "request": {"method": "GET", "headers": {"User-Agent": "Cumo/0.1", "Accept": "*/*"}},
        "response_headers": {"content-type": "text/plain", "last-modified": "..."}
      },
      "remediation": {
        "summary": "Remove or block access to backup source files.",
        "steps": [
          "Delete the backup from the web root and store backups outside it.",
          "Block backup extensions at the reverse proxy.",
          "Rotate any credentials exposed in the file and review logs for access."
        ]
      },
      "limitations": []
    }
  ],
  "suppressed": [
    {"url": "/missing-control-path", "reason": "soft404", "similarity": 0.99}
  ]
}
```

Report rules:
- `status` is `complete` only when the candidate budget was not exhausted and controls were stable.
- `suppressed` rows carry no body evidence.
- `remediation` is static text keyed by class; it never claims confirmed compromise.
- Findings are diagnostic: a confirmed file is evidence of exposure, not automatic proof of exploitation.

## Pseudocode — end-to-end

```
function scan_sensitive(context):
    candidates = generate_candidates(context)         # bounded, deterministic
    controls = collect_controls(context.directories)   # per-dir, bounded
    findings = []
    for candidate in candidates:
        if budget_or_time_exhausted(): mark_partial(); break
        response = pinned_request(GET, candidate.path) # policy/robots/pacing gates
        if response.error: classify_error(); continue
        cls = classify_status(response, candidate)
        if cls == suppressed: continue
        if soft404(response, controls) in {suppress, candidate}: handle; continue
        if not content_plausible(response, candidate): continue
        findings.append(build_finding(response, candidate, cls))
    return report(findings, limits, suppressed)
```

## Phases

### Phase 1 — Pattern corpus and dynamic generation

**Status: implemented.** `paths.rs` sensitive corpus tables and `sensitive.rs` deterministic generator with classes, limits, `classify` and `risk`; 24 tests.

- Extend `paths.rs` with suffix/archive/config/db/log/vcs matrices.
- Add `sensitive.rs` candidate generation (pure, deterministic, bounded).
- Tests: determinism, dedup, directory joining, extension expansion, bounds, invalid path rejection.

### Phase 2 — Scheduling and status classification

**Status: implemented.** `Config.sensitive_checks`, frontier `Kind::Sensitive`/`SensitiveControl`, per-directory controls, status/redirect/401/403 classification, budget `partial` semantics.

- Add `sensitive_checks` config (default false), directory scoping, candidate scheduling through the existing frontier/budget.
- Implement status/redirect classification and 401/403 semantics.
- Tests with loopback fixtures for 200/204/301/302/401/403/404/500.

### Phase 3 — Soft-404 model

**Status: implemented.** `soft404.rs` signature/normalization/similarity model and stable-control rules; 16 tests.

- Per-directory controls, normalized signature, similarity/ratio, unstable controls.
- Tests: false-200 catch-all suppressed; genuine file under a catch-all directory still detected; unstable controls marked unknown.

### Phase 4 — Evidence and report

**Status: implemented.** `sensitive_evidence.rs` redacted evidence, `Report.sensitive` schema/validation, class/risk/remediation mapping; 6 loopback end-to-end tests.

- Redacted prefix, digest, header allow-list, content signatures.
- `Report.sensitive` section + validation; risk/remediation mapping.
- Tests: secret redaction, binary hash-only, legacy report compatibility.

### Phase 5 — UI/docs

**Status: implemented.** Launcher opt-in checkbox, report findings/suppressed/limits view with redacted evidence, TR/EN translations, README/README.tr sections and UI contract coverage.

- Launcher toggle and report table/filters; README/README.tr wording.
- Tests: UI contract empty/populated states.

## Required fixtures

| Fixture | Purpose |
|---|---|
| Static file server with known backup/config/db/log files | Positive detection |
| Catch-all 200 HTML server | Soft-404 suppression |
| Catch-all 200 with varying dynamic markers | Unstable-control handling |
| Redirect server (slash, login, cross-host) | Redirect classification |
| 401/403 server | Access-controlled classification |
| Binary archive/SQLite fixture | Hash-only evidence |
| Secret-bearing text fixture | Redaction |
| Server returning 500/timeouts | Inconclusive handling |

## Compatibility and rollout

- Additive `Config.sensitive_checks` (default false) and `Report.sensitive` (skip-if-empty); old reports deserialize.
- No change to existing `discover_paths` behavior when sensitive checks are disabled; candidate corpus remains additive.
- UI shows class, risk, confidence, soft-404 state and redacted evidence; full bodies are never displayed.
- Rollback: disabling the flag returns to the previous bounded path discovery; no migration required.

## Acceptance gates

- Deterministic candidate generation within declared bounds.
- Soft-404 catch-all fixtures never produce findings; genuine files under the same directory do.
- Every finding carries status, content type/length, digest and non-secret evidence.
- A budget stop produces `partial` with omitted counts, never `complete`.
- Existing web-scanner, local-target and full product suites stay green; clippy `-D warnings` and `./tools/validate.sh` pass.


## Implementation log (2026-11-08)

- Phase 1: `paths.rs` gained bounded backup/archive/config/database/log/VCS/server tables and a deterministic `sensitive_corpus()`; `sensitive.rs` gained `Class`, `Candidate`, `Limits` with ceilings, `generate()`, `classify()`, `risk()` and generation stats.
- Phase 3: `soft404.rs` gained bounded `Signature`, dynamic-marker normalization, title hash, content/location classes, `controls_stable()` and `classify()` with exact/ratio matching and unstable-control handling.
- Evidence: `sensitive_evidence.rs` gained `ContentSignature`, `Evidence`, allow-listed headers, SHA-256 digest, redacted ≤256-byte prefixes, PEM/binary rules and `Evidence::validate()`.
- Engine/report: `Config.sensitive_checks` (default false), frontier `Kind::Sensitive`/`SensitiveControl`, bounded seed/API-path candidate generation, two nonce controls per directory (max 8), status/redirect/401/403 rules, soft-404 suppression, `Report.sensitive` findings/suppressed/limits/status with validation, and `partial` on truncation.
- Tests: 30 sensitive-module, 16 soft-404, 13 evidence-module and 6 loopback engine tests pass serially; `cargo clippy --all-targets -- -D warnings` passes.
- Limitations: GET only (no HEAD-then-GET confirmation), generation uses the seed plus configured `api_get_paths`/`allow_paths` rather than feeding newly observed crawl surfaces back into the generator, and a directory beyond the 8-directory control cap makes the section `partial`.
- Phase 5: `sensitive_checks` launcher option, report panel with status/counts/redacted evidence/suppressed rows, TR/EN strings and README sections; UI contracts extended to 167 views and pass.
