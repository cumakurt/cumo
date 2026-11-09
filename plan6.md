# Plan 6 — Web finding evidence and readable CVE reporting

## Scope and status

- Requested: 2026-11-08.
- Requirement: every web finding must carry the sent request, returned response and header evidence; CVE findings must carry readable CVE descriptions and report rendering.
- Status: **plan + implementation target**. Implementation follows the phases below.
- Language: technical content is English.

## Safety and retention

1. Evidence is bounded and redacted. Full bodies are never stored.
2. Request headers are allow-listed and redacted: `User-Agent`, `Accept`, `Accept-Language`, `Content-Type`, `Referer` (query redacted), `X-Forwarded-For` only for explicitly probed values. `Authorization`, `Cookie`, `Set-Cookie`, `Host`, framing headers and query tokens are never stored.
3. Response headers use the existing allow-list plus `server`, `www-authenticate`, `location` (query and userinfo redacted), `content-type`, `content-length`, `last-modified`, `etag`.
4. Request/response body prefixes are capped (e.g. 256 bytes each), escaped, secret-redacted by key pattern, and stored only for text-like content. Binary content stores only a digest.
5. Evidence is per-finding and bounded; workspace size and report size caps stay enforced by `Report`/`Finding` validation.
6. Findings derived from offline saved evidence without a live exchange keep `http_exchange: null` and state that the exchange was not retained.

## Structured evidence schema

Add a serializable struct (proposed `model::HttpExchange`, `serde(deny_unknown_fields)`):

```json
{
  "method": "GET",
  "path": "/rest/products/search?q=<redacted>",
  "request_headers": [["User-Agent", "Cumo/0.1"], ["Accept", "*/*"]],
  "request_body_prefix": null,
  "status": 500,
  "response_headers": [["content-type", "text/html"], ["server", "..."]],
  "response_body_prefix": "<html>Error: SQLITE_ERROR ...",
  "response_sha256": "<64 hex>",
  "response_length": 1234,
  "truncated": false
}
```

Rules:
- `path` keeps the route but redacts query values that carry secrets (tokens, keys, session identifiers); the probe payload marker may be retained only as a nonce hash, never raw payload text.
- `request_body_prefix` is present only for form/JSON/XML probes and is redacted/escaped.
- `response_body_prefix` only for text-like responses (`html`, `text/*`, `json`, `xml`, `javascript`); binary → `null` and digest only.
- `truncated` is true when any prefix, header or body cap was hit.
- Validation: method in the supported set, path canonical and bounded, headers count/length bounded, digests 64 hex, prefix length caps.

## Attachment points

| Family | Exchange source |
|---|---|
| SQL error / boolean / timing / union | Each test probe's request/response; attach the confirming test exchange (or the last complete test on inconclusive rows) |
| NoSQL / Mongo differential | Operator probe exchange |
| Reflected XSS / markup / execution | Reflection probe exchange; browser execution rows also attach the navigated document exchange where available |
| Stored XSS | Write and read-back exchanges (both bounded; markers only, no stored secrets) |
| Command / LDAP / XPath / XXE / CRLF / redirect | Confirming probe exchange |
| Sensitive discovery | The candidate GET response; HEAD-only findings mark the exchange as HEAD with `response_body_prefix: null` |
| OOB | The sent probe exchange; callback records carry only marker digest |
| Passive observations without a probe | The discovery exchange if `retain_http_evidence` was active; otherwise `null` + limitation |

Findings that currently retain hashes only (for example `verification_evidence`) gain the structured exchange without weakening their confirmation logic.

## CVE description and readable rendering

1. Add a bounded `description: Option<String>` to `Finding` (or a structured `CveDetail` with `id`, `summary`, `cvss`, `epss`, `kev`, `references`) while keeping `vulnerability_id`, `cvss_score`, `epss_score`, `known_exploited` and `references`.
   - Populate from `VulnerabilityRecord.summary` (already loaded, ≤1400 bytes) for `version_match_candidate`, `vendor_version_candidate`, OSV and Nuclei matches.
   - Validation: description length/summary bounds; no secrets; ASCII/UTF-8 printable.
2. Report rendering (HTML and PDF):
   - CVE findings render a dedicated readable block: CVE ID, severity badge, CVSS/EPSS/KEV labels, full description, affected product/version range, evidence strength, references as links (escaped), and remediation.
   - No raw JSON blob as the primary presentation; nested `<pre>` only for optional structured detail.
3. UI:
   - Finding detail shows the CVE description in a readable paragraph, metadata chips (CVSS/EPSS/KEV), references and the bounded HTTP exchange in a collapsed `<details>` with escaped content.
   - Web finding rows show method/status/path and expandable request/response headers + redacted prefixes.
4. Contracts: report byte output changes only additively; old findings without description/exchange remain valid; UI contract tests cover both populated and absent states.

## Validation bounds

| Field | Bound |
|---|---|
| `request_headers` / `response_headers` | ≤ 24 entries, name ≤ 64, value ≤ 512 |
| `request_body_prefix` / `response_body_prefix` | ≤ 256 bytes, escaped, redacted |
| `path` | ≤ 1024 bytes, canonical, no control chars |
| `description` | ≤ 2000 bytes, printable |
| `references` | existing ≤ 8, URLs ≤ 2048 |
| Per-workspace finding evidence | existing workspace caps; exchange counted in snapshot size |

## Phases

### Phase 1 — Model and evidence struct

- Add `HttpExchange`, `redact_query`, header allow-lists, body-prefix extraction; `Finding.http_exchange` and `Finding.description` (serde defaults; backward compatible).
- Validation and serialization tests.

### Phase 2 — Capture and attachment

- Add a bounded capture helper in the web scanner: build an `HttpExchange` from a `WorkflowResponse` plus the sent request material.
- Thread it through the probe helpers (`fetch_probe`, `post_probe`, `fetch_resource`) and attach to confirming/row-returning findings for each family.
- Tests: SQL error, reflected XSS, sensitive discovery, OOB and CVE findings each carry an exchange; password/token/cookie values are redacted; binary bodies are digest-only.

### Phase 3 — CVE descriptions

- Populate `Finding.description` from vulnerability intel/OSV/Nuclei records; keep the existing evidence text.
- Tests: CVE candidate has description, CVSS/EPSS/KEV metadata and references; validation rejects oversized/unsafe descriptions.

### Phase 4 — Report and UI rendering

- HTML/PDF: readable CVE block and exchange details.
- UI: finding detail, web report table expansion, exchange `<details>`, TR/EN strings.
- Contracts: UI/report golden tests for populated/absent evidence and escaping.

## Acceptance gates

- Every newly generated web finding in the supported families carries a non-null bounded exchange whose headers/prefixes are redacted and whose digest matches the response.
- No secret, cookie or authorization value appears in serialized findings/reports (test with sentinel secrets).
- CVE findings display the description and metadata readably in HTML/PDF and UI.
- Existing reports without the new fields deserialize; report validation bounds hold.
- Full product suite, clippy `-D warnings` and `./tools/validate.sh` pass.
