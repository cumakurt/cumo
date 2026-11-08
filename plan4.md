# Plan 4 — SQLi and XSS detection architecture

## Scope and status

- Requested review date: 2026-11-08.
- Baseline: current working tree on `native-catalog-reconciliation` (includes plan3 corrections, performance work, F13/F21 slices).
- Deliverable: architecture, matrices, payload-generation rules, response-analysis rules, JSON contracts and a phased test plan.
- Implementation status: **plan only**. Nothing in this document authorizes destructive exploitation, data extraction, credential attacks or testing of non-authorized targets.
- Language follows the repository rule: technical content is English.

## Safety and operating envelope

The existing scanner is deliberately non-destructive and conservative. Extending SQLi/XSS coverage must preserve those properties:

1. Active probes are bounded, cancellable and rate-limited; each task carries a hard request/time budget.
2. Error-based, boolean and timing probes are diagnostic: they confirm an observable signal, not data extraction.
3. Union-based extraction, OOB callbacks and DOM execution are separate, explicitly enabled tiers. Default scans never enable extraction or external callbacks.
4. OOB uses a loopback collector owned by the product. Sending callbacks to arbitrary external hosts requires an explicit operator-provided callback origin and is refused by default.
5. Payloads never carry credentials, real data or destructive statements (`DROP`, `UPDATE`, `DELETE`, stacked DML/DDL).
6. Confirmation requires independent, repeatable evidence; a single reflection, a generic 500 or one slow response is never `confirmed`.
7. All probes respect scope, exclusions, proxy policy, central assurance policy and the pinned transport binding introduced in F07.

## Current implementation audit

| Area | File | Present today | Gap against the requested matrix |
|---|---|---|---|
| SQL error-based | `src/web_scanner/sql.rs` | 2 inert quote-breakout probes; bounded error-token classes for SQLite/Oracle/PostgreSQL/MySQL/SQLClient/ODBC/generic SQL syntax; baseline/control stability; no body retention | No explicit MSSQL/Oracle/H2 error families beyond shared tokens; no JSON/XML/path/header/cookie vectors; no encoding variants |
| SQL inferential | `src/web_scanner/sql_diff.rs` | Boolean (2 true + 2 false) and timing (`pg_sleep` only) families; interleaved `T,F,B,C,T',F'` rounds; response-context hash | DBMS-specific boolean/time shapes missing (MySQL `SLEEP`, MSSQL `WAITFOR`, Oracle `dbms_lock.sleep`, SQLite/H2 alternatives); no statistical timing model beyond threshold comparison |
| SQL union | — | Not implemented | Union column discovery, marker-based row extraction detection, DBMS dialect padding |
| SQL OOB | — | Not implemented | Callback collector, per-probe nonce correlation, DNS/HTTP exfiltration shapes |
| NoSQL | `src/web_scanner/nosql.rs` | Signature/differential checks | Explicit MongoDB operator matrix and JSON-typed mutation missing |
| XSS reflected | `src/web_scanner/xss.rs`, `markup.rs` | HTML state machine: ElementMarkup, Attribute, RawText, Comment, Cdata, Other; two independent markers; browser oracle confirms execution; CSP-blocked vs DOM-executed classification | No JS string/event-handler/URL-scheme payload families; only two payload kinds (`AttributeBreak`, `TagContext`) |
| XSS stored | `src/web_scanner/stored_xss.rs` | Form placements, marker persistence, restoration | Additional vectors (JSON/header) and context-specific payloads missing |
| XSS DOM | `src/web_scanner/xss.rs` | Execution oracle for DOM-only execution | Static source→sink taint analysis and sink classification not implemented |
| Input vectors | `Placement` enum: `Query`, `Form` | GET/POST form and query only | Missing JSON body, XML/SOAP, headers, cookies, REST path segments, multipart |
| Encoding/WAF | — | Plain payload text | Missing encoding pipeline, case/whitespace/comment alternation |

## Target architecture

```
                 ┌────────────────────────────┐
                 │ InputPoint discovery        │
                 │ query/form/json/xml/header  │
                 │ cookie/path/multipart       │
                 └─────────────┬──────────────┘
                               │ InputPoint
                 ┌─────────────▼──────────────┐
                 │ Injection context classifier│
                 │ SQL: quote/comment/type     │
                 │ XSS: HTML/JS/URL/attribute  │
                 └─────────────┬──────────────┘
                               │ ProbePlan
        ┌──────────────────────▼───────────────────────┐
        │ Payload generator (per family × DBMS × context)│
        │ encoding pipeline + WAF variants + nonce       │
        └──────────────────────┬───────────────────────┘
                               │ Bounded probe schedule
        ┌──────────────────────▼───────────────────────┐
        │ Transport (pinned endpoint, policy, pacing)   │
        └──────────────────────┬───────────────────────┘
                               │ Observation
        ┌──────────────────────▼───────────────────────┐
        │ Response analyzers                            │
        │ error / boolean / timing / union / OOB /      │
        │ reflection context / browser execution        │
        └──────────────────────┬───────────────────────┘
                               │ CandidateObservation
        ┌──────────────────────▼───────────────────────┐
        │ Confirmation engine (stability + independence)│
        │ → Assessment {outcome, confidence, evidence}  │
        └───────────────────────────────────────────────┘
```

### Proposed module layout

| Module | Responsibility | Reuses |
|---|---|---|
| `web_scanner/input.rs` (new) | Discover and validate `InputPoint`s from requests, forms and API catalogs | `Placement`, `native_api`, `api_catalogs` |
| `web_scanner/mutate.rs` (new) | Apply a payload to a typed location (string/number/bool/XML node/path segment/header/cookie) | `native_http_workflows` |
| `web_scanner/encoding.rs` (new) | Deterministic encoding pipeline and WAF variant selection | none |
| `web_scanner/sql.rs` | Error-based family + DBMS error tables | existing |
| `web_scanner/sql_diff.rs` | Boolean/timing families, per-DBMS payloads | existing |
| `web_scanner/sql_union.rs` (new) | Union column discovery and marker row detection | `sql_diff::ResponseContext` |
| `web_scanner/sql_oob.rs` (new) | OOB probe shapes + loopback collector correlation | `native_http`, new callback service |
| `web_scanner/xss.rs` | Reflected + DOM execution; adds JS/attribute/URL payload kinds | existing oracle |
| `web_scanner/markup.rs` | Context state machine; extends to script-string and URL contexts | existing |
| `web_scanner/stored_xss.rs` | Persistence and restoration across vectors | existing |
| `web_scanner/dom_analysis.rs` (new) | Static source→sink hints from fetched scripts/DOM | `chromium`, `javascript` |
| `web_scanner/engine.rs` | Orchestration, budgets, interleaving | existing |

## Input-point model

```json
{
  "$id": "cumo-input-point-v1",
  "type": "object",
  "required": ["id", "location", "name", "value_type", "writable"],
  "properties": {
    "id": {"type": "string", "maxLength": 128},
    "location": {
      "enum": ["query", "form", "json", "xml", "header", "cookie", "path", "multipart"]
    },
    "name": {"type": "string", "maxLength": 256},
    "json_pointer": {"type": ["string", "null"], "maxLength": 512},
    "value_type": {"enum": ["string", "number", "boolean", "array", "object"]},
    "writable": {"type": "boolean"},
    "observed_sample": {"type": ["string", "null"], "maxLength": 512},
    "method": {"enum": ["GET", "POST", "PUT", "PATCH", "DELETE"]}
  }
}
```

Classification rules:

| Location | Discovery | Mutation rule | Safety gate |
|---|---|---|---|
| Query | Existing discovered query parameters | Replace value, preserve other pairs and order | Scope + `max_query_variants` |
| Form | Existing form placements | Replace one field value | Existing form semantics |
| JSON | Declared API operation bodies and observed JSON requests | Replace scalar at `json_pointer`; preserve type shape | Body byte cap |
| XML/SOAP | Declared XML operations | Replace text node or attribute value | Well-formedness preserved |
| Header | Explicit allow-list only (`User-Agent`, `Referer`, `X-Forwarded-For`, custom declared headers) | Replace entire value | Never `Host`, `Content-Length`, `Authorization`, cookie session values unless explicitly selected |
| Cookie | Observed non-session cookies | Replace value | Session cookies are read-only |
| Path | REST templates with declared `{id}` segments | Replace segment bytes with encoded payload | Must remain within declared route pattern |
| Multipart | Declared file/text fields | Replace text field only | No file upload mutation by default |

## Payload-generation architecture

```json
{
  "$id": "cumo-probe-request-v1",
  "type": "object",
  "required": ["input_id", "family", "dbms", "encoding", "nonce", "payload"],
  "properties": {
    "input_id": {"type": "string"},
    "family": {
      "enum": ["error", "boolean", "timing", "union", "oob", "nosql", "xss_reflected", "xss_stored", "xss_dom"]
    },
    "dbms": {
      "enum": ["mysql", "postgresql", "mssql", "oracle", "sqlite", "h2", "mongodb", "generic", "unknown"]
    },
    "encoding": {
      "enum": ["plain", "url", "url_double", "hex", "unicode", "overlong_utf8", "html_entity", "js_escape", "case_mix", "comment_split", "whitespace_alt"]
    },
    "encoding_chain": {"type": "array", "items": {"type": "string"}, "maxItems": 3},
    "context": {"type": "string"},
    "nonce": {"type": "string", "pattern": "^[0-9a-f]{8,32}$"},
    "payload": {"type": "string", "maxLength": 4096},
    "inert": {"type": "boolean", "description": "True when the payload cannot read or modify data"},
    "tier": {"enum": ["diagnostic", "active", "extraction"]}
  }
}
```

Generation rules:

1. Deterministic nonce per task/input/family/round; the nonce is the only value echoed into evidence and the only value an OOB/DOM oracle may transmit.
2. Context-aware: the generator receives the classified context and picks a breakout prefix/suffix. It never emits a payload that cannot parse in that context.
3. DBMS-specific only where the dialect differs; `generic` is the fallback and is explicitly labelled `unconfirmed` when a dialect signal is absent.
4. Encoding is a pipeline of at most three whitelisted transforms. Transforms never produce invalid UTF-8 in the request body; byte-level forms (hex/overlong) are sent only to body/query inputs, never headers.
5. WAF variants are selected deterministically from a fixed table, not randomly, so a rerun reproduces the same probe sequence.
6. Every payload carries `inert`/`tier`; extraction and OOB payloads require an explicit configuration flag.

## SQLi matrix

### Type × DBMS × signal

| Type | MySQL | PostgreSQL | MSSQL | Oracle | SQLite | H2 | Generic fallback | Confirmation signal |
|---|---|---|---|---|---|---|---|---|
| Error-based | `'`/`"` breakout + `extractvalue`/`updatexml` family | quote breakout; `CAST` type error | quote breakout; `CONVERT(int, @@version)` | quote breakout; `UTL_INADDR`/`TO_NUMBER` | quote breakout; SQLite error text | quote breakout; `CAST` error | quote/qouble-quote pair (current) | Same bounded error class on both independent probes, absent from baseline/control |
| Union-based | `UNION SELECT` with dialect padding + marker | `UNION SELECT` with `NULL` cast | `UNION SELECT` with type casts | `UNION SELECT ... FROM dual` | `UNION SELECT` with `NULL` | `UNION SELECT` with casts | marker-only union when column count known | Marker row present in body with stable column count; no data beyond nonce marker |
| Boolean | `AND 1=1` / `AND 1=2` (current) | same | same | `AND 1=1` | same | same | same | Two true variants match, two false variants differ, repeated across ≥2 rounds |
| Time-based | `SLEEP(n)` / `BENCHMARK` | `pg_sleep(n)` (current) | `WAITFOR DELAY` | `DBMS_LOCK.SLEEP` | heavy-query delay (opt-in only) | `SLEEP` if available | none | Two delay probes exceed threshold; matched no-delay controls do not; repeated |
| OOB | `LOAD_FILE`/UNC-free DNS shape | `COPY ... PROGRAM` refused; DNS via `dblink` alternative | `xp_dirtree` DNS shape | `UTL_HTTP`/`UTL_INADDR` | unsupported | unsupported | none | Loopback collector receives the per-probe nonce within deadline; otherwise `inconclusive` |
| NoSQL (Mongo) | — | — | — | — | — | — | `$ne`, `$gt`, `$regex`, `$where` differential | JSON-typed differential only; never code execution |

### Vector × encoding support

| Vector | Plain | URL | Double URL | Hex | Unicode | Overlong UTF-8 | Comment split | Case mix | Whitespace alt |
|---|---|---|---|---|---|---|---|---|---|
| Query | yes | yes | yes | yes | yes | body/query only | yes | yes | `%09/%0a` |
| Form | yes | yes | yes | yes | yes | body only | yes | yes | yes |
| JSON | yes | escaped | escaped | as string | escaped | no | yes | yes | JSON escapes |
| XML/SOAP | yes | escaped | escaped | text only | escaped | no | yes | yes | yes |
| Header | yes | value-encoded | limited | only printable hex | limited | no | yes | yes | no control chars |
| Cookie | yes | value-encoded | limited | printable only | limited | no | yes | yes | no control chars |
| Path | yes | yes | yes | segment-safe | yes | no | yes | yes | no raw control chars |

Encoding constraints: headers/cookies must remain valid HTTP field values (no CR/LF, no NUL); path payloads must keep the route within the declared template; JSON/XML payloads must keep the document parseable.

## XSS matrix

### Type × context × payload family

| Type | Context | Payload family | Example shape (marker substituted) | Confirmation |
|---|---|---|---|---|
| Reflected | HTML element data | element creation | `<img src=x onerror=oracle(NONCE)>` | Payload reflected as ElementMarkup, two independent markers, browser oracle fires |
| Reflected | Double-quoted attribute | attribute breakout | `"><svg/onload=oracle(NONCE)>` | Reflected in Attribute context and payload breaks out to markup |
| Reflected | Single-quoted attribute | attribute breakout | `'><details open ontoggle=oracle(NONCE)>` | Same, quote style matched |
| Reflected | Unquoted attribute | attribute breakout | ` x onmouseover=oracle(NONCE) ` | Same; whitespace-delimited breakout |
| Reflected | Inline script string | script-string breakout | `";oracle(NONCE);//` | Exact reflection inside `RawText`/script context; oracle fires |
| Reflected | Event handler | handler injection | `oracle(NONCE)` | Reflected inside handler context; executed event triggers oracle |
| Reflected | URL attribute (`href`/`src`) | scheme injection | `javascript:oracle(NONCE)` | Scheme payload accepted and executed in browser oracle |
| Stored | Any of the above | form/JSON field persistence | context-specific payload | Marker persists after a second fetch and executes; restoration recorded |
| DOM | source→sink | sink-specific | `#` fragment → `innerHTML` / `eval` / `document.write` | Execution oracle fires without server reflection; sink labelled from static hints |

### Encoding/WAF variants

| Transform | HTML context | Script context | URL context | Notes |
|---|---|---|---|---|
| HTML entity | `&#x3c;` etc. | `<` | n/a | Browser decodes only in HTML parse positions |
| Hex/octal escapes | tag-name escapes | `\x3c`, `\074` | percent | Must remain inside the script grammar |
| Case alternation | `OnErRoR` | n/a | n/a | HTML attribute names are case-insensitive |
| Null byte | rejected in headers; body/query only | script string only | path rejected | Preserve well-formed HTTP |
| Alternative tags | `svg`, `details`, `math`, `video`, `audio` | n/a | n/a | Select from a fixed allow-list of inert markers |
| Event handler combos | `onload`, `ontoggle`, `onerror`, `onfocus` | n/a | n/a | One handler per payload |

## Response analysis matrix

| Analyzer | Inputs | Positive rule | Negative rule | False-positive guard |
|---|---|---|---|---|
| SQL error | Complete body, status | Same bounded error class on both independent probes | No class on complete body | Class absent from baseline/control; probe not echoed in controls |
| Boolean differential | Body hash, length, status, response context | True probes match each other; false probes match each other; true≠false across ≥2 rounds | Stable equality everywhere | Baseline/control stability; response-context hash equality |
| Timing | Measured elapsed time, matched controls | Both delay probes exceed baseline by margin; both no-delay controls do not; repeat | Overlap between delay and control distributions | Minimum samples, median-based margin, no single-sample confirmation |
| Union | Body, nonce marker | Marker row appears with stable column count and no extra data | Marker absent | Marker must be unique; no extraction tier by default |
| OOB | Loopback collector log | Per-probe nonce received within deadline | Nonce absent | Nonce bound to task/input/round; collector loopback-only by default |
| Reflection context | Complete body, exact payload | Payload reflected in classified context | Payload absent | State machine excludes raw-text/comment/CDATA; controls must not contain payload |
| Browser execution | Oracle callback | Oracle fires with the exact nonce after the payload is served | No oracle | CSP-blocked is classified separately; subresource scope enforced |
| DOM exploration | Static hints + oracle | Sink reachable and nonce executed | No execution | Static hint alone is never confirmed |

## XSS context classification rules

| Context | Detection | Executable? | Payload prefix/suffix |
|---|---|---|---|
| ElementMarkup | Outside tags/comments/CDATA/raw-text | yes | none / none |
| Attribute (quoted) | Inside a tag attribute value with quote | yes if breakout succeeds | `"` or `'` + `>` |
| Attribute (unquoted) | Inside a tag attribute value without quote | yes | space + handler |
| RawText (script/style/textarea/title) | Inside raw-text element | script-string breakout only | `";` / `//` |
| Comment | Inside `<!-- -->` | no | none |
| Cdata | Inside `<![CDATA[...]]>` | no | none |
| Url | Inside `href`/`src`/`action` value | `javascript:` only | scheme prefix |
| Other | Declarations/processing instructions | no | none |

Extensions to the current state machine: add `Url`, `ScriptString`, `EventHandler` labels derived from the tag/attribute context instead of only `Attribute`/`RawText`, and record the quote style.

## Evidence and verdict model

```json
{
  "$id": "cumo-web-assessment-v1",
  "type": "object",
  "required": ["input_id", "family", "outcome", "confidence", "evidence"],
  "properties": {
    "input_id": {"type": "string"},
    "family": {"type": "string"},
    "dbms": {"type": "string"},
    "context": {"type": "string"},
    "outcome": {"type": "string"},
    "confidence": {"enum": ["confirmed", "unconfirmed", "inconclusive", "unassessed"]},
    "tier": {"enum": ["diagnostic", "active", "extraction"]},
    "evidence": {
      "type": "object",
      "properties": {
        "rounds": {"type": "integer", "minimum": 0, "maximum": 8},
        "stable": {"type": "boolean"},
        "signal": {"type": "string", "maxLength": 64},
        "elapsed_ms": {"type": ["number", "null"]},
        "oracle": {"type": ["string", "null"]},
        "limitations": {"type": "array", "items": {"type": "string"}, "maxItems": 8}
      }
    }
  }
}
```

Rules: no raw payload, secret, cookie value or response body is stored; evidence stores nonces/hashes, bounded labels and counts only.

## Execution bounds

| Bound | Proposed default | Ceiling |
|---|---|---|
| Input points per endpoint | 16 | 64 |
| Payloads per input per family | 4 | 16 |
| Probe rounds (boolean/timing) | 2 | 4 |
| Total probes per endpoint | 128 | 512 |
| Timing samples per class | 3 | 5 |
| OOB callback deadline | 10 s | 30 s |
| Union column probes | 1–16 | 32 |
| XSS payload length | 512 B | 4096 B |
| Encoding chain length | 2 | 3 |
| Per-task web request budget | existing `max_requests` | existing ceiling |

All probes go through the existing pacing controller, central policy, interface/proxy binding and cancellation gates. A credential/session-authenticated surface is only mutated when the task explicitly enables authenticated probing.

## Phased implementation plan

### Phase 1 — Input points and encoding (foundation)

**Status: implemented (foundation only).** `web_scanner/input.rs` and `web_scanner/encoding.rs` are in tree with unit tests. Engine/request wiring is not enabled yet; both modules carry a narrow, documented `allow(dead_code)` until integration.

- Add `input.rs`: query/form/JSON/header/path/cookie discovery with typed mutation.
- Add `encoding.rs`: plain/url/double-url/unicode/comment/case/whitespace transforms and validation.
- Add tests: JSON pointer replacement preserves type; header value rejects CR/LF; path stays in template; encoding chain round-trips.
- Gate: existing query/form behavior unchanged; new vectors produce structurally valid requests.

### Phase 2 — SQL DBMS matrix

**Status: implemented.** Dialect payload tables, typed timing-unsupported outcomes, statistical timing comparator and extended error tokens are in `sql_diff.rs`/`sql.rs` with tests. The comparator is not yet wired into the live sampling path.

- Extend `sql_diff.rs` with per-DBMS boolean/time payload tables (MySQL, MSSQL, Oracle, SQLite, H2, PostgreSQL).
- Add a small statistical timing comparator (median/margin, minimum samples).
- Add fixture tests with dialect-specific error/response bodies.
- Gate: each dialect's positive fixture confirms; cross-dialect negative fixtures stay unconfirmed; no single-sample timing confirmation.

### Phase 3 — Union and NoSQL

**Status: implemented.** Nonce-only union payloads/evaluation are in `sql_union.rs`; the MongoDB `$ne`/`$gt`/`$regex` differential is in `nosql.rs` (`$where` and JS-capable operators are excluded). Engine wiring is not enabled yet.

- Add `sql_union.rs` with column-count discovery using `ORDER BY`/`UNION SELECT NULL` probes and nonce marker rows.
- Extend `nosql.rs` with JSON-typed Mongo operator differential (`$ne`, `$gt`, `$regex`, `$where`).
- Gate: union marker detected only when the marker row is stable; no data extraction; NoSQL differential requires JSON content type and stable controls.

### Phase 4 — XSS context and payload matrix

**Status: implemented.** `markup.rs` now classifies quoted/unquoted attributes, script strings, event handlers and URL attributes; `xss.rs` provides the matching payload kinds through `payloads_for`. Execution confirmation still requires the browser oracle; interaction-dependent contexts stay unconfirmed.

- Extend `markup.rs` with `Url`, `ScriptString`, `EventHandler`, quote style.
- Extend `xss.rs` payload kinds: script-string breakout, handler injection, `javascript:` scheme, alternative tags.
- Gate: each context fixture executes via the oracle; wrong-context payloads do not confirm; raw-text/comment/CDATA remain non-executable.

### Phase 5 — Stored XSS vectors and DOM hints

**Status: implemented.** `stored_xss.rs` supports Form/Json/Header vectors with the existing persistence/restoration rules; `dom_analysis.rs` produces bounded, non-confirming source→sink hints.

- Extend `stored_xss.rs` to JSON/header vectors where persistence is observable.
- Add `dom_analysis.rs` static source→sink hints from fetched scripts; hints never confirm alone.
- Gate: stored marker persists and executes after refetch; DOM evidence requires oracle execution.

### Phase 6 — OOB (opt-in)

**Status: implemented (shaping and correlation only).** `sql_oob.rs` provides the disabled-by-default loopback-only configuration, dialect matrix, inert MySQL expression payload and nonce correlation. No listener is started; collector/engine wiring is a separate step.

- Add a loopback DNS/HTTP collector with per-probe nonce binding; external callback origin requires explicit configuration.
- Add `sql_oob.rs` with dialect-safe OOB shapes.
- Gate: loopback collector correlates nonce; absent callback is inconclusive, never negative; no external exfiltration by default.

## Required test fixtures

| Fixture | Purpose | Determinism |
|---|---|---|
| SQL error per dialect | Error-class detection | Fixed status/body per dialect |
| Boolean tautology server | True/false differential | Fixed response per branch |
| Timing server | Delay vs no-delay | Controlled delay; median margin |
| Union column server | Column discovery | Fixed column count per route |
| Reflected XSS per context | Context classification + execution | Fixed HTML per context |
| Stored XSS form/JSON | Persistence and restoration | In-memory store; second fetch |
| DOM sink page | Source→sink execution | Fixed script; oracle callback |
| OOB collector | Nonce correlation | Loopback only |
| Negative controls | No false positives | Payloads inert or context-invalid |

All fixtures are loopback-only and use reserved documentation addresses where relevant. Probes must remain cancellable; tests assert request ceilings and absence of retries beyond policy.

## Compatibility and rollout

- New families are additive fields on web-scan reports; existing consumers and saved reports remain readable.
- Default scan profile: diagnostic error/boolean/reflection checks only, existing conservative semantics.
- Extraction, OOB and authenticated mutation are explicit opt-ins and must be visible in the launcher review and report limitations.
- UI: show family/dialect/context/tier and the bounded evidence; never display raw payloads or bodies.
- Rollback: each phase is an isolated module addition; disabling a family leaves prior reports and routes intact.

## Resolved decisions (approved 2026-11-08)

1. **Union probing is nonce-only.** Union checks detect a stable marker row and column count; they never extract data beyond the nonce. Data extraction remains out of scope.
2. **OOB is loopback-only by default.** External callback origins require explicit operator configuration and are refused otherwise; absent callbacks are inconclusive, never negative.
3. **Header/cookie mutation is a separate opt-in.** It is not enabled merely because active probing is enabled; session-like cookies stay read-only.
4. **Dialect selection.** DBMS dialect is inferred from Phase 2 error/differential signals; `generic` is the fallback and its findings stay `unconfirmed` when no dialect signal exists.

## Open decisions

None pending. Decisions 1–4 above are approved for implementation. Any future request to add non-nonce union extraction, external OOB origins, or default header/cookie mutation requires a new explicit approval.

## Implementation log (2026-11-08)

- Phase 1 delivered in `src/web_scanner/input.rs` (typed `Location`/`ValueType`/`InputPoint`/`Mutation`, JSON pointer type-preserving mutation, header/cookie/path/XML validation and session-cookie protection) and `src/web_scanner/encoding.rs` (deterministic 11-transform pipeline, 3-step chain, 4096-byte bound, location restrictions).
- Phase 2 delivered in `src/web_scanner/sql_diff.rs` (`Dialect`, `boolean_payloads_for`, `timing_payloads_for`, `timing_signal`) and `src/web_scanner/sql.rs` (H2/MySQL/MSSQL error tokens). MySQL/PostgreSQL timing use expression forms; MSSQL/Oracle/SQLite/H2/Generic return a typed unsupported outcome instead of emitting stacked statements.
- Phase 3 delivered in `src/web_scanner/sql_union.rs` (nonce-only union probes and evaluation, 1–16 columns, no extraction) and `src/web_scanner/nosql.rs` (Mongo `$ne`/`$gt`/`$regex` differential; `$where`/JS operators excluded).
- Phase 4 delivered in `src/web_scanner/markup.rs` (quoted/unquoted attributes, script strings, event handlers, URL attributes) and `src/web_scanner/xss.rs` (`payloads_for` matrix: script-string breakout, handler injection, `javascript:` scheme, alternative tags). Interaction-dependent contexts remain unconfirmed without oracle execution.
- Phase 5 delivered in `src/web_scanner/stored_xss.rs` (Form/Json/Header vectors, unchanged persistence/restoration rules) and `src/web_scanner/dom_analysis.rs` (bounded, non-confirming source→sink hints).
- Phase 6 delivered in `src/web_scanner/sql_oob.rs` (disabled-by-default loopback-only config, dialect matrix, inert MySQL expression payload, bounded nonce correlation). No listener is started.
- Tests: 11 input, 10 encoding, 63 SQL, 34 SQL-diff, 9 union, 33 NoSQL, 23 markup, 28 XSS, 28 stored-XSS, 12 DOM-analysis and 13 OOB tests pass serially. Full suite: 2,955 passed, 0 failed, 84 ignored. `cargo clippy --all-targets -- -D warnings` and `./tools/validate.sh` pass; `cargo test --bin cumo-dev` 5 passed.
- Live integration: input-point discovery from API catalogs (JSON body/header/path), the timing comparator, `payloads_for`, DOM hints, loopback OOB, union marker probing and the Mongo differential are wired into the engine (see the live integration table below). Remaining vector gaps: XML body mutation, cookie probing and multipart text fields.
- Local-target verification: `src/web_scanner/local_target_tests.rs` starts a controlled loopback fixture (127.0.0.1, not the host's port 80) and runs 8 tests: the real engine confirms an SQL error signature on `/sql`, classifies element/double-quoted-attribute/script-string/event-handler/URL/comment contexts, and the new `input`, `encoding`, `sql_union`, `dom_analysis` and `sql_oob` APIs are exercised against live HTTP responses. Result: 8 passed in 0.44 s; no external network.
- The local test demonstrates the module contracts and the then-existing live detection. Wiring status for each module is recorded in the live integration table below.

## Live integration status (2026-11-08)

| Backlog item | Status | Where |
|---|---|---|
| Statistical timing comparator in live SQL sampling | Implemented | `sql_diff.rs` (`timing_signal`, 3–4 rounds, family-aware validation) and `engine.rs` timing family; two-round timing rows stay unconfirmed with a limitation |
| Nonce-only union marker probing | Implemented | `sql_union.rs` column discovery + marker evaluation wired into `engine.rs`; `Report.sql_union` rows, no data extraction |
| MongoDB operator differential | Implemented | `nosql.rs` `$ne`/`$gt`/`$regex` two-round evaluation wired into the live JSON-body path; `Report.nosql_mongo` rows, `$where`/JS operators excluded |
| Context-targeted XSS payloads (`payloads_for`) | Implemented | `xss.rs` matrix consumed by the `engine.rs` execution flow; only oracle execution confirms |
| DOM hints in reports | Implemented | `Report.dom_hints`/`dom_analysis_truncated`, populated in `engine.rs` for complete HTML/JS 2xx pages; bounded to 32 hints |
| Encoding/WAF variants in live SQL/XSS probes | Implemented | opt-in `Config.waf_encoding`, deterministic `Plain/Url/…` chains, plain baseline/control, decoded/wire marker detection |
| JSON/header/path input vectors | Implemented | API-catalog `body`/`header`/`path` inputs become `InputPoint`s (`json_body_checks`/`header_checks`/`path_checks`), probed with SQL error-signature and reflected-markup families; `Report.input_probes` rows. XML/cookie/multipart remain unwired. |
| OOB collector | Implemented | lazy `127.0.0.1:0` HTTP collector with bounded nonce correlation; Oracle expression-form `UTL_HTTP.REQUEST(...)` probe; `Report.oob`; missing callbacks stay inconclusive. MySQL UNC still needs an operator-managed DNS/SMB origin; MSSQL/PostgreSQL/H2/SQLite remain unsupported without stacked statements. |
| Removal of foundation `allow(dead_code)` | Done for delivered flows | `dom_analysis`, `xss::payloads_for`, `timing_signal`, `encoding`, `input`, `sql_oob`, `sql_union` and the Mongo helpers are consumed; only narrow test-only allowances remain |

Timing budget note: `Config` validation and the finding text still describe two-round budgets; a timing scan must be budgeted for at least three complete rounds to confirm. The finding text was updated to "at least three independent rounds with statistical comparator agreement"; the request-budget formula intentionally stays compatible with boolean-only timing-disabled scans.
