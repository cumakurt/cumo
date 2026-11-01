# Competitive validation and fixture corpus

This document covers the reproducible fixture-corpus half of milestone M13
(competitive validation and release qualification). The competitor-comparison
half of M13 is out of scope here: no licensed competitor is available to this
project, and no public application may be scanned.

“All modern techniques” is an evolving research program, not a defensible
completeness claim. A feature is implemented only when its discovery,
execution, negative controls, result persistence, UI/reporting, cancellation
and regression fixtures pass. Product parity must be demonstrated on a
reproducible corpus, never inferred from check count.

## Acunetix / Invicti capability comparison

[ACUNETIX-COMPARISON.md](ACUNETIX-COMPARISON.md) compares Cumo's implemented
capabilities against the publicly documented capabilities of Acunetix (now
Invicti Web + API). It is a documentation review with a capability matrix and a
prioritized gap list; it contains no measured competitor result and makes no
parity claim.

## Comparison harness (reproducible, offline)

`tools/compare-scanners.cjs` computes the M13 measurement dimensions from two
operator-supplied report files. It is a **measurement tool, not a result**: it
refuses to run without real inputs, never invents a metric and never contacts a
network or invokes a scanner binary.

```sh
node tools/compare-scanners.cjs --left cumo-findings.json --right competitor-findings.json
```

Both inputs must be JSON arrays (or `{ "findings": [...] }`) of normalized rows:

| Field | Meaning |
| --- | --- |
| `family` | detector family key, e.g. `reflected_markup`, `sql_error_signature` |
| `location` (or `path`/`url`) | the observed route, without query values |
| `name` (or `input`/`parameter`) | the typed input name |
| `expected` | `positive` or `negative`, when the row is a corpus case |

Output is a deterministic JSON document with per-family agreement counts
(`matched`, `only_left`, `only_right`) and, **only when every row declares
`expected`**, recall and precision. When `expected` is missing the harness
reports `corpus: null` and an explicit `corpus_note` — it never computes a
ratio from partial data.

`tests/compare_scanners.cjs` asserts the contract: agreement/recall only with
declared expectations, explicit refusals for missing or malformed input,
deterministic offline output, and no network or scanner invocation.

### What a real competitor run would still require

A defensible Acunetix (or any competitor) comparison needs all of the
following, none of which this project currently has:

* a licensed competitor installation the operator is permitted to execute;
* an authorized target under the same scope, credentials, budgets and test
  data on both sides;
* an export from the competitor projected into the row schema above;
* wall-clock, request and byte counts captured under equal budgets.

Until those exist, the harness stays idle. Any published comparison without
them would be a fabricated result, so none is published here.

## Scope status (honest statement)

* **No competitor run has been performed.** No licensed commercial or
  open-source scanner has been executed against this corpus or any other
  target for comparison.
* **No public application has been scanned.** OWASP Juice Shop, OWASP WebGoat,
  crAPI and every other public or intentionally vulnerable application remain
  untouched. No authorized application benchmark has been run.
* **Route/input recall and per-family precision/recall have NOT been measured.**
  The corpus below is the pinned measurement substrate, not a result set.
* **No parity or completeness claim is made.** Missing protocols and
  business-logic expectations stay visible in the plan and in this document
  rather than being folded into an unearned “complete” label.

Measured dimensions defined for M13 (none of them have been measured yet):

| Dimension | Definition |
| --- | --- |
| Route/input recall | Discovered routes and typed inputs versus the corpus’s declared surface. |
| Per-family precision/recall | Positive hits and false positives per detector family on paired cases. |
| Verified false positives | Negative-control cases that must stay quiet. |
| Duration | Wall-clock time for an equal-budget run. |
| Request/byte counts | Traffic efficiency under equal scope and budgets. |
| Authenticated depth | How far past the login boundary a session reaches. |
| Recovery | Whether an interrupted or capped run resumes without silent loss. |

Competitive comparison, when a licensed competitor becomes available, must use
equal credentials, equal scope, equal budgets and equal test data. Published
vendor capability lists are a benchmark description, not independently
measured results.

## Corpus layout

```text
tests/fixtures/web-corpus/
  manifest.json          # pinned case catalog (schema cumo.web_corpus/1)
  cases/
    <case-id>/
      ...                # small static HTML/JS/JSON/robots/xml files
```

Every case is synthetic. Fixtures must not embed real credentials, real hosts
or vendor branding. Hostnames in fixtures use the reserved `.test` suffix
(for example `https://app.fixture.test`).

Each case directory holds the static files that express one property:

* HTML/JS bodies express client-side and reflection properties.
* `response.json` files are synthetic response envelopes (status, headers,
  cookies, body reference) for header, cookie, CORS, CSP and soft-404 cases.
* `robots.txt` / `sitemap.xml` express robots and sitemap advertisement.

### Topics covered

The corpus publishes paired positive and negative cases for each topic
(positive = the property is present; negative = the property is correctly
absent):

| Topic | Family | Positive expected observation | Negative expected observation |
| --- | --- | --- | --- |
| `reflected-markup` | `WSTG-INPV` | typed query input observed; reflected markup confirmed | reflected markup correctly absent |
| `sql-error-signature` | `WSTG-ERRH` | SQL error signature confirmed | SQL error signature correctly absent |
| `cookie-policy` | `WSTG-SESS` | cookie without HttpOnly | cookie policy attributes present |
| `security-headers` | `WSTG-CONF-02` | security header policy absent | security header policy present |
| `cors-config` | `WSTG-CONF-02` | permissive CORS configuration observed | CORS policy correctly restricted |
| `csp-presence` | `WSTG-CLNT` | CSP absent | CSP policy present |
| `client-storage` | `WSTG-CLNT` | localStorage key present | client storage exposure correctly absent |
| `postmessage-origin` | `WSTG-CLNT` | postMessage without origin check | postMessage origin check present |
| `service-worker` | `WSTG-CLNT` | service worker advertised | service worker correctly absent |
| `source-map` | `WSTG-INFO` | source map advertised | source map correctly absent |
| `robots-sitemap` | `WSTG-INFO` | robots/sitemap advertisement observed | robots/sitemap advertisement correctly absent |
| `soft-404` | `WSTG-INFO` | soft-404 catch-all observed | hard 404 correctly returned |

## Manifest schema (`cumo.web_corpus/1`)

```json
{
  "schema": "cumo.web_corpus/1",
  "corpus_version": 1,
  "title": "Cumo pinned modern-web fixture corpus",
  "description": "…",
  "cases": [
    {
      "id": "reflected-markup-positive",
      "family": "WSTG-INPV",
      "topic": "reflected-markup",
      "polarity": "positive",
      "expected": "typed query input observed; reflected markup confirmed",
      "files": ["page.html", "reflect.js"]
    }
  ]
}
```

| Field | Meaning |
| --- | --- |
| `schema` | Fixed manifest schema identifier. |
| `corpus_version` | Integer pin for the corpus contents. |
| `cases[].id` | Stable case identifier; also the case directory name. |
| `cases[].family` | OWASP WSTG family the case targets. |
| `cases[].topic` | Detector topic key (one of the table rows above). |
| `cases[].polarity` | `positive` (property present) or `negative` (property correctly absent). |
| `cases[].expected` | Expected Cumo observation string for the case. |
| `cases[].files` | File names inside `cases/<id>/`, relative and non-escaping. |

## Builder output schema (`cumo.web_corpus_build/1`)

`tools/build-web-corpus-fixtures.cjs` copies the corpus into a caller-specified
output directory and writes `corpus.json`:

```json
{
  "schema": "cumo.web_corpus_build/1",
  "corpus_version": 1,
  "source": "tests/fixtures/web-corpus",
  "generator": "tools/build-web-corpus-fixtures.cjs",
  "case_count": 24,
  "file_count": 50,
  "cases": [ { "id": "…", "family": "…", "topic": "…", "polarity": "…", "expected": "…", "files": [ { "path": "cases/…", "sha256": "…", "bytes": 0 } ] } ],
  "files": [ { "path": "manifest.json", "sha256": "…", "bytes": 0 } ]
}
```

Every `sha256` is the SHA-256 of the exact file bytes in the source corpus.
The builder is deterministic (stable path order, no timestamps), offline
(no fetch, no package install, no subprocess network tool), and refuses to
write any path outside the requested output directory.

## Reproduce the corpus

```sh
node tools/build-web-corpus-fixtures.cjs /tmp/cumo-web-corpus
node tests/web_corpus_manifest.cjs
node --check tools/build-web-corpus-fixtures.cjs
node --check tests/web_corpus_manifest.cjs
```

`tests/web_corpus_manifest.cjs` builds the corpus into a temp directory and
asserts:

1. the manifest schema and required topic coverage;
2. that every case file exists in both the source corpus and the build output
   and that SHA-256 hashes match `corpus.json`;
3. at least one positive and one negative case per claimed WSTG family and
   per topic;
4. that no fixture contains a credential-like assignment with a
   non-placeholder value;
5. that the builder is offline and reads only `tests/fixtures/web-corpus`.

## What this corpus is not

This corpus is purpose-built, local and static. It is not a substitute for an
authorized application benchmark against a full vulnerable application, and
it is not a competitor scorecard. Until reproducible M13 results exist, route
recall, input recall, per-family precision/recall, verified false positives,
duration, request/byte counts, authenticated depth and recovery remain
unmeasured. Missing protocol families and business-logic expectations stay
visible in `webplan.md` and must not be described as covered.