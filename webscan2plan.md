# Web scan v2 · limitsiz, profilli, çoklu hedef plan

Status date: 2026-11-01. Scope: the dedicated Web scan experience only. Normal scan
behavior and defaults stay backward compatible.

## Goals

1. **No operator limits** in the web launcher: no page/request/depth/body/time inputs.
   Hard internal safety ceilings and cancellation remain (unbounded work is not allowed),
   but they are high enough to run full automated scans.
2. **Multiple targets** per web scan, typed as a list or imported from a text/CSV file.
3. **Scan name** per run.
4. **Scan profiles** (policy presets) over every Cumo web family, e.g. full, discovery
   (directory/crawl only), headers, xss, sqli, traversal, template, nosql, ssrf,
   xss-execution, command, ldap, xpath, crlf.
5. **Crawling first**: the crawl stage must finish before any detection family starts;
   detection consumes the crawl inventory.
6. **Advanced crawling**, including bounded directory/path discovery.
7. **Richer live flow**: phase timeline (crawl → detection), live counters, per-family
   progress where available, findings feed; all bounded and cancellable.

## Contract (v2)

`POST /api/web-scan/prepare`
```json
{"name":"optional","targets":["example.com","https://app.test/x"],
 "scheme":"auto|http|https","port":null,"nuclei":false,"profile":"full"}
```
Response: `{request, effective:{targets,ports,scheme,profile,families,crawl,nuclei}, warnings}`.

- `targets` 1..1000 unique entries; each ≤2048 bytes; same per-target rules as v1.
- `name` optional ≤120 chars; default `Web scan · <first host>`.
- No limits in the body. The builder sets internal ceilings.
- Profiles map to web-scanner family flags; `discovery` enables crawl/path discovery only
  and disables every detection family; `full` enables all families that need no operator
  fixture (stored-XSS and XXE fixtures remain opt-in separately).
- `nuclei` stays optional and is tagged separately.

## Workstreams

| ID | Item | Status |
| --- | --- | --- |
| V2.1 | No-limit launcher and raised engine/report ceilings | [x] |
| V2.2 | Multi-target list + file import (client-side parse) | [x] |
| V2.3 | Scan name | [x] |
| V2.4 | Profile presets over all web families | [x] |
| V2.5 | Crawl-before-detection guarantee documented and asserted | [x] |
| V2.6 | Advanced crawl: bounded directory/path discovery | [x] |
| V2.7 | Live flow: phase timeline, counters, findings feed | [x] |
| V2.8 | UI: launcher v2, profile selector, no limit fields | [x] |
| V2.9 | Tests, docs, validation record | [x] |

## Safety ceiling (internal, not operator-facing)

Pages 10,000 · requests 200,000 · depth 32 · body budget 1 GiB · elapsed 24 h per origin,
with the existing cancellation, per-response byte bounds and watchdog. A report that hits
a ceiling is explicitly `limited`; no completeness claim is made.

## Completion log

<!-- append below this line -->
- 2026-11-01 · Plan created; V2.1–V2.5, V2.7–V2.9 started in the backend/UI round.
- 2026-11-01 · V2.1–V2.5, V2.7–V2.9 complete. Launcher v2 accepts a name, 1..1000
  targets (typed or imported client-side), scheme/port, optional Nuclei and 16 profiles;
  operator limit fields are gone and the builder always sets internal ceilings (10,000
  pages / 200,000 requests / depth 32 / 1 GiB / 86,400 s). Engine and report validation
  ceilings were raised; defaults and normal-scan behavior are unchanged. A load-bearing
  test proves detection starts only after the crawl frontier is exhausted.
- 2026-11-01 · V2.6 complete. `src/web_scanner/paths.rs` adds a bounded, plain-ASCII
  directory corpus (150+ candidates, no traversal/encoding tricks) and the engine seeds
  those candidates into the same crawl frontier, so they obey scope/robots/path/depth/
  duplicate/budget gates and finish before detection. The launcher enables discovery with
  the corpus ceiling. Integration test: an unlinked `/app/admin` is discovered before any
  `cumo-` detection probe. Plan/feature/docs updated.
