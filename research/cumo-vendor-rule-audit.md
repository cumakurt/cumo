# Cumo vendor-derived detection audit

Scope: verify which Acunetix/Invicti-derived designs are actually reachable in Cumo's
**web scan engine** today. Method: read-only source inspection of the launcher
(`src/api.rs::web_scan`), the native crawler/verifier (`src/web_scanner/`), the generic
assessment pipeline (`src/scanner.rs`) and the vendor catalog. No scan was run.

Legend for **Actually active?**
`active` = reached from a normal launcher task; `opt-in only` = exists but needs a flag no
launcher profile sets; `unreachable` = code exists but no launcher path selects/arms it;
`absent` = no implementation found.

## 1. Item audit

| Item | Claimed in research | Actually active? | Where in code | Gap or limitation |
|------|---------------------|------------------|---------------|-------------------|
| Open-redirect detection family | implemented now (§7) | **active** | `rules.rs:29,104`; `engine.rs:217,3436`; `api.rs:1218-1220`; profiles `api.rs:647-663,694-709,764-766` | Only GET query params with redirect-shaped names; `.invalid` probes; not in `quick`. |
| Cacheable session responses | implemented now passive (§7) | **active** | `modern.rs:137,219-231`; runs via `engine.rs:602` | Only anonymous 2xx with `Set-Cookie` + explicit `public`/positive max-age; keys on Set-Cookie only (no `Authorization`/`Vary` model). |
| Debug/error page exposure | implemented now passive (§7) | **active** | `passive.rs:328,867` | Requires two markers, textual media type; JSON errors excluded. |
| Version-bearing header inventory | implemented now passive (§7) | **active** | `passive.rs:351,870`; base-only matcher `vulnerability.rs:435` | Inventory only; no CVE/currentness claim. |
| CORS wildcard misconfiguration | implemented now passive (§7) | **active** | `passive.rs:389,873`; base-only `builtin_rules.rs:350` | No preflight/credentialed cross-origin test; wildcard on non-JSON non-credential responses ignored. |
| Advertised dangerous methods | implemented now passive (§7) | **active** | `passive.rs:481,882`; base-only `builtin_rules.rs:361` | Only on 4xx/5xx; no method is sent; advisory header only. |
| CSRF token-field inventory | implemented now passive (§7) | **active** | `passive.rs:800,824`; `engine.rs:801-862` | Counts rendered state-changing forms; cookie-only/SameSite/origin checks unassessed. |
| Sensitive file exposure | implemented now (path+format gate, §7) | **active** | `passive.rs:677,891`; corpus `paths.rs:70-76`; `exposure.rs:5` | Narrow path allowlist; only paths actually probed; values discarded. |
| Passive JWT inspection | implemented (§ profile-transfer) | **active** | `modern.rs:107,213`; runs via `engine.rs:602` | Only `alg=none` + empty signature; signed/malformed ignored; no replay. |
| Static JS route discovery | implemented (methods §) | **active** | `engine.rs:748-775,961-1003`; `javascript.rs:4,8` | Literal `fetch`/`axios.get`/`xhr.open("GET")` only; 32 assets / 64 routes; no execution. |
| API contract inventory | partial/full inventory (§6) | **active** (detect); **opt-in only** (operation replay) | detect `engine.rs:924-959`; gate `inventory.rs:382`; `api.rs:893` | Contract detection always runs; concrete operation scheduling only in `api` profile. |
| Version-based vendor candidates | integrated (vendor doc) | **active** (assessment phase) | `scanner.rs:2169-2205,3351`; `probe.rs:30`; `vendor_catalog.rs:561-597` | Not part of `web_scanner`; requires an already named product+version and HTTP-eligible service. |
| Mixed content / SRI / CSP-meta follow-ups | implemented (§8 follow-up) | **active** | `passive.rs:151,189,226`; via `engine.rs:607-626` | Inventory/indicator only; URLs discarded; browser behaviour untested. |
| Host-header attack checks | gap, needs controlled Host (§6/§8) | **opt-in only** | `native_http_workflows.rs:1385,1495`; gate `scanner.rs:1597,1719`; default `advanced.rs:216` | Requires `extended_checks` **and** operator `http_virtual_hosts`; no launcher profile sets either. |
| HTTP parameter pollution | gap (§6/§8) | **absent** | no matches in `src/` | Needs duplicate-param baseline construction. |
| Prototype pollution (query/JSON) | gap (§6/§8) | **absent** | no matches in `src/` | Needs declared JSON fixtures; current engine refuses un-declared bodies. |
| Subdomain takeover | gap (§6) | **absent** | no implementation found | DNS/claim verification is out of a pinned HTTP read-only scanner. |
| Virtual-host audit | gap (§6) | **opt-in only** | `scanner.rs:1773`; `native_http_vhosts::run` | Requires `extended_checks` + `http_virtual_hosts`; launcher profile cannot set it. |
| Typed CORS preflight comparison | gap, needs controlled OPTIONS (§8) | **opt-in only** | `native_http_workflows.rs:508,1556` | Reached only through `complete_with_vhosts` under `scanner.rs:1597,1719` (`extended_checks`). |
| Client-side library CVE mapping | partial, version hints only (§6) | **absent** (mapping) | version hints in fingerprint; no advisory lookup | Needs a maintained client-library advisory feed with version semantics. |
| GraphQL audit | partial, inventory only (§6) | **opt-in only** (inventory) | `engine.rs:924-959`; replay gate `inventory.rs:382` | SDL/introspection inventory only; no unauthorized mutation. |
| Stored SQLi/LFI | partial (§6) | **unreachable** | only `Detector::StoredXss` exists (`rules.rs:33`) | No stored-SQLi/LFI detector; stored XSS itself is launcher-unreachable (below). |
| Blind/out-of-band XSS/SSRF | intentional absence (§6) | **absent** | none | No callback infrastructure; intentional. |

## 2. Verification notes (activation path)

- **Open redirect**: `Detector::Redirect.enabled` reads `config.redirect_checks` (`rules.rs:104`);
  `runnable` also requires anonymous, no sessions, no resume (`rules.rs:113-123`). `apply_family("redirect")`
  sets the flag + `max_redirect_checks=4` (`api.rs:1218-1220`). Reached by `verify_phase`
  (`engine.rs:193-221`) → `verify_redirect` (`engine.rs:3436`). Profiles: `full` (`api.rs:662`),
  `owasp` (`api.rs:708`), `redirect` (`api.rs:764-766`).
- **Passive response module**: `engine.rs:601-633` calls `modern::evaluate`, `passive::evaluate`
  and `exposure::evaluate` for **every collected `Kind::Page` response that is not a catch-all**.
  There is no `Detector` flag and no profile gate here. Therefore all passive items run even under
  the `discovery` profile (which selects no families).
- **`passive_policy` is a marker, not a gate**: `apply_family` has an empty branch
  (`api.rs:1222-1223`). The `headers`/`passive` profiles (`api.rs:669-676`) do not enable anything
  that is not already on; they differ only in documentation/labels.
- **Builtin header rules are base-URL only**: `web-cors-wildcard`, `web-methods-advertised`,
  `VersionHeader` are evaluated against `Response::from_service` (single first `service.evidence`
  URL, `vulnerability.rs:276-307,430-436`) from `analyze_mandatory_recorded`, called at
  `scanner.rs:2196`. The passive module is what evaluates every page (`passive.rs`).
- **JWT / cacheable**: both inside `modern::evaluate` (`modern.rs:194`), invoked `engine.rs:602`;
  require `complete`, non-ambiguous, anonymous (`engine.rs:604-606`).
- **API inventory**: `contracts::detect` runs on eligible responses (`engine.rs:924-959`), so the
  inventory surface is active; `api_get_discovery` gates whether eligible operations are enqueued
  (`inventory.rs:382`) and is set only when `profile.name == "api"` (`api.rs:893`; profile
  `api.rs:677-688`).
- **Vendor candidates**: `vendor_catalog::probe::eligible` (`probe.rs:30`) requires an HTTP page or
  HTTP-named service; `probe::run` needs `fingerprint_candidates` (observed product/tech + version,
  `vendor_catalog.rs:707`); `analyze_observed` maps exact normalized versions (`vendor_catalog.rs:561-597`).
  Called during assessment regardless of web profile (`scanner.rs:2169-2205`; safe-scan path
  `scanner.rs:3351`). The launcher sets `assessments: true` (`api.rs:942`).

## 3. Dead or unreachable rules

- **`Detector::Xxe`** and **`Detector::StoredXss`** (`rules.rs:32-33,86,107-108,119-120`):
  compiled and listed in `Detector::ALL`/catalog, but **no `apply_family` branch** exists for
  `xxe`/`stored_xss` (`api.rs:1160-1227`) and no `PROFILES` entry uses them (`api.rs:645-768`).
  Even if flags were set, `runnable` requires non-empty fixtures and the launcher clears sessions
  and accepts no fixture input (`api.rs:889`). Unreachable from the web launcher.
- **`authorization` / `bfla` catalog rules** (`rules.rs:242-255`): declared in `catalog()` but there
  is no `apply_family` branch and the launcher clears sessions (`api.rs:889`); catalog-only.
- **`native_http_readonly_vulns::run`** suite (ColdFusion traversal, Joomla SQLi, Apache range,
  IIS/WebDAV, malware host, proxy loopback, misfortune cookie): requires
  `task.advanced.http_readonly_vulnerability_checks` **and** `extended_checks`
  (`scanner.rs:1597,1631-1635`); both default `false` (`advanced.rs:216,256`) and the launcher builds
  `Options { ..Default::default() }` (`api.rs:905-908`). Not reachable from a launcher task.
- **`native_http_workflows` host-header/CORS/vhost** as above: `extended_checks`-gated; no profile.
- **`Detector::SqlTiming.live_id()` returns `"sql_diff"`** (`rules.rs:77-82`). The `sql_timing`
  profile is reachable, but its report family label collides with the boolean-differential family;
  a reporting/label defect, not dead code.

## 4. Prioritized gaps (max 10)

1. **Host-header checks** — add an `extended`/web-scanner request mode that sends a fixed synthetic
   `Host` and an absolute-URI request to the same pinned peer, with a no-cache/third-origin guard.
   Currently only operator-driven `http_virtual_hosts` + `extended_checks` (`scanner.rs:1597-1719`).
2. **Typed CORS preflight in the web scanner** — lift `native_http_workflows::cors`
   (`native_http_workflows.rs:508`) behind a `web_scanner` config flag instead of the generic
   `extended_checks` gate, and compare an `OPTIONS` preflight with two reserved origins.
3. **Profile gating honesty** — either gate `modern/passive/exposure` behind a real flag or relabel
   `discovery/headers/passive`; today they run unconditionally (`engine.rs:601-633`), so the
   `passive_policy` marker is misleading (`api.rs:1222`).
4. **HTTP parameter pollution** — add duplicate-name construction with a baseline proving the server
   consumes the second value; otherwise differences are uninterpretable.
5. **Prototype pollution** — implement only as an explicit JSON-fixture family (declared body),
   never as default crawl behaviour.
6. **Client-side library CVE mapping** — finish the version-inventory path (jQuery/Bootstrap/etc.)
   and attach a maintained, explicitly versioned advisory feed; do not reuse vendor rows.
7. **Cacheable sensitive API extension** — extend `shared_cacheable`/session check to
   `Authorization`-bearing and `Vary`/`Surrogate-Control` responses once identity scope is modelled.
8. **Stored SQLi/LFI** — extend the stored-XSS declared write/readback ledger; first make the
   existing `stored_xss` detector reachable from the launcher.
9. **Subdomain takeover** — keep out of the HTTP read-only scanner unless an operator supplies a
   verification token/path; document as out of scope rather than a silent gap.
10. **Fix `sql_timing` family label** — `live_id()` must return `"sql_timing"`, not `"sql_diff"`
    (`rules.rs:77-82`), so timing findings are not mis-reported.

## Evidence limits

Activation is proven from source paths above; no runtime scan or profile smoke test was executed
for this audit. `web_scanner` passive modules are invoked without a family flag, so their
"active" status is proven by the call site, not by a profile declaration.
