# AUD-0006 — Independent verification (V1–V9)

Verifier: independent subagent, read-only on product source (one report written).
Date: 2026-11-14. Repo: `/depo/cuma/projelerim/cumo` @ working tree `cf7155f` + uncommitted audit fix.
Finding: P0 — "Full-site encoded path bypasses an explicit deny prefix"
(`src/web_scanner/policy.rs`, `allows`/`comparison_path`/`prefix`).
Fixture discipline: loopback-only `127.0.0.1:0` TCP listeners; no external hosts contacted.

Reproduction workspace: `/tmp/opencode/aud0006` (rsync of repo, `target`/`.git` excluded),
build target `/tmp/opencode/aud0006-target`. The real repo was never modified.

---

## V1 — Original problem reproduction (pre-fix behaviour) — **REPRODUCED**

Method: copy source to `/tmp/opencode/aud0006`, replace **only** the `allows` body
(+ delete `comparison_path`) with the historical raw-only version from the finding:

```rust
pub fn allows(config: &Config, path: &str) -> bool {
    let path = path.split('?').next().unwrap_or(path);
    !config.deny_paths.iter().any(|rule| prefix(path, rule))
        && (config.allow_paths.is_empty()
            || config.allow_paths.iter().any(|rule| prefix(path, rule)))
}
```

Command:

```
cd /tmp/opencode/aud0006
CARGO_TARGET_DIR=/tmp/opencode/aud0006-target cargo test --bin cumo web_scanner::policy::audit_tests -- --test-threads=1
```

Result (verbatim):

```
test web_scanner::policy::audit_tests::encoded_equivalent_must_not_bypass_declared_deny_path ... FAILED
actual_engine=true deny=/private root="" sent_paths=["/", "/public", "/%70rivate"] requests=3
thread '...encoded_equivalent_must_not_bypass_declared_deny_path' panicked at src/web_scanner/policy/audit_tests.rs:94:5:
encoded equivalent reached denied fixture resource
test result: FAILED. 0 passed; 2 failed; ...; finished in 0.24s
```

The real engine queued and sent `/%70rivate` while denying literal `/private`, and still crawled
`/public`. This matches the finding's stated `sent_paths` exactly. **V1 = REPRODUCED, not faked.**

## V2 — Regression tests on the REAL repo — **PASS**

```
cargo test --bin cumo web_scanner::policy -- --test-threads=1
```

```
test web_scanner::policy::audit_tests::canonical_policy_checks_never_widen_allow_or_deny_prefixes ... ok
test web_scanner::policy::audit_tests::encoded_equivalent_must_not_bypass_declared_deny_path ... ok
test result: ok. 2 passed; 0 failed; 0 ignored; 0 measured; 3212 filtered out; finished in 0.13s
```

## V3 — Test-of-the-test (fix reverted ⇒ test must fail) — **PASS**

Same run as V1: with only the canonical logic reverted, **both** audit tests failed
(`encoded_equivalent...` at line 94, `canonical_policy_checks...` at line 118 on `/%70rivate`).
The tests are sensitive to the fix, not vacuous.

## V4 — Variant sweep for other raw prefix gates — **PASS (one benign item noted)**

```
grep -rn "starts_with(\"\|starts_with('/\|\.starts_with(" src/web_scanner/ src/web.rs src/native_http*.rs
```

Request-gating prefix comparisons found:

| Location | Comparison | Canonicalised? | Assessment |
|---|---|---|---|
| `src/web_scanner/policy.rs:35` | `path.starts_with("{rule}/")` | raw (inner primitive) | now wrapped by `comparison_path` check at `policy.rs:51` |
| `src/web_scanner/scope.rs:136` | `route.starts_with("{root}/")` | raw | fail-closed for encoded escapes: `/%2e%2e/x` cannot satisfy `starts_with("{root}/")` when `root` non-empty; in `full_site` mode `root == ""` (`scope.rs:41-56`) so the predicate is inert. Not an AUD-0006 bypass path. |
| `src/web_scanner/xss.rs:1090` | `path.starts_with("{root}/")` | raw | same shape, browser interaction scoping; `root` empty in whole-site runs; no deny/allow rule comparison |
| `src/web_scanner/paths.rs:326,339` | candidate validity / prefix join | n/a | `valid()` outright rejects `%`, so no encoded candidate reaches it |
| `src/web_scanner/browser.rs` | `policy::allows` delegation | yes | uses the central gate |

No other site compares a raw path against a configured `allow_paths`/`deny_paths` prefix
without going through `policy::allows`. Remaining `starts_with` hits are test fixtures or
non-policy string checks.

## V5 — Bypass variant sweep — **PASS (single out-of-scope note)**

Throwaway test appended only to the `/tmp` copy (`v5_variant_sweep_throwaway`,
`v5c_engine_variants_throwaway`, `v5b`, `v5d`). Nothing added to the repo.
`deny_admits` = `allows()` with `deny_paths=["/private"]` (want **false**); `allow_admits` =
`allows()` with `allow_paths=["/public"]` (want **false** for non-`/public` routes).

| Variant | Pre-fix deny_admits | Post-fix deny_admits | Post-fix allow_admits | Blocked? |
|---|---|---|---|---|
| `/%70rivate` | true | false | false | yes |
| `/%2570rivate` | true | false | false | yes |
| `/private;x=1` | true | false | false | yes |
| `/private%3bx=1` | true | false | false | yes |
| `/public/%2e%2e/private` | true | false | false | yes |
| `/public%2f..%2fprivate` | true | false | false | yes |
| `/private%00` | true | false | false | yes (fail-closed: control byte) |
| `/private%3fpublic` | true | false | false | yes (fail-closed: decoded `?`) |
| `/%2525252570rivate` | true | false | false | yes (fail-closed: still encoded after 3 decodes) |
| `/private` (control) | false | false | false | yes |
| `/private/`, `/private/sub` (control) | false | false | false | yes |
| `/private%2Fx%2F..` | — | false | false | yes |
| `/PRIVATE` | true | **true** | false | **no** (accepted) |
| `/public` (positive control) | true | true | true | admitted as expected |
| `/pub`, `/public-x`, `/publicity`, `/%70ub` (allow boundary) | — | — | false | yes |
| `/private-x` (segment boundary) | — | true | false | correctly not denied |

Actual-engine variant test (real `web_scanner::run`, fixed source, homepage links to
`/private`, `/%2570rivate`, `/public/%2e%2e/private`, `/private;x=1`):

```
ENGINE_VARIANTS sent_paths=["/", "/public"] requests=2
```

None of the encoded/matrix/dot-segment links were ever requested by the crawler; ordinary
crawling continued.

**Out-of-scope observation (not a claimed variant):** `/PRIVATE` is admitted. On
case-sensitive routing this is a distinct resource, so this is not a bypass of `deny=/private`
under the finding's stated contract. It would matter on case-insensitive backends (IIS/Windows).
The fix record does not claim case folding; recorded as residual, not as a failure.

**Behaviour change (fail-closed, availability side):** with any path rule configured, routes
containing a literal percent sign are now blocked (`/public/100%25` ⇒ `admits=false`,
`/100%discount` ⇒ false, `/a%zz` ⇒ false). Security-safe, but a narrowing of previously
crawlable inputs. Not claimed as a regression test target; worth recording.

## V6 — Side effects (serial) — **PASS**

```
cargo test --bin cumo web_scanner::m4_tests -- --test-threads=1
test result: ok. 17 passed; 0 failed; 0 ignored; 0 measured; 3197 filtered out; finished in 44.75s
```

```
cargo test --bin cumo web_scanner::policy -- --test-threads=1
test result: ok. 2 passed; 0 failed; 0 ignored; ...; finished in 0.13s
```

Policy-dispatched suites (`engine/browser.rs:338`, `engine.rs:1125`) are exercised by the m4
whole-site/browser tests, all green.

## V7 — C-01/C-02/L-01/L-02 re-audit (central gate vs duplicated check) — **PASS (single gate)**

- Decision primitive: `src/web_scanner/policy.rs:37-52` (`allows`); canonicalisation
  `policy.rs:54-90` (`comparison_path`); literal matcher `policy.rs:32-36` (`prefix`).
- Admission call sites all delegate to it, no per-site re-implementation:
  - `src/web_scanner/engine.rs:1125` (`prefix`, the frontier/job admission gate)
  - `src/web_scanner/frontier.rs:217` (`offer`)
  - `src/web_scanner/engine.rs:1068` (surface recording)
  - `src/web_scanner/engine/browser.rs:338`, `:1019` (browser)
  - `src/web_scanner/inventory.rs:247,263`, `src/web_scanner/xss.rs:961`,
    `src/web_scanner/engine.rs:2193,2441,...` (probe gates)
- The canonical check is implemented once, inside `allows`, applied to both allow and deny
  rules simultaneously; there is no second copy of decode/matrix/`..` logic in call sites.
  `grep -rn "comparison_path" src/` returns only `policy.rs` definitions/use.

## V8 — Positive control (ordinary crawling intact) — **PASS**

- Audit test's positive assertion passed on real source: `/public` was requested
  (`paths.iter().any(|p| p == "/public")`, test green in V2).
- Engine variant test: `sent_paths=["/", "/public"]`, `requests=2` — root + public crawl.
- `allows()` positive cases: `/public`, `/public/%C3%A7elik`, `/search?q=50%25`,
  `/public/foo%2Fbar` all admitted under `deny=/private`.
- With empty `allow_paths`+`deny_paths`, `policy.rs:47-49` short-circuits to `true`, so default
  scans are unaffected.

## V9 — Verdict

All of V1–V8 succeeded except the noted case-sensitivity observation and the fail-closed
literal-`%` narrowing. The original bypass is reproducible pre-fix, the regression tests fail
exactly when the fix is reverted, they pass on real source, five+ encoding/matrix/dot-segment
variants are blocked at both `allows()` and real-engine level, deny and allow semantics stay
narrow, and normal crawling still works.

Residual gaps: (a) `/PRIVATE` case alias not blocked (backend-dependent, outside the claimed
encoded-path contract); (b) legitimate routes containing a literal `%` are now rejected when
path rules exist (fail-closed availability narrowing); (c) backend-specific routing equivalence
beyond these variants remains unmeasured (as the fix record itself states).

**FINAL VERDICT: PASS** — AUD-0006 encoded-prefix bypass is closed by a single central gate with
tests that genuinely detect the fix.
