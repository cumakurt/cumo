# AUD-0014 — Independent Verification (V1–V9)

- **Finding:** Case-variant deny prefixes bypass an excluded subtree (P2)
- **Record under review:** `docs/audit/remediation/AUD-0014/finding.md`
- **Tree state:** uncommitted work on top of `cf7155f`; `src/web_scanner/policy.rs` modified,
  `src/web_scanner/policy/audit_tests.rs` untracked (this is the change under review)
- **Verifier:** independent subagent, no product/test edits; copies only under `/tmp/aud0014`
- **Verdict:** **PASS** (with two out-of-scope residual classes recorded in §6/§9)

All commands below are the exact ones executed. Outputs are truncated with `tail`.

---

## 1. What the code actually does (`src/web_scanner/policy.rs`)

```rust
32: fn prefix(path: &str, rule: &str) -> bool {            // byte-exact, segment-bounded
33:     rule == "/" || path == rule.trim_end_matches('/')
34:     || path.starts_with(&format!("{}/", rule.trim_end_matches('/')))
35: }
41: fn prefix_folded(path: &str, rule: &str) -> bool {     // ASCII-only fold, deny side only
42:     if matches!(rule, "/" | "") { return true; }
45:     let rule = rule.trim_end_matches('/').to_ascii_lowercase();
46:     let lowered = path.to_ascii_lowercase();
47:     lowered == rule || lowered.starts_with(&format!("{rule}/"))
48: }
50: pub fn allows(config: &Config, path: &str) -> bool {
51:     let path = path.split('?').next().unwrap_or(path);
52:     let denied = |path: &str| config.deny_paths.iter()
56:         .any(|rule| prefix(path, rule) || prefix_folded(path, rule));   // DENY: literal OR folded
58:     let admitted = |path: &str| !denied(path)
60:         && (config.allow_paths.is_empty()
61:             || config.allow_paths.iter().any(|rule| prefix(path, rule))); // ALLOW: literal only
63:     if !admitted(path) { return false; }
66:     if config.allow_paths.is_empty() && config.deny_paths.is_empty() { return true; }
70:     comparison_path(path).is_some_and(|canonical| admitted(&canonical))
71: }
```

The fix is a single `prefix_folded` term on line 56. No predicate ordering change, no change to the
allow branch on line 61, no change to `comparison_path` (AUD-0006 canonicalisation, lines 73–109).

---

## 2. V2 — policy test group, serial (actual tree)

```sh
cargo test --bin cumo web_scanner::policy -- --test-threads=1
```

```text
running 3 tests
test web_scanner::policy::audit_tests::canonical_policy_checks_never_widen_allow_or_deny_prefixes ... ok
test web_scanner::policy::audit_tests::deny_prefixes_match_case_insensitively_so_excluded_subtrees_cannot_be_reached_by_case_variants ... ok
test web_scanner::policy::audit_tests::encoded_equivalent_must_not_bypass_declared_deny_path ... ok
test result: ok. 3 passed; 0 failed; 0 ignored; 0 measured; 3231 filtered out; finished in 0.13s
```

Whole surface, for regressions elsewhere in the scanner:

```sh
cargo test --bin cumo web_scanner -- --test-threads=1
```

```text
test result: ok. 842 passed; 0 failed; 3 ignored; 0 measured; 2389 filtered out; finished in 327.41s
```

Iteration counts match the record: `red.txt` (`0 passed; 1 failed`, 3214 filtered) and `green.txt`
(`1 passed`, 3214 filtered) are consistent with the current filter counts.

---

## 3. V3 — test-of-the-test (only `prefix_folded` OR-clause removed, in `/tmp`)

Copies: `/tmp/aud0014/src-tree` (verbatim) and `/tmp/aud0014/v3-tree`. The only edit in `v3-tree`:

```diff
-        .any(|rule| prefix(path, rule) || prefix_folded(path, rule))
+        .any(|rule| prefix(path, rule))
```

```sh
cd /tmp/aud0014/v3-tree && CARGO_TARGET_DIR=/tmp/aud0014/target2 \
  cargo test --bin cumo web_scanner::policy -- --test-threads=1
```

```text
test ...canonical_policy_checks_never_widen_allow_or_deny_prefixes ... ok
test ...deny_prefixes_match_case_insensitively_so_excluded_subtrees_cannot_be_reached_by_case_variants ... FAILED
test ...encoded_equivalent_must_not_bypass_declared_deny_path ... ok
thread '...deny_prefixes_match_case_insensitively...' panicked at src/web_scanner/policy/audit_tests.rs:117:9:
case variant of a denied prefix was admitted: /PRIVATE
test result: FAILED. 2 passed; 1 failed; 0 ignored; 0 measured; 3231 filtered out
```

Conclusions:

- The regression test is **causally bound** to the fold term: it fails at the first case variant
  (`/PRIVATE`) with the clause removed and passes with it present.
- It is **not incidentally failing**: the other two policy tests still pass in the mutant, so the
  mutant is surgical and the test targets the intended behaviour.
- Canonicalisation alone is *not* what makes the test pass. Instrumented probe (§4) shows
  `/PRIVATE` has `lit_deny=false, fold_deny=true, canonical="/PRIVATE"`; case is invisible to
  `comparison_path`, so only `prefix_folded` can reject it.

---

## 4. V5 — adversarial bypass hunt (instrumented against the real `allows`)

Probe appended to the `/tmp` copy only (`zz_probe_matrix`), which calls the real
`super::{allows, prefix, prefix_folded, comparison_path}` and reports each sub-decision.
Command:

```sh
cd /tmp/aud0014/src-tree && CARGO_TARGET_DIR=/tmp/aud0014/target \
  cargo test --bin cumo zz_probe_matrix -- --test-threads=1 --nocapture
```

Deny rule `/private` unless noted. "Decision line" refers to `src/web_scanner/policy.rs`.

| Input | Result | Decided by |
|---|---|---|
| `/PRIVATE` | **blocked** | L56 `fold_deny=true` (also L70 re-check) |
| `/Private` | **blocked** | L56 `fold_deny=true` |
| `/pRiVaTe/report` | **blocked** | L56 `fold_deny=true` (segment bound holds) |
| `/%50RIVATE` | **blocked** | L56 false → canonical `/PRIVATE` → L70 folded deny |
| `/%70rivate` | **blocked** | L70 canonical `/private`, literal deny |
| `/%50R%49VATE` | **blocked** | L70 canonical `/PRIVATE`, folded deny |
| `/PRİVATE` (dotted İ U+0130) | **admitted** | L56 no match (ASCII fold only), L70 canonical `/PRİVATE` unchanged |
| `/РRIVATE` (Cyrillic Р U+0420) | **admitted** | L56/L70 no match |
| `/private.` | **admitted** | L56/L70; `comparison_path` keeps the dot |
| `/private%20` | **admitted** | decode → `/private ` (space kept), L70 no match |
| `/private::$DATA` | **admitted** | L56/L70; ADS suffix kept |
| `/private/../public` | **blocked** (over-block) | L56 literal `starts_with("/private/")` |
| `/public/../private` | **blocked** | L70 canonical `/private` |
| deny `"/private/"` (trailing slash) | rule accepted by `validate()`; `/private`, `/private/x`, `/PRIVATE/x` **blocked**, `/private-other` admitted | L56 both terms `trim_end_matches('/')` |
| deny `"/"` | accepts `/`, `/public`, `/PRIVATE` all **denied** | L33 `rule == "/"` and L42 `matches!(rule,"/"|"")` |
| allow `["/public"]`, path `/Public` | **denied** | L61 allow is byte-exact → fail-closed |
| allow `["/public"]`, path `/PUBLIC/ok` | **denied** | L61 byte-exact |

Raw probe lines (verbatim, selected):

```text
PROBE deny  /PRIVATE          allows=false lit_deny=false fold_deny=true  canon=Some("/PRIVATE") canon_denied=Some(true)
PROBE deny  /%50R%49VATE      allows=false lit_deny=false fold_deny=false canon=Some("/PRIVATE") canon_denied=Some(true)
PROBE deny  /PRİVATE          allows=true  lit_deny=false fold_deny=false canon=Some("/PRİVATE") canon_denied=Some(false)
PROBE deny  /private.         allows=true  lit_deny=false fold_deny=false canon=Some("/private.") canon_denied=Some(false)
PROBE deny  /private%20       allows=true  lit_deny=false fold_deny=false canon=Some("/private ") canon_denied=Some(false)
PROBE deny  /private::$DATA   allows=true  lit_deny=false fold_deny=false canon=Some("/private::$DATA") canon_denied=Some(false)
PROBE deny  /private/../public allows=false lit_deny=true fold_deny=true canon=Some("/public") canon_denied=Some(false)
PROBE trailing_rule_valid=true
PROBE root_rule_valid=true
PROBE allow /public/%C3%A7elik allows=true allow_prefix=true
PROBE allow /Public           allows=false allow_prefix=false
PROBE allow /PUBLIC/ok        allows=false allow_prefix=false
```

ASCII case variants and their encoded combinations are all rejected. The two admitted non-ASCII
inputs are discussed in §9.

---

## 5. V8 — positive controls (fix did not blanket-deny)

From the probe, deny `/private`:

```text
PROBE deny /public            allows=true  canon=Some("/public")
PROBE deny /private-other     allows=true  canon=Some("/private-other")
PROBE deny /public/%C3%A7elik allows=true  canon=Some("/public/çelik")
PROBE deny /private/x         allows=false
```

From the passing regression test (`audit_tests.rs:123-129`): `/public`, `/Private-other`,
`/public/%C3%A7elik` admitted with deny `/private`; with `allow_paths=["/public"]`, `/public/ok`
admitted and `/PUBLIC/ok` denied. The engine-level AUD-0006 test additionally asserts a real
loopback crawl still reaches `/public` (`paths.iter().any(|p| p == "/public")`), so admission is
proven end-to-end, not just at the predicate.

---

## 6. Consistency — same canonicalisation on literal and folded check

`allows` builds exactly one `admitted` closure (L58–62) and calls it twice: on the wire path
(L63) and on `comparison_path(path)` (L70). Both calls run the same `denied` predicate, therefore
literal and folded matching are each evaluated against **both** the raw and the decoded/normalised
path. There is no branch where one check sees a normalised string and the other a raw one.

Empirical confirmation: `/%50RIVATE` is *not* caught literally (`lit_deny=false, fold_deny=false`)
but *is* caught at L70 (`canon_denied=true`), i.e. folding is applied to the canonical path too.
Conversely `/PRIVATE` is caught at L63 and again at L70. No asymmetry, no case-normalised/raw
mismatch, and `comparison_path` returning `None` (e.g. `%5c`, `#`, control chars) yields `false`
via `is_some_and` — fail-closed.

Also confirmed single-gate: `deny_paths` is read in the production tree only at
`src/web_scanner.rs:164` (config field) and inside `policy.rs`; every other occurrence is a test
fixture. The "remaining policy-gate examples: 0" claim in the record holds.

---

## 7. Behaviour deltas introduced by the fix

- Case-insensitive deny matching is **monotonically narrowing**: the deny set can only grow, so
  no path that was denied before is now admitted.
- One over-block exists *before and after* the fix and is fail-closed, not a regression:
  `/private/../public` is denied by the literal prefix rule even though the server would resolve it
  to `/public` (server-side normalisation happens after prefix matching). Cost is scan coverage,
  not scope safety.
- Allow semantics are untouched (`L61` uses `prefix` only). Case-insensitive targets still need
  operators to enumerate allow paths exactly; this is documented in the record's "Kalan risk"
  section and remains true.

---

## 8. V9 — verdict

**PASS.**

- Every ASCII case variant of a denied prefix is blocked, including mixed case, percent-encoded
  case, and combined case+encoding, on both the raw and the canonical path.
- Ordinary / unrelated paths remain admitted (predicate-level and engine-level positive controls).
- Allow semantics are unchanged and still case-sensitive (`/Public` under `allow=["/public"]` is
  denied → fail-closed and consistent with the stated design).
- No new asymmetry: literal and folded checks share one closure and one canonicalisation.
- `prefix_folded` is test-of-the-test verified: removing it fails the regression at the intended
  assertion while the sibling tests stay green.

---

## 9. Explicit coverage statement for Windows/Unicode forms

| Form | Covered? | Classification |
|---|---|---|
| `/private.` (trailing dot) | **NO** | New class; out of scope of the "case" claim |
| `/private%20` (trailing space) | **NO** | New class; out of scope of the "case" claim |
| `/private::$DATA` (NTFS ADS) | **NO** | New class; out of scope of the "case" claim |
| `/PRİVATE` (dotted İ, U+0130) | **NO** | Documented ASCII-only scope; not shown to reach the same resource |
| `/РRIVATE` (Cyrillic homoglyph U+0420) | **NO** | Not a bypass: a distinct byte sequence, no known backend folds it |

These are **not** failures of AUD-0014's claim. The finding states ASCII folding only and that
Unicode case mapping deliberately cannot widen the rule; the regression test asserts exactly that
scope. But they are worth recording because the finding's own threat model is "case-insensitive
Windows/IIS style routing", and on such a backend trailing dot / trailing space / `::$DATA` are
*methods of the same family with a higher practical success rate than the İ form*. Recommended
follow-up (new finding, P2, not a change to this patch): extend the deny-side canonicalisation to
strip one trailing `.`/` ` per segment, reject `:`-suffixed NTFS ADS forms, and add RED/GREEN tests
mirroring `audit_tests.rs:110-125`. `/PRİVATE` and the homoglyph need no code change beyond
documenting the ASCII-only decision — which the record already does.

---

## 10. Limits of this verification

- No real IIS/Windows or reverse-proxy target was used; the "same resource" premise is the
  record's documented [VARSAYIM] and is not measured here either. Verification covers the policy
  decision, not backend resolution.
- Only the loopback engine test and the pure-predicate probe were exercised; no network traffic
  left the machine.
- Tree state is the author's uncommitted work at `cf7155f` + local modifications. The scope-gate /
  protected-path human approval requirement is untouched by this verdict, and the V1–V9 verdict
  here does not substitute for it.
