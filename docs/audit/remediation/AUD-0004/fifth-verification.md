# AUD-0004 Round 11 fifth independent verification — 2026-11-16

**[RED] Verdict: FAIL** — the sweep's *measurement* is sound (the 1566 combinations are
genuinely key-driven, not whole-body replacements), but the *bound it advertises* is false:
`src/web_scanner/sensitive_evidence_sweep_tests.rs:8-11` claims "every key carrying a credential
word is redacted … Anything it cannot cover is enumerated in `KNOWN_UNCOVERED`", and
`:28-29` claims the key list "Covers abbreviations, compounds, casing variants, plural/singular
and the Turkish forms the product supports". Upper-case localised keys (`Şifre`, `ŞİFRE`) and the
session-id abbreviation family (`sess_id`, `sessid`) carry a credential word, are not redacted,
and are **not** enumerated. That is a class the sweep fails to bound, not a stray key.

Verifier: independent subagent. Read-only on product code, tests and prior ground truth; the only
file written is this one. All probes ran against a byte-identical copy of
`src/web_scanner/sensitive_evidence.rs` (`cmp` clean) in a throwaway crate under `/tmp/aud4v5`,
with `crate::digest::sha256` and `crate::native_http_context::decode` stubbed in the copy only.
`decode` was copied verbatim from `src/native_http_context.rs:116-138`. No network, no repo edits.

## 1. Checks on the sweep itself

### (a) Real `redact_secrets`, or a helper? — SOUND

`src/web_scanner/sensitive_evidence_sweep_tests.rs:15`

```rust
use crate::web_scanner::sensitive_evidence::redact_secrets;
```

and `:149-153`

```rust
fn covered(key: &str, value: &str, separator: &str) -> bool {
    let body = format!("{key}{separator}{value}");
    let redacted = redact_secrets(&body);
    !redacted.contains(value)
}
```

No re-implementation. The tests are compiled into the real binary module
(`src/web_scanner.rs:35-37`) and exercise the shipped function.

### (b) Is `covered()` correct? — SOUND FOR THESE INPUTS, with two real blind spots

`!redacted.contains(value)` is a weak oracle: it would also pass if the key were mangled, if the
whole body were replaced, or if the value never appeared in the output for an unrelated reason.
I therefore re-ran all 1566 combinations with a **stronger** oracle — the output must be exactly
`key<separator><redacted>` (key preserved, value replaced):

```text
credential: 1566 combos, 0 not key-driven (expected key<sep><redacted>)
ordinary: 168 combos, 0 damaged
```

So for the enumerated inputs the sweep is not passing for the wrong reason: the key survives
verbatim and only the value is masked.

Two latent wrong-reason paths exist in the product and are simply not exercised by the key list:

1. `sensitive_evidence.rs:560` — form bodies default to masking when the key is undecodable:
   `let value = if decoded.as_deref().is_none_or(sensitive_key) {`. Confirmed:
   `foo%zz=bob` → `foo%zz=<redacted>`. An ordinary key with a malformed `%` escape is masked
   regardless of its name. None of the 87 keys contains `%`, so no sweep result depends on it.
2. `sensitive_evidence.rs:539-542` — a malformed/truncated JSON body is replaced wholesale with
   `<redacted> (incomplete structured body)`, which would make `covered()` true for every value.
   None of the sweep bodies is JSON, so this does not affect the counts.

`covered()` also only tests a bare `key<sep>value` body. It does not test key context (URL prefix,
`&`-joined pairs, JSON) — those are covered by separate tests, but not by the 1566-combination
bound.

### (c) Are the 87 keys credential-bearing, or padded? — MOSTLY HONEST

Spot-check of 10:

| key | assessment |
| --- | --- |
| `password` | credential ✓ |
| `authorization` | credential header ✓ |
| `credentials` | ✓ |
| `cookie` / `set_cookie` | session credential ✓ |
| `session` | session identifier ✓ (borderline; over-redacts `session=2024`) |
| `pan` | payment card number ✓ (borderline PII) |
| `dsn` / `connection_string` | connection strings carry credentials ✓ |
| `iban` | bank account number — **sensitive PII, not an authentication credential** ✗ |
| `ssn` | national ID — **sensitive PII, not a credential** ✗ |

2 of 10 are sensitive-data keys rather than credentials. That is a small, defensible
over-inclusion (the redactor deliberately covers sensitive PII), and the list is not padded with
junk to reach a round number: the remaining 77 are genuinely credential-bearing. `87` is also not
an inflated figure — 87 × 3 separators × 6 values = 1566, matching the claim.

### (d) Are the 21 ordinary keys reasonable? — MOSTLY, WITH A MEASURABLE SELECTION BIAS

They are the hard cases one would want (`passwordless`, `tokenizer`, `authored`, `secretscan`,
`passing`), and 8 of the 21 are `META_SUFFIXES` compounds. Every compound in the list ends in a
meta suffix (`_policy`, `_count`, `_type`, `_rotation`). Credential-word-prefixed compounds with a
*non*-meta tail are absent from the ordinary set even though they are over-redacted:

```text
token_bucket=12.50   => token_bucket=<redacted>
session_notes=12.50  => session_notes=<redacted>
cookie_jar=12.50     => cookie_jar=<redacted>
```

That is over-redaction, not a leak, and `KNOWN_OVER_REDACTED` says such masking is accepted in
general — but the declared list contains exactly one entry and the `_policy`/`_count`-shaped
ordinary keys avoid the whole over-redacted family. The ordinary set is therefore chosen to be
*winnable*, not to explore the false-positive boundary.

### (e) `KNOWN_UNCOVERED` and `KNOWN_OVER_REDACTED` — ACCURATE ABOUT WHAT THEY NAME, NOT ABOUT THE SET

`:157-164` is behaviourally correct: all six really are left unredacted (verified by the test and
by my own run of `password_policy=12.50`, `session_count=…`). They are also correctly reasoned:
each names a *property* of a credential, not an assignment.

But the label and its surrounding claim are misleading in the direction that matters. Lines 9-11
say "Anything it cannot cover is enumerated in `KNOWN_UNCOVERED`". The actual uncovered set is
larger and includes actual credential assignments (§3): `Şifre`, `ŞİFRE`, `sifreler`, `sess_id`,
`sessid`, `authentication`, `password_reset`. Listing only deliberate non-redactions makes the
boundary look fully mapped when it is not.

`KNOWN_OVER_REDACTED = ["secret_santa"]` is honest about itself — confirmed
`secret_santa=12.50 → secret_santa=<redacted>`, i.e. accepted over-redaction of a contrived
`secret_*` name — but it also understates the family (`secret_sauce`, `token_limit` are
over-redacted too). The prose comment at `:166-169` does generalise the family, so this is a list
completeness gap rather than a false statement.

## 2. Executed commands and exact counts

Serially, exactly as mandated (offline build already warm):

```text
$ cargo test --bin cumo sensitive_evidence_sweep_tests -- --test-threads=1
test result: ok. 7 passed; 0 failed; 0 ignored; 0 measured; 3227 filtered out

$ cargo test --bin cumo web_scanner::sensitive_evidence -- --test-threads=1
test result: ok. 23 passed; 0 failed; 0 ignored; 0 measured; 3211 filtered out

$ cargo test --bin cumo http_evidence -- --test-threads=1
test result: ok. 6 passed; 0 failed; 0 ignored; 0 measured; 3228 filtered out

$ cargo test --bin cumo web_scanner::evidence -- --test-threads=1
test result: ok. 6 passed; 0 failed; 0 ignored; 0 measured; 3228 filtered out
```

(23 = 7 sweep tests + 16 `sensitive_evidence::tests`. Totals are consistent with the prior
round: 3211/3228 filtered plus 23/6/6 passing.)

## 3. New keys, tested manually against the real `redact_secrets`

Bodies are the literal inputs; "leak" means the secret substring survives verbatim in the output.

| # | probe (input) | result | classification |
| --- | --- | --- | --- |
| 1 | `$password: "hunter2", $passwordResetToken: "tok-abc123"` | masked (`"<redacted>"`, key kept) | covered (GraphQL style) |
| 2 | `X-Api-Key: sk-live-abcdef123456` | masked | covered |
| 3 | `x-auth-token: abc123def456` | masked | covered |
| 4 | `?password_reset_token=abc123def456` | masked | covered |
| 5 | `my_api_key=sk-live-abcdef123456` | masked | covered |
| 6 | `рassword=hunter2` (Cyrillic `р`) | **LEAK** | (iii) acceptable — homoglyph substitution is an evasion, not a key the redactor can enumerate; no normalisation is claimed |
| 7 | `api_key_2=sk-live-abcdef123456` | masked | covered |
| 8 | `authentication=hunter2` | **LEAK** | (iii) acceptable — a single-segment noun; consistent with the declared ordinary keys `author`/`authored`, and the value can be a mechanism name rather than a secret |
| 9 | `pass_word=hunter2` | masked | covered |
| 10 | `sess_id=abc123def456` (also `/app?sess_id=…`, `{"sess_id":…}`, `&sess_id=…`) | **LEAK** in every context | **(ii) new class** — obvious sibling of the enumerated `session_id`/`sessionid`/`jsessionid`/`phpsessid` |
| 11 | `sessid=abc123def456` | **LEAK** | **(ii)** same family |
| 12 | `otpCode=987654` | masked | covered (acronym + camelCase works) |
| 13 | `ŞİFRE=hunter2` | **LEAK** (plain text, JSON `{"ŞİFRE":…}`, form `&ŞİFRE=…`) | **(ii) new class** |
| 14 | `Şifre=hunter2` | **LEAK** | **(ii)** same class |
| 15 | `sifreler=hunter2` | **LEAK** | **(ii)** Turkish plural; contradicts the "plural/singular" claim at `:29` |
| 16 | `password_reset=hunter2` / `password_hint=hunter2` | **LEAK** | (iii) acceptable — deliberate `META_SUFFIXES` behaviour (`reset`, `hint` at `:576-579`); `password_reset_token` is covered |
| 17 | `password\u{0000}=hunter2` | **LEAK** | (iii) acceptable/contrived — no realistic header/form uses a NUL separator; noted only |
| 18 | control: `password_policy=12.50`, `session=2024`, `pan=…`, `iban=…`, `ssn=…`, `secret_santa=12.50`, `secret_sauce=12.50`, `token_limit=12.50` | unchanged / masked as described | matches (e) |

Root cause of the (ii) casing class, quoted:

`src/web_scanner/sensitive_evidence.rs:606` — `normalised.push(ch.to_ascii_lowercase());`

Only ASCII is case-folded. `Şifre` becomes the single segment `Şifre`, which is compared against
the fragment `şifre` (`:569`) and never matches; `ŞİFRE` becomes `Şİfre`. ASCII Turkish forms
(`Parola`, `PAROLA`, `GİZLİ_ANAHTAR`) fold correctly and are masked, which isolates the defect to
keys containing an upper-case non-ASCII letter (`Ş İ Ğ Ü Ö Ç`). This is precisely the case the
module's own comment at `:57-59` says must not happen ("a credential assignment must not survive
merely because the key is local") and the case the sweep says it covers at `:28-29`.

Root cause of the session-abbreviation class: `SENSITIVE_KEY_FRAGMENTS` (`:28-100`) contains
`session`, `session_id`, `sessionid`, `jsessionid`, `phpsessid` but not `sess`; `key_names_credential`
(`:616-634`) matches whole segments or `_fragment`/`fragment_` boundaries, so `sess_id` has no
fragment to match. Adding `"sess_id"` to `CREDENTIAL_KEYS` would fail the sweep on the first run,
which is the point: the enumeration is not the closed set the header claims.

## 4. Why this is FAIL and not INCONCLUSIVE

The sweep itself is mechanically sound: it calls the real function, all 1566 results are
key-driven, and the ordinary matrix is genuinely unchanged. It is not a fake or a wish. The
verdict turns on the bound, not the measurement: two credential-bearing key classes survive
redaction and are absent from `KNOWN_UNCOVERED`, while the file asserts that anything not covered
is enumerated there. Per the V9 rule (FAIL on any genuinely new unbounded class), the found
`Şifre`/`ŞİFRE`/`sifreler` localised-casing class and the `sess_id`/`sessid` abbreviation class
are (ii).

Residual severity: **P2**. No wrong-reason masking, no evidence-envelope bypass; the failure is
that a credential value can still reach `body_prefix` in the retained HTTP evidence for
localised/abbreviated keys — the original AUD-0004 defect, narrowed but not closed.

## 5. What would make the next round PASS

1. Case-fold keys with `ch.to_lowercase()` (Unicode) instead of `to_ascii_lowercase()`, or
   normalise the scanned fragments the same way; then add `Şifre`, `ŞİFRE`, `Parola`, `Parolası`
   to `CREDENTIAL_KEYS` so the sweep proves it.
2. Add the `sess` abbreviation family (`sess`, `sess_id`, `sessid`) to the key space.
3. Replace the "everything not covered is in `KNOWN_UNCOVERED`" sentence with an accurate one, and
   record the `META_SUFFIXES` consequence (`password_reset`, `password_hint`, `token_limit`) plus
   the homoglyph limitation there.
4. Strengthen `covered()` to the equality oracle used here
   (`out == format!("{key}{sep}<redacted>")`) so a whole-body replacement or a mangled key cannot
   ever satisfy it.

## 6. Limitations

- Probes ran through `redact_secrets` directly, not through `extract`/`Evidence::validate`; the
  envelope path is unchanged from the prior round and its tests pass (6 + 6).
- The 87/21 lists were copied by hand into the harness; counts and every value were cross-checked
  against the source file (`87`, `21`, `6`, `1` are the declared lengths and compile-checked).
- The `/tmp/aud4v5` copy is disposable and was removed after the run; nothing in the repository
  was modified.
