# AUD-0004 Round10 third independent verification — 2026-11-15

[DOĞRULANDI] Verifier: independent subagent (round 3). Read-only on product code, tests and prior
ground truth. Only this file was written. The harness below is a throwaway copy under
`/tmp/aud4v3` built from the current `src/web_scanner/sensitive_evidence.rs` (byte-identical copy;
`crate::digest::sha256` and `crate::native_http_context::decode` stubbed in the copy only), so the
results come from the real shipped functions `redact_secrets` and `extract`, not a re-implementation.

## 1. Mechanism check (source cited)

| Claimed mechanism | Confirmed | Location |
| --- | --- | --- |
| `SENSITIVE_KEY_FRAGMENTS` grew to 32 | Yes (32 literal entries) | `src/web_scanner/sensitive_evidence.rs:28-64` |
| `sensitive_key` matches compound-key *segments*, not only the tail | Yes (`split('_')`, `contains`/`starts_with_`/`_ends_with`/`_middle_`) | `:498-507` |
| `sensitive_value_range` consumes the rest of the key token before looking for a separator | Yes | `:578-598` |
| "Credential-shaped value" gate so prose is not over-redacted (digit / symbol / >=24-byte single token) | Yes | `:623-638` |
| In a sentence only the first token is masked; the tail survives | Yes | `:639-651` |
| `Bearer/Basic/Digest/Negotiate/Token` masks scheme + token | **Code exists but is unreachable for the common case** — see §4 | `:652-669` |
| Form path uses `sensitive_key` on the decoded key | Yes | `:460-485, 475-477` |
| JSON path recurses over keys and replaces whole values | Yes | `:446-459, 510-525` |
| PEM: `extract` keeps the `-----BEGIN …` header and masks the payload | Yes (only for a body that *starts* with the PEM header) | `:413-419, 331-349` |
| `http_evidence::record` redacts credential header lines and anonymous bodies | Yes | `src/web_scanner/http_evidence.rs:36-48, 58-87, 139-152` |

So the described fix is real, not merely documented.

## 2. Executed commands and exact counts

All three were run serially exactly as mandated.

```text
$ cargo test --offline --bin cumo sensitive_evidence -- --test-threads=1
test result: ok. 15 passed; 0 failed; 0 ignored; 0 measured; 3211 filtered out; finished in 0.01s

$ cargo test --offline --bin cumo http_evidence -- --test-threads=1
test result: ok. 6 passed; 0 failed; 0 ignored; 0 measured; 3220 filtered out; finished in 1.16s

$ cargo test --offline --bin cumo web_scanner::evidence -- --test-threads=1
test result: ok. 6 passed; 0 failed; 0 ignored; 0 measured; 3220 filtered out; finished in 0.00s
```

`15 / 6 / 6` pass, matching `verification.md:27-30`. No test was modified or weakened.

## 3. Bypass matrix (real `redact_secrets`, plus the real `extract` prefix path)

`RED` = `redact_secrets(input)`; `PREFIX` = `extract(200, &[], input).body_prefix` (the actual
retained, 256-byte-bounded sink). 37 cases.

### 3a. Round-1 regressions — all masked

| # | Input | RED |
| --- | --- | --- |
| 1 | `pwd=hunter2` | `pwd=<redacted>` |
| 2 | `passcode=1234` | `passcode=<redacted>` |
| 3 | `pin=4321` | `pin=<redacted>` |
| 4 | `otp=987654` | `otp=<redacted>` |
| 5 | `session_id=abc123` | `session_id=<redacted>` |
| 6 | `credentials=user:pass` | `credentials=<redacted>` |
| 7 | `api-key=sk-live-1` | `api-key=<redacted>` |
| 8 | `user<TAB>bob\npassword<TAB>hunter2` | `user\tbob\npassword\t<redacted>` |
| 9 | `şifre=hunter2` | `şifre=<redacted>` |

### 3b. Round-2 regressions — all masked

| # | Input | RED |
| --- | --- | --- |
| 10-19 | `pass=`, `auth=Basic-x`, `jwt=`, `cvv=`, `secret_key=`, `card_number=`, `aws_access_key_id=`, `otp_code:`, `sifre=`, `şifresi=` | every one `key=<redacted>` / `otp_code: <redacted>` |
| 20 | `Note: the password: policy below` | **unchanged** (previous false positive closed) |

### 3c. New attempts

| # | Input | Result | Verdict |
| --- | --- | --- | --- |
| 21 | `pass: letmein` | unchanged | LEAK, but **documented** limit (`verification.md:35`) |
| 22 | `pwd=abc` | `pwd=<redacted>` | masked (form path masks on key alone, independent of value shape) |
| 23 | `otp_code = 123456` | `otp_code = <redacted>` | masked |
| 24 | `X-Api-Key: sk-abc123` | `X-Api-Key: <redacted>` | masked |
| 25 | `{"user":{"card_number":"4111111111111111"}}` | `{"user":{"card_number":"<redacted>"}}` | masked, nesting intact |
| 26 | `Authorization: Basic dXNlcjpwYXNz` | **unchanged** | **LEAK, undocumented** |
| 27 | `api_key=abc&next=/x` | `api_key=<redacted>&next=/x` | masked, next pair preserved |
| 28 | `user=bob&pwd&page=2` | unchanged | no corruption (valueless key tolerated) |
| 29 | multiline JSON, one nested sensitive key | only `nested.api_key` masked; `"visible":"keep me"` and `page` preserved | correct (JSON re-serialized) |
| 30 | body that *is* a PEM block | `PREFIX = -----BEGIN RSA PRIVATE KEY-----\n<redacted>` | payload not retained |
| 30b | PEM block preceded by prose (probe 2) | `PREFIX` retains `-----BEGIN…\nMIIEowIBAAKCAQEAsecretkeymaterial…` | **LEAK, undisclosed** |

`Evidence::validate` does not catch #26: `contains_unredacted_secret` (`:221-241`) re-uses the same
`redact_secrets` predicate, so it agrees the prefix is clean.

## 4. The new labelled leak (#26): `Authorization: Basic <alphabetic base64>`

`Basic`/`Bearer` scheme masking is implemented at `:652-669`, but the function returns at `:636-638`
*before* reaching it whenever the whole value is not already credential-shaped. Auth scheme words and
base64 ciphertext are frequently digit-free, so:

```text
Authorization: Basic dXNlcjpwYXNz        -> unchanged        (LEAK, decodes to user:pass)
Authorization: Basic dXNlcjpwYXNzMQ==    -> Authorization: <redacted>
Authorization: Bearer abcdefghij         -> unchanged        (LEAK)
auth: Basic YWJjZGVm                     -> unchanged        (LEAK)
WWW-Authenticate: Basic realm="example"  -> WWW-Authenticate: <redacted>"example"   (corrupted)
```

The third line is the direct counter-example to the fix's own comment ("Mask scheme + token"): the
branch is dead unless the value first passes `looks_like_secret`. `WWW-Authenticate` is an
allow-listed retained header (`:23`), so the last line is a genuine evidence-preservation defect on an
ordinary challenge header.

Reachability of #26 in the real sinks: a header-position `Authorization` line is caught earlier by
`http_evidence::credential_header` (`http_evidence.rs:36-48, 78-80`), but a body line is not —
`record` applies `redact_secrets` to the whole anonymous body (`http_evidence.rs:139-143`) and
`sensitive_evidence::extract` applies `redact_secrets` to the prefix (`:436`). A debug/proxy error
page or an echoed request body therefore persists `Basic dXNlcjpwYXNz`.

## 5. False-positive / evidence-preservation matrix — all mandated controls byte-identical

| Input | RED | PREFIX |
| --- | --- | --- |
| `user=bob&page=2` | identical | identical |
| `quantity=3&total=99.50` | identical | identical |
| `shipping=12.50` | identical | identical |
| `Note: the password: policy below` | identical | identical |
| `The token: rotation guide is in the appendix` | identical | identical |
| `GET /search?q=hello HTTP/1.1` | identical | identical |
| `<p>Password policy applies.</p>` | identical | identical |
| `https://example.test/path?pwd=mypassword&q=1` | identical | identical |

Mandated false-positive count: **0**. The round-2 prose defect is closed and no new mandated control
regressed. The URL control is *fully* preserved by `redact_secrets`, i.e. `pwd=mypassword` inside a
bare URL string is **not** masked by this function; in the product path such a URL never reaches the
body redactor with its query intact — `redacted_url`/`redact_location` strip the whole query
(`http_evidence.rs:52-57`, `sensitive_evidence.rs:196-201`) and `web_scanner/evidence.rs` adds
`redact_url_authorities` — so the observable behaviour is "whole query replaced by `?[redacted]`",
not "only `pwd` masked". Both directions are safe, but the `reverification.md:94-96` sentence
("only the `pwd` value is replaced") describes `web_scanner::evidence`, not this function, and should
not be read as a `redact_secrets` property.

Non-mandated but observed: `WWW-Authenticate: Basic realm="example"` → `<redacted>"example"`
(§4) is 1 evidence-corruption case; `Cookie: sid=abc; theme=dark` over-redacts the `theme` pair
(pre-existing, P3).

## 6. Documentation status

The six limits the task asks about **are** disclosed, in one line, `verification.md:35`:

> Etiketsiz yüksek-entropi sır (`AKIA…` anahtarsız), base64 ile kodlanmış JSON, anahtarsız çıplak
> değer, keyfi PII, Türkçe dışı yerelleştirilmiş anahtarlar, ve rakam/sembol içermeyen tek kelimelik
> parolalar (`password: letmein`).

That sentence accurately predicts cases 21/#21, `secret: opaquevalue`, `api_key: abcdef`, and the
unlabelled/PII/encoded classes. `finding.md:41` still carries the older, narrower wording
("arbitrary PII, encoded/unlabelled secrets are not proven covered") — consistent, but the fuller
list lives only in `verification.md:35`, and `finding.md` is the record a reader is pointed to first.

Two behaviours are **not** disclosed anywhere in the package:

1. `Authorization`/`auth` with a digit-free `Basic`/`Bearer` token leaks in full (§4), even though the
   code comment and `verification.md:19` claim scheme+token masking.
2. Inline PEM (preceded by any non-PEM text) is not redacted and is retained in the prefix
   (case 30b). The previous verifier listed exactly this as a defect (`reverification.md:116,161-165,
   206-207`); the current fix neither closed it nor added it to the out-of-scope list. Treating it
   under "unlabelled high-entropy secret" is a stretch: `extract` already recognises and masks
   body-initial PEM, so the package claims PEM handling it does not fully have.

## 7. V9 verdict

**FAIL**

- (a) Every labelled assignment masked? **No.** 24/25 labelled probes masked; `Authorization: Basic
  dXNlcjpwYXNz` (and `Bearer abcdefghij`, `auth: Basic YWJjZGVm`) survive verbatim as labelled
  credential assignments and are not documented as limits.
- (b) Evidence-preservation controls intact? **Yes** — all eight mandated controls byte-identical;
  `user=bob&pwd&page=2` and `api_key=abc&next=/x` are not corrupted; the `password: policy` word is
  restored. One non-mandated corruption remains (`WWW-Authenticate: Basic realm="…"`).
- (c) Remaining limits accurately disclosed? **Partially.** The six named classes are disclosed
  verbatim at `verification.md:35`, but the auth-scheme leak and inline PEM are omitted, and
  `verification.md:19` overstates the scheme handling that §4 disproves.

### Minimum change to reach PASS

1. Move the scheme (`Basic`/`Bearer`/`Digest`/`Negotiate`/`Token`) detection *before* the
   `looks_like_secret` early return in `sensitive_value_range` (`:631-638`), and require the scheme
   token to be followed by a credential token, so `WWW-Authenticate: Basic realm="…"` is not mangled.
2. Either redact inline PEM blocks anywhere in a text body, or add inline PEM plus digit-free
   auth-scheme tokens to the documented limit list in `verification.md:35` **and** `finding.md:41`,
   and correct `verification.md:19`.
3. Add the two regressions (digit-free `Bearer`/`Basic`; prose-prefixed PEM) as RED→GREEN tests.

### Residual risk (unchanged by this round)

Pre-existing persisted evidence is not retroactively scrubbed; arbitrary PII, non-Turkish keys,
digit-free single-word passwords, unlabelled high-entropy values and base64-encoded JSON remain out
of scope and are disclosed as such.

## 8. Harness and cleanup

`/tmp/aud4v3` (Cargo.toml, copied `sensitive_evidence.rs`, driver `main.rs`, `cases.txt`,
`target/`) was used for §3-§5 and **deleted** after the run; no repo file other than this report was
touched (`git status` unchanged for `src/`, `tests/`, existing docs).
