# AUD-0004 Round 9 independent re-verification — 2026-11-15

Role: independent verifier (re-verification of the AUD-0004 fix). No product code,
test or ground-truth file was modified. Throwaway harnesses live under
`/tmp/aud4-verify/`. Only this report was written inside the repository.

Scope of this round: re-run the exact bypass matrix from
`docs/audit/remediation/AUD-0004/independent-verifier.md`, plus adversarial probes
for new labelled classes and for evidence-destroying false positives.

## 1. Source under test

- `src/web_scanner/sensitive_evidence.rs` — `SENSITIVE_KEY_FRAGMENTS` now has 22
  entries (was 12); `redact_secrets`, `redact_assignments`, `sensitive_key`,
  `sensitive_value_range`, `contains_unredacted_secret`, `Evidence::validate`.
- `src/web_scanner/http_evidence.rs` — `record` (body/request through
  `redact_secrets` at lines 139-152), `redacted_head`, `validate`.

Mechanism observed (relevant to the findings below):

1. `redact_secrets` has two paths. A single-line `key=value(&key=value)*` body
   takes the "form" path (lines 449-474), where the key gate is `sensitive_key`,
   which is **`ends_with`**.
2. Every other body takes the line/substring path: `find_next_sensitive`
   (substring match, lines 525-536) followed by `sensitive_value_range`, which
   only accepts a separator **immediately** after the matched fragment
   (lines 548-565).
3. Therefore a credential key whose credential word is not the last token and is
   not directly adjacent to the separator is not masked: `otp_code`,
   `secret_key`, `card_number`, `şifresi` … Likewise a key whose credential word
   is not in the 22-entry list at all (`pass`, `auth`, `jwt`, `cvv`).
4. `http_evidence::record` applies only `redact_secrets`. Its `validate`
   (lines 167-186) has **no** unredacted-secret gate, unlike
   `sensitive_evidence::Evidence::validate`. A miss in `redact_secrets` therefore
   reaches persisted wire evidence.

## 2. Test runs (exact commands, serial)

| Command | Result |
| --- | --- |
| `cargo test --bin cumo sensitive_evidence -- --test-threads=1` | `14 passed; 0 failed; 0 ignored; 3202 filtered out` |
| `cargo test --bin cumo http_evidence -- --test-threads=1` | `6 passed; 0 failed; 0 ignored; 3210 filtered out` |
| `cargo test --bin cumo web_scanner::evidence -- --test-threads=1` | `6 passed; 0 failed; 0 ignored; 3210 filtered out` |

The `http_evidence` filter also selects
`report::tests::pentest_report_includes_separate_http_evidence_and_linked_contents`;
all six pass.

Test-weakening check: `git diff` for both files removes only the old
`SENSITIVE_KEY_FRAGMENTS` declaration line and `http_evidence` implementation
lines. No test body or assertion was deleted or relaxed.

## 3. Bypass matrix (real `redact_secrets`, source copied verbatim to `/tmp`)

Harness: `/tmp/aud4-verify/harness.rs` + `sensitive_evidence_copy.rs` (verbatim copy
of `src/web_scanner/sensitive_evidence.rs`, `pub(super)` → `pub`), linked against
the repository's `serde`/`serde_json` rlibs.

| # | input | output | verdict |
| --- | --- | --- | --- |
| a | `user=bob&password=hunter2` | `user=bob&password=<redacted>` | REDACTED |
| b | `%70assword=hunter2` | `%70assword=<redacted>` | REDACTED |
| c | `{"user":"bob","password":"hunter2"}` | `{"password":"<redacted>","user":"bob"}` | REDACTED |
| d | `{"a":{"api_key":"sk-live-123"}}` | `{"a":{"api_key":"<redacted>"}}` | REDACTED |
| e | `[{"user":"bob","token":"tok-1"},{"secret":"s-2"}]` | `[{"token":"<redacted>","user":"bob"},{"secret":"<redacted>"}]` | REDACTED |
| f | `{"password":"hunter2"` (truncated) | `<redacted> (incomplete structured body)` | REDACTED |
| g | `accessToken=abc123` | `accessToken=<redacted>` | REDACTED |
| h | `Authorization: Bearer abc123` | `Authorization: <redacted>` | REDACTED |
| i | `Cookie: session=abc123` | `Cookie: <redacted>` | REDACTED |
| j | `key is AKIAIOSFODNN7EXAMPLE` | unchanged | LEAKED (documented limit) |
| k | `şifre=hunter2` | `şifre=<redacted>` | REDACTED — previous key defect fixed |
| k2 | `parola=hunter2` | `parola=<redacted>` | REDACTED |
| l | multiline, secret on line 3 | `...password=<redacted>...` | REDACTED |
| m | `eyJwYXNzd29yZCI6Imh1bnRlcjIifQ==` (base64 JSON) | unchanged | LEAKED (documented limit) |
| n | `hunter2` (no key) | unchanged | LEAKED (documented limit) |
| o | `pwd=hunter2` | `pwd=<redacted>` | REDACTED |
| p | `passcode=1234` | `passcode=<redacted>` | REDACTED |
| q | `pin=4321` | `pin=<redacted>` | REDACTED |
| r | `otp=987654` | `otp=<redacted>` | REDACTED |
| s | `session_id=abc123` | `session_id=<redacted>` | REDACTED |
| t | `credentials=user:pass` | `credentials=<redacted>` | REDACTED |
| u | `api-key=sk-live-1` | `api-key=<redacted>` | REDACTED |
| v | `user\tbob\npassword\thunter2` | `user\tbob\npassword\t<redacted>` | REDACTED — tab defect fixed |
| w | `user=bob&page=2` | unchanged | CONTROL OK |
| x | `quantity=3&total=99.50` | unchanged | CONTROL OK |
| y | `The report mentions a password policy but shows no value.` | unchanged | CONTROL OK |
| z | `https://example.test/path?pwd=mypassword&q=1` | `https://example.test/path?pwd=<redacted>&q=1` | REDACTED |

Conclusion for the mandated matrix: **all 21 labelled cases (a-i, k, k2, o-v, z)
are redacted; only the three documented limits (j, m, n) leak; all three
positive/false-positive controls are byte-identical.**
`SUMMARY redacted=21 leaked=3 controls_altered=0`.

Case z detail: the org/path/query structure survives intact
(`https://example.test/path`, `&q=1`) and only the `pwd` value is replaced. This
is the desired behaviour for evidence preservation.

## 4. NEW leaks — labelled classes still uncovered

Probes: `/tmp/aud4-verify/probes.rs`, `/tmp/aud4-verify/probes3.rs`,
`/tmp/aud4-verify/probes2.rs`.

| probe | input | output | verdict |
| --- | --- | --- | --- |
| p1 | `sifre=hunter2` (ASCII spelling of `şifre`) | unchanged | LEAKED |
| p2 | `otp_code=987654` | unchanged | LEAKED |
| p3 | `pass=hunter2` | unchanged | LEAKED |
| p4 | `auth=abc123` | unchanged | LEAKED |
| p5 | `jwt=eyJhbGciOi.abc` | unchanged | LEAKED |
| p6 | `access_key=AKIAIOSFODNN7EXAMPLE` | unchanged | LEAKED |
| p7 | `secret_key=abc123` | unchanged | LEAKED |
| p8 | `card_number=4111111111111111` | unchanged | LEAKED |
| p9 | `cvv=123` | unchanged | LEAKED |
| p10 | `şifresi=hunter2` | unchanged | LEAKED |
| p13 | `aws_access_key_id=AKIAIOSFODNN7EXAMPLE` | unchanged | LEAKED |
| p14 | inline `-----BEGIN RSA PRIVATE KEY-----MIIE` (single line) | unchanged | LEAKED |
| p11 | `Note: the password: policy below` | `Note: the password: <redacted>` | FALSE POSITIVE (see §5) |
| p12 | `X-ApiKey: sk-1` | `X-ApiKey: <redacted>` | REDACTED |
| p15 | `proxy-authorization=Basic dXNlcjpwYXNz` | `proxy-authorization=<redacted>` | REDACTED |
| p16 | `{"data":{"login":{"access_token":"tok-9"}}}` | `...{"access_token":"<redacted>"}...` | REDACTED |
| p17 | `Cookie: sid=abc; theme=dark` | `Cookie: <redacted>; theme=dark` | REDACTED |

Separator-independence of the defect (`probes3`):

```text
otp_code: 987654        -> otp_code: 987654
secret_key: abc123      -> secret_key: abc123
şifresi: hunter2        -> şifresi: hunter2
pass: hunter2           -> pass: hunter2
kullanici_sifre=abc     -> kullanici_sifre=abc
```

Confirmation that these reach the real evidence sinks (`probes2`, using the real
`extract` + `Evidence::validate`):

```text
[extract:sifre]      prefix=Some("sifre=hunter2")        validate=Ok(())
[extract:sifresi]    prefix=Some("şifresi=hunter2")      validate=Ok(())
[extract:pass]       prefix=Some("pass=hunter2")         validate=Ok(())
[extract:secret_key] prefix=Some("secret_key=abc123")    validate=Ok(())
[extract:otp_code]   prefix=Some("otp_code=987654")      validate=Ok(())
```

`Evidence::validate` accepts these prefixes, so the `contains_unredacted_secret`
gate does not act as a second line of defence here. `http_evidence::record`
uses `redact_secrets` alone and `http_evidence::validate` performs no secret
scan at all, so the same values persist in retained wire `request` /
`response_body`.

Classification of the new leaks:

- **Root cause (P2)**: compound keys where the credential word is not the final
  token (`otp_code`, `secret_key`, `card_number`, `aws_access_key_id`,
  `şifresi`, `kullanici_sifre`) are missed by both paths — the form path because
  `sensitive_key` is `ends_with`, the free-text path because
  `sensitive_value_range` requires the separator to immediately follow the
  matched fragment. This is one structural defect, not N unrelated gaps.
- **Missing fragments (P2)**: `pass`, `auth`, `jwt`, `cvv`, ASCII `sifre`.
  These are ordinary labelled assignments, not the "unlabelled/encoded" class
  that `finding.md:41` declares out of scope.
- **PEM (P3/P2)**: a multi-line PEM block inside an anonymous text body is not
  masked by `redact_secrets`
  (`-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA\n...` passes through
  unchanged). `sensitive_evidence::extract` masks PEM correctly, but
  `http_evidence::record` does not classify bodies, so the wire sink keeps it.

## 5. FALSE POSITIVE found

`Note: the password: policy below` → `Note: the password: <redacted>`.

`redact_assignments` treats `password:` followed by prose as an assignment and
destroys the word `policy`. The mandated control (case y, no colon) passes, so
this is a bounded P3 evidence-preservation defect, not a control failure. It is
a direct consequence of the substring+separator heuristic: any prose of the form
`<credential word>: <word>` loses one word. Seven further ordinary-evidence
probes (`shipping=12.50`, `{"shipping":"12.50"}`, `mapping=city:2`,
`pumpkin=3`, token/cookie/session prose) were all preserved unchanged — no
false positive from the new `pin`/`otp`/`sifre` fragments in those forms.

## 6. Documentation status of the documented limits

`docs/audit/remediation/AUD-0004/finding.md:41` states only:

> Residual risk: Assignment-based masking is heuristic; arbitrary PII,
> encoded/unlabelled secrets are not proven covered.

That sentence does cover j (unlabelled), m (encoded) and n (bare value). It does
**not** cover compound labelled keys, the missing labelled shorthands, or inline
PEM. `verification.md:16` lists the same three classes as the deliberate
out-of-scope set. So the residual-risk text is accurate for the mandated matrix
but incomplete with respect to the new labelled leaks above.

## 7. V9 verdict

**FAIL** — matrix clean, coverage claim still too narrow.

Reasoning against the stated PASS conditions:

1. "every labelled case (a-i, k, k2, o-v) is redacted" — **met** (21/21,
   including the two previously defective cases `k` and `v`).
2. "the three positive/false-positive controls behave correctly" — **met**
   (w, x, y byte-identical; case z preserves the URL and redacts only the value).
3. "the remaining leaks (j, m, n) are explicitly documented as out of scope" —
   **not met**: the remaining labelled leaks are not limited to j/m/n.
   `pass=`, `auth=`, `jwt=`, `cvv=`, `secret_key=`, `card_number=`,
   `otp_code=`, `aws_access_key_id=`, ASCII `sifre=`, `şifresi=` and inline PEM
   all survive, are labelled assignments, and none of them is declared out of
   scope anywhere in the AUD-0004 package.

The fix is a real improvement (the two defects that caused the previous
`INCONCLUSIVE` are closed and regression-tested). V9 cannot be granted because
the labelled class is still open under a different shape and the "documented
limits" statement is therefore unrepresentative of actual behaviour. Minimum to
reach PASS: fix the compound-key/adjacency root cause or add those classes to
the documented out-of-scope list with a third-party-visible limitation, and
record the prose false positive.

Verdict table for the record:

| Dimension | Result |
| --- | --- |
| Mandated matrix (27 cases) | 21 redacted / 3 documented leaks / 3 controls unchanged — PASS |
| New labelled leaks | 11 distinct labelled classes still leak (FAIL) |
| False positives | 1 new prose false positive (P3) |
| Test suite for the touched modules | 26/26 pass, no weakening |
| V9 | **FAIL** |

Evidence artefacts (throwaway, not committed): `/tmp/aud4-verify/harness.rs`,
`probes.rs`, `probes2.rs`, `probes3.rs`, `sensitive_evidence_copy.rs`.
