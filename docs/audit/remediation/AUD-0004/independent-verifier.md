# AUD-0004 — Independent verifier report (V1–V9)

Verifier: independent subagent (read-only on product tree; all harness code under `/tmp`).
Date: 2026-11-15. Scope: `docs/audit/remediation/AUD-0004/{finding,verification}.md`,
`src/web_scanner/{http_evidence,sensitive_evidence,evidence}.rs`.

## Verdict

**INCONCLUSIVE** — the fix is real and mechanically verified (V1–V4, V6, V8 pass; V3
RED/GREEN is reproducible), but a *labelled* localised credential assignment
(`şifre=hunter2`) and abbreviated/labelled keys (`pwd=`, `passcode=`) still persist in
retained evidence, and the record documents only "unlabelled/encoded" limits, not the
localised/abbreviated ones.

## Exact commands

```sh
# V1/V2 — claimed regression test, serial
cargo test --bin cumo anonymous_wire_bodies_redact_assignments_without_losing_ordinary_evidence -- --test-threads=1
# V2/V6 — whole groups, serial
cargo test --bin cumo http_evidence -- --test-threads=1
cargo test --bin cumo sensitive_evidence -- --test-threads=1
cargo test --bin cumo web_scanner::evidence -- --test-threads=1

# V3 — test-of-the-test, /tmp copy only (real tree untouched)
cp -a <repo root files> /tmp/aud4-base          # Cargo.toml/lock, src, ui, resources, tests, docs, ...
cp -a /tmp/aud4-base /tmp/aud4-red              # then edit ONLY http_evidence::record
cd /tmp/aud4-red && CARGO_TARGET_DIR=/depo/aud4-build/red \
  cargo test --bin cumo anonymous_wire_bodies_redact_assignments_without_losing_ordinary_evidence \
  --offline -- --test-threads=1

# V5/V8 — throwaway harness (extra #[cfg(test)] modules appended in the /tmp copy)
cp -a /tmp/aud4-base /tmp/aud4-harness
cd /tmp/aud4-harness && CARGO_TARGET_DIR=/depo/aud4-build/harness \
  cargo test --bin cumo aud4_v --offline -- --test-threads=1 --nocapture
```

`/tmp` is a 16 GiB tmpfs that was already 84 % full, so only the throwaway *build
directories* were placed on `/depo/aud4-build`; all throwaway *source* stayed in `/tmp`.
`cargo ... --offline` was used; no network access.

V3 edit (only within `http_evidence::record`, `/tmp/aud4-red`):

```rust
    let body = if !authenticated && !encoded && text {   // was: redact_secrets(if ...)
        std::str::from_utf8(&response.body).unwrap_or("")
    } else {
        ""
    }
    .to_owned();
    ...
        } else {                                          // request body branch
            std::str::from_utf8(request_body)
                .unwrap_or("[binary body omitted]")
                .to_owned()
        };
```

## V1–V9 results

| Step | Check | Result |
|---|---|---|
| V1 | Claim/root-cause review vs. source (`http_evidence.rs:139,144-153`; `sensitive_evidence.rs:423-511`) | **PASS** — code matches the described mechanism: session/credential-header gating, `redact_secrets` at both body sinks, JSON decode-then-replace, form pairs redacted by decoded key, authenticated bodies dropped entirely. |
| V2 | Claimed regression test | **PASS** — `1 passed; 0 failed` (`web_scanner::http_evidence::tests::anonymous_wire_bodies_redact_assignments_without_losing_ordinary_evidence`). |
| V3 | Test-of-the-test (redaction removed in `/tmp` copy) | **PASS** — `FAILED ... panicked at src/web_scanner/http_evidence.rs:254: assertion failed: !serialized.contains("AUDIT_CANARY_VALUE")`; `0 passed; 1 failed`. The test genuinely depends on the fix. |
| V4 | Persistence-sink enumeration | **PASS** (code read) — the only constructors of `HttpExchange` are `evidence::build` / `build_from_parts`, both routed through `redact_secrets` / `sanitize_headers`; `report.exchanges.push` occurs only in `http_evidence::record`, which redacts heads and bodies. `Exchange.path`/`Location`/`Referer` go through `redacted_url`/`redact_location`. |
| V5 | Bypass hunt, (a)–(n) | **MIXED** — a–i, l redacted; j, m, n leak (documented limits); **k leaks and is not documented**; extras `pwd=`, `passcode=`, tab-separated `password\t<value>` also leak. |
| V6 | Group runs | **PASS** — `http_evidence`: 6 passed (5 module tests + `report::tests::pentest_report_includes_separate_http_evidence_and_linked_contents` name match); `web_scanner::evidence`: 6 passed; `sensitive_evidence`: 13 passed. |
| V7 | — | **N/A** (not assigned in this verification brief). |
| V8 | Positive control (no secrets) | **PASS** — `record`: `response_body == "user=bob&page=2&note=ordinary evidence survives"` verbatim, request body verbatim; `response_sha256 74dcee61…9c24 == hash(original response_wire)`; `build_from_parts`: prefix intact, path `/probe?token=<redacted>`, `sha 66d3079a…3ce2 == hash(original bytes)`. Redaction does not alter the recorded hash. |
| V9 | Verdict | **INCONCLUSIVE** (see above). |

Note on fidelity, not security: a JSON body *without* secrets is still re-serialised
(`{"z":1,"a":2}` → `{"a":2,"z":1}`) because it is decoded and re-encoded. The persisted
`body_note` already says "JSON/form fields may be normalized", so this is disclosed.

## V5 (a)–(n) actual outputs

`redact_secrets` direct output; `build_from_parts` (persisted `response_body_prefix`) was
identical in every case, and `evidence.validate()` returned `Ok(())` for all cases.

| # | Input | Output | Secret present? | Verdict |
|---|---|---|---|---|
| a | `user=bob&password=hunter2` | `user=bob&password=<redacted>` | no | **redacted** |
| b | `%70assword=hunter2` | `%70assword=<redacted>` | no | **redacted** (decoded key) |
| c | `{"user":"bob","password":"hunter2"}` | `{"password":"<redacted>","user":"bob"}` | no | **redacted** |
| d | `{"a":{"api_key":"sk-live-123"}}` | `{"a":{"api_key":"<redacted>"}}` | no | **redacted** |
| e | `{"items":[{"name":"x","token":"tok-1"},{"name":"y","token":"tok-2"}]}` | `{"items":[{"name":"x","token":"<redacted>"},{"name":"y","token":"<redacted>"}]}` | no | **redacted** |
| f | `{"password":"hunter2"` (invalid JSON) | `<redacted> (incomplete structured body)` | no | **redacted** |
| g | `accessToken=abc123` | `accessToken=<redacted>` | no | **redacted** |
| h | `Authorization: Bearer abc123` | `Authorization: <redacted>` | no | **redacted** |
| i | `Cookie: session=abc123` | `Cookie: <redacted>` | no | **redacted** |
| j | `key is AKIAIOSFODNN7EXAMPLE` | `key is AKIAIOSFODNN7EXAMPLE` | **yes** | **LEAKED** — unlabelled secret; documented limit ("unlabelled secrets not proven covered"). |
| k | `şifre=hunter2` | `şifre=hunter2` | **yes** | **LEAKED** — labelled localised assignment; **not** explicitly documented (only generic heuristic caveat). |
| l | `line1 ordinary\nline2 ordinary\npassword=hunter2\nline4 ordinary` | `line1 ordinary\nline2 ordinary\npassword=<redacted>\nline4 ordinary` (persisted as `…\\npassword=<redacted>\\n…`) | no | **redacted**, lines 1–2/4 preserved |
| m | `eyJwYXNzd29yZCI6Imh1bnRlcjIifQ==` (base64 of `{"password":"hunter2"}`) | unchanged | base64 still decodes to the password | **LEAKED** (encoded form); documented limit ("encoded … not proven covered"). |
| n | `hunter2` | `hunter2` | **yes** | **LEAKED** — unlabelled value; documented limit. |

Ordinary-evidence control for each row: for a/b the non-secret pair (`user=bob`) and for
c–e the sibling fields survived intact; l kept lines 1, 2 and 4; f necessarily drops the
whole malformed body (documented in `body_note`); j/k/m/n were left untouched, i.e. the
redactor does not destroy unrelated evidence (V8 positive control).

### Additional probes (beyond the assigned list)

| Input | Output | Verdict |
|---|---|---|
| `pwd=hunter2` | `pwd=hunter2` | LEAKED (key not in fragment list) |
| `passcode=hunter2` | `passcode=hunter2` | LEAKED (same) |
| `pin=1234`, `otp=987654`, `session_id=abc123`, `credentials=abc123` | unchanged | LEAKED (same class) |
| `password\thunter2` (tab-separated dump) | `password\thunter2` | LEAKED — no `:`/`=` separator is recognised |
| `Bearer abc123` (no `Authorization` label) | unchanged | LEAKED (unlabelled) |
| `{"note":"password=hunter2"}` | `{"note":"password=<redacted>"}` | redacted (string values are re-scanned) |
| `http://example.test/cb?password=hunter2` | `http://example.test/cb?password=<redacted>` | redacted |
| 260-byte filler + `&password=hunter2` | filler preserved, `password=<redacted>` | redacted |

## Disclosure check against the finding record

| Leak | Disclosed in `finding.md` / `verification.md`? |
|---|---|
| j unlabelled | Yes — "arbitrary PII, encoded/unlabelled secrets are not proven covered" (`finding.md:41`). |
| m encoded | Yes — "encoded/unlabelled secrets … not proven covered". |
| n bare value | Yes — same sentence. |
| k localised `şifre` | **No explicit statement.** The record's fragment list is English-only and `verification.md:19` only claims `accessToken`/`csrf-token`/`X-Api-Key` style variants. |
| `pwd` / `passcode` / tab-separated | **No explicit statement** (falls under the generic "heuristic" caveat). |
| `verification.md:17` "0 unmasked persistence paths left" | True as a *call-site* statement, but it reads as a coverage claim; combined with the leaks above it should be qualified. |

## Limitations of this verification

- Serial test runs only; no fuzzing, no timing/property-based sweep.
- Prefix caps (256 B in `evidence.rs` / `sensitive_evidence.rs`, 16 KiB in
  `http_evidence.rs`) mean secrets located beyond the retained window are dropped
  rather than redacted — that reduces, not increases, exposure, and was not counted as
  a leak.
- No product code, test, or ground-truth file in the repository was modified by this
  verification; the only repository write is this report.
