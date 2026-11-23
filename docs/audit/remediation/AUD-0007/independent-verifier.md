# AUD-0007 — independent verification (V1/V3/V5/V8/V9)

Verifier: independent subagent, read-only on the product tree.
Date: 2026-11-15. Repo: `/depo/cuma/projelerim/cumo`.
Scope: `--disable`-as-first-argument remediation for ambient curl config.

## V1 — static sweep of every curl invocation (`src/`, non-test)

Command: `grep -rn 'Command::new("curl")' src --include='*.rs'` → 9 sites / 7 files
(cross-checked against the record's own sweep list; counts match).

| File:line | How `--disable` is supplied | First flag? | Verdict |
|---|---|---|---|
| `src/web.rs:182` (discovery probe) | `command.arg("--disable")` before `resolve_target` | yes | PASS |
| `src/web.rs:841` (auth probe) | `command.arg("--disable")` before `resolve_target` | yes | PASS |
| `src/web.rs:1388` (exposure GET) | `command.arg("--disable")` before `resolve_target` | yes | PASS |
| `src/epss.rs:23` | `args(["--disable", ...])` | yes | PASS |
| `src/vuln_intel.rs:42` | `args(["--disable", ...])` | yes | PASS |
| `src/integrations.rs:51` | `args(["--disable", "--config", "-", ...])` | yes | PASS |
| `src/nvd_mirror.rs:658` | `args(["--disable", ...])` | yes | PASS |
| `src/osv.rs:334` | `args(["--disable", ...])` | yes | PASS |
| `src/operations_worker.rs:43` | `args(["--disable", "--config", "-", ...])` | yes | PASS |

9/9 sites, 0 remaining. `bash scripts/audit/variant_sweep.sh` independently reports
`curl invocations prefixed with --disable  9 reviewed, clean`.

Ordering note: the three `src/web.rs` sites were the actual pre-fix defect
(`resolve_target` used to run before `--disable`). They now call
`command.arg("--disable")` first, and only then append `--resolve`/`--interface`
and the remaining flags. Ordering is therefore correct at source level, not merely
"present somewhere in argv".

## V2 — behavioural regression tests (serial)

`cargo test --bin cumo <filter> -- --test-threads=1`:

| Filter | Result |
|---|---|
| `web::curlrc_tests::discovery_ignores_ambient_curlrc_for_names_and_addresses` | 1 passed, 0 failed (3225 filtered) |
| `web::curlrc_tests::exposure_get_ignores_ambient_curlrc_for_names_and_addresses` | 1 passed, 0 failed (3225 filtered) |
| `web::curlrc_tests` (both) | 2 passed, 0 failed (3224 filtered) |
| `curl_config_tests` (epss / intelligence / enrichment) | 3 passed, 0 failed (3223 filtered) |

All claimed tests exist under the claimed names and pass.

## V3 — test-of-the-test (mutation, isolated copy)

Copied `src/`, `build.rs`, `Cargo.toml`, `Cargo.lock`, `examples/`, `LICENSE`,
`ui/`, `resources/`, `tests/`, `test/` to `/tmp/opencode/aud7`, removed exactly
one line — `command.arg("--disable");` at the discovery site in `src/web.rs` — and
ran with `CARGO_TARGET_DIR=/tmp/opencode/aud7-target`. Real tree untouched.

```text
test web::curlrc_tests::discovery_ignores_ambient_curlrc_for_names_and_addresses ... FAILED
---- stdout ----
probe=discover host=127.0.0.1 selected_requests=1 ambient_extra_requests=1
panicked at src/web/curlrc_tests.rs:68:9: ambient curlrc added an unselected request
test result: FAILED. 0 passed; 1 failed
```

The test is behaviour-bound, not assertion-bound: deleting the fix reproduces the
original symptom (one extra request to an unselected owned loopback origin while
the selected request stays live). V3 = PASS.

## V8 — positive control

Unmodified tree, `--nocapture`:

```text
probe=discover host=127.0.0.1 selected_requests=1 ambient_extra_requests=0
probe=discover host=localhost selected_requests=1 ambient_extra_requests=0
test result: ok. 1 passed; 0 failed
```

The selected request still reaches the owned loopback fixture (`selected_requests=1`,
so a dead probe would fail the test) while the ambient `.curlrc` adds nothing
(`ambient_extra_requests=0`).
`curl_config_tests` additionally prove a real, non-mutated argv: each mocks `curl`
on `PATH`, captures `"$@"`, and asserts the first element is `--disable`.

Gap in the claimed coverage: `check_first_argument` asserts **only**
`argv.lines().next() == Some("--disable")`; it does **not** assert the rest of the
argv is unchanged. "Rest of argv unchanged" for epss/intel/fofa is therefore
established by code reading, not by the tests. Recommendation (non-blocking):
snapshot the remaining argv, or at least assert the expected flags
(`--proto =https`, `--tlsv1.2`, `--max-time`) are still present.

## V5 — adversarial: is `--disable` alone sufficient?

`--disable` suppresses only the *default config file* lookup
(`$CURL_HOME/.curlrc`, `$XDG_CONFIG_HOME/curlrc`, `$HOME/.curlrc`, and the
Windows equivalents). It does **not** suppress environment-driven behaviour.

| Vector | Status after fix |
|---|---|
| `~/.curlrc` / `CURL_HOME` / `XDG_CONFIG_HOME` | CLOSED (9/9 sites). Verified by mutation test above. |
| `.curlrc` in CWD | Not a curl lookup path (curl does not read CWD config) → N/A. |
| `--config -` with caller stdin | Present at `web.rs:716` (auth), `integrations.rs:51`, `operations_worker.rs:43`. Stdin is internally generated (`Stdio::piped`, Rust-written), not ambient, and it is now preceded by `--disable`. No new exposure from this finding. |
| `--netrc` / `.netrc` | Not passed anywhere → not reachable. |
| `CURL_CA_BUNDLE` / `SSL_CERT_FILE` | Not addressed; affects trust anchors, not request count/egress target. Out of scope for this finding (and the probes already use `--insecure`, a separate issue). |
| Redirects (`-L`) | Not used anywhere. `--max-redirs 0` is set on both scan probes, `--max-redirs 0` on the webhook path → cannot add follow-up requests. |
| Output files (`-o`) | `nvd_mirror.rs:682` writes to a caller-chosen cache path (`--output <path>`); `operations_worker.rs:59` writes `/dev/null`; `web.rs:716` uses `-o -`. No ambient control over these. |
| **Proxy environment (`http_proxy`/`HTTPS_PROXY`/`ALL_PROXY`)** | **Partially OPEN.** |

### Environment-proxy experiment (owned loopback listener only)

`curl --disable` with `http_proxy=http://127.0.0.1:18777` still egressed through
the proxy; the owned 127.0.0.1 listener received:

```text
GET http://aud7-target.invalid/ HTTP/1.1
Host: aud7-target.invalid
```

So `--disable` does **not** neutralise environment proxies. Consequences per site:

* `src/web.rs:182` and `:1388` — protected *incidentally and correctly*:
  `net_policy::apply_curl_proxy` (`src/net_policy.rs:279-285`) emits
  `--noproxy *` when no operator proxy is configured, and
  `--proxy <p> --noproxy 127.0.0.1,localhost,::1` otherwise. Ambient proxy env
  cannot hijack the scan probes.
* `src/epss.rs:23`, `src/vuln_intel.rs:42`, `src/osv.rs:334`,
  `src/integrations.rs:51`, `src/nvd_mirror.rs:658`,
  `src/operations_worker.rs:43` — **no `--noproxy`, no `--proxy`**. An ambient
  `http_proxy`/`HTTPS_PROXY`/`ALL_PROXY` in the operator's environment silently
  re-routes these official feed/FOFA/webhook requests through that proxy. This is
  egress redirection (confidentiality/integrity: request bodies such as OSV/FOFA
  queries and webhook alert payloads, plus a MitM position), **not** the "extra
  request" symptom of this finding — a redirect cannot add a request because
  `-L` is never passed.

The record does not name this vector: `fix-record.md` only says "does not
establish universal scope/redirect/egress correctness" and `verification.md`
round-10 lists only the `--disable` invariant. So the residual risk is real and
currently **undisclosed**.

## V9 — verdict

**PASS (scope-limited) for AUD-0007 as stated.** `--disable` is the literal first
argument at all 9 non-test curl sites; both behavioural tests and all three
`curl_config_tests` pass; deleting the fix from one site reproduces the defect, so
the tests genuinely measure the fix; the normal request path is preserved.

The finding's own claim — "ambient curl configuration adds requests outside the
selected probe" — is **not** reachable after the fix: config-file vectors are
closed everywhere, and the two scan probes additionally pin proxy behaviour
explicitly, so no extra request can be injected via the environment either.

**Biggest remaining gap (must be recorded, does not reopen this finding):**
ambient `http_proxy`/`HTTPS_PROXY`/`ALL_PROXY` still re-routes the six
non-probe curl call sites (epss, vuln_intel, osv, integrations/FOFA, nvd_mirror,
operations_worker webhook), and the remediation record does not disclose it.

Recommended follow-up (new finding, not a re-open):
1. Reuse `net_policy::apply_curl_proxy` on the six auxiliary sites so that
   "no operator proxy configured" means `--noproxy *`; or
2. Explicitly document that these fetches honour environment proxies (and that
   `NO_PROXY`/unset env is the operator's responsibility); plus
3. Extend `curl_config_tests::check_first_argument` to assert the full expected
   argv, not only element 0.

## Limits of this verification

* No live official feed/FOFA/NVD/webhook request was made; all traffic was owned
  loopback. Proxy behaviour was demonstrated with real `curl 8.22.0` against an
  owned 127.0.0.1 listener, combined with source inspection of the six sites — I
  did not drive a full `cumo` scan through a proxy.
* The full 3123-test suite and Clippy/fmt were not re-run here; only the claimed
  AUD-0007 filters were executed. No closure of V2-wide/V6/V7 is claimed.
* `/tmp` scratch copies (`/tmp/opencode/aud7`, `aud7-target`, proxy scripts) were
  deleted; the product tree was not modified (pre-existing `git status` dirt is
  untouched user/audit work).
