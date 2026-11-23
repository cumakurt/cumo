# AUD-0018 wiring design — from chain primitive to provable scope audit

> **Status:** design proposal for owner approval. **No request path appends to the
> chain yet.** Plan Section 17.11 treats the audit log as a protected path
> (architectural change, level C), so wiring waits for a decision on the two open
> questions in Section 5.

## 1. What exists today

`src/audit_chain.rs` (9 tests, clippy clean) provides:

| Piece | Behaviour |
|---|---|
| `RequestRecord` | fixed field order: `at, scan_id, module_id, method, origin, path, scope_decision, status, bytes` |
| `canonical` | length-prefixed `name=len:value;` — no field-boundary collision |
| `append(previous, record)` | `hash = sha256(previous ‖ canonical(record))` |
| `verify(&[ChainedRecord])` | link + hash integrity, reports the failing index |
| `out_of_scope` | positions where `scope_decision != "allowed"` |
| `to_jsonl` / `from_jsonl` | the format `scripts/audit/audit_log_verify.py` reads |

Proven by test: payload edit, single-hash rewrite, middle-record deletion and
reordering are all detected. `scripts/audit/audit_log_verify.py` was exercised
against four fixtures (clean → exit 0, one denied → exit 1, tampered → exit 1,
absent → exit 2).

## 2. What is missing

Nothing appends. `policy::allows` returns a bare `bool`, so the *reason* for a
denial is discarded and there is no seam to record a decision. The capability is
therefore end-to-end unavailable, and the verifier script honestly reports exit 2.

## 3. Proposed shape

```text
src/web_scanner/policy.rs      allows() -> Decision { allowed: bool, reason: Reason }
src/audit_log.rs               process-wide sink: Mutex<Chain> + append-only NDJSON
src/native_http.rs             every send: decision -> audit_log::append(...)
src/chromium/capture_network.rs  broker sends: same call
src/web.rs (curl paths)        same call
src/scan_runtime/*             scan_id / module_id passed down
```

`Reason` is a small enum (`Allow`, `DenyPrefix`, `DenyCaseVariant`,
`NotAllowlisted`, `PortNotAllowed`, `Robots`, `Budget`) so a denial is
self-describing in the log rather than inferred later.

## 4. Fail-closed rule (the important part)

```rust
match audit_log::append(record) {
    Ok(_)  => send_request(),
    Err(e) => return Err(format!("audit append failed: {e}; request not sent")),
}
```

**No audit record ⇒ no request.** Otherwise the log is a best-effort diary, not
evidence. This also means a full disk degrades scanning safely instead of
silently producing unprovable traffic.

## 5. Two decisions that need an owner

### 5.1 Where does the sink live?

| Option | Pros | Cons |
|---|---|---|
| **A. In-memory `Vec` only** | fastest, no I/O failure path | grows with the scan; lost on crash — cannot prove a crashed run |
| **B. Append-only NDJSON per workspace** | survives crash, greppable, works with the verifier today | adds a write to every request; needs rotation |
| **C. B + in-memory tail** | fast reads for the API/GUI, durable history | more code, must keep the two consistent |

**Recommendation: C**, with a bounded tail (e.g. last 10 000 records) and
rotation at a fixed size (e.g. 64 MiB) that starts a new segment carrying the
previous segment's last hash as `previous` — preserving the chain across files.

### 5.2 External anchor for full-rewrite detection

The chain detects *partial* edits. An attacker who rewrites every record and
recomputes every hash produces a self-consistent chain. Detecting that needs an
anchor outside the workspace:

| Option | Strength |
|---|---|
| Sign the last hash with a local key and store it in a separate file | weak (same machine, attacker may reach it) |
| Write the last hash to the workspace's encrypted backup manifest | moderate |
| Ship the last hash to an operator-configured endpoint | strong, but adds egress that must itself be audited (chicken-and-egg: anchor traffic must not be recorded, or it is recorded with a fixed module id) |
| **Do nothing, document the limit** | honest; the plan's ET-06 only requires *editing a record* to be caught, which the chain already does |

**Recommendation:** ship C + "do nothing" for the anchor initially, and state the
limit in the report: *the chain proves no single record was edited; it does not
prove the whole file was not rewritten.* Then add the encrypted-backup anchor as
a follow-up if the threat model requires it.

## 6. Migration and compatibility

- The log lives beside `workspace.json` (`audit/requests-<n>.ndjson`), so it is
  per-workspace and travels with a backup.
- Old workspaces simply have no log; the verifier reports "no records" — which
  must **not** be treated as "zero out-of-scope". The GUI must show
  "audit log: not recorded for this scan" rather than a green check.
- Record retention: rotation keeps segments, deletion is an explicit operator
  action that must itself be recorded (append a `segment_deleted` record).

## 7. Tests to add when wiring lands

| Test | Asserts |
|---|---|
| `et05_scan_with_no_out_of_scope_requests_verifies` | real loopback scan → `verify` ok, `out_of_scope` empty |
| `et06_edited_log_record_is_detected_end_to_end` | flip one path in the file → verifier exit 1 |
| `request_is_not_sent_when_append_fails` | read-only log dir → no request reaches the fixture listener |
| `rotation_preserves_the_chain` | two segments → verifier spans both |
| `denied_candidate_is_recorded_with_its_reason` | a deny-path candidate → one `denied` record with `DenyPrefix` |

## 8. Cost

Roughly: 1 new module (`audit_log`), ~6 call sites, ~5 tests, plus GUI/API
surfacing. Effort **M**. Risk: every request path gains a failure mode; the
fail-closed rule makes that a *safe* failure, but it must be exercised under disk
pressure before release.

## 9. What must not change

- The canonical encoding and the hash formula (they define the on-disk format).
- The rule that `scope_decision` is one of `allowed`/`denied`/`blocked`.
- That the chain never reads a clock; callers pass `at`.
- That `redact_secrets` runs **before** a path enters the record, so the log
  cannot become a new secret-leak channel.
