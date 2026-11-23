# AUD-0011 design proposal — context-aware Boolean SQL probing

> **Status:** proposal for human review. **No code was changed.** AUD-0011 is
> `needs_human` because the only ways to fix it change what the scanner sends to
> a live target, which is a protected behaviour.

## 1. Problem, precisely

`src/web_scanner/sql_diff.rs::boolean_payloads_for` builds each probe as an
independent marker followed by a Boolean predicate:

```text
cumo-sqld-<hex> and 1=1     // true
cumo-sqld-<hex> and 1=2     // false
```

For a parameter that the application interpolates **inside a string literal** —

```sql
SELECT ... WHERE name = '$input'
```

— the payload becomes

```sql
SELECT ... WHERE name = 'cumo-sqld-ab12 and 1=1'
```

The predicate is *inside the quotes*, so it is data, not SQL. Both the true and
the false probe return "no rows matched that literal string", which is
indistinguishable between true and false. The differential therefore never
separates, and the family reports `Inconclusive`.

Measured: 2 owned SQLite string-literal positives × 5 repeats = **0 TP / 10 FN**,
with 2 parameterised negatives correctly unconfirmed (0 FP / 10 TN)
(`benchmarks/sqlite-string-metrics.json`).

Note the marker is *not* the problem: keeping a unique marker is what makes
correlation and evidence possible. The problem is that the predicate is appended
without any awareness of the quoting context.

## 2. Why this is not a one-line patch

Naively appending a quote and a comment —

```text
cumo-sqld-<hex>' and 1=1--
```

— works for some backends and breaks others, and it introduces new risks:

1. **Comment styles differ.** `--` needs a trailing space in MySQL; `#` is
   MySQL-only; `/* */` is portable but can interact with nested comments.
2. **Escaping differs.** MySQL's `''`, `\'` and `NO_BACKSLASH_ESCAPES`, Postgres'
   `E'...'` and `standard_conforming_strings`, MSSQL's `N'...'`, Oracle's `q'[]'`.
3. **The seed value is unknown.** The comparator requires the *true* response to
   differ from the marker baseline and the *false* response to match it. If the
   probe value is `'<marker>' AND 1=1`, the true response contains marker + all
   rows (assuming the original predicate was satisfiable), while `AND 1=2` returns
   none. That orientation only holds if the original query would have matched
   something — which we cannot know for an arbitrary seed.
4. **Side effects.** A GET endpoint may perform work. Sending a syntactically
   different value can hit a different code path (e.g. an error handler that
   writes a log row). The plan's D-10 requires no persistent harm.
5. **Budget.** Each additional variant costs requests against the target.

## 3. Options

### Option A — explicit operator consent for string-context probes (recommended)

Add a separate, default-off config flag with its own ceiling:

```rust
pub sql_string_context_checks: bool,     // default false
pub max_sql_string_context_checks: usize // default 1, max 2
```

Behaviour when enabled:

1. Only for `sql_diff` candidates whose baseline response was **stable** and
   **non-error**, and only on parameters the operator has not marked read-only
   for this purpose.
2. Emit a **pair** of quote-aware probes per dialect, per round:
   - true:  `<marker>' AND 1=1 <comment>`
   - false: `<marker>' AND 1=2 <comment>`
   plus the existing plain-marker baseline and a **negative control** using a
   harmless literal (`<marker>' AND '1'='1`) to prove the quoting actually broke
   out rather than the page simply changing for any quote.
3. Confirmation requires **three** independent conditions, all on the same round
   and repeated across two rounds:
   - true ≠ baseline,
   - false == baseline,
   - negative control behaves like the true probe *or* is explicitly
     uninterpretable (in which case downgrade to `Likely`, never `Confirmed`).
4. Per-dialect comment/escape table, restricted to shapes that are inert:

| Dialect | Comment | Notes |
|---|---|---|
| MySQL | `-- ` (with trailing space) | avoid `#` |
| PostgreSQL | `-- ` | works with `standard_conforming_strings=on` |
| MSSQL | `-- ` | |
| SQLite | `-- ` | |
| Oracle | `-- ` | |
| H2 / Generic | `-- ` | |

5. Never emit `;`, DDL, DML, `sleep`, `waitfor`, `dbms_lock` or any stacked
   statement in this family. Delays stay in the timing family.
6. Restore the request budget: this family must be counted against
   `max_sql_diff_checks` and the shared per-scan budget, not run in addition.

**Why recommended:** it keeps the default behaviour identical (no new risk for
existing users), makes the new traffic explicit and visible, and gives the
operator a chance to say "this endpoint is GET-safe" before we send quote-aware
payloads.

### Option B — infer the context from a reflection test first

Send a bare `'` and observe whether the response changes (error, or content
change). Only if it does, proceed with quote-aware probes.

**Pros:** safer; fewer probes reach the risky shape.
**Cons:** a quote-sensitive page is not necessarily SQL; the extra probe is
itself a new request; and a WAF may block `'` while allowing the payload (or vice
versa), producing a new FP/FN axis. Acceptable as a *pre-gate* for Option A, not
as a replacement.

### Option C — do nothing, document the limitation (status quo)

Keep `Inconclusive` and record the blind spot. This is honest but leaves a
measured 0 % TPR on this corpus, which fails the plan's G3/G2 targets for the
class.

## 4. Recommended plan (if approved)

| Step | Work | Gate |
|---|---|---|
| G1 | This document | human approval |
| G2 | Add 3 owned SQLite positives (single-quoted, double-quoted-identifier, numeric) + 3 negatives (parameterised, echoed marker, WAF block) to the immutable corpus | corpus change needs owner approval |
| G3 | RED: current engine still 0 TP on the new positives | record the failure |
| G4 | Implement Option A behind `sql_string_context_checks` | code review |
| G5 | Re-measure: TPR must rise, FPR must not; request cost recorded | bench delta within tolerance |
| G6 | Compare with sqlmap on the same corpus (reference only) | diff matrix |
| G7 | UI: the flag and its warning text in both languages; evidence shows which shape was used | screenshot |
| G8 | Independent verifier (V1–V9) | separate session |

## 5. What must not change

- The default configuration must not start sending quote-aware payloads.
- The immutability of `benchmarks/ground-truth/owned-sqlite-string.yaml`.
- The existing comparator orientation and the "two rounds" rule.
- The rule that timing, stacked statements and destructive shapes stay out of
  the Boolean family.

## 6. Residual risk if approved

- Any quote-breaking payload can reach a different handler than the benign one;
  on a GET with side effects this is a real, if small, behavioural change. The
  operator consent flag is the mitigation, not a guarantee.
- A backend with unusual escaping (e.g. `NO_BACKSLASH_ESCAPES` combined with a
  custom quote rule) can still defeat the fixed table, producing FN rather than
  FP — the safe direction.
- This does not address second-order injection, header/cookie/JSON-body inputs or
  other databases; those remain separate gaps.
