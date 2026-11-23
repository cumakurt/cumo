# AUD-0011 Round8 current verification — 2026-11-13

[DOĞRULANDI] Current lifecycle: needs_human. Current verification: ../../artifacts/round8-20261113/verification-matrix.json. Earlier snippets/line numbers below describe saved pre-fix or original finding evidence, not necessarily current code. No new finding or product edit this round.

## Historical package retained

# AUD-0011 — Boolean SQL string-context false negatives

[DOĞRULANDI] Phase3 A1; related D-02/D-10/D-16 and Phase6 10.4/10.6/10.7. P1, confirmed evidence, needs_human. Location: src/web_scanner/sql_diff.rs:333–352; related comparator:569–620 and engine.rs:3839–3866. Effort M; attempts0; no production changes.

[DOĞRULANDI] Two owned vulnerable GET/query SELECT contexts (single-quoted and SQLite double-quoted literals), two parameter-bound negatives, five repeats each. Manual SQL then8 actual HTTP controls prove baseline1 row / vulnerable injection8 rows / parameterized injection0 rows. Immutable truth predates predictions and binds exact lab source SHA.20 actual engine reports evaluate1 Boolean candidate, issue13 requests each, transport failures0; all20 outcomes inconclusive. TP0/FN10/FP0/TN10; TPR0/FPR0, precision undefined, F1=0, Youden=0. Only2 distinct positive vulnerabilities; this is preliminary, not whole-SQLi accuracy or a clean-scan result.

[DOĞRULANDI] Root cause: independent marker plus unquoted AND remains a SQL string literal. No quote-bearing scanner values among260 successful scanner GETs. Original seed is discarded in probe construction. True-class must differ from marker baseline, false-class equal it. A conventional original-value AND strategy therefore requires deliberate baseline changes; merely adding quotes is not a demonstrated complete repair. Existing inertness test prohibits stacked statements/comments/DDL/DML, not quotes as such.

[DOĞRULANDI] Reproduce with build and sqlite-http-verified-measurement arrays in ../../artifacts/round5-20261113/checks.json; env setup in run-persistent-sqlite.py and http-control-adapter.py. Read-only in-memory SQLite, SELECT/READ authorizer, functions/extensions denied, VM limit10000, GET q2048 bytes, loopback-only private network,2GiB AS/120s CPU. Collector exit0 proves successful measurement only. Then check-sqlite-positive-detection.py exits1 for10 positive misses: ../../artifacts/round5-20261113/sqlite-current-positive-gate-red.log. No GREEN output exists.

[DOĞRULANDI] Separate local sqlmap1.10.10#stable Boolean-only/risk1/level1 reference recognizes single-quoted injection;16 observed reference GETs, no throttle/timeout. SQLite backend hint supplied, no prefix/suffix hint. It subsequently fails backend fingerprinting, with4 HTTP400s retained; this is not successful fingerprint verification. Reference budgetcap100 differs from Cumo20 per scan. No negative/reference global precision or other-technique claim. See reference/sqlmap.log, analysis.json and request-limits.json under the round5 artifacts. This same-session method is not an external independent V1–V9 verdict.

[DOĞRULANDI] Regression evidence: audit-only appended measurement module and immutable-GT quality gate remain RED; existing mock positive and existing inert-payload test each pass, demonstrating a live family without changing old assertions. Nearby variant review: all dialect branches share payload shapes; engine uses generic Boolean helper. Only SQLite quoted GET contexts were executed. No claims about other database behavior.

[DOĞRULANAMADI] Safe minimal repair not established. Preserve original value transiently and/or select bounded context strategies only after explicit request-semantics review, budget/privacy/baseline design, real-app positives and parameterized/echo/error/WAF negatives. Do not remove existing guards, dilute confidence or relabel GT. No fix was attempted, no three-attempt exhaustion claimed. Remaining risk is the observed Boolean-family miss; decision: human review required. A later implementation requires RED→GREEN, old-positive preservation, benchmark delta, rollback and independent verifier.

[DOĞRULANDI] Full machine-readable fields, paths and lifecycle are in ../../findings.json. No commit, merge, deployment, third-party target or existing user-state alteration.
