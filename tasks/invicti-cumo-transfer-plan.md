# Invicti comparison: Cumo implementation plan

The ordering is an engineering priority, not evidence of product parity. Invicti
type names in `research/invicti-26.7-analysis.md` establish packaged components,
not runtime behavior. Preserve Cumo's explicit scope, request budgets, evidence
boundaries and user-provided credentials throughout. Never equate a catalog row
with a verified vulnerability.

## Work items and acceptance criteria

1. **Vulnerability catalog:** recover version-boundary semantics and provenance;
   import bounded records with ambiguity represented explicitly; test duplicates,
   absent endpoints and reversed ranges before candidate matching.
2. **Product fingerprints:** link exact, scoped file hashes to independently
   maintained product/version metadata; test decoys, stale versions and unknowns.
3. **JavaScript library advisories:** correlate evidence-backed library versions
   with maintained advisories; test unknown versions and incompatible ranges.
4. **JavaScript discovery:** expand conservative static GET extraction and browser
   route coverage; test dynamic expressions, mutations, scope and budgets.
5. **Authentication:** improve explicit multi-step session and refresh coverage;
   test expiry, role isolation, secret handling and exhausted budgets.
6. **Proof:** provide consistent controls, observations, limitations and replay
   status across detector families; test redaction and tamper rejection.
7. **Blind command injection:** add controlled timing verification with repeated
   controls and jitter rejection; no confirmation from one slow response.
8. **Blind SQL:** improve existing boolean/timing controls, repeatability and
   coverage reporting; test noisy responses and cancellation.
9. **Stored XSS:** extend declared write/readback workflows and restoration;
   require execution evidence and verified cleanup or disposable fixtures.
10. **Reflected file download:** define response and control evidence, bounded
    non-mutating probes and explicit unassessed states; test common decoys.
11. **Web cache deception:** use an explicitly authorized cache fixture and
    distinct identities; prove cache behavior without exposing private content.
12. **SAML:** implement declared fixture-only message/validation workflows;
    test signature, binding and replay boundaries without unsolicited logins.
13. **GraphQL:** connect existing schema inventory to explicitly authorized
    operation-level controls; test roles, variables and mutation restrictions.
14. **API contracts:** link existing OpenAPI/GraphQL/WSDL/OpenRPC inventory to
    bounded verification; report unsupported request shapes and coverage gaps.
15. **CSRF:** compare declared role/session fixtures and origin/token controls;
    do not infer a confirmed vulnerability from missing token names alone.
16. **CSP and framing:** combine response-header and HTML meta observations;
    test browser enforcement and independent controls without retaining policy values.
17. **WAF:** compare bounded response signals, backoff and coverage impacts;
    never interpret an advertisement alone as product or bypass proof.
18. **Custom checks:** extend typed catalog scheduling, strict validation,
    bounded execution and provenance; reject untrusted executable rules.
19. **Product-specific CVEs:** prioritize independently sourced checks by impact
    and evidence; test applicability, negative controls and false positives.
20. **Profiles and coverage:** expose per-family attempted, skipped and limited
    work, with reason and budget; preserve export/import and UI contracts.

## Current increment

Partial improvement for work item 1: NVD version-range comparisons reject
unversioned strings and `unknown`/`latest` placeholders instead of treating
them as comparable versions. Boolean CPE applicability preserves an
uncomparable version as unknown, including under negation. This does not
import the Invicti catalog or resolve its version-boundary semantics.
Follow-up: relevant bounded records with unversioned or uncomparable product
observations contribute to the existing insufficient-evidence coverage report;
vendor mismatch and a comparable matching observation do not create that gap.

Completed increment for work item 4: recognize the narrowly specified `fetch(url, {method: 'GET'})`
form as a static candidate. Other option objects, dynamic methods, POST and
member calls remain excluded. Discovery candidates still pass the existing
same-origin, path-policy and shared request-budget gates.
Validated by the JavaScript module's unit and loopback tests. The other listed
work items are not represented as completed by this increment.
