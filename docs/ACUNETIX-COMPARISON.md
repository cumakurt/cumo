# Acunetix / Invicti capability comparison

Status date: 2026-10-31.

This document compares Cumo's implemented capabilities with the capabilities
**publicly documented** by Acunetix (now marketed as **Invicti Web + API**,
inside the wider Invicti platform). It is a documentation review, not a product
run: no Acunetix/Invicti installation was available, no competitor scan was
performed, and no measured recall, precision, speed or parity is claimed.
Vendor statements below are their claims, not independently verified results.

Sources reviewed (public vendor pages):

- `https://www.acunetix.com/` (product overview; “7,000+ issue types”)
- `https://www.acunetix.com/vulnerability-scanner/javascript-html5-security/`
- `https://www.acunetix.com/support/docs/introduction/`
- `https://www.acunetix.com/support/docs/scanning-authenticated-apis/`
- `https://www.acunetix.com/support/docs/login-sequence-recorder/`
- `https://www.acunetix.com/vulnerability-scanner/acusensor-technology/`
- `https://www.acunetix.com/vulnerability-scanner/acumonitor-technology/`
- `https://www.acunetix.com/vulnerability-scanner/acunetix-integrations/`
- `https://www.invicti.com/product/dast`
- `https://www.invicti.com/product/api-security`

## 1. Executive read

Acunetix/Invicti is a mature commercial DAST platform with three structural
advantages Cumo does not have and should not pretend to have:

1. **Exploit-based confirmation** (proof-of-exploit/payload execution, embedded
   browser for XSS, `AcuMonitor` out-of-band callbacks) rather than evidence
   ledgers.
2. **Agent/IAST instrumentation** (`AcuSensor`) that sees server-side routing,
   hidden inputs and source locations.
3. A **platform** around DAST (SAST, SCA, secrets, IaC, containers, ASPM,
   attack-surface management, 110+ integrations, SaaS/on-prem/distributed).

Cumo is a single local-first Rust binary: its strength is bounded, explicit,
evidence-oriented scanning with honest unassessed states, no cloud callback,
and no silent claims. The gaps below are therefore of two kinds: **closable
product gaps** and **structural gaps** (agent instrumentation, out-of-band
infrastructure, separate product lines).

## 2. Capability matrix

Legend — Cumo status: **Yes** implemented and tested; **Partial** implemented
with an explicit narrower scope; **No** not implemented. “Cumo evidence” names
the module or document, not a measured result.

### 2.1 Discovery and crawling

| Capability (vendor claim) | Cumo | Cumo evidence | Gap / note |
| --- | --- | --- | --- |
| Link, form, robots.txt and sitemap discovery | Yes | `web_scanner/{scope,surface,discovery,frontier}.rs` | Bounded; query variants and templates capped |
| JavaScript-generated links, SPA crawling, framework support (Angular, Vue, React) | Partial | `chromium/discovery.rs`, `web_scanner/engine/browser.rs`; real framework fixtures | Isolated Chromium, bounded states/interactions; no unbounded deep crawl |
| DeepScan-style full browser crawl of arbitrary depth | Partial | same | Depth/state/byte budgets are explicit by design |
| API discovery from observed traffic/JS | Partial | `web_scanner/contracts/*`, browser fetch/XHR events | No gateway/traffic-analyzer ingestion |
| Shadow API discovery (gateways, F5/Nginx/Cloudflare/Kong, Kubernetes) | No | — | Requires traffic/gateway integrations |
| Hidden/unlinked backend files via server agent | No | — | Structural: needs IAST agent (AcuSensor equivalent) |
| Attack-surface management across external assets | No | partial inventory in `native_*` modules | Separate product line |

### 2.2 Authentication and session handling

| Capability | Cumo | Cumo evidence | Gap |
| --- | --- | --- | --- |
| Multi-step login replay (LSR/BLR-style) | Yes | `web_sessions/browser_login`, live recorder, `journey.rs` | Operator-driven; typed actions only |
| Form/JSON/multipart login with CSRF tokens | Yes | `permit.rs`, `flow.rs`, token extraction | No file uploads |
| Bearer/JWT/API-key/basic/cookie auth | Yes | `web_sessions/model.rs`, `web_assessment::Role` | API-key/JWT via explicit headers or extraction |
| OAuth2/OIDC/SAML login flows | Partial | explicit header/token injection; operator-established state | No authorization-code flow automation |
| MFA/CAPTCHA handling | No | — | Vendor claims CAPTCHA/MFA support; Cumo requires operator-established state or fixture bypass |
| Session expiry detection/refresh | Yes | `flow::verify`, refresh programs | — |
| Multiple roles/users in one scan | Yes | up to three session references, per-role contexts | Vendor supports more accounts for BOLA |
| Recorded mutation replay with restoration | Partial | `replay:"idempotent"` + `restore` (`replay_safe`/`revert_with`) | Journey mutation replay beyond login remains gated |

### 2.3 API testing

| Capability | Cumo | Cumo evidence | Gap |
| --- | --- | --- | --- |
| OpenAPI 2/3 import + concrete GET bindings | Yes | `web_scanner/contracts/openapi.rs`, `inventory.rs` | GET-only execution; other methods unassessed |
| GraphQL SDL/introspection import | Yes | `contracts/graphql.rs` | Inventory; no operation execution |
| SOAP/WSDL import | Yes (inventory) | `contracts/services.rs` | No SOAP invocation |
| JSON-RPC/OpenRPC import | Yes (inventory) | `contracts/services.rs` | No execution |
| Postman collection import | No | — | Vendor supports it |
| WADL / GCP Discovery / Apiary | No | — | — |
| BOLA/BFLA detection | Partial | `authorization.rs` object fixtures (BOLA), owner-proof + marker gate | BFLA endpoint/method matrices, privilege-escalation chains missing |
| Stateful API scanning / business-logic inference | No | — | Requires stateful sequences and expected behavior |
| gRPC / gRPC-Web | No | — | Vendor does not state gRPC either; still a gap |
| Authenticated API spec fetch with configured credentials | Partial | imports are offline/operator-supplied | No live spec fetch with session |

### 2.4 Injection and detector families

| Family | Cumo | Cumo evidence | Gap |
| --- | --- | --- | --- |
| Reflected XSS | Yes (execution-backed) | `xss.rs` — inert oracle, two independent payloads, CSP-blocked outcome, DOM execution observation | No data-extraction or exploit chain; execution proof is bounded and inert |
| Stored XSS | No | — | Requires persistence + second-read verification |
| DOM XSS | No | — | Needs DOM source/sink taint (M9 continuation) |
| SQL injection | Yes (error + differential) | `sql.rs`, `sql_diff.rs` — error signature plus two-round boolean and opt-in timing differentials | No data extraction; timing is opt-in and never proof alone |
| Blind SQLi / OOB | No | — | Structural: needs callback infrastructure |
| NoSQL/XML injection | Partial (error-signature) | `nosql.rs` | No data extraction or boolean differential |
| XXE | No | — | No XML entity parsing probe |
| Template injection | Partial (evaluation) | `template.rs` — evaluated token only | No RCE chain proof |
| Command injection | No | — | — |
| LDAP/XPath injection | No | — | — |
| CRLF/header injection | No | — | — |
| Path traversal / file inclusion | Partial (signature) | `traversal.rs` — known-file signature only | No arbitrary read proof, no LFI/RFI |
| Arbitrary file creation/deletion, file upload | No | — | Needs mutation scope + cleanup |
| SSRF | Partial (indicator) | `ssrf.rs` — metadata fingerprint; **no external request sent** | No OOB callback, no internal service reachability proof |
| Host-header attacks | Partial (indicator) | `native_http_workflows.rs` host-header handling | No cache-poisoning proof |
| Business-logic flaws | No | — | Requires operator-declared expectations (M8 continuation) |
| Malware/phishing link and reputation checks | No | — | Vendor integrates Safe Browsing/AV |

### 2.5 Verification, accuracy and retesting

| Capability | Cumo | Cumo evidence | Gap |
| --- | --- | --- | --- |
| Baseline/control matching with evidence hashes | Yes | `verification.rs`, per-family ledgers | Stronger on discipline than on exploit proof |
| Proof-of-exploit / payload execution | No | — | Vendor's core accuracy claim |
| Out-of-band verification (AcuMonitor) | No | — | Structural: requires public callback service |
| Independent recheck of a finding | Yes | `POST /api/finding/recheck`, append-only history | Operator-triggered, one bounded attempt |
| Automatic retest after fix | Partial | recheck + remediation comparison | No scheduled auto-retest loop |
| Deduplication and stable identity | Yes | origin+path+input+rule keys; comparisons | — |
| False-positive suppression claims (99.98%) | Not comparable | conservative non-confirmation | Vendor figure applies to *confirmed* findings; not measured here |

### 2.6 Client-side and browser security

| Capability | Cumo | Cumo evidence | Gap |
| --- | --- | --- | --- |
| postMessage origin/shape observation | Yes (indicator) | `chromium/discovery.rs`, `browser.rs` | No exploitation chain |
| Storage exposure observation | Yes (keys only, masked) | `browser.rs` | No value access by design |
| CSP presence/absence checks | Yes (policy observation) | `native_http_workflows.rs` | No CSP bypass proof |
| CORS feasibility diagnostics | Yes (comparisons) | `native_http_workflows.rs` | No browser-executed data-access proof |
| Clickjacking render check | No | — | — |
| Prototype pollution source/sink | No | — | — |
| Service-worker/offline-cache semantics | Partial (advertisement) | browser events | No offline-cache poisoning tests |
| Source-map/source analysis | Partial (advertisement) | browser events; `docs/DETECTION.md` | No source reconstruction/SAST |

### 2.7 HTTP protocol and intermediaries

| Capability | Cumo | Cumo evidence | Gap |
| --- | --- | --- | --- |
| Cookie/header policy analysis | Yes | `native_http_workflows.rs` | — |
| Cache-key/Vary/authorization-boundary indicators | Yes | `native_http_workflows.rs` | No cache-poisoning verification |
| Duplicate/ambiguous security headers | Yes (inconclusive) | `native_http_workflows.rs` | — |
| HTTP/2 capability detection (ALPN) | Yes (classification) | `native_http2.rs` | No HTTP/2 framing/HPACK; requests unassessed |
| HTTP/3 / QUIC | No | — | — |
| Request smuggling / desync | No | — | Isolated active profile required |
| Redirect validation, host handling | Yes | scope/redirect rules, host-header indicator | — |
| Proxy support with explicit limitations | Yes | `net_policy`, proxy-mode unassessed | No implicit proxy bypass |

### 2.8 Reporting, integrations, operations

| Capability | Cumo | Cumo evidence | Gap |
| --- | --- | --- | --- |
| HTML/PDF/CSV/JSON reports | Yes | `report.rs` | — |
| SARIF 2.1.0 export | Yes | `sarif.rs`, `GET /api/export/sarif` | — |
| Executive/developer report split | Yes | `ReportScope` packs + `/api/report/{scope}` | — |
| PCI DSS / ISO 27001 report packs | Mapping only | compliance pack maps CWE-referenced OWASP/WSTG; PCI/ISO left explicitly unmapped | No certification packs |
| Jira/GitHub/GitLab/Azure DevOps/Bugzilla/Mantis | No | generic webhook + external ticket reference only | Vendor has native plugins |
| Jenkins/CI plugins | Partial | REST API + `tools/validate.sh` | No vendor plugins; CI can call the API |
| WAF integration / virtual patching | No | — | — |
| REST API for all functionality | Partial | broad local API (`src/api.rs`) | Not all operations exposed |
| Scheduled/recurring scans and monitors | Yes | `operations.rs` monitors/schedules | — |
| Distributed scanning agents | No | — | Single local process/posture by design |
| SaaS / on-prem / hybrid | On-prem/local only | — | — |
| SSO/RBAC/multi-tenant | No | workspace + local token | Out of scope so far |
| 110+ integrations | No | 1 generic webhook | Large ecosystem gap |

### 2.9 Adjacent platform capabilities (separate Invicti product lines)

| Capability | Cumo | Note |
| --- | --- | --- |
| SAST | No | Separate product line |
| SCA / SBOM / license risk | No | Cumo inventories products/versions and CVE/OSV applicability, not dependencies/SBOM |
| Secrets scanning | No | Cumo redacts secrets, does not discover them |
| IaC scanning | No | — |
| Container/registry scanning | No | — |
| ASPM / vulnerability management platform | Partial | local workspace triage, history, remediation |
| Agentic/AI pentesting | No | — |
| AI/LLM endpoint security testing | No | M-plan notes LLM endpoints as an input surface only |

## 3. Gap priorities

### P1 — Status under `web2plan.md` (2026-10-31)

1. **Execution-backed XSS/DOM-XSS** — implemented (`web2plan.md` W1).
2. **SQL differential (boolean + opt-in timing)** — implemented (W2).
3. **BFLA / mass assignment / workflow ordering** — module and gates implemented,
   engine wiring in progress (W3).
4. **Stored XSS** — in progress (W4.1).
5. **Command/LDAP/XPath/XXE/CRLF** — in progress (W4.2–W4.6).
6. **Report packs** — implemented (W5).

### P2 — Requires new infrastructure or integrations

7. **Out-of-band verification** (blind XSS, OOB SQLi, SSRF confirmation, XXE):
   requires a registered callback service and strict data-retention rules;
   should stay explicit opt-in and never on by default.
8. **IAST/agent instrumentation** (AcuSensor equivalent): server-side sensor
   per runtime, source mapping, hidden-input discovery.
9. **Native issue-tracker/CI integrations** (Jira, GitHub, GitLab, Azure
   DevOps, Jenkins) and WAF virtual patching.
10. **API import breadth**: Postman collections, WADL, gRPC/gRPC-Web; live
    authenticated spec fetch.
11. **Shadow API discovery** from gateways/traffic (F5, Nginx, Cloudflare,
    Kong, Kubernetes).

### P3 — Structural or out-of-scope product lines

12. SAST, SCA/SBOM, secrets discovery, IaC, container scanning.
13. SaaS/hybrid deployment, distributed scan agents, SSO/RBAC/multi-tenant.
14. Agentic/AI pentesting and AI/LLM endpoint test suites.
15. Malware/phishing reputation lookups (requires external reputation feeds).

## 4. Where Cumo is deliberately different

These are design choices, not accidental gaps:

- **No silent success states.** Every family distinguishes `unassessed`,
  `inconclusive`, `unconfirmed` and the single conservative confirmed state it
  defines; forged confirmed rows are rejected on import.
- **No cloud callback by default.** No target traffic leaves the operator's
  environment; an OOB feature would have to be an explicit, documented opt-in.
- **Bounded by construction.** Pages, candidates, requests, bytes, concurrency,
  browser states/CPU/RSS and deadlines are all explicit.
- **No exploitation claims.** A reflected markup row is not called XSS; a SQL
  error signature is not called SQL injection; a metadata fingerprint is not
  called SSRF.
- **Local-first and auditable.** Single binary, local workspace, plain evidence
  hashes, SARIF export, deterministic tests and a CI gate.

## 5. Mapping to the plan

| Gap | Plan item |
| --- | --- |
| XSS execution proof, DOM source/sink | M9 continuation |
| SQL differential + non-error families | M7 continuation |
| BFLA, mass assignment, workflow ordering | M8 continuation |
| Stored XSS, command/LDAP/XPath/XXE/CRLF | M7 continuation |
| OOB verification | New explicit milestone (not yet in plan) |
| IAST/agent sensor | New explicit milestone (not yet in plan) |
| Native integrations/report packs | M12 continuation |
| HTTP/2 framing, HTTP/3, smuggling | M11 continuation |
| Postman/WADL/gRPC import, shadow API | M3/M10 continuation |

## 6. Honest non-claims

- No Acunetix/Invicti scan was run; no route/input recall, per-family
  precision/recall, speed, request count or authenticated depth was measured.
- Vendor numbers (“7,000+ issue types”, “99.98% accuracy”, “110+ integrations”)
  are their marketing claims and are not reproduced or validated here.
- Cumo's own 1,096 recovered rule definitions and 62 native checks are not
  equivalent to the vendor's issue-type count; many recovered records remain
  metadata-only or unsupported.
- Capability parity is not completeness. Nothing in this document should be
  read as a claim that Cumo matches Acunetix/Invicti.
