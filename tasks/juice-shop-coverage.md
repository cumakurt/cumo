# OWASP Juice Shop challenge coverage matrix

Date: 2026-11-06

Method note: this matrix is based on reading compiled detectors in `src/web_scanner/*` and
`src/builtin_rules.rs`, plus the existing localhost scan artifacts under
`/tmp/opencode/cumo-js`. It is not a claim of full Juice Shop coverage. A `direct` row means
Cumo has a compiled detector for the same weakness class, not that Cumo solves the challenge;
every detector keeps its own claim boundary. `partial` means the detector needs an explicit
opt-in fixture, session or write that the default launcher does not supply. `out of scope by
design` covers write/RCE/DoS, business logic, web3, steganography, chatbot and CTF trivia.

| Challenge | Category | Cumo detection | Rule/family or reason |
|---|---|---|---|
| Password Hash Leak | Sensitive Data Exposure | partial | `src/web_scanner/modern.rs` `api-credential-fields` is anonymous-only; challenge needs an authenticated REST response. |
| API-only XSS | XSS | partial | `src/web_scanner/stored_xss.rs` requires a declared write/read fixture and browser oracle; none supplied by default. |
| Access Log | Observability Failures | direct | `src/builtin_rules.rs` `exposure-security-log-directory`; `src/web_scanner/passive.rs` `sensitive-access-log`. |
| Admin Registration | Improper Input Validation | out of scope by design | Mass-assignment write; `src/web_scanner/authorization_depth.rs` write path is engine-blocked and needs a fixture. |
| Admin Section | Broken Access Control | partial | `src/web_scanner/authorization.rs` needs declared expectations plus at least two sessions; `/admin` in `paths.rs` is inventory only. |
| Arbitrary File Write | Vulnerable Components | out of scope by design | Requires a write; mutation gates in `src/web_scanner/stored_xss.rs` and `authorization_depth.rs` refuse it. |
| Bjoern's Favorite Pet | Broken Authentication | out of scope by design | Security-question/business-logic abuse; no family in `src/web_scanner/rules.rs`. |
| Blockchain Hype | Security through Obscurity | not detected | Hidden route only; `src/web_scanner/javascript.rs` extracts GET routes but emits no finding. |
| NFT Takeover | Sensitive Data Exposure | out of scope by design | Web3 wallet logic; no family in `src/web_scanner/rules.rs`. |
| Mint the Honey Pot | Improper Input Validation | out of scope by design | Web3 minting business logic; no compiled detector. |
| Wallet Depletion | Miscellaneous | out of scope by design | Web3 business logic; no compiled detector. |
| Web3 Sandbox | Broken Access Control | not detected | Hidden frontend route; `src/web_scanner/javascript.rs` inventory only. |
| Blocked RCE DoS | Insecure Deserialization | out of scope by design | RCE/DoS; `src/web_scanner/command.rs` explicitly refuses execution claims. |
| CAPTCHA Bypass | Broken Anti Automation | out of scope by design | Automation abuse and repeated writes; no write-capable transport. |
| Change Bender's Password | Broken Authentication | out of scope by design | Cross-user password write; `src/web_scanner/authorization_depth.rs` mutation path is blocked. |
| Christmas Special | Injection | out of scope by design | Order business logic; no detector in `src/web_scanner/rules.rs`. |
| CSP Bypass | XSS | indicator | `src/web_scanner/xss.rs` execution family plus `passive.rs` `web-csp-missing`; the CSP-bypass chain is not assessed. |
| Client-side XSS Protection | XSS | partial | `src/web_scanner/stored_xss.rs` declared write/read fixture; no fixture supplied. |
| Confidential Document | Sensitive Data Exposure | indicator | `src/web_scanner/passive.rs` `directory-listing` on `/ftp` (`paths.rs`); the specific document is not classified. |
| DOM XSS | XSS | indicator | `src/web_scanner/xss.rs` supports `dom_executed`; SPA hash routing and launcher browser state are not guaranteed. |
| Database Schema | Injection | direct | `src/web_scanner/sql.rs` SQL error-signature family on GET query inputs (SQL-injection class). |
| Deprecated Interface | Security Misconfiguration | not detected | No B2B path in `src/web_scanner/paths.rs` and no interface detector. |
| Easter Egg | Broken Access Control | not detected | Hidden route; `src/web_scanner/javascript.rs` inventory only. |
| Email Leak | Sensitive Data Exposure | indicator | `src/web_scanner/passive.rs` `cors-wildcard` on JSON; cross-domain read is not attempted. |
| Empty User Registration | Improper Input Validation | out of scope by design | Registration write/business logic; no write transport. |
| Ephemeral Accountant | Injection | indicator | `src/web_scanner/sql.rs` finds the SQL-injection class; it does not prove a login bypass. |
| Error Handling | Security Misconfiguration | indicator | `src/web_scanner/passive.rs` `debug-error-page` and `modern.rs` `api-internal-error`; a 500 must be provoked. |
| Expired Coupon | Improper Input Validation | out of scope by design | Coupon business logic; no detector. |
| Extra Language | Broken Anti Automation | not detected | Static asset inventory only (`javascript.rs`/`paths.rs`). |
| Five-Star Feedback | Broken Access Control | out of scope by design | Delete-feedback write/BAC; mutation path is blocked. |
| Forged Coupon | Cryptographic Issues | out of scope by design | Coupon forgery business logic; no detector. |
| Forged Feedback | Broken Access Control | out of scope by design | Feedback write; no write transport. |
| Forged Review | Broken Access Control | out of scope by design | Review write; no write transport. |
| Forged Signed JWT | Vulnerable Components | indicator | `src/builtin_rules.rs` `exposure-jwt-public-key` plus `modern.rs` JWT inspection; no forgery or acceptance test. |
| Forgotten Developer Backup | Sensitive Data Exposure | direct | `src/web_scanner/passive.rs` `sensitive-backup-artifact` (`.bak` with `dependencies`); reachable via `/ftp` listing. |
| Forgotten Sales Backup | Sensitive Data Exposure | indicator | `src/web_scanner/passive.rs` `directory-listing` exposes `/ftp`; `.md.bak` content is not classified. |
| Frontend Typosquatting | Vulnerable Components | out of scope by design | OSINT/contact task; no HTTP detector. |
| GDPR Data Erasure | Broken Authentication | out of scope by design | Account-state business logic; no detector. |
| GDPR Data Theft | Sensitive Data Exposure | partial | `src/web_scanner/authorization.rs` object expectations plus sessions; launcher supplies neither. |
| HTTP-Header XSS | XSS | not detected | `src/web_scanner/stored_xss.rs` covers body writes only; no header-reflection XSS family. |
| Imaginary Challenge | Cryptographic Issues | out of scope by design | CTF trivia; no detector. |
| Leaked Access Logs | Observability Failures | out of scope by design | OSINT/credential reuse; not an HTTP surface. |
| Leaked Unsafe Product | Sensitive Data Exposure | out of scope by design | CTF/contact task; no detector. |
| Legacy Typosquatting | Vulnerable Components | out of scope by design | OSINT/contact task; no detector. |
| Login Admin | Injection | indicator | `src/web_scanner/sql.rs` finds the SQL-injection class; no authentication bypass is attempted. |
| Login Amy | Sensitive Data Exposure | out of scope by design | CTF/hint credential; no detector. |
| Login Bender | Injection | indicator | `src/web_scanner/sql.rs` SQL-injection class; no login attempt. |
| Login Bjoern | Broken Authentication | out of scope by design | OSINT/credential task; no detector. |
| Login Jim | Injection | indicator | `src/web_scanner/sql.rs` SQL-injection class; no login attempt. |
| Login MC SafeSearch | Sensitive Data Exposure | out of scope by design | OSINT/CTF credential; no detector. |
| Login Support Team | Security Misconfiguration | out of scope by design | CTF credential; no detector. |
| Manipulate Basket | Broken Access Control | out of scope by design | Basket write/BOLA; mutation path is blocked. |
| Misplaced Signature File | Observability Failures | indicator | `src/web_scanner/passive.rs` `directory-listing` on `/ftp`; file content is not classified. |
| Multiple Likes | Broken Anti Automation | out of scope by design | Automation/write; no write transport. |
| Nested Easter Egg | Cryptographic Issues | out of scope by design | Cryptanalysis/CTF; no detector. |
| NoSQL DoS | Injection | out of scope by design | Denial of service; `src/web_scanner/nosql.rs` does not sleep or write. |
| NoSQL Exfiltration | Injection | not detected | `src/web_scanner/nosql.rs` probes GET query values only; JSON-body operators are unsupported. |
| NoSQL Manipulation | Injection | not detected | Same GET-only NoSQL family; PATCH/JSON update surface is unsupported. |
| Outdated Allowlist | Unvalidated Redirects | indicator | `src/web_scanner/redirect.rs` detects generic open redirect; the outdated crypto allowlist is not modeled. |
| Password Strength | Broken Authentication | out of scope by design | Credential guessing; no online brute force in web scan. |
| Payback Time | Improper Input Validation | out of scope by design | Order business logic; no detector. |
| Premium Paywall | Cryptographic Issues | out of scope by design | Crypto/payment trivia; no detector. |
| Privacy Policy | Miscellaneous | out of scope by design | Trivial navigation; no vulnerability class. |
| Privacy Policy Inspection | Security through Obscurity | out of scope by design | Trivia; no detector. |
| Product Tampering | Broken Access Control | out of scope by design | Product write; mutation path is blocked. |
| Reflected XSS | XSS | direct | `src/web_scanner/xss.rs` reflection/markup/`xss_execution` with browser oracle. |
| Repetitive Registration | Improper Input Validation | out of scope by design | Registration business logic/write; no detector. |
| Reset Bender's Password | Broken Authentication | out of scope by design | Security-question business logic; no detector. |
| Reset Bjoern's Password | Broken Authentication | out of scope by design | Security-question business logic; no detector. |
| Reset Jim's Password | Broken Authentication | out of scope by design | Security-question business logic; no detector. |
| Reset Morty's Password | Broken Authentication | out of scope by design | Obfuscated security answer/business logic; no detector. |
| Retrieve Blueprint | Sensitive Data Exposure | not detected | Static asset discovery only (`javascript.rs`/`paths.rs`); no artifact classifier for it. |
| SSRF | Broken Access Control | indicator | `src/web_scanner/ssrf.rs` metadata fingerprint via GET query; no external callback or internal-resource proof. |
| SSTi | Injection | direct | `src/web_scanner/template.rs` expression-evaluation family (SSTi class). |
| Score Board | Miscellaneous | not detected | Hidden route; `src/web_scanner/javascript.rs` inventory only. |
| Security Policy | Miscellaneous | not detected | `src/web_scanner/paths.rs` lists `/security.txt` but emits no finding. |
| Server-side XSS Protection | XSS | partial | `src/web_scanner/stored_xss.rs` declared write/read fixture; no fixture supplied. |
| Steganography | Security through Obscurity | out of scope by design | Steganography/OSINT; no detector. |
| Successful RCE DoS | Insecure Deserialization | out of scope by design | RCE/DoS; `src/web_scanner/command.rs` refuses execution claims. |
| Supply Chain Attack | Vulnerable Components | out of scope by design | OSINT/contact task; no detector. |
| Two Factor Authentication | Broken Authentication | out of scope by design | 2FA bypass/CTF; no detector. |
| Unsigned JWT | Vulnerable Components | indicator | `src/web_scanner/modern.rs` `jwt-unsigned` observes `alg=none` advertisement; no forgery or acceptance test. |
| Upload Size | Improper Input Validation | out of scope by design | Upload write; no write transport. |
| Upload Type | Improper Input Validation | out of scope by design | Upload write; no write transport. |
| User Credentials | Injection | direct | `src/web_scanner/sql.rs` SQL error-signature family on GET query inputs (SQL-injection class). |
| Video XSS | XSS | partial | `src/web_scanner/stored_xss.rs` declared write/read fixture; the video field needs a fixture. |
| View Basket | Broken Access Control | partial | `src/web_scanner/authorization.rs` object expectations plus sessions; no default session. |
| Vulnerable Library | Vulnerable Components | indicator | `src/web_scanner/passive.rs` `version_disclosure` and `src/builtin_rules.rs` `web-version-disclosure`; no NVD/advisory correlation. |
| Weird Crypto | Cryptographic Issues | out of scope by design | Contact/CTF task; no detector. |
| Allowlist Bypass | Unvalidated Redirects | direct | `src/web_scanner/redirect.rs` confirms a redirect to the reserved probe host (allowlist-bypass class). |
| XXE Data Access | XXE | partial | `src/web_scanner/xxe.rs` declared fixture; entity expansion only, never file disclosure. |
| XXE DoS | XXE | out of scope by design | Denial of service; no expansion/DoS claim. |
| Memory Bomb | Insecure Deserialization | out of scope by design | Denial of service/memory bomb; no detector. |
| Zero Stars | Improper Input Validation | out of scope by design | Feedback write/business logic; no write transport. |
| Missing Encoding | Improper Input Validation | not detected | Asset/encoding trivia; no detector in `src/web_scanner`. |
| Cross-Site Imaging | Security Misconfiguration | out of scope by design | UI/write task; no write transport. |
| Exposed Metrics | Observability Failures | direct | `src/builtin_rules.rs` `exposure-prometheus-metrics` (GET `/metrics`, exposition markers). |
| Misplaced IaC Files | Security Misconfiguration | indicator | `src/web_scanner/passive.rs` `sensitive-file-exposure`/`sensitive-binary` plus directory listing; generic IaC names are not enumerated. |
| Deluxe Fraud | Improper Input Validation | out of scope by design | Membership business logic; no detector. |
| CSRF | Broken Access Control | out of scope by design | Cross-origin write; `src/web_scanner/passive.rs` `form-token-absence` is inventory only. |
| Bonus Payload | XSS | indicator | `src/web_scanner/xss.rs` DOM-execution class; the specific payload and route are not modeled. |
| Reset Uvogin's Password | Sensitive Data Exposure | out of scope by design | Security-question trivia; no detector. |
| Meta Geo Stalking | Sensitive Data Exposure | out of scope by design | EXIF/OSINT; no detector. |
| Visual Geo Stalking | Sensitive Data Exposure | out of scope by design | Visual OSINT; no detector. |
| Poison Null Byte | Improper Input Validation | indicator | `src/web_scanner/traversal.rs` sensitive-file signature; null-byte control bypass is not modeled. |
| Local File Read | Vulnerable Components | indicator | `src/web_scanner/traversal.rs` controlled traversal evidence; explicit no-arbitrary-read claim. |
| Mass Dispel | Miscellaneous | out of scope by design | UI action; no detector. |
| Security Advisory | Miscellaneous | out of scope by design | Advisory/contact/CTF; no detector. |
| Exposed Credentials | Sensitive Data Exposure | not detected | `src/web_scanner/javascript.rs` extracts routes only; no client-side secret scanner. |
| Leaked API Key | Sensitive Data Exposure | not detected | No JS/API-key secret scanner in `src/web_scanner`. |
| Chatbot Prompt Injection | Injection | out of scope by design | Chatbot/business logic; no detector. |
| Greedy Chatbot Manipulation | Injection | out of scope by design | Chatbot/business logic; no detector. |
| AI Debugging | Broken Access Control | out of scope by design | Chatbot state/BAC; no detector. |
| System Prompt Extraction | Injection | out of scope by design | Chatbot prompt extraction; no detector. |
| Login Cloud Admin | Sensitive Data Exposure | out of scope by design | Cloud/credential business logic; no detector. |
| Vulnerable Infrastructure | Vulnerable Components | out of scope by design | OSINT/contact task; no detector. |

## Highest-value gaps

The following are realistic to add to a read-only HTTP GET scanner. Each row states a trigger
condition and the acceptable claim boundary; none may claim exploitation.

1. **JSON-body NoSQL operator produces.** Trigger: a JSON POST/PATCH body with `$ne`/`$gt`
   changes the result versus a baseline. Boundary: use only safe/disposable endpoints and report
   an injection indicator, not database access. Current `nosql.rs` only probes GET query values.
2. **JWT unsafe-key and algorithm-confusion inspection.** Trigger: an observed token uses
   `alg=HS256` while an RSA public key is exposed (`builtin_rules.rs`), a path-like `kid`, or a
   weak HMAC secret. Boundary: token-metadata indicator only; no forgery or server acceptance.
   Current `modern.rs` covers only `alg=none`.
3. **Open-redirect allowlist observation.** Trigger: a `Location` host differs from the request
   host and matches a query-supplied target. Boundary: redirect indicator; no victim, phishing or
   auth-bypass claim. Current `redirect.rs` only uses a reserved `.invalid` host.
4. **Anonymous broken-access-control on administrative JSON.** Trigger: an anonymous GET on an
   admin/identity path returns 200 JSON with identity or configuration fields. Boundary:
   exposure indicator; not proof of authorization bypass. Current `authorization.rs` needs roles.
5. **Client-side secret and API-key scanning in JS bundles.** Trigger: regex hits for keys,
   bearer tokens or hardcoded credential fields in assets fetched by `javascript.rs`. Boundary:
   pattern match; validity and privilege are untested.
6. **Version-to-advisory correlation.** Trigger: version header or `/rest/admin/application-version`
   plus an offline advisory/NVD feed. Boundary: candidate match, not proof that the running build
   is affected. Cumo currently only records version strings.
7. **Generic backup/configuration suffix enumeration.** Trigger: `.bak`, `.old`, `.save`, `.yml`
   or `.json` artifacts served non-HTML or listed under an exposed directory. Boundary: file is
   served; sensitivity is not inferred. `passive.rs` only matches a small marker set.
8. **Active error-handling probe.** Trigger: a malformed typed GET parameter produces a 500 with
   a framework or database stack marker. Boundary: error-disclosure indicator; not injection.
   `passive.rs` only evaluates responses the crawler happened to collect.
9. **User enumeration through forgot-password/security-question.** Trigger: a known email and an
   unknown email produce distinguishable responses on the same GET endpoint. Boundary:
   enumeration indicator; no account takeover and no answer guessing.
10. **Source-map and hidden-route exposure inventory.** Trigger: a served `.map`, a
    `//# sourceMappingURL` reference, or JS-extracted routes under an unlinked prefix. Boundary:
    inventory only; a route's presence is not an access-control finding.

## Summary counts

| Classification | Count |
|---|---|
| direct | 8 |
| indicator | 20 |
| partial | 9 |
| not detected | 14 |
| out of scope by design | 65 |
| **Total** | **116** |
