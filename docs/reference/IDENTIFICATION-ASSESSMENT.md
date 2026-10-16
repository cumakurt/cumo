> Historical Linux-artifact investigation. This is not the currently supplied Windows Goby distribution. See [WINDOWS-ANALYSIS.md](WINDOWS-ANALYSIS.md) and [current feature comparison](FEATURE-COMPARISON.html) for this task.

# Cumo: identification and assessment in the reference application

Investigation date: 2026-10-15. The historical reference is the `goby-linux-x64-2.9.32` distribution. The original distribution was not modified; no authentication attempts or vulnerability exploitation were performed. This document separates observed static parts of the original application from independent design recommendations for Cumo.

## REA evidence and scope

REA MCP `analyze_javascript_application` inspected the exact members `dist/electron/static/core/nodeJs/scan.js`, `poc.js`, and `dist/electron/js/8763.js` in the original ASAR. ASAR SHA-256: `d1440fe534503fac764cd699c6b34aecdfdbe898375e00f5bbbfcf6e9ffd4300`. Parent evidence: `ev_b8342bd2cc59f3a8f63c43b8ed0acb519e1e4cfd14fde1b0b9f7db28f7837304`; summary view: `ev_dd81ab208fc2c784d060e256bcf11c445a107d7b22aa0429d3556dc41433fd16`.

Three files, 160,085 text bytes, 37,514 AST nodes, and 229 findings were examined, with no parse failures. The remaining 8,007 inventoried files are outside this scope. The semantic graph is partial/truncated because of limits of 700 nodes per file and 2,500 nodes overall. Complete coverage within the summary view does not mean that the entire application was analyzed.

REA MCP `inspect_go_binary` evidence `ev_b1f40ab0baf7a6c0b021c56764214630365ce18065dbafb6a6d055d504a99999` records the Go engine SHA-256 as `1d54602889b6efe322b3e77ef19175610b883ac2f8d7cf680ad5fe720470e420` and its embedded compiler record as `go1.25.0`. Embedded metadata does not establish compiler/dependency authenticity or runtime behavior. Both REA records are in `rea-enrichment-evidence.json`.

Supplementary inspection rotated literal arrays in extracted files using known index matches and resolved literal lookup calls; target JavaScript was never evaluated. Native string findings and file offsets are in `enrichment-static-locations.json`. These are not REA decompilation evidence. The earlier general investigation and runtime environment limitations are in `ANALYSIS.md`; this pass did not validate the original GUI or a live scan.

## How are vendors, services, and technologies identified?

**Observed:** The Electron layer submits work to a separate Go scanning engine rather than producing measurements itself. The `startScanWidthObjectOptions` → `startScan` → `httpPost(callback, "startScan", payload)` chain carries these fields:

- `asset: {ips, ports, blackIps}` defines target/port scope.
- `vulnerability: {type, pocs_hosts}` defines assessment type and PoC/host selection.
- `options.deepAnalysis`, `enableCrawler`, `crawlerScope`, `crawlerConcurrent`, `crawlerMaxLinks`, `crawlerMaxCrawlLinks`, `extracthost`, `screenshot`, `screenshotRDP`, `socketTimeout`, `retryTimes`, `checkAliveMode`, and concurrency/rate fields.
- `enableSutraCloud`, `enableSutraQueryJson`, FOFA data source, subdomain discovery, CDN/WAF skipping, and proxy options.

The configuration-saving routine named `screenShot` also stores `enableComponentVersion`, `cdnRecognize`, and `wafRecognize`. Storing a field alone does not establish that it is forwarded directly in every request or enabled in every edition.

**Observed:** Engine metadata includes `portscanner v0.0.7`, `rawgrab v1.9.34`, `rawgrab/probe v0.0.25`, `gosutra`, `bmhtags`, `crawler v0.0.6-beta`, `chromedp v0.8.2`, and an OUI dependency. Native strings contain names including `ProductManager.LoadProducts`, `AddProductLine`, `ProductsOfJson`, `RuleT.Check`, `stringEq`, `stringFullEq`, `regexMatches`, `ExtractProductVersionFromSNMPBanner`, `extractSSHBanner`, `resolveBannerVersion`, and X.509 text conversion.

**Inference:** These observations are consistent with port discovery → protocol-specific response/banner/HTTP/TLS collection → product-rule matching → vendor/product/category/version enrichment. The OUI dependency supports the possibility of MAC vendor matching. These findings are not a decompiled call graph; exact rule precedence, thresholds, banner regular expressions, MAC collection methods, and false-positive policy remain unknown in this investigation. An OUI result identifies a network interface vendor and should not be equated with the software or device product vendor.

**Transferring results to the UI:** `getIPInfo` takes `{taskId, ip}`; `assetDetail` takes `{type, query, options:{order,page}}`; `getValueCategory` takes `{taskId}`; `getChildrenCategory` carries a task and `parent_category` query. Web results use task/query/pagination fields in `getWebList`. These names are operation names passed to a Node helper; complete URL/path prefixes have not been verified for every operation. Earlier general evidence establishes that the engine uses an HTTP API.

## Vulnerability and brute-force options

**Observed UI enum:** `0` General PoC, `1` Brute Force, `2` All, `-1` Disabled. A `user` menu supports user PoC selection, and `3` represents selected PoCs/groups; label computation also includes `4` Web Application Vulnerability and `5` Application Vulnerability. Licensing and executability were not tested for every value.

The original scan dialog selects one assessment type. The two independent options requested for Cumo are a requested improvement rather than an exact copy of this UI. Cumo should enable vulnerability analysis and authentication auditing separately and allow both to be selected together.

**Reassessment:** `rescanVulnerability` carries `{taskId, dataFrom, options:{type,pocs_hosts}, additionQuery}`; `dataFrom` defaults to `task`. Proxy and FOFA fields may also be added. `debugPoc` uses `{hostinfo,vulfile}`, `recheckVulnerability` uses `{taskId,hostinfo,pocFile}`, and `verifyPoc` uses `{jsonContent}`. `getVulAnalysis` requests a summary by task ID. These are static helper observations, not successfully executed operations.

**Dictionary binding:** `poc.js:pocName` maps `*_bruteforce.json` names to protocol dictionaries for SSH, MySQL, SMB, RDP, FTP, PostgreSQL, Tomcat, SNMP, MSSQL, VNC, and MQTT. `getPocDict` reads the local UTF-8 file; `toSaveDict` saves edited text. The SNMP file is a password/community-name dictionary; not every protocol can be assumed to use username/password pairs. These dictionary files exist in the supplied distribution; their contents were not copied into Cumo.

**Native clues:** Strings include `ScanBruteForce.loadUserPassPairs`, `httpBasicCheck`, `httpFormCheck`, `bruteOne`, `BruteCheck`, and `genBruteForceFunc`. RDP modules include NLA, X224, TPKT, and other protocol layers. These findings support a protocol-adapter/PoC-executor architecture; retry, concurrency, stopping, success criteria, and account-lockout prevention details were not recovered.

**SMTP limitation:** SMTP is absent from the selected JavaScript dictionary mapping. SMTP-related test names in native code do not establish that SMTP password attempts exist or are enabled. SMTP support in Cumo should be treated as an independent protocol implementation; verified equivalence with the original application should not be claimed.

## Independent implementation criteria for Cumo

- Distinguish actual observations from port-number guesses in each service record: retain protocol, vendor, product, version, technologies, and evidence source. Show unknown fields as empty/unknown; an HTTP `Server` header or MAC OUI result alone must not become a definitive device identity.
- Investigate HTTP and HTTPS on every open TCP port; store headers, page title, cookie/generator hints, and screenshots as separate evidence using the detected full scheme/host/port. Do not rely solely on ports 80/443.
- Run identification steps such as SMTP banner/EHLO/STARTTLS capabilities, the SSH identification line, the FTP greeting, and RDP negotiation results independently of credential attempts.
- Clearly state which passive/active checks the vulnerability-analysis option performs. Do not label an open port or technology-version match as a confirmed CVE; separate observations from verification results.
- Give authentication auditing separate fields for protocol selection, user-supplied account/attempt data, scope, rate/time/attempt limits, cancellation, and result status. Success criteria must be protocol-specific; ambiguous responses must not count as success. Do not write passwords into scan reports or logs.
- Make the asset → port → raw evidence/technology → selected-port reanalysis flow visible, along with the last assessment time and unsupported-adapter status.

These criteria are recommendations for Cumo; this document does not claim that the corresponding code is complete or that these features have been validated live. Consult the project's README/FEATURES documents for current implementation and validation status.

## Remaining unknowns

The complete rules in the original product/CVE catalogs, license-controlled behavior, SMTP brute-force support, RDP success detection, all active payloads, and the complete engine call/data flow were not recovered. UI labels or dependency names were not used to conceal these gaps. Source assets, dictionaries, proprietary product rules, and the original engine were not transferred into the new application.
