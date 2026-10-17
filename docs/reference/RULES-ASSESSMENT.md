> Historical Linux-artifact investigation. This is not the currently supplied Windows reference distribution. See [WINDOWS-ANALYSIS.md](WINDOWS-ANALYSIS.md) and [current feature comparison](FEATURE-COMPARISON.html) for this task.

# Reference rule architecture and recoverable catalog

Investigation date: 2026-10-15. Scope: the user-supplied Linux x64 reference distribution, read only. No original scan, authentication attempt, exploit, update download or licensing bypass was performed.

## Evidence and corrected catalog coverage

REA MCP analyzed the exact ASAR member `dist/electron/static/core/nodeJs/poc.js`. Parent Evidence: `ev_d2465bb68c064b9df699a6eb84fd127748975ee3bc48e7154c32a8f2793fe243`; summary: `ev_2b26936cd885293de2ab9dba870c7d3cdab2a94fe743e064506180ed4fb4ed8b`. The retained summary is in `rea-rules-evidence.json`. Source identity is SHA-256 `d1440fe534503fac764cd699c6b34aecdfdbe898375e00f5bbbfcf6e9ffd4300`. REA read 20,512 text bytes, visited 6,157 AST nodes and recorded 31 findings without parse failure. The semantic graph is partial/truncated at 4,000 nodes and 8,009 other inventoried files are outside this focused pass.

Supplementary inert literal decoding inspected `poc.js` and `scan.js`. Array rotation was resolved from known property names, with independent `writeFileSync`, `utf-8`, `join`, `push` and `stringify` checks. Only literal string arrays were interpreted; target JavaScript bootstrap and target expressions were never evaluated. Earlier REA evidence for `scan.js` is preserved in `rea-enrichment-evidence.json`.

**Correction to the earlier investigation:** external `golib/exploits/user` and `golib/exploits/system` directories are empty, but the native engine contains embedded plaintext rule JSON. Empty directories do not establish that the complete rule catalog is absent. The native artifact is 72,618,048 bytes, SHA-256 `1d54602889b6efe322b3e77ef19175610b883ac2f8d7cf680ad5fe720470e420`.

A read-only bounded search from literal JSON object starts containing `Name`, followed by a JSON decoder with a 262,144-byte per-candidate limit, recovered **412 distinct objects**. Of these, 410 have `ScanSteps`, 346 have `ExploitSteps`, 411 have `FofaQuery`, 230 have a product-specific query field and 363 have `AttackSurfaces`. Objects with different key order, encoding, compression or native-only implementation may be missed. This is a lower bound, not an assertion that every engine rule was recovered. Some objects are placeholders/templates; some steps need compiled Go callbacks. One object has `Disable: true`, 138 have `Disable: false` and 273 omit that field; absence does not prove enabled state.

`embedded-rule-metadata.json` records each recovered object's native byte offset, exact UTF-8 byte length and SHA-256. Every saved object's byte digest was checked against the original binary slice. `resources/reference-rules.json` preserves all 412 decoded objects, including original field spelling, scan steps and exploit steps, as inert reference data. That data retains original authorship/licensing; the independent project's AGPL license does not relicense the reference product's data.

## Two distinct rule systems

The original has product/identification rules and vulnerability/PoC rules. The identification UI reads newline-delimited JSON from `golib/rules/user/rule.json` (or a development-root alternative). Static helpers add, edit, delete and block rules. Observed fields are `id`, `rule`, `fid`, `ehash`, `level`, `softhard`, `parent_category`, `category`, `company` and `product`. An unconfirmed fingerprint can be blocked by adding an `ehash=<hash>` rule with empty classification and product `-`. No such rule file was supplied, so no original user identification records can be transferred.

The vulnerability UI builds and edits JSON metadata including `Name`, `Level`, `Description`, `Product`, `Homepage`, `Author`, `Impact`, `Recommendation`, `References`, `Tags`, `ProductQuery`, `FofaQuery`, `CVEIDs`, `CNVD`/`CNNVD`, `CVSSScore`, `Translation`, `AttackSurfaces`, `Variables`, `VariablesOrder`, `ScanSteps`, `HasExp`, `ExpParams`, `ExpTips` and `ExploitSteps`. The native catalog includes legacy aliases and case variants; these are preserved rather than silently normalized.

`ScanSteps` is commonly an array beginning with `AND` or `OR`, followed by step objects. HTTP steps contain `Request` and `ResponseTest`; some include `SetVariable`. Nested response groups contain `type`, `operation` and `checks`; leaf tests contain `type`, `variable`, `operation`, `value` and `bz`. Observed variables include `$code`, `$body` and `$head`. Operators seen across the recovered scan/exploit objects include `==`, `!=`, `contains`, `not contains`, `regex`, `start_with`, `AND` and `OR`. This inventory does not establish every operator's runtime coercion/precedence.

Observed request fields include `method`, `uri`, `follow_redirect`, `header`, `data_type`, `data`, and several older/native variants. Five scan steps contain `NetTest`. Brute-force steps include protocol selection, embedded `UserPassPairs`, `UserPassPairFiles`, URI/port, optional request and response tests. Original protocol labels recovered here include HTTP Basic/form, SSH, Telnet, FTP, SNMP, VNC, RDP, SMB, MSSQL, MySQL, MQTT and PostgreSQL. Finding a label is not proof that its runtime adapter is enabled or correctly validated.

## Dispatch and execution boundary

Observed Node helper operation names are `getPOCList`, `getPocs`, `verifyPoc`, `debugPoc`, `recheckVulnerability`, `poc/info`, `poc/update/start`, `poc/update/status` and `expTemplates`. `getPOCList` includes query, reload, order and page options; `getPocs` adds task scope. `verifyPoc` sends `jsonContent`; debugging sends `hostinfo` and `vulfile`; rechecking sends task, host and PoC file fields. These are static helper names, not successful API responses or fully verified URL prefixes.

The editor can emit a Go wrapper registering JSON with `ExpManager.AddExploit(NewExploit(...))`. Other original rules can pass native callback implementations. Recovering JSON does not recover those callbacks, network-library behavior, expression parsing, success criteria or every compiled rule. Cumo therefore exposes transferred original structures as a reference catalog and keeps its independently implemented exposure checks separate. Original `ExploitSteps`, executable expressions and brute-force definitions are never automatically executed by the reference viewer.

`original-rule-schema.json` provides the verified field/operator inventory and the original editor's harmless default template (`GET /test.php`, status 200 and body containing `test`). It is an observed editor template rather than an implemented CVE check. Full rule equivalence, original license-controlled updates, arbitrary exploit execution and all native callbacks remain unverified/unimplemented.

## Exposure subset implemented after a second REA pass

On 2026-10-15 the ASAR was opened again and inventoried with REA. Artifact SHA-256 remains `d1440fe534503fac764cd699c6b34aecdfdbe898375e00f5bbbfcf6e9ffd4300`. Inventory parent Evidence `ev_00da0e4eeac7d19265c5fcdf75e31864b4bf0ec45285925e952fce4a56443592` records 8,086 nodes and 9,545 occurrences, including `dist/electron/static/core/nodeJs/poc.js` (20,512 bytes) and `scan.js` (56,215 bytes). Focused JavaScript analysis parent Evidence `ev_79f9ebb957492ca9140a847459420394e8039f6ec2a4577ba98d64133fea4668` parsed both files (23,475 AST nodes, 224 findings, no parse failure). The semantic graph is partial: the per-file node ceiling was 4,000 and 8,008 other inventoried files stayed outside this pass. Static analysis did not execute the application.

The 412 recovered objects remain inert reference data. Executable exposure checks were added only for unauthenticated presence tests whose scan step is a static GET, or a single status command, and whose success marker does not require an exploit body:

- Repository and desktop metadata: `/.git/config`, `/.svn/entries`, `/.idea/workspace.xml`, `/.DS_Store`.
- Unauthenticated HTTP endpoints: Docker `/version`, Elasticsearch `/_cat`, Druid `/druid/basic.json`, Kong `/status`, Jira user picker, Spring Boot Admin root markers, and a nonexistent path that recognizes a Django debug 404.
- Status commands: Redis `INFO` (marker `redis_version`, stricter than the recovered literal `redis`) and Memcached `stats` (marker `STAT version`). These run on TCP 6379 / 11211 or when the service name already identifies the product.

Hits store the marker and status only. Response bodies are not written to findings or workspace state. Query-string exploits, path traversal, command text, authentication attempts, credential-dump endpoints, and editor templates whose only check is `GET /test.php` containing `test` were not turned into probes. Brute-force rules that name `golib/*.dict` files are bound in `resources/dictionaries/manifest.json`; the file bytes were already identical to the supplied package. Inline `UserPassPairs` inside product-specific rules are not copied into the default dictionaries.
