# Acunetix 25.11 artifact investigation and Cumo discovery changes

This investigation examines the supplied installer without executing it. Observed artifact metadata, derived catalog structure, inferred design implications and unknown runtime behavior are kept separate. Proprietary source code, payloads, signature databases and fixture-specific tuning were not imported into Cumo.

## Observed evidence

### Artifact identity and extraction

The supplied `acunetix_25.11.251107123.exe` is an Inno Setup PE installer. Its SHA-256 is `b6502100b154497a39ec800df73fe67490ed62ad6958da470a4c36c641b74a9c`. REA artifact inspection retained its identity under `ev_30037bf79751b424b256bb9a163fe0aab061117b430931db01184f81c961c956`. That inspection covered root bytes, not the embedded installer members or application behavior.

The installer was extracted as data using the downloaded Debian package `innoextract_1.13.0-1+b1_amd64.deb`, unpacked locally under `/tmp/cumo-acunetix-analysis/tools`. No system installation or installer execution occurred. The package SHA-256 is `bf4bf68f78b8c41400a8d53e03f78753540d4142d93afafab17ee0047a8c8ecd`; the extracted tool SHA-256 is `e3542ffd34fa5456c6111bf654546e3636362be13a391fe825d1897466718494`. Its version banner reports `innoextract dev`, so the package version and reported banner must not be conflated.

Extraction used:

```sh
/tmp/cumo-acunetix-analysis/tools/unpacked/usr/bin/innoextract \
  --extract \
  --output-dir /tmp/cumo-acunetix-analysis/extracted \
  /depo/cuma/projelerim/cumo/acunetix_25.11.251107123.exe
```

The extracted `app/25.11.251107123/wvsc.exe` has SHA-256 `6d88fa28e1c8dae77660feab4756c8c4cd8bdb1114e3bcc1acaf1ca37a6716d0`. The package also contains Chromium/V8 components and custom-script interface declarations. Their presence establishes packaged components, not which paths execute during a scan.

### Script interfaces and discovery feedback

REA statically analyzed the three files under `code$GetDataDir/shared/custom-scripts`: `native.d.ts`, `target/demo.js` and `httpdata/demo.js`. Parent evidence is `ev_4910196f73bdfd9824de2909872c2cc8256c73a304f99aa366f3f69fdb8766f2`.

The shipped interfaces separately expose HTTP jobs and response processing, adding discoveries to scan state, and reporting findings with associated HTTP evidence. These are static interface and example observations. The examples were not enabled or executed; unresolved native bindings do not establish the implementation of the underlying scanner.

### Catalog organization

The extracted `code$GetDataDir/shared/security/security_251107103.bin` is a SQLite database with SHA-256 `f99f506558bc7fd761c302c0eb3161300274c8307ca58a348a8a4dfc822ed823`. It was inspected read-only. Schema evidence is `ev_5657fe2dbd0562a4be44a69a93409ce18b78b8c22af6132b96efa844b4e51d74`.

Read-only SQL counts across this supplied database found:

- 23,643 vulnerability records;
- 4,721 technology records;
- 22,368 technology-to-vulnerability mappings;
- 692 fingerprint rows;
- 50,983 chunk records;
- 16 scan profiles.

These are catalog record counts, not counts of executable checks, exercised vulnerabilities or successful detections. Selected chunk payloads were decoded with Brotli, and decoded lengths matched their declared sizes.

The catalog's `checks.json` reference resolves to chunk 4, type 9. Its decoded SHA-256 is `b63f2e29a43cdaee5368c9c7d2695611c0a27d51ddf79816f8939a9ed5d8c4b2`, with 243,576 decoded bytes. Its hierarchy distinguishes file, directory, input-scheme, server, post-crawl, post-scan, passive-response, client-side and API-operation scopes. The hierarchy contains 908 leaf declarations, including placeholders or groups with no listed children; this is not a verified runnable-check count.

REA selected the `Crawl` profile under `ev_79ce7a159d990318d344e409e23b646c0cf254a7dd0e13fa0334f4933d2f2e63`. Its selectors name Ajax/hashbang discovery, sitemap parsing, robots processing and directory discovery. Client-side and API-related catalog declarations indicate additional intended analysis scopes, but do not prove their algorithms or execution effectiveness.

### Conditional matching and technology evidence

REA evidence `ev_39db4abc8356a80ee31c28ac07469503486aeba946ab74601431bcc052bdbf7e` establishes the `tech2vuln` relationship with technology, vulnerability and condition foreign keys. Selected condition chunks contain version-shaped strings in nested length-delimited structures. Comparison operators, inclusive/exclusive range semantics and Boolean combination rules were not recovered.

Fingerprint records contain technology, path, hash and additional-data references. All 692 stored hash strings have 64 characters; the hash algorithm and native interpretation were not established. A selected Angular technology signature contains a runtime HTML version-capture pattern. This supports runtime version evidence as a general fingerprinting technique; it does not justify identifying Angular solely from an application-root element or claiming CVE applicability from an unverified version string.

A later extraction reproduced the database SHA-256 above. REA evidence
`ev_b530d4097bb68328e33b7dbaab1d119b2cd701bc80527d1a394685f7a37fc2bc` observes
the `fp` table schema, its path/hash index and two selected records; the sample is truncated
and unordered, and does not establish native matching or its hash algorithm.

The `Default` profile contains only a title. Default concurrency, rate, timeouts, retry behavior and resource budgets were not established from the inspected profile data.

## Cumo implications and implementation

### Focused native follow-up

The first Ghidra query on `wvsc.exe` exceeded the MCP client's 300-second tools/call deadline. No completed native scanner result was returned, so its scheduler and vulnerability algorithms remain unresolved. Repeating the unchanged expensive query was avoided.

A separate, smaller native component, `app/25.11.251107123/ax.node`, completed Ghidra analysis. Its SHA-256 is `e884f5a37c4648c3a2019b78af7113c383f107d5f9368c8a3d4012cc7b22408c`. Focused decompilation established:

- `napi_register_module_v1` at `0x18000ef40` invokes three initialization functions and registers an environment cleanup hook. Evidence: `ev_334a23ee85d7b2284124af670bd55168f5e5f6e26fbeeaac3747bbe65a11b2d7`.
- The initializer at `0x18000de60` registers `detect` and a `DetectionPatternType` enum with status equality/inequality, header inclusion/exclusion, body inclusion/exclusion and invalid classifications. Evidence: `ev_e4f3265d9d67f3787d26d033a88ceceba39a5957703719519bf5e9120c9522da`.
- The adapter at `0x18000dcb0` reads response status, redirected state, redirect location and content type. Its caller at `0x18000d750` adapts two response-like inputs and returns a classification plus pattern list. The inner routine at `0x1800342d0` first compares status values and also checks redirect/content-type fields. This is evidence of response-comparison machinery, not proof of a complete vulnerability verdict or all internal comparison semantics. Evidence: `ev_3335dda11ac6eec3d3ce8479948b24a91c6d6ed38797c1450af57883560dc497`, `ev_0efddafeac810294c3ceb9bca2b2018077be24506e049fa411eeb09f0971eaf4`, `ev_d2835a2845339db86ec135366badc809cf759f43839636dab3e6a510cc5fab55`.
- The initializer at `0x18000e970` registers `getUrlFinder`; its callback at `0x18000e700` exposes distinct full/partial URL search and matching operations. Evidence: `ev_8101cf3c54850be05e55a8c0ef030c47417cdbd7811e4bc043087cb3671dadd8`, `ev_c65d7d261e3bda49876b4b8d4e82084e81f9b422ef7ef1b53fc51f75020bc634`.

These are Ghidra-derived static observations; recovered names and types are incomplete without matching PDB symbols. The component was not loaded or executed. Its registration and comparison paths corroborate the general separation between URL discovery and typed response evidence. They do not establish the complete native scanner's behavior.

Captured inline root/catalog/script observations are saved in `/tmp/cumo-acunetix-analysis/inline-evidence.json`. The native component's complete retained REA bundle was exported before closing its session to `/tmp/cumo-acunetix-analysis/ax-native-evidence.json` (18 records). These local analysis files contain third-party observations and are not vendored into Cumo.

The concrete Cumo discovery gap was independent of proprietary algorithms: HTML script tags were counted, but script URLs and static API-call literals were not being included in crawler discovery. Browser execution could discover exercised requests, while unexecuted script routes remained outside that path.

Cumo now collects same-origin script resources through the existing bounded transport and extracts supported literal GET destinations. New discoveries carry `javascript` provenance and enter the existing scope, policy, method and frontier controls. This adds a discovery source without executing arbitrary JavaScript or submitting application mutations.

The implementation intentionally preserves the following distinctions:

- A discovered path is a candidate, not a vulnerability.
- Literal GET discovery does not authorize replay of POST, PUT, PATCH or DELETE operations.
- Dynamic expressions, ambiguous syntax and unsupported constructions remain unassessed instead of being guessed.
- Script collection and extracted routes remain subject to explicit limits and existing network/request budgets.
- Static discovery supplements browser-observed requests; it does not establish complete SPA coverage.
- Supported lexical calls are literal direct `fetch(url)`, the narrow `fetch(url, {method: "GET"})` form, `axios.get(url)` and `xhr.open("GET", url)`. Other fetch options, member-form fetch calls, aliases, framework dependency injection, imports, relative call URLs and dynamic expressions are not resolved.
- Limits are 32 script assets per scan, 64 route candidates per source, 1 MiB source text and 65,536 tokens. Existing transport limits can be lower, and parser/budget omissions are recorded as unassessed.

The broader catalog organization also motivates separating passive observations, typed input-surface verification and execution evidence. This report does not claim that all declared Acunetix test families have been reconstructed or added to Cumo.

## Validation

Seven targeted JavaScript discovery tests passed, including three live loopback cases. One exercises both a stable negative response and a reflected test marker, proving that a JavaScript-only API query discovery reaches the native baseline/control/test verification sequence. Reflection remains unconfirmed rather than becoming an executable-XSS claim; retained reports discard probe marker values. Other cases cover scope, method, mutation and shared-budget rejection. Two HTML surface parser tests and Clippy with `-D warnings` also passed. These tests use Cumo itself rather than executing the supplied Acunetix application.

Additional regression checks passed: 17 crawler/robots/retry/soft-404/checkpoint tests and one frontier checkpoint test. Together with the seven JavaScript and two HTML parser tests, 27 relevant tests passed. Formatting, Clippy with `-D warnings`, and whitespace validation passed. The complete application test suite and release build were not run for this change.

Validation used `/tmp/cumo-js-validation-BZxBaT`, created from `git archive HEAD` with the current source overlaid, because documentation files already deleted in the user's working tree are embedded build inputs. Archived documentation supplied those existing inputs only in the temporary tree; the user's source-tree deletions were preserved.

## Follow-up implementation

[The profile and response-comparison follow-up](cumo-web-profile-transfer.md) records the independently implemented presets and JWT metadata checks. A later isolated REA CLI query completed Ghidra startup with a 900,000 ms allowance. Evidence `ev_74125d5c859381931d546d2b3952dff8c079481799220394b4f7ada0d330aa9a` records a bounded named-procedure search; its four matches are runtime/import helpers. This supersedes startup as the remaining blocker but does not resolve stripped native scanner algorithms or establish equivalence.

## Unknowns and boundaries

- The initial main-scanner request exceeded the MCP client's 300-second deadline. The later named-procedure query completed with a longer isolated startup allowance, but scanner algorithms and complete call paths remain unknown. The focused `ax.node` decompilation above covers a separate component only.
- No Acunetix runtime scan or controlled behavioral comparison against Cumo was performed.
- Metadata and script declarations do not prove scheduler behavior, coverage, detection precision or exploitability.
- Technology-condition comparison semantics and fingerprint hash interpretation remain unresolved.
- Acunetix concurrency and resource defaults were not recovered, so no comparative performance claim is supported.
- Fixture-specific scan tuners were not copied or used to special-case known vulnerable applications.
- No license, activation or protection mechanism was modified.
