# Invicti 26.7 static investigation

## Identity and scope

The supplied `in` directory contains Netsparker/Invicti Standard files. REA managed
metadata identifies `Netsparker.exe` as version 26.7.0.49770, x86, targeting .NET
Framework 4.8 (parent evidence `ev_5e0b6a83426a8ea1f444f48cdca8334c7820b8ff8ce761601f84eb6585e764e7`,
SHA-256 `d98282ce699c7d56e4cbdf31978074bc42b65052d87cdd791e2733c52f51ba01`).
`MSL.Core.dll` is managed CIL version 26.7.0.49770 targeting .NET Standard 2.0
(parent `ev_95df457cae476fe2ab49030c84fcfbaa8fe1458776f88ac8a57a2bfa4f41a7cc`,
SHA-256 `00c3199a0a1349257d98cbd2225b6aea877c650c0fc948e1dc18b53210e7d984`).
These are static identities; the application was not run.

## Catalog

REA SQLite evidence `ev_3fc3315096a4adee6dba4df99a67181e25dc04878beb1055d0dbe7737474d50b`
identifies `Vulnerabilities.db` (SHA-256
`008b7a95d0c0433026404a48cfa7aee5c4e3d23a2d6c1496c9b0858e0b7351d5`) and its
schema. Read-only SQL counts: 4,676 applications, 60,012 versions, 1,349 branches,
94,336 vulnerabilities and 123,303 references. Three other tables are empty.
These are stored rows, not unique CVEs, executable checks or confirmed findings.
Selected-table evidence `ev_650a484eb0ef5f954cebadb15323b575b9d7b39f8e1039865c2d5113795a43e9`
shows application and version fields, severity, CWE and descriptions. It samples three
unordered rows only. No claim is made that a stored version endpoint is inclusive,
exclusive, an ordinal, or universally comparable without recovering the full matching logic.
Read-only aggregate checks found 58,860 distinct application/ordinal pairs for
60,012 version rows; three vulnerability rows have `FromVersion > ToVersion`, and
two nonzero lower bounds and two nonzero upper bounds do not resolve to a version
with the same application and ordinal. These are data observations, not proof that
the native application treats such records as erroneous or how it resolves them.
90,107 vulnerability rows contain the text `CVE-` in `Refers`; that substring
count does not establish distinct, valid or currently applicable CVE identifiers.

## Scanner model and Cumo comparison

The whole-assembly managed-member inspection reached its representation limit after
admitting 8,554 types; member coverage was partial (parent
`ev_b2a9f1bdb91df73583ab7c34228846e66595413240e9a94962755ce9e5cfc210`).
Selected type inspection of `VulnerabilityDatabase`, `VersionFingerprinter` and
`ScanPolicy` was complete for those types (parent
`ev_b7cd885ae439bad3a64aae3046128c368fb890a4a7f6e67b22349fcc48fc44e8`).
Names such as `GetVersionOrdinal` and `GetVulnerabilities` support further investigation;
they do not by themselves establish range semantics or effective runtime behavior.
An offline `monodis` listing also shows `GetVulnerabilities` calling
`GetVersionOrdinal` and creating a SQLite command, but its command text is obtained
through an obfuscated string helper. That listing does not resolve the SQL or prove
the range boundary semantics.
The retained type inventory also names passive mixed-content, CORS, CSP, CSRF,
DOM-XSS, cookie, fingerprinting and reflected-file-download components. Their names
are inventory evidence, not proof of their algorithms or execution.
Focused REA member evidence `ev_379bd2d74d7400a2386a779b00e8cc8540ca1717f165ab01e6b08b0a84d42e1c`
also identifies the `InsecureJsonpEndpoint.AnalyzeAll` method. Its name does not
establish its triggers or equivalence to Cumo's separate JSONP observation.

Cumo already has bounded discovery, passive headers, cookie checks, CORS observations,
and separate active verification families. A concrete gap was static HTTP script and
stylesheet references inside HTTPS HTML pages. Cumo now reports these separately as
medium indicators, retains no resource URL in check evidence, and does not claim a
browser loaded or executed the resource. The script count is limited to retained
script sources. An HTTPS loopback fixture verifies both results.
The existing Cumo JSONP parser is also connected to collected web-page responses when
the selected request explicitly supplies a matching callback. It stores only bounded
metadata, does not execute a script, and does not assert sensitive disclosure.

## Open work

The managed type inventory and three selected types are not a complete reconstruction
of the scanner. Vulnerability version matching, all policies and check implementations,
database import, runtime behavior, accuracy and coverage parity remain unresolved.
The supplied vendor catalog is not copied into Cumo and its rows are not automatically
reported as findings. Additional analysis and explicit source/format provenance are needed
before safe version-based integration.
