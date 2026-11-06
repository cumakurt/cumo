# Vendor catalog analysis and Cumo integration

## Scope and evidence

The supplied `in` directory contains Invicti/Netsparker Standard 26.7 data. This
investigation used read-only static inspection plus direct SQLite queries; the
vendor application was not executed and no vendor check was run.

Artifacts and observations:

- `Vulnerabilities.db` (79,949,824 bytes, SHA-256
  `008b7a95d0c0433026404a48cfa7aee5c4e3d23a2d6c1496c9b0858e0b7351d5`):
  4,676 applications, 60,012 version rows (58,860 distinct
  application/ordinal pairs), 94,336 vulnerability rows, 123,303 references.
  `VulnerabilityDefinitions`, `VulnerabilityInstances` and `Links` are empty.
- `ns-security.bin` / `ns-security.bina` (release 25.12.5): a separate SQLite
  catalog with 23,718 `vuln` rows and 104 `chunk` rows. `tech`, `tech2vuln`,
  `fp`, `profile`, `file` and `scan_tuner` are empty in this copy, and the
  `chunk` payloads do not decompress with the standard codecs tried, so no
  executable check definition was recovered. It was not imported.
- `MSL.Core.dll` managed CIL (MVID `bbab93a5-1c97-4bff-8191-7a9ccc5e8534`,
  SHA-256 `00c3199a0a1349257d98cbd2225b6aea877c650c0fc948e1dc18b53210e7d984`)
  was disassembled with `monodis` and inspected with REA managed-member
  inspection. Metadata is complete; recovered names are shuffled by the
  vendor's obfuscator, so only public contract names are relied upon.

## Recovered matching model

`MSL.Core.Process.Scanner.VulnerabilityDatabase` implements
`IVulnerabilityDatabase`:

- `GetVersionOrdinal(applicationName, applicationVersion)` opens a command on
  the retained `SqliteConnection`, binds two parameters (one replacing a
  token with the empty string, one carrying `applicationVersion`), calls
  `ExecuteScalar`, and returns `Convert.ToInt32` of the scalar or `0` when the
  scalar is null. Command text is fetched through an obfuscated string helper,
  so the exact SQL was not recovered. Parameter shape and the `Versions`
  schema support an exact application/version-name lookup; Cumo implements
  exact normalized-name lookup and leaves unknown banners unknown.
- `GetVulnerabilities(applicationName, applicationVersion)` resolves the
  ordinal, binds the application name and that ordinal, reads rows by column
  name, constructs a 14-field `VersionVulnerability`, then groups rows by
  vulnerability id and keeps the first row of each group. Duplicate rows for
  one vulnerability therefore collapse.
- `VersionVulnerability` carries application, title, overview, impact,
  solution, references, BDU, CVSS text, exploit text, severity, vulnerability
  type and affected versions.
- The ordered range columns are `FromVersion`/`ToVersion`, integers that index
  `Versions.Ordinal` within the same application. The exact comparison in the
  SQL was not recovered; Cumo treats the bounds as **inclusive** and states
  that choice in every finding and in the generated catalog source block.
  Three stored rows have inverted bounds and are excluded rather than guessed.
- `MSL.Core.Entities.Vulnerability.VulnerabilitySeverity` enumerates
  `BestPractice=0, Information=1, Low=2, Medium=3, High=4, Critical=5`.
  Cumo maps 0/1 to `info` and keeps 2-5 as low/medium/high/critical.

## Recovered fingerprint model

`MSL.Core.Process.Fingerprint` contains:

- `VersionFingerprinter` with `Fingerprint`, `ConfirmVersion`,
  `ConfirmAllNodes`, `ConfirmTargetVersions`, `SearchAndConfirmVersions`,
  `SelectNodesForVersionPart`, `FindNodeForVersionPart`, `CombineVersionParts`,
  `GetVersionPartValues`, plus a `ResourceHashManager` and a
  `WebAppTableManager`.
- `WebAppFingerprinter` with `Fingerprint`, `AnalyzeResponse`,
  `CheckIndicatorFiles`, `TryParseMetaTag`, and a `VersionFingerprinter`.
- Tables `VersionTable` (`Name`, `VersionNodes`), `VersionNode` (`Versions`,
  `PathHashPairs`) and `PathHashPair` (`Path`, `Hash`).

The exported `*-acx.json` documents use exactly those table and node names.
Their `Hash` values are 64 hexadecimal characters. That shape and Cumo's own
body hashing support SHA-256, but the vendor hash algorithm was not proven from
IL; Cumo therefore only compares digests it computes itself against catalog
values and never claims the vendor algorithm by name beyond the JSON shape.

## What Cumo imports and what it refuses

`--build-vendor-catalog DIR` uses `src/vendor_catalog/import.rs` and
`src/vendor_catalog/sqlite.rs`, a bounded read-only SQLite reader written in
Rust (no SQLite dependency, no interpreter). It writes two resources:

- `resources/vendor-vulnerability-catalog.json`: applications with
  unambiguous aliases, version ordinal/name lists, interned CVSS vectors,
  CWE strings and fix texts, and vulnerability rows with inclusive ordinal
  bounds.
- `resources/vendor-version-fingerprints.json`: per-application probe paths
  (at most eight, ranked toward stable text assets) and version/path/hash
  nodes.

Not imported: executable checks, payloads, encrypted blobs, scan tuners,
profiles, the vendor application, or any provider runtime. A generated row is
metadata; it is never executed.

At scan time:

1. Only applications whose name matches an independently observed technology
   or product are considered. The importer drops names shared by several
   applications, so an ambiguous name cannot select an arbitrary entry.
2. The observed banner version must equal a catalog version name after
   normalization. Unknown strings are not mapped to a nearby ordinal.
3. For applications with exported fingerprints, at most eight catalog paths
   receive one bounded GET each. Only the SHA-256 of a complete `200` response
   is retained; bodies, headers, cookies and locations are discarded.
4. A matching node corroborates the version table
   (`vendor_version_hash_confirmed`). A contradicting node demotes the claim
   (`vendor_version_hash_conflict`). No match stays `vendor_version_match`.
5. Findings use `finding_type: vendor_version_candidate`, rule ids of the form
   `vendor-<application>-<vulnerability>-<port>`, computed CVSS base scores,
   bounded evidence text and the vendor fix guidance when present.

## Boundaries

- A match is a version-based candidate. It is not an executed test, not proof
  of reachability and not a confirmed vulnerability.
- Vendor backports, build-specific fixes and edition differences are not
  modelled.
- The vendor SQL command text, its exact boundary semantics and its hash
  algorithm were not recovered; Cumo documents its own inclusive and
  SHA-256-based choices instead of claiming equivalence.
- `GetBranches`, `GetLatestVersion`, `GetBranchEndOfLife` and
  `GetLinksToAttack` remain unimplemented because the `Branches` semantics and
  `Links` rows are empty or unrecovered in the supplied copy.
- The encrypted/non-plaintext `ns-security.bin` check catalog was not imported;
  Cumo's own detection families remain the executable checks.

## Recognition coverage (measured, not estimated)

The importer transferred all 4,676 applications and every one of them keeps at
least one unambiguous match key, so no catalog row is unreachable by name.
What Cumo can currently *recognise* is narrower, because it only names a
product after independent observation:

- 4,676 applications transferred; 60,012 version ordinals; 94,333 usable
  vulnerability ranges (3 inverted rows excluded); 69 applications have
  exported path/hash tables with 18,880 nodes and 23,089 pairs.
- 116 distinct product names are observable by the scanner: the protocol,
  cookie, `Server`/`X-Powered-By`, script-URL and meta-generator markers.
- 90 catalog applications resolve from those names.
- All 69 applications that carry a fingerprint table now resolve by name, so
  every one of them can reach digest corroboration. The meta-generator marker
  list was extended with the catalog-backed CMS, forum, wiki and shop products
  for exactly this reason.
- 26 observable names have no catalog application: `ASP.NET`, `Express`,
  `Caddy`, `Traefik`, `Varnish`, `uvicorn`, `Flask`, `Laravel`, `Hugo`,
  `Gatsby`, `VitePress`, `Docusaurus`, `Shopify`, `OpenSSH`, `dropbear`, and
  the bare protocol words `SSH`, `SMTP`, `FTP`, `RDP`, `VNC`, `SMB`, `LDAP`,
  `POP3`, `IMAP`, `TLS`. Those are either protocols rather than applications or
  products this vendor database does not carry a core record for; NVD remains
  their only version-based source.
- WordPress plugins and themes are excluded from their short internal `Name`
  slug (a plugin stored as `ghost` must not answer for the Ghost CMS). They are
  still reachable through their full display name once a plugin inventory
  exists; Cumo does not enumerate plugins today, so those rows stay dormant.

## Validation

- `cargo test --offline --bin cumo vendor_catalog`: 16 tests, including an
  embedded-catalog resolution test, an exact-name negative test, a CVSS v2/v3
  score test, digest confirmation/demotion and a live loopback probe test that
  proves only digests are retained.
- `cargo clippy --offline --bin cumo -- -D warnings` and `cargo fmt --check`.
- `./target/debug/cumo --check-vendor-catalog in` reproduces both resources
  byte-for-byte.
- Read-only stdio smoke checks for `/api/vendor-catalog`,
  `/api/vendor-catalog/search`, `/api/vendor-catalog/lookup` and
  `/api/vulnerability-intel`.
- The full test suite was run; failures observed under parallel execution are
  the repository's existing Chromium fixture tests, which also fail on an
  unmodified checkout and pass with `--test-threads=1`.
