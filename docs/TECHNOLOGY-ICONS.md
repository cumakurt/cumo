# Local technology icons

The sidebar **Technology icon catalog** (**Teknoloji ikon kataloğu** in Turkish, `#icons`) provides 309 brand marks, 814 recorded aliases (including common IEEE OUI registrant spellings) and 15 generic protocol families. Use the global search field to filter by vendor, product alias or category. The catalog initially renders the first 120 matches to bound DOM size; every entry is searchable. Categories cover security, networking, hardware, operating systems, web platforms, runtimes, databases, infrastructure, delivery, monitoring, cloud and applications.

Icons appear in asset service chips, network nodes, port choices/headings, fingerprint facts, observed technologies, OS hints, edge/CDN/WAF entries, UDP protocols and web capture technology badges. For example, structured Fortinet, FortiGate and FortiOS identities share the Fortinet mark. WordPress and PHP retain separate badges. Existing tasks need no migration because rendering uses their stored fingerprints.

Structured product/vendor/technology identities and OS hint families select a brand. A port number, free-form evidence string, URL, hostname, or raw MAC bytes cannot invent a brand. The **Interface OUI registrant** string (from the local IEEE/nmap OUI database) may select a catalog mark on the MAC/OUI identity rows and asset header when an alias exists; that mark illustrates the registrant name only and does not become the software service vendor or a verified device manufacturer. Existing identification evidence and confidence remain unchanged. Unknown products and unknown OUI registrants use a generic protocol symbol. Icons do not establish product identity, vulnerabilities, verified OS, or physical network topology. The catalog is curated (Simple Icons + Dashboard Icons); it does not download logos for every IEEE OUI at runtime.

## Assets and provenance

All assets are embedded in the Rust executable and served locally. There are no runtime logo fetches, external image requests or analytics. Most marks are inert single-path SVGs; 18 supplemental marks are PNGs. Original colors are retained, with a dark background for very light vector colors. Protocol symbols are native Cumo SVG paths.

- [Simple Icons](https://github.com/simple-icons/simple-icons): 291 marks from pinned npm packages 16.35.0 and 11.15.0, CC0-1.0. The older package supplies selected marks absent from the newer collection, including Microsoft/Windows. Per-icon original source URL, version and aliases are recorded in `ui/catalog/brands.json`.
- [Dashboard Icons](https://github.com/homarr-labs/dashboard-icons): 18 PNGs from commit `6d31345986eba2067a63eb41c1a5a87d4e8e850a`, Apache-2.0. Pinned source URLs and local originals are preserved under `ui/catalog/supplement/`.
- License texts and the Simple Icons trademark disclaimer are retained under `ui/catalog/`, exposed through `/icon-attribution` and linked from the catalog. Trademarks remain their owners' property; inclusion implies no endorsement.

This is a maintained catalog, not an exhaustive inventory of every industry product. Missing marks use protocol symbols. Check Point, several industrial vendors and other unavailable marks are not fabricated.

### Reference inspection

REA MCP inventoried the supplied reference ASAR, SHA-256 `793ac855d30694a5d1f3c618634218aaa8b9967d0bd98c068e69a4a66872e4e1`. Inventory Evidence parent: `ev_a468e9ce30914473fb294a29ecc990fe258fdaef075dbcd59008999b9e8511a6`; summary view: `ev_b5ead344ccefa8a7ba83350e65c85aa9e259cb3fb0cdad326f1d61a890fc83cd`. The package contains 274 raster/vector image files, including dependency images; 163 are in `dist/electron/imgs`. Image filenames alone do not establish brand identity.

The selected renderer analysis hit its 30-second provider timeout. Its partial parent is `ev_6db0dba3c38f86b1e2c61cdc2fda864fa78267f31b6374b7ec82224c2384e56a`; partial summary Evidence is `ev_77b60a5e793cab2524476c99fbaaa51ed0512b1e2810713a0179661197c219b7`. Raw receipts are saved in `docs/reference/rea-icons-evidence.json`. This is partial static evidence, not a successful complete renderer analysis or runtime observation.

A separate read-only, format-aware ASAR source inspection found `u.title=i.product,u.company=i.company`, hardware category mappings such as `Server -> fuwuqi`, `Router -> luyouqi`, `Network Security -> anquanchanpin`, `Printer -> dayinji`, and per-protocol favicon `imgpath` attachment in `dist/electron/js/renderer.js`. This informed Cumo's separation of brands, categories and web evidence. No proprietary reference image was relabeled or copied into the catalog, and reference files were not modified.

## Regeneration

Unpack the official npm archives `simple-icons-16.35.0.tgz` and `simple-icons-11.15.0.tgz` outside the application. Then run:

```sh
node tools/build-icon-catalog.cjs /path/to/simple-icons-16.35.0/package /path/to/simple-icons-11.15.0/package
node tests/ui_contract.cjs
cargo build --release --locked
```

The generator reads pinned package JSON/SVG data and local supplemental PNGs without loading package JavaScript. It rejects unsupported SVG formats, invalid colors, missing attribution, version mismatches and invalid/oversized PNGs. Update the curated alias/category definitions in the generator; regenerate the JSON rather than editing generated path data. No generator or downloaded package is needed to run Cumo.
