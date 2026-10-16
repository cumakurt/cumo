#!/usr/bin/env python3
"""Read-only inventory of the supplied Windows distribution; never executes it.

Run from any directory: python3 cumo/tools/inventory_goby.py
Only output files below cumo are written. No target strings are evaluated.
"""
import collections
import hashlib
import html
import json
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
CUMO = ROOT / "cumo"
GOBY = ROOT / "goby"
DOC = CUMO / "docs/reference"


def digest(data):
    return hashlib.sha256(data).hexdigest()


def canonical(obj):
    return digest(json.dumps(obj, sort_keys=True, ensure_ascii=False, separators=(",", ":")).encode())


def save(path, obj):
    path.write_text(json.dumps(obj, ensure_ascii=False, indent=2) + "\n")


def manifest():
    return [{"path": str(p.relative_to(ROOT)), "bytes": p.stat().st_size,
             "sha256": digest(p.read_bytes())} for p in sorted(GOBY.rglob("*")) if p.is_file()]


def walk(obj):
    if isinstance(obj, dict):
        for k, v in obj.items():
            yield k, v
            yield from walk(v)
    elif isinstance(obj, list):
        for value in obj:
            yield from walk(value)


def main():
    before = manifest()
    old = json.loads((CUMO / "resources/reference-rules.json").read_text())["rules"]
    historical_hash = {canonical(x): n for n, x in enumerate(old)}
    historical_names = collections.defaultdict(list)
    for n, obj in enumerate(old):
        historical_names[obj.get("Name", "")].append(n)
    rows, rules, ids = [], [], {}
    safe_paths = {
        "/.git/config": "exposure-git-metadata", "/.svn/entries": "exposure-svn-entries",
        "/.idea/workspace.xml": "exposure-idea-workspace", "/.DS_Store": "exposure-ds-store",
        "/_cat": "exposure-elasticsearch-cat", "/druid/basic.json": "exposure-druid-console",
        "/secure/popups/UserPickerBrowser.jspa": "exposure-jira-user-picker",
    }

    def add(source, kind, raw, obj=None, offset=None, error=None, imports=None):
        sha = digest(raw)
        row = {"id": f"example-{len(rows)+1:04d}", "source": source, "kind": kind,
               "sha256": sha, "bytes": len(raw), "name": obj.get("Name", "") if obj else Path(source).name,
               "status": "reference_only_not_executed", "execution_verified": False,
               "dependencies": [], "cumo_rule_ids": [], "reason_codes": [],
               "independent_probe_validation": "not_applicable",
               "validation": "source bytes hashed; no Goby target code or network request executed"}
        if offset is not None:
            row["native_byte_offset"] = offset
        if obj is not None:
            key = canonical(obj)
            if key not in ids:
                ids[key] = len(rules)
                rules.append(obj)
            row["catalog_index"] = ids[key]
            row["historical_exact_index"] = historical_hash.get(key)
            row["historical_same_name_indices"] = historical_names.get(obj.get("Name", ""), [])
            pairs = list(walk(obj))
            paths = [v for k, v in pairs if k == "uri" and isinstance(v, str)]
            row["cumo_rule_ids"] = sorted({safe_paths[v] for v in paths if v in safe_paths})
            name = obj.get("Name", "").lower()
            for marker, ident in [("docker unauthorized", "exposure-docker-api"), ("kong api gateway unauthorized", "exposure-kong-status"),
                                  ("spring boot admin", "exposure-spring-boot-admin"), ("django debug", "exposure-django-debug"),
                                  ("redis unauthorized", "exposure-redis-unauthenticated"), ("memcached unauthorized", "exposure-memcached-unauthenticated")]:
                if marker in name:
                    row["cumo_rule_ids"].append(ident)
            row["cumo_rule_ids"] = sorted(set(row["cumo_rule_ids"]))
            if row["cumo_rule_ids"]:
                row["status"] = "partial_safe_probe_correspondence"
                row["reason_codes"].append("SAFE_SUBSET_NOT_ORIGINAL_POC_PARITY")
                row["validation"] = "Mapped to independent Cumo probe; original PoC not executed; fixture result recorded separately"
                row["independent_probe_validation"] = "positive_and_negative_offline_fixtures_passed; see docs/VALIDATION.md and vulnerability::tests::all_bundled_rules_have_positive_and_negative_offline_fixtures"
            for k, v in pairs:
                if k in ("UserPassPairFiles", "UserPassPairFile"):
                    for value in (v if isinstance(v, list) else [v]):
                        if isinstance(value, str):
                            candidate = GOBY / value
                            row["dependencies"].append({"kind": "dictionary", "path": value, "present": candidate.is_file()})
                if k == "BruteForce":
                    row["reason_codes"].append("CREDENTIAL_ATTEMPTS_REQUIRE_OPT_IN_AND_TARGET_FIXTURE")
            if obj.get("ExploitSteps") or obj.get("HasExp"):
                row["reason_codes"].append("EXPLOIT_RUNTIME_NOT_PORTED_OR_EXECUTED")
            if obj.get("ScanSteps"):
                row["dependencies"].append({"kind": "runtime", "name": "Goby request/expression interpreter and product-specific isolated target", "present_in_cumo": False})
            else:
                row["reason_codes"].append("NATIVE_CALLBACK_OR_METADATA_ONLY")
            if any(k in ("NetTest", "SetVariable") for k, _ in pairs):
                row["reason_codes"].append("NATIVE_OR_EXPRESSION_SEMANTICS_UNVERIFIED")
        if kind == "go_source":
            row["reason_codes"].append("PROPRIETARY_GO_CALLBACK_ABI_NOT_PORTED")
            row["dependencies"].extend({"kind": "go_import", "name": x, "available_in_cumo": False} for x in (imports or []))
        if kind == "opaque_poc":
            row["status"] = "opaque_not_portable"
            row["reason_codes"].append("POC_CONTAINER_FORMAT_AND_NATIVE_LOADER_UNAVAILABLE")
            row["magic_hex"] = raw[:4].hex()
            row["dependencies"].append({"kind": "runtime", "name": "original proprietary Goby PoC decoder/loader", "present_in_cumo": False})
        if error:
            row["status"] = "parse_failed"
            row["reason_codes"].append("SOURCE_JSON_INVALID_OR_UNRECOVERED")
            row["parse_error"] = error
        row["reason_codes"] = sorted(set(row["reason_codes"]))
        rows.append(row)

    binary = GOBY / "golib/goby-cmd.exe"
    data = binary.read_bytes()
    decoder = json.JSONDecoder()
    for match in re.finditer(rb'\{\s*"Name"\s*:', data):
        try:
            text = data[match.start():match.start()+262144].decode("utf-8", errors="replace")
            obj, end = decoder.raw_decode(text)
            if isinstance(obj, dict) and any(k in obj for k in ("ScanSteps", "ExploitSteps", "GobyQuery", "FofaQuery")):
                raw = text[:end].encode()
                assert raw == data[match.start():match.start()+len(raw)]
                add(str(binary.relative_to(ROOT)), "engine_json", raw, obj, offset=match.start())
        except (ValueError, AssertionError):
            continue
    for p in sorted((GOBY / "golib/exploits").rglob("*")):
        if not p.is_file():
            continue
        raw, source = p.read_bytes(), str(p.relative_to(ROOT))
        if p.suffix == ".json":
            try:
                obj = json.loads(raw.decode("utf-8-sig"))
                if not isinstance(obj, dict):
                    raise ValueError("top-level value is not an object")
                add(source, "user_json", raw, obj)
            except (ValueError, UnicodeError) as exc:
                add(source, "user_json", raw, error=str(exc))
        elif p.suffix == ".go":
            text = raw.decode("utf-8", errors="replace")
            match = re.search(r'expJson\s*:?=\s*`([\s\S]*?)`', text)
            obj, error = None, None
            try:
                obj = json.loads(match[1]) if match else None
                if obj is None:
                    error = "no literal expJson block recovered"
            except ValueError as exc:
                error = str(exc)
            imports = re.findall(r'"([^"\n]+)"', text.split("func ")[0])
            add(source, "go_source", raw, obj, error=error, imports=imports)
        elif p.suffix == ".poc":
            add(source, "opaque_poc", raw)

    artifact = {"path": str(binary.relative_to(ROOT)), "sha256": digest(data), "bytes": len(data)}
    save(CUMO / "resources/goby-windows-rules.json", {
        "format": "cumo-original-rule-reference-v1", "execution": "inert-reference-only",
        "origin": "User-supplied Windows Goby distribution; original authorship/license retained. Not relicensed as AGPL.",
        "artifact": artifact, "count": len(rules), "rules": rules,
        "inventory": "docs/reference/goby-windows-inventory.json"})
    after = manifest()
    if before != after:
        raise RuntimeError("Goby bytes changed during inventory")
    coverage_path = DOC / "rust-phase-coverage.json"
    coverage = json.loads(coverage_path.read_text()) if coverage_path.exists() else None
    if coverage:
        by_index = {r["catalog_index"]: r for r in coverage["rules"]}
        for row in rows:
            row["source_recovery_status"] = row["status"]
            row["rust_scan_status"] = "no_recovered_program"
            row["rust_exploit_status"] = "no_recovered_program"
            row["rust_scan_problems"] = []
            row["rust_exploit_problems"] = []
            if row.get("catalog_index") in by_index:
                port = by_index[row["catalog_index"]]
                row["rust_rule_id"] = port["id"]
                for phase in ("scan", "exploit"):
                    problems = port[phase + "_problems"]
                    row["rust_" + phase + "_problems"] = problems
                    row["rust_" + phase + "_status"] = "unsupported_with_reasons" if problems else "portable_offline_fixtures_passed"
                row["status"] = "typed_rust_definition_with_phase_limits"
                row["reason_codes"] = ["ORIGINAL_RULE_NOT_EXECUTED", "SEE_EXACT_RUST_PHASE_PROBLEMS"]
                if row["cumo_rule_ids"]:
                    row["reason_codes"].append("SAFE_SUBSET_NOT_ORIGINAL_POC_PARITY")
    summary = {"source_records": len(rows), "unique_catalog_objects": len(rules),
               "by_kind": dict(collections.Counter(x["kind"] for x in rows)),
               "by_status": dict(collections.Counter(x["status"] for x in rows)),
               "historical_exact_correspondences": sum(x.get("historical_exact_index") is not None for x in rows),
               "historical_same_name_correspondences": sum(bool(x.get("historical_same_name_indices")) for x in rows),
               "goby_unchanged_during_inventory": True}
    if coverage:
        summary["typed_rust_phase_coverage"] = coverage["summary"]
    save(DOC / "goby-windows-manifest.json", {"format": "sha256-source-manifest-v1", "files": before,
         "end_check_equal": True, "scope": "before and after this read-only inventory command"})
    save(DOC / "goby-windows-inventory.json", {"artifact": artifact, "summary": summary,
        "limits": ["Name-first plaintext bounded JSON recovery is a lower bound, not complete native catalog recovery",
                   "Name/path correspondence is partial safe functionality, never proof of CVE/PoC equivalence",
                   "Opaque .poc payloads were neither decrypted nor executed", "No external targets contacted"], "examples": rows})
    render(rows, summary)
    print(json.dumps(summary, indent=2))


def render(rows, summary):
    columns = [("id", "Örnek"), ("name", "Ad"), ("kind", "Kaynak türü"), ("status", "Cumo durumu"),
               ("rust_rule_id", "Rust programı"), ("rust_scan_status", "Rust scan doğrulaması"),
               ("rust_exploit_status", "Rust exploit doğrulaması"),
               ("rust_scan_problems", "Scan engeli"), ("rust_exploit_problems", "Exploit engeli"),
               ("independent_probe_validation", "Bağımsız kontrol doğrulaması"),
               ("cumo_rule_ids", "Bağımsız Cumo kontrolü"), ("reason_codes", "Sınır / neden"), ("source", "Kaynak")]
    cells = lambda row: "".join("<td>" + html.escape(", ".join(row[key]) if isinstance(row.get(key), list) else str(row.get(key, ""))) + "</td>" for key, _ in columns)
    page = """<!doctype html><html lang="tr"><meta charset="utf-8"><title>Goby → Cumo örnek envanteri</title>
<style>body{font:14px system-ui;background:#0b1424;color:#e0e8f5;padding:30px}input{padding:12px;width:90%;margin:20px 0}table{border-collapse:collapse;width:100%;font-size:12px}td,th{padding:9px;border:1px solid #30425d;text-align:left;word-break:break-word}th{background:#213047;position:sticky;top:0}tr:nth-child(even){background:#142035}p{max-width:1000px;line-height:1.6}</style>
<h1>Goby Windows → Cumo: her örnek için doğrulama durumu</h1><p>Kaynaklar yalnızca okundu. Kurtarılan JSON tanımları typed Rust programlarına çevrildi; scan/exploit için taşınabilirlik ve engeller ayrı sütunlardadır. Offline fixture başarısı gerçek hedef üzerinde PoC/CVE doğrulaması değildir. Bağımsız Cumo varlık kontrolleri ayrıca gösterilir. Her örnek ve bağımlılık için <a href="goby-windows-inventory.json">JSON envanteri</a>; derlenmiş fazlar için <a href="rust-phase-coverage.json">Rust preflight kanıtı</a>.</p>"""
    page += "<pre>" + html.escape(json.dumps(summary, ensure_ascii=False, indent=2)) + "</pre>"
    page += '<input aria-label="Örnek ara" placeholder="Ad, kaynak, durum veya Cumo kontrolü ara…" oninput="const q=this.value.toLowerCase();document.querySelectorAll(\'tbody tr\').forEach(r=>r.hidden=!r.textContent.toLowerCase().includes(q))">'
    page += "<table><thead><tr>" + "".join("<th>" + name + "</th>" for _, name in columns) + "</tr></thead><tbody>"
    page += "".join("<tr>" + cells(row) + "</tr>" for row in rows) + "</tbody></table></html>"
    (DOC / "goby-windows-examples.html").write_text(page)


if __name__ == "__main__":
    main()
