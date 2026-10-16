#!/usr/bin/env python3
"""Translate provably fixed Go callback scan requests to generator input.

Only bounded source text is inspected. The Goby Go code is never executed.
The Rust catalog generator consumes this output, producing typed Rust rules.
"""
import hashlib
import json
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
CUMO = ROOT / "cumo"


def literal(text):
    return json.loads(text)


def callback(source, name):
    # All supplied callbacks are delimited by their registration argument line.
    match = re.search(r"func\(" + name + r"\s+\*[^\n{]+\{", source)
    if not match:
        return None
    depth, quote, comment, escaped = 1, None, None, False
    i = match.end()
    while i < len(source):
        c, pair = source[i], source[i:i+2]
        if comment:
            if (comment == "//" and c == "\n") or (comment == "/*" and pair == "*/"):
                if comment == "/*":
                    i += 1
                comment = None
        elif quote:
            if escaped:
                escaped = False
            elif c == "\\" and quote != "`":
                escaped = True
            elif c == quote:
                quote = None
        elif pair in ("//", "/*"):
            comment = pair
            i += 1
        elif c in ('"', "'", "`"):
            quote = c
        elif c == "{":
            depth += 1
        elif c == "}":
            depth -= 1
            if depth == 0:
                return source[match.end():i]
        i += 1
    raise ValueError("unrecognized callback boundary")


def fixed_scan(body):
    if body.count("httpclient.DoHttpRequest(") != 1:
        return None
    uri = re.search(r'^\s*uri\s*:=\s*("(?:[^"\\]|\\.)*")\s*$', body, re.M)
    method = re.search(r"httpclient.New(Get|Post)RequestConfig\(uri\)", body)
    checks = re.findall(r'strings.Contains\(resp\.(?:Utf8Html|RawBody),\s*("(?:[^"\\]|\\.)*")\)', body)
    returns = re.findall(r"return ([^\n]+)", body)
    if not uri or not method or not checks or len(returns) != 2 or returns[-1].strip() != "false":
        return None
    expression = returns[0]
    # No permissive translation of unknown callback expressions.
    expression = re.sub(r'strings.Contains\(resp\.(?:Utf8Html|RawBody),\s*"(?:[^"\\]|\\.)*"\)', "CHECK", expression)
    expression = re.sub(r"resp.StatusCode\s*==\s*\d+", "CHECK", expression)
    if not re.fullmatch(r"\s*CHECK(?:\s*&&\s*CHECK)*\s*", expression):
        return None
    data = ""
    data_lines = re.findall(r"^\s*cfg.Data\s*=\s*(.+)$", body, re.M)
    if data_lines:
        if len(data_lines) != 1 or not re.fullmatch(r'"(?:[^"\\]|\\.)*"', data_lines[0].strip()):
            return None
        data = literal(data_lines[0].strip())
    headers = {literal(k): literal(v) for k, v in re.findall(
        r'cfg.Header.Store\(("(?:[^"\\]|\\.)*"),\s*("(?:[^"\\]|\\.)*")\)', body)}
    conditions = []
    status = re.search(r"resp.StatusCode\s*==\s*(\d+)", body)
    if status:
        conditions.append({"type": "item", "variable": "$code", "operation": "==", "value": status[1]})
    conditions.extend({"type": "item", "variable": "$body", "operation": "contains", "value": literal(x)} for x in checks)
    return ["AND", {"Request": {"method": method[1].upper(), "uri": literal(uri[1]),
            "header": headers, "data": data, "data_type": "text", "follow_redirect": False},
            "ResponseTest": {"type": "group", "operation": "AND", "checks": conditions}}]


def main():
    inventory = json.loads((CUMO / "docs/reference/goby-windows-inventory.json").read_text())
    metadata = {row["source"]: row for row in inventory["examples"] if row["kind"] == "go_source"}
    overlays, records = {}, []
    for p in sorted((ROOT / "goby/golib/exploits/user").glob("*.go")):
        raw = p.read_bytes()
        text = raw.decode("utf-8", errors="replace")
        source = str(p.relative_to(ROOT))
        meta = metadata[source]
        scan, exploit = callback(text, "exp"), callback(text, "expResult")
        steps = fixed_scan(scan) if scan else None
        functions = sorted(set(re.findall(r"([A-Za-z_]\w*\.[A-Za-z_]\w*)\s*\(", (scan or "") + (exploit or ""))))
        imports = re.findall(r'"([^"\n]+)"', text.split("func ")[0])
        phases = {}
        scan_problems, exploit_problems = [], []
        if scan is None:
            phases["scan"] = "dsl_registration_no_native_scan_override"
        elif steps:
            phases["scan"] = "fixed_http_callback_translated_to_typed_rust_generator_input"
        else:
            phases["scan"] = "native_scan_callback_not_translated"
            if "godclient." in scan or "godclent." in scan:
                scan_problems.append("requires original godclient out-of-band callback registration/polling; source also contains invalid uri ：= and godclent identifier")
            if "Set-Cookie" in scan:
                scan_problems.append("multi-stage login plus Set-Cookie propagation and conditional authenticated command request")
            if 'Header.Store("Cookie", )' in scan:
                scan_problems.append("supplied Go source is syntactically invalid: missing Cookie argument")
            if "RandomHexString" in scan and not ("godclient." in scan or "godclent." in scan):
                scan_problems.append("randomized file upload/write plus derived follow-up request and cleanup; original request count/response extraction not represented by fixed callback adapter")
            if "regexp.MustCompile" in scan:
                scan_problems.append("response regex extraction selects generated upload path; source slice/index semantics require explicit staged adapter")
            if "test_cmd.txt" in scan:
                scan_problems.append("state-changing command writes web-root file and verifies it in a second conditional request")
            if not scan_problems:
                scan_problems.append("callback contains dynamic control flow or source expressions outside exact one-request HTTP/status/contains translation")
        if exploit is None:
            phases["exploit"] = "dsl_registration_no_native_exploit_override"
        elif not re.search(r"\b(?:httpclient\.|godclient\.|ss.Params|expResult.Success\s*=)", exploit):
            phases["exploit"] = "source_callback_noop_returns_input_result"
            exploit_problems.append("original exploit callback returns input ExploitResult without success or a request; no successful exploit behavior exists to port")
        else:
            phases["exploit"] = "native_exploit_callback_not_translated"
            params = sorted(set(re.findall(r'ss.Params\["([^"\n]+)"\]', exploit)))
            if params:
                exploit_problems.append("dynamic exploit parameters: " + ", ".join(params))
            for marker, reason in [
                ("godclient.", "requires original godclient reverse-shell/session/key infrastructure"),
                ("regexp.MustCompile", "regex response extraction with Go capture/index/replacement behavior"),
                ("strings.Replace", "parameter insertion and command output extraction require a staged callback adapter"),
                ("QueryEscape", "Go query escaping of runtime exploit parameter"),
                ("EncodeToString", "runtime binary/base64 payload construction"),
                ("fmt.Sprintf", "runtime parameterized request construction/output formatting"),
                ("RandomHexString", "randomized file/identifier generation and state-changing follow-up requests"),
            ]:
                if marker in exploit:
                    exploit_problems.append(reason)
            if not exploit_problems:
                exploit_problems.append("original callback performs HTTP exploit actions outside typed DSL; exact source operation list recorded")
        record = {"source": source, "sha256": hashlib.sha256(raw).hexdigest(), "catalog_index": meta.get("catalog_index"),
                  "name": meta["name"], "phases": phases, "native_scan_required": scan is not None,
                  "native_exploit_required": exploit is not None, "scan_problems": scan_problems,
                  "exploit_problems": exploit_problems, "imports": imports, "operation_functions": functions,
                  "scan_callback_sha256": hashlib.sha256(scan.encode()).hexdigest() if scan is not None else None,
                  "exploit_callback_sha256": hashlib.sha256(exploit.encode()).hexdigest() if exploit is not None else None,
                  "validation": "source-only translation; original callback never executed"}
        if steps:
            record["scan_steps"] = steps
        records.append(record)
        if record["catalog_index"] is not None:
            key = str(record["catalog_index"])
            if key in overlays:
                raise ValueError("multiple Go callbacks share one catalog object: manual merge required")
            overlays[key] = {k: v for k, v in record.items() if k not in ("catalog_index", "imports", "operation_functions")}
    target = CUMO / "resources/goby-go-callback-overrides.json"
    target.write_text(json.dumps(overlays, ensure_ascii=False, indent=2) + "\n")
    counts = {"go_sources": len(records), "fixed_scan_callbacks": sum("scan_steps" in r for r in records),
              "nil_scan_wrappers": sum(not r["native_scan_required"] for r in records),
              "untranslated_scan_callbacks": sum(bool(r["scan_problems"]) for r in records),
              "native_exploit_callbacks": sum(r["native_exploit_required"] for r in records)}
    (CUMO / "docs/reference/goby-go-callback-analysis.json").write_text(json.dumps(
        {"summary": counts, "examples": records}, ensure_ascii=False, indent=2) + "\n")
    generate_rust_tests(records)
    print(json.dumps(counts, indent=2))


def generate_rust_tests(records):
    """Expected HTTP details and status/body semantics are fixed from source."""
    code = ["// Generated source-derived callback fixtures. No network or target code execution.",
            "use crate::poc::{self, Phase, Response};", ""]
    q = lambda s: 'r####"' + s + '"####'
    for record in records:
        if "scan_steps" not in record:
            continue
        index = record["catalog_index"]
        step = record["scan_steps"][1]
        request = step["Request"]
        checks = step["ResponseTest"]["checks"]
        status = next((int(c["value"]) for c in checks if c["variable"] == "$code"), None)
        markers = [c["value"] for c in checks if c["variable"] == "$body"]
        body = "\n".join(markers)
        data_hash = list(hashlib.sha256(request["data"].encode()).digest())
        code.extend(["#[test]", f"fn callback_{index:04d}_preserves_exact_request_and_response_predicate() {{",
                     f"    let rule = poc::rule({index}).unwrap();",
                     "    assert!(poc::preflight(rule, Phase::Scan).is_empty());",
                     "    let requests = poc::plan(rule, Phase::Scan).unwrap();",
                     "    assert_eq!(requests.len(), 1);",
                     f"    assert_eq!(requests[0].method, {q(request['method'])});",
                     f"    assert_eq!(requests[0].uri, {q(request['uri'])});",
                     "    assert!(!requests[0].follow_redirect);",
                     "    let mut actual_headers = requests[0].headers.clone(); actual_headers.sort();",
                     "    assert_eq!(actual_headers, vec![" + ", ".join(
                         f"({q(k)}.to_string(), {q(v)}.to_string())" for k, v in sorted(request["header"].items())) + "]);",
                     f"    assert_eq!(crate::digest::sha256(requests[0].data.as_bytes()), {data_hash!r});",
                     "    let good = Response {", f"        code: {status or 418}, body: {q(body)}.into(), head: String::new()", "    };",
                     "    assert!(poc::evaluate(rule, Phase::Scan, std::slice::from_ref(&good)).unwrap());",
                     '    let bad_body = Response { body: "unrelated controlled fixture".into(), ..good.clone() };',
                     "    assert!(!poc::evaluate(rule, Phase::Scan, &[bad_body]).unwrap());"])
        if status:
            code.extend([f"    let bad_status = Response {{ code: {404 if status != 404 else 200}, ..good }};",
                         "    assert!(!poc::evaluate(rule, Phase::Scan, &[bad_status]).unwrap());"])
        else:
            code.extend(["    let different_status = Response { code: 503, ..good };",
                         "    assert!(poc::evaluate(rule, Phase::Scan, &[different_status]).unwrap());"])
        code.extend(["}", ""])
    (CUMO / "src/poc_callback_tests.rs").write_text("\n".join(code))


if __name__ == "__main__":
    main()
