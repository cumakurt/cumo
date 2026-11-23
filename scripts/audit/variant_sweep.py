#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Permanent guard-rule sweep (plan Section 17.5 F6/F7, 17.11).

Re-runs the invariant patterns that fixed audit findings depend on, across the
whole source tree, so a defect cannot silently reappear in another file.

This is audit tooling: read-only, never edits source.

Exit codes: 0 clean, 1 review required, 2 usage error.
"""
import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parents[2]
SRC = ROOT / "src"

SERIALIZER = re.compile(r"serde_json::to_value\((?:&)?task\b")
REDACTION = re.compile(r"redact_export_secrets")
REDACTION_WINDOW = 90


def rust_files():
    return sorted(SRC.rglob("*.rs"))


def test_module_line_starts(lines):
    """Line indexes that belong to a #[cfg(test)] module (including attribute)."""
    inside = set()
    pending = False
    depth = None
    for index, line in enumerate(lines):
        stripped = line.strip()
        if depth is None:
            if stripped.startswith("#[cfg(test)]"):
                pending = True
                inside.add(index)
            elif pending and stripped.startswith("mod "):
                depth = line.count("{") - line.count("}")
                inside.add(index)
                pending = False
            elif pending and stripped and not stripped.startswith("//"):
                pending = False
        else:
            inside.add(index)
            depth += line.count("{") - line.count("}")
            if depth <= 0:
                depth = None
    return inside


def sweep_serializers():
    """Whole-Task serialisation outside test code must redact the provider key."""
    problems = []
    reviewed = 0
    for file in rust_files():
        if "test" in file.name:
            continue
        lines = file.read_text(encoding="utf-8", errors="replace").splitlines()
        excluded = test_module_line_starts(lines)
        for index, line in enumerate(lines):
            if index in excluded or not SERIALIZER.search(line):
                continue
            reviewed += 1
            window = "\n".join(lines[index : index + REDACTION_WINDOW])
            if not REDACTION.search(window):
                problems.append(
                    f"{file.relative_to(ROOT)}:{index + 1} serialises a whole Task with no "
                    f"redact_export_secrets within {REDACTION_WINDOW} lines"
                )
    return reviewed, problems


def sweep_patterns():
    """Other invariants, expressed as (label, regex, files-to-scan, must_be_zero)."""
    checks = [
        (
            "canonicalisation duplicated outside policy",
            re.compile(r"fn\s+(comparison_path|prefix_folded)\b"),
            lambda f: "web_scanner/policy.rs" not in str(f).replace("\\", "/"),
            True,
        ),
        (
            "shell -c with interpolated input outside tests",
            re.compile(r'"-c",\s*format!|-c", &format!'),
            lambda f: "test" not in f.name,
            True,
        ),
        (
            "SAST suppression comments",
            re.compile(r"nosec|nosemgrep|eslint-disable|#\s*noqa"),
            lambda f: True,
            True,
        ),
        (
            "audit log hash chain (0 = capability absent, tracked E-07)",
            re.compile(r"hash_chain|prev_hash|audit_log_verify"),
            lambda f: True,
            False,
        ),
        (
            "deny-prefix case folding present",
            re.compile(r"fn\s+prefix_folded\b"),
            lambda f: f.name == "policy.rs",
            False,
        ),
    ]
    results = []
    for label, pattern, predicate, must_be_zero in checks:
        hits = []
        for file in rust_files():
            if not predicate(file):
                continue
            for index, line in enumerate(
                file.read_text(encoding="utf-8", errors="replace").splitlines()
            ):
                if pattern.search(line):
                    hits.append(f"{file.relative_to(ROOT)}:{index + 1}")
        results.append((label, hits, must_be_zero))
    return results


CURL_CALL = re.compile(r'Command::new\("curl"\)')
IS_TEST_FILE = re.compile(r"test", re.IGNORECASE)


def sweep_curl_disable():
    """AUD-0007: every curl invocation must start with --disable to suppress .curlrc."""
    problems = []
    reviewed = 0
    for file in rust_files():
        if IS_TEST_FILE.search(file.name):
            continue
        lines = file.read_text(encoding="utf-8", errors="replace").splitlines()
        excluded = test_module_line_starts(lines)
        for index, line in enumerate(lines):
            if index in excluded or not CURL_CALL.search(line):
                continue
            reviewed += 1
            window = "\n".join(lines[index : index + 6])
            # --disable must be the first flag passed to curl.
            match = re.search(r'\.args?\(\s*\[?\s*"([^"]+)"', window)
            first = match.group(1) if match else None
            if first != "--disable":
                problems.append(
                    f"{file.relative_to(ROOT)}:{index + 1} curl called without --disable as the "
                    f"first flag (found {first!r}); ambient .curlrc could add requests"
                )
    return reviewed, problems



# --- AUD-0016: browser contracts must not fall back to Playwright's bundled binary ---
UNDEFINED_EXECUTABLE = re.compile(r"executablePath\s*:\s*[^,}\n]*\|\|\s*undefined")
TESTS = ROOT / "tests"


def sweep_browser_executable():
    """Every browser contract must resolve an explicit Chromium (env override allowed)."""
    problems = []
    reviewed = 0
    if not TESTS.is_dir():
        return reviewed, problems
    for file in sorted(TESTS.glob("*.cjs")):
        lines = file.read_text(encoding="utf-8", errors="replace").splitlines()
        for index, line in enumerate(lines):
            if "chromium.launch" not in line and "executablePath" not in line:
                continue
            reviewed += 1
            if UNDEFINED_EXECUTABLE.search(line):
                problems.append(
                    f"{file.relative_to(ROOT)}:{index + 1} executablePath falls back to undefined, "
                    "which selects Playwright's bundled Chromium (no usable fonts here: AUD-0016)"
                )
    return reviewed, problems


# --- AUD-0004: the redactor must keep compound-key and prose-preservation coverage ---
SENSITIVE = SRC / "web_scanner" / "sensitive_evidence.rs"
REQUIRED_REDACTOR_TESTS = (
    "abbreviated_and_localised_credential_keys_are_redacted",
    "compound_keys_and_prose_are_handled_without_destroying_evidence",
)


def sweep_redactor_coverage():
    """Guard the two verifier-driven redactor requirements so they cannot silently regress."""
    problems = []
    if not SENSITIVE.exists():
        return problems
    text = SENSITIVE.read_text(encoding="utf-8", errors="replace")
    for name in REQUIRED_REDACTOR_TESTS:
        if f"fn {name}(" not in text:
            problems.append(f"{SENSITIVE.relative_to(ROOT)} lost the regression test {name} (AUD-0004)")
    match = re.search(r"SENSITIVE_KEY_FRAGMENTS:\s*\[&str;\s*(\d+)\]", text)
    if not match:
        problems.append(f"{SENSITIVE.relative_to(ROOT)} no longer declares a sized fragment array")
    elif int(match.group(1)) < 32:
        problems.append(
            f"{SENSITIVE.relative_to(ROOT)} fragment list shrank below the 32 entries required by two "
            "verifier rounds (AUD-0004)"
        )
    if "fn sensitive_key(" not in text:
        problems.append(f"{SENSITIVE.relative_to(ROOT)} lost sensitive_key (AUD-0004)")
    # The redactor moved from fragment-in-bytes search to an assignment-pattern
    # scanner during the AUD-0004 key-space sweep; guard the new shape.
    required_markers = [
        ("fn key_names_credential", "shared credential-key validator"),
        ("fn key_segments", "separator/camelCase normalisation"),
        ("fn redact_assignments", "assignment-pattern scanner"),
        ("fn starts_key_token", "word-boundary guard (shipping != pin)"),
        ("fn redact_pem_blocks", "inline PEM masking"),
        ("fn is_base64_token", "auth-scheme token shape test"),
    ]
    for marker, label in required_markers:
        if marker not in text:
            problems.append(f"{SENSITIVE.relative_to(ROOT)} lost {label} ({marker})")
    sweep_tests = SRC / "web_scanner" / "sensitive_evidence_sweep_tests.rs"
    if not sweep_tests.exists():
        problems.append(f"{sweep_tests.relative_to(ROOT)} is missing: the key-space sweep is the AUD-0004 bound")
    return problems


def main():
    if not SRC.is_dir():
        print(f"missing {SRC}", file=sys.stderr)
        return 2

    failed = False
    reviewed, problems = sweep_serializers()
    status = "clean" if not problems else f"{len(problems)} hit(s)"
    print(f"[sweep] {'whole-Task serializers (non-test), redacted':50} {reviewed} reviewed, {status}")
    for problem in problems:
        print(f"  {problem}")
        failed = True

    curl_reviewed, curl_problems = sweep_curl_disable()
    curl_status = "clean" if not curl_problems else f"{len(curl_problems)} hit(s)"
    print(f"[sweep] {'curl invocations prefixed with --disable':50} {curl_reviewed} reviewed, {curl_status}")
    for problem in curl_problems:
        print(f"  {problem}")
        failed = True

    browser_reviewed, browser_problems = sweep_browser_executable()
    browser_status = "clean" if not browser_problems else f"{len(browser_problems)} hit(s)"
    print(f"[sweep] {'browser contracts with explicit Chromium':50} {browser_reviewed} reviewed, {browser_status}")
    for problem in browser_problems:
        print(f"  {problem}")
        failed = True

    redactor_problems = sweep_redactor_coverage()
    redactor_status = "clean" if not redactor_problems else f"{len(redactor_problems)} hit(s)"
    print(f"[sweep] {'redactor compound-key/prose coverage':50} {redactor_status}")
    for problem in redactor_problems:
        print(f"  {problem}")
        failed = True

    for label, hits, must_be_zero in sweep_patterns():
        count = len(hits)
        if must_be_zero and count:
            print(f"[sweep] {label:50} {count} hit(s)")
            for hit in hits[:10]:
                print(f"  {hit}")
            failed = True
        else:
            extra = "" if must_be_zero else f" ({', '.join(hits[:4]) or 'none'})"
            print(f"[sweep] {label:50} {count}{extra}")

    if failed:
        print("[sweep] RESULT: review required")
        return 1
    print("[sweep] RESULT: clean")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
