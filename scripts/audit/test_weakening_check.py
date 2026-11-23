#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Detect test weakening in the working tree or a commit range.

Plan Section 17.11 forbids silently relaxing tests: deleted assertions, new
skip/ignore markers, loosened thresholds, removed test functions.

Usage:
  test_weakening_check.py [--base REF] [--staged] [--allow FILE ...]

Exits 0 when clean, 1 when weakening is detected (needs human approval),
2 on usage or environment error.
"""
import argparse
import re
import subprocess
import sys

SKIP_PATTERNS = [
    (re.compile(r"^\+\s*#\[ignore\]"), "new #[ignore] on a Rust test"),
    (re.compile(r"^\+\s*#\[ignore\s*="), "new conditional #[ignore]"),
    (re.compile(r"^\+\s*(?:it|test|describe)\.(?:skip|only)\b"), "JS skipped/only test"),
    (re.compile(r"^\+\s*(?:test|it)\.todo\b"), "JS todo test"),
    (re.compile(r"^\+\s*@unittest\.skip"), "Python skipped test"),
    (re.compile(r"^\+\s*pytest\.mark\.(?:skip|xfail)"), "pytest skip/xfail"),
]
ASSERT_PATTERN = re.compile(r"assert|expect\(|should_panic|assert_eq|assert_ne|\.unwrap_err\(")
TEST_FN = re.compile(r"^\-\s*(?:#\[test\]|fn\s+([a-zA-Z0-9_]+)\s*\(|(?:it|test|describe)\()")
THRESHOLD = re.compile(
    r"^\-\s*.*(?:max_|min_|threshold|tolerance|p95|budget).*(?:\d)", re.IGNORECASE
)
CODE_SUFFIXES = (".rs", ".js", ".cjs", ".mjs", ".py", ".ts")


def git(*args):
    return subprocess.run(
        ["git", *args], capture_output=True, text=True, check=False
    )


def diff_text(base, staged, paths):
    tail = ["-U0"]
    if paths:
        tail += ["--", *paths]
    if staged:
        return git("diff", "--cached", *tail).stdout
    if base:
        return git("diff", f"{base}...HEAD", *tail).stdout
    return git("diff", *tail).stdout


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--base", default=None)
    parser.add_argument("--staged", action="store_true")
    parser.add_argument("--allow", nargs="*", default=[])
    parser.add_argument(
        "--paths",
        nargs="*",
        default=[],
        help="restrict the analysis to these pathspecs (useful to isolate an audit-only delta)",
    )
    args = parser.parse_args()

    if git("rev-parse", "--git-dir").returncode != 0:
        print("not a git repository", file=sys.stderr)
        return 2

    diff = diff_text(args.base, args.staged, args.paths)
    if not diff.strip():
        print("test-weakening: no diff to analyse")
        return 0

    findings = []
    current_file = None
    removed_asserts_by_file = {}
    for line in diff.splitlines():
        if line.startswith("+++ b/"):
            current_file = line[6:]
            continue
        if line.startswith("--- a/"):
            continue
        if any(path in (current_file or "") for path in args.allow):
            continue
        for pattern, label in SKIP_PATTERNS:
            if pattern.match(line):
                findings.append((current_file, label, line.strip()[:110]))
        if line.startswith("-") and not line.startswith("---"):
            if ASSERT_PATTERN.search(line) and str(current_file).endswith(CODE_SUFFIXES):
                removed_asserts_by_file[current_file] = removed_asserts_by_file.get(current_file, 0) + 1
            if THRESHOLD.match(line) and str(current_file).endswith(CODE_SUFFIXES):
                findings.append((current_file, "threshold or budget constant changed/removed", line.strip()[:110]))
            if TEST_FN.match(line):
                findings.append((current_file, "test function or test attribute removed", line.strip()[:110]))

    if removed_asserts_by_file:
        findings.append(
            (
                ",".join(sorted(k for k in removed_asserts_by_file if k)),
                f"{sum(removed_asserts_by_file.values())} assertion line(s) removed",
                "review each removal for replacement coverage",
            )
        )

    if not findings:
        print("test-weakening: clean (no deleted assertions, no new skips, no loosened thresholds)")
        return 0

    print("test-weakening: POTENTIAL WEAKENING — human approval required before merge\n")
    for file, label, snippet in findings:
        print(f"  {file}: {label}\n      {snippet}")
    print(f"\n{len(findings)} item(s). Plan 17.11: weakening gates must not pass automatically.")
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
