#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Validate and apply finding lifecycle transitions in docs/audit/findings.json.

Plan Section 17.2 defines the state machine; this tool refuses invalid
transitions instead of silently rewriting history.

Usage:
  ledger_update.py --check
  ledger_update.py --set AUD-0014 --to verified_closed --by verifier --reason "..."

Exit codes: 0 ok, 1 invalid transition or bad record, 2 usage error.
"""
import argparse
import datetime
import json
import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parents[2]
FINDINGS = ROOT / "docs" / "audit" / "findings.json"

ALLOWED = {
    "open": {"triaged", "wont_fix"},
    "triaged": {"fix_in_progress", "needs_human", "wont_fix"},
    "fix_in_progress": {"fix_proposed", "blocked"},
    "fix_proposed": {"verifying", "reopened", "verified_closed"},
    "verifying": {"verified_closed", "reopened", "needs_human"},
    "blocked": {"needs_human", "triaged"},
    "needs_human": {"triaged", "wont_fix"},
    "reopened": {"fix_in_progress", "triaged"},
    "verified_closed": {"reopened"},
    "wont_fix": set(),
}


def load():
    return json.loads(FINDINGS.read_text(encoding="utf-8"))


def state_of(finding):
    return finding.get("lifecycle", {}).get("status", finding.get("status", "open"))


def check(data):
    problems = []
    ids = [f["id"] for f in data["findings"]]
    if len(ids) != len(set(ids)):
        problems.append("duplicate finding ids")
    for f in data["findings"]:
        state = state_of(f)
        if state not in ALLOWED:
            problems.append(f"{f['id']}: unknown state {state!r}")
        for dep in f.get("depends_on", []):
            if dep not in ids:
                problems.append(f"{f['id']}: depends_on unknown finding {dep}")
        verdict = f.get("verification", {}).get("verdict")
        if state == "verified_closed" and verdict != "PASS":
            problems.append(f"{f['id']}: verified_closed requires a PASS verdict (has {verdict!r})")
        if state == "verified_closed" and not f.get("verification", {}).get("package_ref"):
            problems.append(f"{f['id']}: verified_closed requires a verification package ref")
        if f.get("priority") not in {"P0", "P1", "P2", "P3"}:
            problems.append(f"{f['id']}: invalid priority {f.get('priority')!r}")
    return problems


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--check", action="store_true")
    parser.add_argument("--set")
    parser.add_argument("--to")
    parser.add_argument("--by", default="orchestrator")
    parser.add_argument("--reason", default="")
    args = parser.parse_args()

    data = load()
    problems = check(data)
    if problems:
        print("ledger: INVALID")
        for problem in problems:
            print(f"  - {problem}")
        if args.check or not args.set:
            return 1
    elif args.check or not args.set:
        counts = {}
        for f in data["findings"]:
            counts[state_of(f)] = counts.get(state_of(f), 0) + 1
        print(f"ledger: OK — {len(data['findings'])} findings; " + ", ".join(f"{k}={v}" for k, v in sorted(counts.items())))
        return 0

    if not args.to:
        print("--set requires --to", file=sys.stderr)
        return 2

    target = next((f for f in data["findings"] if f["id"] == args.set), None)
    if target is None:
        print(f"unknown finding {args.set}", file=sys.stderr)
        return 2

    current = state_of(target)
    if args.to not in ALLOWED.get(current, set()):
        print(f"invalid transition {current} -> {args.to} for {args.set}", file=sys.stderr)
        return 1
    if args.to == "verified_closed" and target.get("verification", {}).get("verdict") != "PASS":
        print("refusing verified_closed without a PASS verification verdict", file=sys.stderr)
        return 1

    today = datetime.date.today().isoformat()
    target.setdefault("lifecycle", {})["status"] = args.to
    target["status"] = args.to
    target["lifecycle"].setdefault("history", []).append(
        {"at": today, "from_status": current, "to_status": args.to, "by": args.by, "reason": args.reason}
    )
    data["last_updated"] = today
    FINDINGS.write_text(json.dumps(data, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(f"{args.set}: {current} -> {args.to} recorded")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
