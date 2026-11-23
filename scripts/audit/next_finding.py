#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Report the next audit finding to work on, ordered by plan Section 17.4.

Order: Wave 0 infrastructure is out of scope here; then priority P0..P3,
then lifecycle status (reopened > open > fix_in_progress > needs_human),
then dependency count, then id.

Read-only. Exits 0 with a recommendation, or 3 when nothing is actionable.
"""
import json
import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parents[2]
FINDINGS = ROOT / "docs" / "audit" / "findings.json"

OPEN_STATES = {"open", "triaged", "fix_in_progress", "reopened", "needs_human", "fix_proposed", "verifying"}
# Most actionable first: a fix_proposed record only needs independent
# verification, while needs_human is waiting on a product/owner decision.
STATE_RANK = {
    "reopened": 0,
    "fix_proposed": 1,
    "verifying": 1,
    "open": 2,
    "triaged": 3,
    "fix_in_progress": 4,
    "blocked": 5,
    "needs_human": 6,
}
PRIORITY_RANK = {"P0": 0, "P1": 1, "P2": 2, "P3": 3}


def load():
    if not FINDINGS.exists():
        print(f"missing {FINDINGS}", file=sys.stderr)
        raise SystemExit(2)
    return json.loads(FINDINGS.read_text(encoding="utf-8"))


def state_of(finding):
    return finding.get("lifecycle", {}).get("status", finding.get("status", "open"))


def actionable(findings):
    known = {f["id"] for f in findings}
    closed = {"verified_closed", "wont_fix"}
    out = []
    for f in findings:
        state = state_of(f)
        if state in closed:
            continue
        deps = [d for d in f.get("depends_on", []) if d in known]
        blocked_by = [
            d for d in deps
            if state_of(next(x for x in findings if x["id"] == d)) not in closed
        ]
        out.append((f, state, blocked_by))
    return out


def main():
    findings = load()["findings"]
    rows = actionable(findings)
    if not rows:
        print("no actionable findings; every record is verified_closed or wont_fix")
        return 0

    def key(row):
        f, state, blocked = row
        return (
            PRIORITY_RANK.get(f.get("priority", "P3"), 9),
            1 if blocked else 0,
            STATE_RANK.get(state, 9),
            len(blocked),
            f["id"],
        )

    rows.sort(key=key)
    print(f"{len(rows)} actionable finding(s)\n")
    print(f"{'ID':10} {'PRI':3} {'STATE':16} {'DEPENDS_ON':22} TITLE")
    for f, state, blocked in rows[:15]:
        deps = ",".join(blocked) if blocked else "-"
        print(f"{f['id']:10} {f.get('priority','?'):3} {state:16} {deps:22} {f.get('title','')[:52]}")
    f, state, blocked = rows[0]
    print(f"\nNEXT: {f['id']} ({f.get('priority')}, {state})")
    if blocked:
        print(f"  blocked by: {', '.join(blocked)}")
    level = f.get("automation_level", "B")
    print(f"  automation level: {level}" + ("  (protected path: human approval required)" if level in {"B", "C"} else ""))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
