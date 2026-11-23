#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Verify the scan audit log chain and query out-of-scope requests.

Plan Section 8.1 requires an append-only, hash-chained record of every
outbound request and a verifier that can prove "zero out-of-scope requests".

Format is the one produced by `src/audit_chain.rs::to_jsonl`: one JSON object
per line with `record`, `previous` and `hash`, where
`hash = sha256(previous || canonical(record))` and `canonical` uses
length-prefixed `name=len:value;` fields in a fixed order.

Exit codes:
  0 verified chain, zero out-of-scope requests
  1 chain broken, or out-of-scope requests found
  2 capability not wired yet / no input (this is the current state)
"""
import argparse
import hashlib
import json
import pathlib
import sys

FIELDS = [
    ("at", "at"),
    ("scan", "scan_id"),
    ("module", "module_id"),
    ("method", "method"),
    ("origin", "origin"),
    ("path", "path"),
    ("scope", "scope_decision"),
    ("status", "status"),
    ("bytes", "bytes"),
]


def canonical(record):
    parts = []
    for name, key in FIELDS:
        value = str(record[key])
        parts.append(f"{name}={len(value)}:{value};")
    return "".join(parts)


def digest(previous, payload):
    return hashlib.sha256((previous + payload).encode("utf-8")).hexdigest()


def verify_chain(records):
    previous = ""
    for index, entry in enumerate(records):
        if not isinstance(entry, dict) or "record" not in entry:
            return 1, f"record {index} is not a chained record"
        record = entry["record"]
        missing = [key for _, key in FIELDS if key not in record]
        if missing:
            return 1, f"record {index} missing fields: {', '.join(missing)}"
        if entry.get("previous", "") != previous:
            return 1, f"record {index} previous pointer mismatch (chain broken)"
        expected = digest(previous, canonical(record))
        if entry.get("hash") != expected:
            return 1, f"record {index} hash mismatch (chain broken)"
        previous = entry["hash"]
    return 0, f"{len(records)} records verified"


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--log", default=None, help="path to a JSONL audit log")
    args = parser.parse_args()

    if not args.log:
        print("audit-log-verify: UNAVAILABLE")
        print("  The hash-chain primitive exists (src/audit_chain.rs, 9 tests) but no")
        print("  request path appends to it yet, so there is no log to verify.")
        print("  Consequence: 'zero out-of-scope requests' still cannot be proven from an")
        print("  append-only record; today it is shown only by per-run fixture listeners.")
        print("  Tracked as E-07 / ET-05 / ET-06 in docs/audit/04-evidence-and-logging-report.md.")
        return 2

    path = pathlib.Path(args.log)
    if not path.exists():
        print(f"audit-log-verify: missing log file {path}", file=sys.stderr)
        return 2

    records = []
    for line_no, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        line = line.strip()
        if not line:
            continue
        try:
            records.append(json.loads(line))
        except json.JSONDecodeError as error:
            print(f"audit-log-verify: invalid JSON on line {line_no}: {error}", file=sys.stderr)
            return 1

    status, detail = verify_chain(records)
    if status:
        print(f"audit-log-verify: FAIL — {detail}")
        return 1

    out_of_scope = [
        (index, entry)
        for index, entry in enumerate(records)
        if entry["record"].get("scope_decision") != "allowed"
    ]
    print(f"audit-log-verify: PASS — {detail}; out-of-scope requests: {len(out_of_scope)}")
    for index, entry in out_of_scope[:10]:
        record = entry["record"]
        print(
            f"  #{index} {record['scope_decision']} {record['method']} "
            f"{record['origin']}{record['path']} module={record['module_id']}"
        )
    return 1 if out_of_scope else 0


if __name__ == "__main__":
    raise SystemExit(main())
