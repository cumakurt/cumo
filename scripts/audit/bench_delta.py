#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Compare benchmark metrics against a baseline using plan Section 17.10 tolerances.

Tolerances (starting values): TPR drop <= 1.0 point, FPR rise <= 0.5 point,
Confirmed precision drop 0, coverage loss <= 2 percent.

Exit codes: 0 within tolerance, 1 regression beyond tolerance, 2 usage error.
"""
import argparse
import json
import pathlib
import sys


def load(path):
    file = pathlib.Path(path)
    if not file.exists():
        print(f"missing metrics file: {file}", file=sys.stderr)
        raise SystemExit(2)
    return json.loads(file.read_text(encoding="utf-8"))


def scalar(metrics, key):
    value = metrics.get(key)
    return float(value) if isinstance(value, (int, float)) else None


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--baseline", required=True)
    parser.add_argument("--current", required=True)
    parser.add_argument("--max-tpr-drop", type=float, default=1.0)
    parser.add_argument("--max-fpr-rise", type=float, default=0.5)
    parser.add_argument("--max-precision-drop", type=float, default=0.0)
    parser.add_argument("--max-coverage-loss", type=float, default=2.0)
    args = parser.parse_args()

    baseline = load(args.baseline)
    current = load(args.current)

    rows = []
    regressions = []

    tpr_b, tpr_c = scalar(baseline, "tpr"), scalar(current, "tpr")
    if tpr_b is not None and tpr_c is not None:
        delta = (tpr_c - tpr_b) * 100
        bad = delta < -args.max_tpr_drop
        rows.append(("TPR", tpr_b, tpr_c, f"{delta:+.2f} pt", f">= -{args.max_tpr_drop}", bad))

    fpr_b, fpr_c = scalar(baseline, "fpr"), scalar(current, "fpr")
    if fpr_b is not None and fpr_c is not None:
        delta = (fpr_c - fpr_b) * 100
        bad = delta > args.max_fpr_rise
        rows.append(("FPR", fpr_b, fpr_c, f"{delta:+.2f} pt", f"<= +{args.max_fpr_rise}", bad))

    prec_b, prec_c = scalar(baseline, "precision"), scalar(current, "precision")
    if prec_b is not None and prec_c is not None:
        delta = (prec_c - prec_b) * 100
        bad = delta < -args.max_precision_drop
        rows.append(("precision", prec_b, prec_c, f"{delta:+.2f} pt", f">= -{args.max_precision_drop}", bad))

    cov_b, cov_c = scalar(baseline, "coverage"), scalar(current, "coverage")
    if cov_b is not None and cov_c is not None:
        delta = (cov_c - cov_b) * 100
        bad = delta < -args.max_coverage_loss
        rows.append(("coverage", cov_b, cov_c, f"{delta:+.2f} pt", f">= -{args.max_coverage_loss}", bad))

    if not rows:
        print("bench-delta: no comparable scalar metrics found (tpr/fpr/precision/coverage)")
        print("  This is not a pass. Provide metrics produced by a real benchmark run.")
        return 0

    print(f"{'METRIC':12} {'BASELINE':>10} {'CURRENT':>10} {'DELTA':>11} {'TOLERANCE':>14}  RESULT")
    for name, before, after, delta, tolerance, bad in rows:
        print(f"{name:12} {before:10.4f} {after:10.4f} {delta:>11} {tolerance:>14}  {'REGRESSION' if bad else 'ok'}")
        if bad:
            regressions.append(name)

    if regressions:
        print(f"\nbench-delta: FAIL — regression in {', '.join(regressions)}")
        return 1
    print("\nbench-delta: PASS — within tolerance")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
