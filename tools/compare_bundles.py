"""
Cross-Backend Parity Comparison CLI for SixDegrees
==================================================
Compare two SixDegrees context bundles (e.g. IDA Pro vs Ghidra) and report
node-name Jaccard overlap, node-ID overlap, domain alignment, and schema errors.

Usage:
  python tools/compare_bundles.py <bundle_a.json> <bundle_b.json> [--json] [--min-jaccard 0.7]
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from typing import Any, Dict, List

_REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _REPO_ROOT and _REPO_ROOT not in sys.path:
    sys.path.insert(0, _REPO_ROOT)

from six_degrees_core import compare_bundles  # noqa: E402


def parse_args(argv: List[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        prog="compare_bundles.py",
        description="Compare two SixDegrees JSON bundles for cross-backend parity.",
    )
    parser.add_argument("bundle_a", help="Path to first SixDegrees bundle JSON.")
    parser.add_argument("bundle_b", help="Path to second SixDegrees bundle JSON.")
    parser.add_argument("--json", action="store_true", help="Emit comparison report as JSON.")
    parser.add_argument(
        "--min-jaccard",
        type=float,
        default=None,
        help="Fail (non-zero exit) if node_name_jaccard is below this threshold or schema errors exist.",
    )
    parser.add_argument(
        "--require-same-domain",
        action="store_true",
        help="Fail (non-zero exit) if top_domain_a != top_domain_b.",
    )
    return parser.parse_args(argv)


def _format_human_report(report: Dict[str, Any], path_a: str, path_b: str) -> str:
    lines = [
        "=== SixDegrees Cross-Backend Bundle Comparison ===",
        f"A: {path_a} ({report['node_count_a']} nodes, top={report['top_domain_a']})",
        f"B: {path_b} ({report['node_count_b']} nodes, top={report['top_domain_b']})",
        f"node_name_jaccard : {report['node_name_jaccard']:.4f}",
        f"node_id_jaccard   : {report['node_id_jaccard']:.4f}",
        f"same_top_domain   : {report['same_top_domain']}",
        f"top2_overlap      : {report['top2_overlap']}",
    ]
    probs = report.get("schema_problems", {})
    if probs.get("a") or probs.get("b"):
        lines.append(f"schema_problems.a : {probs.get('a')}")
        lines.append(f"schema_problems.b : {probs.get('b')}")
    if report.get("only_in_a"):
        lines.append(f"only_in_a         : {', '.join(report['only_in_a'][:10])}")
    if report.get("only_in_b"):
        lines.append(f"only_in_b         : {', '.join(report['only_in_b'][:10])}")
    return "\n".join(lines)


def main(argv: List[str] | None = None) -> int:
    args = parse_args(argv)
    with open(args.bundle_a, "r", encoding="utf-8") as fh:
        bundle_a = json.load(fh)
    with open(args.bundle_b, "r", encoding="utf-8") as fh:
        bundle_b = json.load(fh)

    report = compare_bundles(bundle_a, bundle_b)
    if args.json:
        print(json.dumps(report, indent=2))
    else:
        print(_format_human_report(report, args.bundle_a, args.bundle_b))

    probs = report.get("schema_problems", {})
    has_schema_errors = bool(probs.get("a") or probs.get("b"))
    failed = False
    if args.min_jaccard is not None:
        if has_schema_errors or report["node_name_jaccard"] < args.min_jaccard:
            failed = True
    if args.require_same_domain:
        if has_schema_errors or not report["same_top_domain"]:
            failed = True
    if has_schema_errors and args.min_jaccard is None and not args.require_same_domain:
        # Schema invalid bundles also fail cleanly
        failed = True
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
