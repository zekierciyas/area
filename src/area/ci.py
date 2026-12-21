"""`area ci`: a scan for pipelines. No questions, a severity gate, optional SARIF."""
from __future__ import annotations

import argparse
import os
import sys
from typing import Any, Dict, List

from .report import render_sarif
from .scan_cmd import _default_output
from .scan_cmd import execute as scan_execute

SEV = ["critical", "high", "medium", "low"]


def gate(scan: Dict[str, Any], fail_on: str, min_confidence: float = 0.0) -> List[Dict[str, Any]]:
    """Findings that fail the gate: at or above the severity, confident enough, not inconclusive.
    Accepted risks were already moved out of the findings by the baseline."""
    limit = SEV.index(fail_on)
    return [f for f in scan["findings"]
            if f["severity"] in SEV and SEV.index(f["severity"]) <= limit and not f.get("inconclusive")
            and f["confidence"] >= min_confidence]


def execute(args: argparse.Namespace) -> int:
    if not args.authorized:
        print("error: Ownership or written test permission for the target is required. Confirm it, then pass "
              "--authorized.", file=sys.stderr)
        return 2
    if not 0.0 <= args.min_confidence <= 1.0:
        print("error: --min-confidence must be between 0 and 1", file=sys.stderr)
        return 2
    args.output = args.output or _default_output(args.target)
    args.yes = True
    args.progress = None
    cap: Dict[str, Any] = {}
    code = scan_execute(args, "ci", capture=cap)
    if code != 0:
        return code
    scan = cap["scan"]
    if args.sarif:
        os.makedirs(os.path.dirname(os.path.abspath(args.sarif)), exist_ok=True)
        with open(args.sarif, "w", encoding="utf-8") as f:
            f.write(render_sarif(scan))
        print("wrote " + args.sarif, file=sys.stderr)
    bad = gate(scan, args.fail_on, args.min_confidence)
    if bad:
        print("\nci: FAIL. %d finding(s) at %s or worse:" % (len(bad), args.fail_on), file=sys.stderr)
        for f in sorted(bad, key=lambda f: (SEV.index(f["severity"]), f["id"])):
            print("  %-8s %s  %s" % (f["severity"].upper(), f["id"], f["title"]), file=sys.stderr)
        return 1
    print("\nci: pass. No finding at %s or worse." % args.fail_on, file=sys.stderr)
    return 0

