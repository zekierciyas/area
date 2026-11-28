#!/usr/bin/env python3
"""Scan your own real apps and write a summary that stays the same when nothing changed.

    python3 scripts/real_world_check.py app.apk lib.aar --level deep --out out/real
    python3 scripts/real_world_check.py app.apk --level deep --save tests/fixtures/real
    python3 scripts/real_world_check.py app.apk --level deep --check tests/fixtures/real

Only scan what you own or are allowed to test: passing a target here is the authorization.

The summary holds, per target, the name, SHA-256, kind, both scores and the sorted list of findings
(rule id, file, line, severity, tier). It has no timestamps, paths or timings, so two runs on the same
build are byte for byte equal. `--save` keeps it as a regression fixture once you have reviewed the
findings by hand (the confirmed ones). `--check` runs again and exits 1 on any difference: a finding
that appeared, one that went away, or a changed score. Review each difference before you accept it
with `--save`.
"""
from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import tempfile
from typing import Any, Dict, List, Tuple

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def scan(target: str, level: str) -> Dict[str, Any]:
    with tempfile.TemporaryDirectory() as d:
        out = os.path.join(d, "scan.json")
        env = dict(os.environ, PYTHONPATH=os.path.join(ROOT, "src"))
        r = subprocess.run([sys.executable, "-m", "area", "scan", target, "--level", level, "--authorized",
                            "-o", out], env=env, capture_output=True, text=True)
        if not os.path.exists(out):
            raise SystemExit("scan of %s failed:\n%s" % (target, (r.stderr or r.stdout)[-800:]))
        with open(out, encoding="utf-8") as f:
            return json.load(f)


def summarize(scan_doc: Dict[str, Any]) -> Dict[str, Any]:
    prov, sc = scan_doc["provenance"], scan_doc["score"]
    findings = sorted(
        ({"id": f["id"], "severity": f["severity"], "tier": f.get("tier", ""),
          "file": os.path.basename(f["evidence"]["file"].split("!")[0]) if f["evidence"]["file"] else "",
          "line": f["evidence"].get("line")} for f in scan_doc["findings"] if not f.get("inconclusive")),
        key=lambda x: (x["id"], x["file"], x["line"] or 0))
    return {"name": prov["artifact_name"], "sha256": prov["artifact_sha256"], "kind": prov["kind"],
            "level": (scan_doc.get("method") or {}).get("level", ""),
            "resistance": {"score": sc["overall"], "grade": sc["grade"], "coverage": sc["coverage"]},
            "dependencies": {"score": sc["dependencies"]["score"], "grade": sc["dependencies"]["grade"]},
            "findings": findings}


def diff(old: Dict[str, Any], new: Dict[str, Any]) -> List[str]:
    out: List[str] = []
    if old["sha256"] != new["sha256"]:
        out.append("the build changed (SHA-256 differs); findings below may be real changes")
    for k in ("resistance", "dependencies", "kind", "level"):
        if old[k] != new[k]:
            out.append("%s: %s -> %s" % (k, old[k], new[k]))
    key = lambda f: json.dumps(f, sort_keys=True)  # noqa: E731
    a, b = {key(f) for f in old["findings"]}, {key(f) for f in new["findings"]}
    out += ["gone: %s" % x for x in sorted(a - b)]
    out += ["new:  %s" % x for x in sorted(b - a)]
    return out


def fixture_path(folder: str, name: str) -> str:
    return os.path.join(folder, os.path.splitext(name)[0] + ".summary.json")


def main(argv: List[str]) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("targets", nargs="+")
    ap.add_argument("--level", default="deep", choices=("quick", "standard", "deep"))
    ap.add_argument("--out", help="write the summaries here")
    ap.add_argument("--save", metavar="DIR", help="keep the summaries as regression fixtures")
    ap.add_argument("--check", metavar="DIR", help="compare with saved fixtures, exit 1 on a difference")
    args = ap.parse_args(argv)
    bad = 0
    for t in args.targets:
        s = summarize(scan(t, args.level))
        text = json.dumps(s, indent=2, sort_keys=True) + "\n"
        print("%s: resistance %s %s, %d finding(s)" % (s["name"], s["resistance"]["score"],
                                                       s["resistance"]["grade"], len(s["findings"])))
        for folder, label in ((args.out, "out"), (args.save, "save")):
            if folder:
                os.makedirs(folder, exist_ok=True)
                with open(fixture_path(folder, s["name"]), "w", encoding="utf-8") as f:
                    f.write(text)
        if args.check:
            p = fixture_path(args.check, s["name"])
            if not os.path.exists(p):
                print("  no fixture yet: %s" % p)
                bad += 1
                continue
            with open(p, encoding="utf-8") as f:
                changes = diff(json.load(f), s)
            for c in changes:
                print("  " + c)
            bad += bool(changes)
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
