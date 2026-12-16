#!/usr/bin/env python3
"""Scan your own real apps and write a summary that stays the same when nothing changed.

    python3 scripts/real_world_check.py app.apk lib.aar --level deep --out out/real
    python3 scripts/real_world_check.py app.apk --level deep --save tests/fixtures/real
    python3 scripts/real_world_check.py app.apk --level deep --check tests/fixtures/real
    python3 scripts/real_world_check.py app.apk --level deep --review out/review
    python3 scripts/real_world_check.py --precision out/review

Only scan what you own or are allowed to test: passing a target here is the authorization.

The summary holds, per target, the name, SHA-256, kind, both scores and the sorted list of findings
(rule id, file, line, severity, tier). It has no timestamps, paths or timings, so two runs on the same
build are byte for byte equal. `--save` keeps it as a regression fixture once you have reviewed the
findings by hand (the confirmed ones). `--check` runs again and exits 1 on any difference: a finding
that appeared, one that went away, or a changed score. Review each difference before you accept it
with `--save`.

`--review DIR` writes one sheet per target (Markdown): every finding with its evidence, flow path and an
empty verdict line. Mark each with `true`, `false` or `unclear` after `Verdict:`. `--precision DIR` reads
the marked sheets and prints precision per rule family and for high and critical findings (phase 21: the
goal is 80 % on high and critical, and a rule family under 50 % moves to `possible`). Unclear and unmarked
findings are left out of the precision figure and counted on their own.
"""
from __future__ import annotations

import argparse
import json
import os
import re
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


VERDICTS = ("true", "false", "unclear")


def review_sheet(scan_doc: Dict[str, Any]) -> str:
    """A sheet the reviewer marks by hand. The finding id and a number identify each entry."""
    prov = scan_doc["provenance"]
    lines = ["# Review: %s" % prov["artifact_name"], "",
             "SHA-256: %s" % prov["artifact_sha256"], "",
             "Write `true`, `false` or `unclear` after each `Verdict:`. true = the weakness is real and the rating fair.", ""]
    items = sorted((f for f in scan_doc["findings"] if not f.get("inconclusive")),
                   key=lambda f: (SEV.index(f["severity"]), f["id"], f["evidence"]["file"],
                                  f["evidence"].get("line") or 0))
    for n, f in enumerate(items, 1):
        ev = f["evidence"]
        lines += ["## %d. %s [%s] %s" % (n, f["id"], f["severity"], f["title"]), "",
                  "Where: %s%s" % (ev["file"], (":%s" % ev["line"]) if ev.get("line") else ""),
                  "Confidence: %s, tier: %s" % (f.get("confidence"), f.get("tier", "")), "",
                  "```", (ev.get("snippet") or "")[:600], "```"]
        for i, st in enumerate(f.get("flow") or [], 1):
            lines.append("- step %d %s %s:%s `%s`" % (i, st.get("role", ""), st.get("file", ""), st.get("line", ""),
                                                      (st.get("code") or st.get("note") or "")[:120]))
        lines += ["", "Verdict: ", "Note: ", ""]
    return "\n".join(lines)


SEV = ["critical", "high", "medium", "low", "info"]


def read_sheet(text: str) -> List[Dict[str, str]]:
    """The marked entries of one sheet: id, severity and verdict (empty when not marked)."""
    out, cur = [], None
    for ln in text.splitlines():
        m = re.match(r"## \d+\. (\S+) \[(\w+)\]", ln)
        if m:
            cur = {"id": m.group(1), "severity": m.group(2), "verdict": ""}
            out.append(cur)
        elif cur is not None and ln.startswith("Verdict:"):
            v = ln.split(":", 1)[1].strip().strip("`").lower()
            cur["verdict"] = v if v in VERDICTS else ""
    return out


def family(rule_id: str) -> str:
    """AREA-ELEC-015 -> AREA-ELEC, REA-CRY-001 -> REA-CRY."""
    return rule_id.rsplit("-", 1)[0]


def precision(entries: List[Dict[str, str]]) -> Dict[str, Any]:
    def rate(rows):
        t = sum(r["verdict"] == "true" for r in rows)
        f = sum(r["verdict"] == "false" for r in rows)
        return {"true": t, "false": f, "precision": round(100.0 * t / (t + f), 1) if t + f else None}
    fams: Dict[str, List[Dict[str, str]]] = {}
    for e in entries:
        fams.setdefault(family(e["id"]), []).append(e)
    high = [e for e in entries if e["severity"] in ("critical", "high")]
    return {"high_critical": rate(high), "all": rate(entries),
            "families": {k: rate(v) for k, v in sorted(fams.items())},
            "unclear": sum(e["verdict"] == "unclear" for e in entries),
            "unmarked": sum(e["verdict"] == "" for e in entries)}


def print_precision(folder: str) -> int:
    entries: List[Dict[str, str]] = []
    for fn in sorted(os.listdir(folder)):
        if fn.endswith(".review.md"):
            with open(os.path.join(folder, fn), encoding="utf-8") as f:
                entries += read_sheet(f.read())
    if not entries:
        print("no review sheets in %s" % folder)
        return 2
    p = precision(entries)
    hc = p["high_critical"]
    print("high and critical: %s (true %d, false %d; goal 80)" % (
        "n/a" if hc["precision"] is None else "%s %%" % hc["precision"], hc["true"], hc["false"]))
    for k, r in p["families"].items():
        if r["precision"] is not None:
            print("  %-14s %5.1f %%  (true %d, false %d)%s" % (k, r["precision"], r["true"], r["false"],
                  "  -> move to possible" if r["precision"] < 50 else ""))
    print("unclear %d, unmarked %d" % (p["unclear"], p["unmarked"]))
    return 0


def fixture_path(folder: str, name: str) -> str:
    return os.path.join(folder, os.path.splitext(name)[0] + ".summary.json")


def main(argv: List[str]) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("targets", nargs="*")
    ap.add_argument("--level", default="deep", choices=("quick", "standard", "deep"))
    ap.add_argument("--out", help="write the summaries here")
    ap.add_argument("--save", metavar="DIR", help="keep the summaries as regression fixtures")
    ap.add_argument("--check", metavar="DIR", help="compare with saved fixtures, exit 1 on a difference")
    ap.add_argument("--review", metavar="DIR", help="write one review sheet per target")
    ap.add_argument("--precision", metavar="DIR", help="read marked sheets and print precision, scans nothing")
    args = ap.parse_args(argv)
    if args.precision:
        return print_precision(args.precision)
    if not args.targets:
        ap.error("give at least one target, or --precision DIR")
    bad = 0
    for t in args.targets:
        doc = scan(t, args.level)
        s = summarize(doc)
        if args.review:
            os.makedirs(args.review, exist_ok=True)
            with open(os.path.join(args.review, os.path.splitext(s["name"])[0] + ".review.md"), "w",
                      encoding="utf-8") as f:
                f.write(review_sheet(doc))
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
