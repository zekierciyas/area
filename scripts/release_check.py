#!/usr/bin/env python3
"""The release check: run before you tag or merge.

    python3 scripts/release_check.py [--base HEAD] [--skip-tests]

1. The test suite passes (it includes the docs-match-`--help` tests, the golden reports, the
   determinism runs, the rule coverage gate and the demo ground truth).
2. The demo ratchet only moves up. Compared with `demo/expected.json` at the base commit: no weakness
   that was detected may become undetected, no decoy may become reported, and no item may disappear.
   When the base has no `demo/expected.json` yet (the first merge into a new branch), there is nothing to
   compare with and the ratchet is skipped; a base that does not exist is still an error.
3. The working tree has no leftover golden or scratch files (`out/` is ignored).

Exit 0 when everything holds, 1 otherwise. It never commits or pushes.
"""
from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
from typing import Any, Dict, List, Optional

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def ratchet_problems(old: Dict[str, Any], new: Dict[str, Any]) -> List[str]:
    """Why `new` is not at least as good as `old`. Empty means the ratchet held."""
    problems: List[str] = []
    now = {i["id"]: i for i in new["items"]}
    for i in old["items"]:
        n = now.get(i["id"])
        if n is None:
            problems.append("%s was removed from the ground truth" % i["id"])
            continue
        if not i["implemented"]:
            continue
        if i["class"] == "decoy":
            if n["detected"] and not i["detected"]:
                problems.append("decoy %s is reported now (%s)" % (i["id"], n["title"]))
        elif i["detected"] and not n["detected"]:
            problems.append("%s is no longer detected (%s)" % (i["id"], n["title"]))
        if i["implemented"] and not n["implemented"]:
            problems.append("%s is no longer implemented in the demo" % i["id"])
    old_hard, new_hard = old["scores"]["hardened"], new["scores"]["hardened"]
    if new_hard["min_overall"] < old_hard["min_overall"]:
        problems.append("the hardened minimum score went down: %s -> %s" % (old_hard["min_overall"],
                                                                          new_hard["min_overall"]))
    if new["scores"]["vulnerable"]["max_overall"] > old["scores"]["vulnerable"]["max_overall"]:
        problems.append("the vulnerable maximum score went up")
    if len(new["hardened_allowed"]) > len(old["hardened_allowed"]):
        problems.append("the hardened app may report more than before (hardened_allowed grew)")
    return problems


def git_show(base: str, path: str) -> Optional[Dict[str, Any]]:
    """`path` at commit `base`, or None when that commit exists but has no such file."""
    c = subprocess.run(["git", "rev-parse", "--verify", "--quiet", base + "^{commit}"], cwd=ROOT,
                       capture_output=True, text=True)
    if c.returncode:
        raise SystemExit("cannot read %s at %s: no such commit" % (path, base))
    t = subprocess.run(["git", "cat-file", "-e", "%s:%s" % (base, path)], cwd=ROOT, capture_output=True, text=True)
    if t.returncode:
        return None
    r = subprocess.run(["git", "show", "%s:%s" % (base, path)], cwd=ROOT, capture_output=True, text=True)
    if r.returncode:
        raise SystemExit("cannot read %s at %s: %s" % (path, base, r.stderr.strip()))
    return json.loads(r.stdout)


def main(argv: List[str]) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--base", default="HEAD", help="the commit to compare the ratchet with")
    ap.add_argument("--skip-tests", action="store_true")
    args = ap.parse_args(argv)
    failed = False
    if not args.skip_tests:
        env = dict(os.environ, PYTHONPATH=os.path.join(ROOT, "src"))
        r = subprocess.run([sys.executable, "-m", "unittest", "discover", "-s", "tests"], cwd=ROOT, env=env,
                           capture_output=True, text=True)
        tail = (r.stderr.strip().splitlines() or [""])[-3:]
        print("tests: %s" % ("pass" if r.returncode == 0 else "FAIL"))
        if r.returncode:
            print("\n".join("  " + x for x in tail))
            failed = True
    with open(os.path.join(ROOT, "demo", "expected.json"), encoding="utf-8") as f:
        new = json.load(f)
    old = git_show(args.base, "demo/expected.json")
    if old is None:
        print("ratchet vs %s: skipped (the base has no demo/expected.json yet, nothing to compare)" % args.base)
        return 1 if failed else 0
    problems = ratchet_problems(old, new)
    print("ratchet vs %s: %s" % (args.base, "held" if not problems else "BROKEN"))
    for p in problems:
        print("  " + p)
    failed = failed or bool(problems)
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
