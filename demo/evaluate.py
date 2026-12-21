"""Compare an area result for a demo APK with the ground truth in expected.json."""
import json
import os
from typing import Any, Dict, List

HERE = os.path.dirname(os.path.abspath(__file__))


def load_expected() -> Dict[str, Any]:
    with open(os.path.join(HERE, "expected.json"), encoding="utf-8") as f:
        return json.load(f)


def _text(f: Dict[str, Any], decoy: bool = False) -> str:
    snippet = f["evidence"]["snippet"]
    if decoy:       # "also: ... (info)" says a place was seen and rated as a note, not as a finding
        snippet = "\n".join(ln for ln in snippet.split("\n")
                            if not (ln.startswith("also: ") and ln.endswith("(info)")))
    return f["evidence"]["file"] + "\n" + snippet


def detection(findings: List[Dict[str, Any]], item: Dict[str, Any]) -> bool:
    """Does any finding report this item? Inconclusive findings never count."""
    for f in findings:
        if f.get("inconclusive"):
            continue
        if item["rules"] and f["id"] not in item["rules"]:
            continue
        if item["needles"] and not any(n in _text(f, item["class"] == "decoy") for n in item["needles"]):
            continue
        if item["rules"] or item["needles"]:
            return True
    return False


def evaluate_vulnerable(scan: Dict[str, Any], expected: Dict[str, Any]) -> List[Dict[str, Any]]:
    rows = []
    for item in expected["items"]:
        if not item["implemented"]:
            continue
        actual = detection(scan["findings"], item)
        rows.append({"id": item["id"], "title": item["title"], "class": item["class"],
                     "expected": item["detected"], "actual": actual,
                     "ok": actual == item["detected"]})
    return rows


def evaluate_hardened(scan: Dict[str, Any], expected: Dict[str, Any]) -> List[str]:
    """Problems with the hardened variant. An empty list means it behaves as the ground truth says."""
    problems = []
    allowed = set(expected["hardened_allowed"])
    for f in scan["findings"]:
        if f["id"] in allowed:
            continue
        if f.get("inconclusive"):
            problems.append("inconclusive finding %s: %s" % (f["id"], f["title"]))
        elif f["severity"] != "info":
            problems.append("%s %s: %s" % (f["severity"], f["id"], f["title"]))
        else:
            problems.append("unexpected info finding %s: %s" % (f["id"], f["title"]))
    s, want = scan["score"], expected["scores"]["hardened"]
    if s["overall"] is None or s["overall"] < want["min_overall"] or s["grade"] != want["grade"]:
        problems.append("score %s %s, expected at least %d %s" % (s["overall"], s["grade"],
                                                               want["min_overall"], want["grade"]))
    if s["coverage"] < want["min_coverage"]:
        problems.append("coverage %d%%, expected at least %d%%" % (s["coverage"], want["min_coverage"]))
    return problems


def summarize(rows: List[Dict[str, Any]]) -> Dict[str, Any]:
    real = [r for r in rows if r["class"] != "decoy"]
    decoys = [r for r in rows if r["class"] == "decoy"]
    return {"real": len(real), "found": sum(1 for r in real if r["actual"]),
            "decoys": len(decoys), "false_alarms": sum(1 for r in decoys if r["actual"]),
            "mismatches": [r for r in rows if not r["ok"]]}


if __name__ == "__main__":
    import sys

    exp = load_expected()
    scan = json.load(open(sys.argv[1], encoding="utf-8"))
    kind = sys.argv[2] if len(sys.argv) > 2 else "vulnerable"
    if kind == "hardened":
        probs = evaluate_hardened(scan, exp)
        print("\n".join(probs) or "hardened variant matches the ground truth")
        sys.exit(1 if probs else 0)
    rows = evaluate_vulnerable(scan, exp)
    sm = summarize(rows)
    print("found %d of %d, false alarms %d of %d" % (sm["found"], sm["real"], sm["false_alarms"], sm["decoys"]))
    for r in sm["mismatches"]:
        print("MISMATCH %s %s: expected %s, got %s" % (r["id"], r["title"], r["expected"], r["actual"]))
    sys.exit(1 if sm["mismatches"] else 0)
