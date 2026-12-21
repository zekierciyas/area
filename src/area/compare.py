"""Compare two scans: which findings were fixed, added or changed, and how the score moved."""
from __future__ import annotations

from typing import Any, Dict, List, Optional, Tuple

SEV_ORDER = ["critical", "high", "medium", "low", "info"]
Key = Tuple[str, str]


def relevant(scan: Dict[str, Any]) -> Dict[Key, Dict[str, Any]]:
    """Findings that count for a comparison: not info, not inconclusive. Accepted risks stay
    in the set (marked accepted), so accepting a risk never looks like fixing it."""
    out = {(f["id"], f["category"]): f for f in scan["findings"]
           if f["severity"] != "info" and not f.get("inconclusive")}
    for a in scan.get("accepted") or []:
        out.setdefault((a["id"], a["category"]), {
            "id": a["id"], "category": a["category"], "severity": a["severity"],
            "title": a["title"], "accepted": True, "inconclusive": False, "source": "area"})
    return out


def compare(old: Dict[str, Any], new: Dict[str, Any]) -> Dict[str, Any]:
    o, n = relevant(old), relevant(new)
    fixed = [o[k] for k in sorted(o) if k not in n]
    added = [n[k] for k in sorted(n) if k not in o]
    both = [k for k in sorted(o) if k in n]
    changed = [{"id": k[0], "category": k[1], "old": o[k]["severity"], "new": n[k]["severity"],
                "title": n[k]["title"]} for k in both if o[k]["severity"] != n[k]["severity"]]
    persisting = [n[k] for k in both if o[k]["severity"] == n[k]["severity"]]

    os_, ns = old["score"], new["score"]
    delta: Optional[int] = None
    if os_["overall"] is not None and ns["overall"] is not None:
        delta = ns["overall"] - os_["overall"]
    od, nd = os_.get("dependencies", {}), ns.get("dependencies", {})
    dep_delta: Optional[int] = None
    if od.get("score") is not None and nd.get("score") is not None:
        dep_delta = nd["score"] - od["score"]
    cats: Dict[str, Optional[int]] = {}
    for c, nv in ns["categories"].items():
        ov = os_["categories"].get(c, {})
        both_scored = ov.get("assessed") and nv["assessed"]
        cats[c] = nv["score"] - ov["score"] if both_scored else None

    caveats: List[str] = []
    op, np_ = old["provenance"], new["provenance"]
    if op["artifact_sha256"] == np_["artifact_sha256"]:
        caveats.append("The target is byte-identical to the old one. Nothing was rebuilt.")
    if op["kind"] != np_["kind"]:
        caveats.append("Target types differ (%s vs %s)." % (op["kind"], np_["kind"]))
    if os_["scoring_version"] != ns["scoring_version"]:
        caveats.append("Scoring versions differ (%s vs %s). Scores are not comparable."
                       % (os_["scoring_version"], ns["scoring_version"]))
    if os_["coverage"] != ns["coverage"]:
        caveats.append("Coverage differs (%d%% vs %d%%). The overall score compares different "
                       "category sets." % (os_["coverage"], ns["coverage"]))
    if op["analysis_mode"] != np_["analysis_mode"]:
        caveats.append("Analysis modes differ (%s vs %s)." % (op["analysis_mode"],
                                                              np_["analysis_mode"]))
    lost = sorted(c for c, v in os_["categories"].items()
                  if v["assessed"] and not ns["categories"][c]["assessed"])
    if lost:
        caveats.append("Categories assessed before but not now: %s. Their fixes cannot be "
                       "confirmed." % ", ".join(lost))

    serious_new = [f for f in added if f["severity"] in ("critical", "high")]
    escalated = [c for c in changed if SEV_ORDER.index(c["new"]) < SEV_ORDER.index(c["old"])]
    regression = bool((delta is not None and delta < 0) or (dep_delta is not None and dep_delta < 0)
                      or serious_new or escalated)
    return {
        "score": {"old": os_["overall"], "new": ns["overall"], "delta": delta,
                  "old_grade": os_["grade"], "new_grade": ns["grade"],
                  "categories": cats,
                  "dependencies": {"old": od.get("score"), "new": nd.get("score"),
                                   "delta": dep_delta, "old_grade": od.get("grade", "N/A"),
                                   "new_grade": nd.get("grade", "N/A")}},
        "fixed": fixed, "new": added, "persisting": persisting, "changed": changed,
        "caveats": caveats, "regression": regression,
    }


def _arrow(delta: Optional[int]) -> str:
    return "n/a" if delta is None else "%+d" % delta


def render_diff(d: Dict[str, Any], old_name: str = "old", new_name: str = "new") -> str:
    s = d["score"]
    L = ["# Scan comparison", "", "Old: %s  " % old_name, "New: %s" % new_name, "",
         "## Score", "",
         "RE resistance: %s (%s) to %s (%s), change %s" % (
             s["old"], s["old_grade"], s["new"], s["new_grade"], _arrow(s["delta"])),
         "", "Dependency risk: %s (%s) to %s (%s), change %s" % (
             s["dependencies"]["old"], s["dependencies"]["old_grade"], s["dependencies"]["new"],
             s["dependencies"]["new_grade"], _arrow(s["dependencies"]["delta"])), "",
         "| Category | Change |", "|---|---|"]
    for c, v in s["categories"].items():
        L.append("| %s | %s |" % (c, _arrow(v)))
    L.append("")

    def section(title: str, items: List[str]) -> None:
        L.append("## %s (%d)" % (title, len(items)))
        L.append("")
        L.extend(items or ["None."])
        L.append("")

    fmt = lambda f: "- **%s** `%s` %s%s" % (  # noqa: E731
        f["severity"].upper(), f["id"], f["title"], " (accepted)" if f.get("accepted") else "")
    section("Fixed", [fmt(f) for f in d["fixed"]])
    section("New", [fmt(f) for f in d["new"]])
    section("Severity changed", ["- `%s` %s: %s to %s" % (c["id"], c["title"], c["old"], c["new"])
                                 for c in d["changed"]])
    section("Still open", [fmt(f) for f in d["persisting"]])
    if d["caveats"]:
        L += ["## Caveats", ""] + ["- " + c for c in d["caveats"]] + [""]
    L.append("Result: %s" % ("regression" if d["regression"] else "no regression"))
    return "\n".join(L) + "\n"
