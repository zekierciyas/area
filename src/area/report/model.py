"""Format-neutral report model.

build_blocks() turns scan JSON into a list of blocks. Each renderer (Markdown, HTML, DOCX,
PDF) only maps blocks to its format, so content never differs between formats.

Block kinds (tuples):
  ("title", text)  ("h2", text)  ("h3", text)  ("h4", text)  ("p", text)
  ("lines", [text, ...])            short lines kept apart (metadata)
  ("table", header, rows)           rows: lists of strings
  ("ul", [text, ...])
  ("code", text)
  ("score", {overall, grade, coverage, cap, deps: {score, grade, status}})
  ("categories", [row, ...])        row: {label, weight, score, status, findings}
  ("finding", finding_dict)         renderers may style it, or call finding_blocks()
Inline markup allowed in text: **bold** and `code`.
"""
from __future__ import annotations

import re
from typing import Any, Dict, List, Tuple

from ..compliance import controls_for, matrix, uncovered_groups

Block = Tuple[Any, ...]

SEV_ORDER = ["critical", "high", "medium", "low", "info"]
CAT_TITLES = {
    "obfuscation": "Obfuscation",
    "anti_tamper": "Anti-tamper",
    "anti_debug": "Anti-debug and anti-hook",
    "secrets": "Secrets and keys",
    "network": "Network security",
    "storage": "Data storage",
    "exposure": "Exposed surface",
    "third_party": "Third-party code",
}
AUDIENCES = ("developer", "executive", "reviewer")
TOP_RISKS = 5


def sev_rank(f: Dict[str, Any]) -> int:
    return SEV_ORDER.index(f["severity"])


def _cap_text(subject: str, sc: Dict[str, Any]) -> str:
    how = ("a %s finding with confidence of at least 80%%" if sc["cap_confident"]
           else "a %s finding with confidence below 80%%, which caps less hard than a confirmed one")
    return "%s is capped at %d because of %s." % (subject, sc["cap_at"], how % sc["cap"])


def blind_text(b: Dict[str, Any]) -> str:
    """Why a clean result on obfuscated code is not a clean result."""
    pct = int(round((b.get("readable") or 0) * 100))
    s = ("**Names are unreadable** (%d%% of class and method names are readable), so %d rule(s) that decide "
         "from names could not run: %s. Their silence is not a clean result." % (
             pct, len(b["rules"]), ", ".join(b["rules"])))
    if b.get("partly"):
        s += " %d more read names as well as values and may miss cases." % len(b["partly"])
    if b.get("applied"):
        s += " The score is capped at %d for that reason." % b["cap"]
    s += (" Pass the build's mapping file to restore the names (`--mapping mapping.txt`)."
          if b.get("rules") else "")
    return s


def finding_blocks(f: Dict[str, Any]) -> List[Block]:
    """Plain expansion of one finding, used by every non-HTML renderer."""
    ev = f["evidence"]
    meta = ["Severity: **%s**" % f["severity"], "Attacker effort: %s" % f["attacker_effort"],
            "Fix effort: %s" % f["effort"], "Confidence: %d%%" % int(f["confidence"] * 100)]
    controls = controls_for(f)
    if controls:
        meta.append("MASVS: %s" % ", ".join(controls))
    out: List[Block] = [("h4", "%s `%s`" % (f["title"], f["id"])), ("p", " | ".join(meta)),
                        ("p", "**Evidence** (`%s`):" % ev["file"]), ("code", ev["snippet"])]
    if ev.get("limitations"):
        out.append(("p", "Limitation: %s" % ev["limitations"]))
    out.append(("p", "**Impact:** %s" % f["impact"]))
    out.append(("p", "**Fix:** %s" % f["fix"]["summary"]))
    if f["fix"].get("code"):
        out.append(("code", f["fix"]["code"]))
    return out


def _cat_status(c: Dict[str, Any]) -> str:
    if c["assessed"]:
        return str(c["score"])
    return "inconclusive" if c.get("inconclusive") else "not assessed"


def build_blocks(scan: Dict[str, Any], audience: str = "developer") -> List[Block]:
    if audience not in AUDIENCES:
        raise ValueError("audience must be one of: %s" % ", ".join(AUDIENCES))
    if audience == "reviewer":
        from .full import build_reviewer_blocks

        return build_reviewer_blocks(scan)
    prov, sc = scan["provenance"], scan["score"]
    findings: List[Dict[str, Any]] = scan["findings"]
    B: List[Block] = [("title", "Reverse-Engineering Resistance Report")]

    B.append(("lines", [
        "**Target:** %s" % prov["artifact_name"],
        "**Type:** %s" % prov["kind"],
        "**SHA-256:** `%s`" % prov["artifact_sha256"],
        "**Scanned:** %s" % prov["scan_timestamp"],
        "**Analysis mode:** %s" % prov["analysis_mode"],
        "**Tool version:** area %s (scoring v%s)" % (prov["area_version"], sc["scoring_version"]),
    ]))

    B.append(("h2", "Summary"))
    dep = sc["dependencies"]
    dep_status = ("not assessed" if not dep["assessed"] and not dep["inconclusive"] else
                  "inconclusive" if dep["inconclusive"] else "assessed")
    if sc["overall"] is None:
        B.append(("p", "No RE-resistance category could be assessed, so there is no score."))
    else:
        B.append(("score", {"overall": sc["overall"], "grade": sc["grade"],
                            "coverage": sc["coverage"], "cap": sc["cap"],
                            "deps": {"score": dep["score"], "grade": dep["grade"],
                                     "status": dep_status}}))
        B.append(("p", "Overall score is the RE resistance score: how hard the target is to reverse "
                       "engineer or tamper with. Coverage: %d%% of its weight was assessed. It "
                       "covers only assessed categories." % sc["coverage"]))
        if sc["cap"]:
            B.append(("p", _cap_text("The RE resistance score", sc)))
        if sc.get("blind"):
            B.append(("p", blind_text(sc["blind"])))
    if dep["score"] is None:
        B.append(("p", "Dependency risk: %s. %s" % (dep_status, (
            "The declared dependencies were not checked against a vulnerability database."
            if dep_status == "inconclusive" else "No dependency check ran."))))
    else:
        B.append(("p", "**Dependency risk: grade %s (%d / 100).** Known vulnerabilities and unpinned "
                       "versions in what the target depends on. It is separate from the RE "
                       "resistance score." % (dep["grade"], dep["score"])))
        if dep["cap"]:
            B.append(("p", _cap_text("The dependency risk score", dep)))
    if prov["analysis_mode"] == "builtin":
        B.append(("p", "**Analysis depth: built-in static checks only.** REA deep analysis (decompiled "
                       "code, call tracing, verification of heuristic findings) was not run. This "
                       "is not a comprehensive audit."))
    counts = {s: sum(1 for f in findings if f["severity"] == s) for s in SEV_ORDER}
    B.append(("p", "Findings: " + ", ".join("%d %s" % (counts[s], s) for s in SEV_ORDER)))

    B.append(("h2", "Categories"))
    B.append(("categories", [
        {"label": CAT_TITLES.get(k, k),
         "weight": c["weight"] if c["weight"] is not None else "-", "score": c["score"],
         "status": _cat_status(c), "findings": c["findings"]}
        for k, c in sc["categories"].items()]))

    if audience == "executive":
        risky = sorted((f for f in findings if sev_rank(f) <= 2 and not f.get("inconclusive")),
                       key=lambda f: (sev_rank(f), f["id"]))[:TOP_RISKS]
        if risky:
            B.append(("h2", "Top risks"))
            B.append(("ul", ["**%s** %s: %s" % (f["severity"].upper(), f["title"],
                                                f["fix"]["summary"]) for f in risky]))

    quick = [f for f in findings if f["effort"] == "S" and sev_rank(f) <= 2]
    if quick:
        B.append(("h2", "Quick wins"))
        B.append(("p", "Small fixes with medium or higher severity. Do these first."))
        B.append(("ul", ["**%s** `%s` (%s): %s" % (f["severity"].upper(), f["id"], f["title"],
                                                  f["fix"]["summary"])
                         for f in sorted(quick, key=lambda f: (sev_rank(f), f["id"]))]))

    if audience == "developer":
        B.append(("h2", "Findings by category"))
        for key in sc["categories"]:
            group = sorted((f for f in findings if f["category"] == key),
                           key=lambda f: (sev_rank(f), f["id"]))
            if group:
                B.append(("h3", CAT_TITLES.get(key, key)))
                B.extend(("finding", f) for f in group)

    accepted = scan.get("accepted") or []
    if accepted:
        B.append(("h2", "Accepted risks"))
        B.append(("p", "These findings were accepted through a baseline. They are not part of "
                       "the score. Review them before the expiry date."))
        B.append(("table", ["Id", "Severity", "Title", "Reason", "Expires"],
                  [[a["id"], a["severity"], a["title"], a["reason"], a.get("expires") or "never"]
                   for a in accepted]))

    rows = matrix(scan)
    B.append(("h2", "MASVS coverage"))
    B.append(("p", "OWASP MASVS v2 controls that area checks. \"No findings\" is not a pass: "
                   "the checks are heuristics. Groups area does not check: %s."
              % ", ".join(uncovered_groups())))
    B.append(("table", ["Control", "Status", "Findings"],
              [[r["control"], r["status"], ", ".join(r["findings"]) or "-"] for r in rows]))

    B.append(("h2", "Scope and limitations"))
    items = ["Checks run: %s." % (", ".join(prov["enabled_checks"]) or "none")]
    missing = [CAT_TITLES.get(k, k) for k, c in sc["categories"].items()
               if not c["assessed"] and not c.get("inconclusive")]
    if missing:
        items.append("Not assessed: %s." % ", ".join(missing))
    unclear = [CAT_TITLES.get(k, k) for k, c in sc["categories"].items() if c.get("inconclusive")]
    if unclear:
        items.append("Inconclusive, left out of the score: %s. See the info findings."
                     % ", ".join(unclear))
    if prov["analysis_mode"] == "builtin":
        items.append("Built-in static checks only. REA deep analysis (decompilation, call "
                     "graphs) was not used.")
    else:
        n = sum(1 for f in findings if f.get("source") == "rea")
        items.append("Hybrid analysis: built-in checks plus REA deep analysis (%d REA "
                     "finding(s))." % n)
    refuted = scan.get("refuted") or []
    if refuted:
        items.append("False positives removed after REA verification: %s." % ", ".join(
            "%s (%s)" % (r["id"], r["reason"]) for r in refuted))
    if accepted:
        items.append("%d accepted risk(s) are excluded from the score." % len(accepted))
    items.append("String and name heuristics can miss protections that are packed or encrypted, "
                 "and can flag placeholders. Confidence is shown per finding.")
    items.append("Secret values are masked in this report.")
    B.append(("ul", items))
    return B


_INLINE = re.compile(r"(\*\*.+?\*\*|`[^`]+`)")


def inline_runs(text: str) -> List[Tuple[str, str]]:
    """Split text into (segment, style) runs. style: '', 'b' or 'c'."""
    runs: List[Tuple[str, str]] = []
    for part in _INLINE.split(text):
        if not part:
            continue
        if part.startswith("**") and part.endswith("**") and len(part) > 4:
            runs.append((part[2:-2], "b"))
        elif part.startswith("`") and part.endswith("`") and len(part) > 2:
            runs.append((part[1:-1], "c"))
        else:
            runs.append((part, ""))
    return runs


def plain(text: str) -> str:
    return "".join(seg for seg, _ in inline_runs(text))
