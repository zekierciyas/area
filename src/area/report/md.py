"""Markdown report renderer."""
from __future__ import annotations

from typing import Any, Dict, List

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


def _sev_rank(f: Dict[str, Any]) -> int:
    return SEV_ORDER.index(f["severity"])


def _fence(text: str) -> str:
    return "```\n%s\n```" % text.replace("```", "'''")


def render_markdown(scan: Dict[str, Any]) -> str:
    prov = scan["provenance"]
    sc = scan["score"]
    findings: List[Dict[str, Any]] = scan["findings"]
    L: List[str] = []

    L.append("# Reverse-Engineering Resistance Report")
    L.append("")
    L.append("**Target:** %s  " % prov["artifact_name"])
    L.append("**Type:** %s  " % prov["kind"])
    L.append("**SHA-256:** `%s`  " % prov["artifact_sha256"])
    L.append("**Scanned:** %s  " % prov["scan_timestamp"])
    L.append("**Analysis mode:** %s  " % prov["analysis_mode"])
    L.append("**Tool version:** area %s (scoring v%s)" % (prov["area_version"], sc["scoring_version"]))
    L.append("")

    L.append("## Summary")
    L.append("")
    if sc["overall"] is None:
        L.append("No category could be assessed, so there is no score.")
    else:
        L.append("**Overall score: %d / 100 (grade %s)**" % (sc["overall"], sc["grade"]))
        L.append("")
        L.append("Coverage: %d%% of the scoring weight was assessed. The score covers only "
                 "assessed categories." % sc["coverage"])
        if sc["cap"]:
            L.append("")
            L.append("The score is capped because a %s finding exists." % sc["cap"])
    counts = {s: sum(1 for f in findings if f["severity"] == s) for s in SEV_ORDER}
    L.append("")
    L.append("Findings: " + ", ".join("%d %s" % (counts[s], s) for s in SEV_ORDER))
    L.append("")

    L.append("## Categories")
    L.append("")
    L.append("| Category | Weight | Score | Findings |")
    L.append("|---|---|---|---|")
    for key, c in sc["categories"].items():
        score = (str(c["score"]) if c["assessed"]
                 else "inconclusive" if c.get("inconclusive") else "not assessed")
        L.append("| %s | %d | %s | %d |" % (CAT_TITLES.get(key, key), c["weight"], score,
                                            c["findings"]))
    L.append("")

    quick = [f for f in findings if f["effort"] == "S" and _sev_rank(f) <= 2]
    if quick:
        L.append("## Quick wins")
        L.append("")
        L.append("Small fixes with medium or higher severity. Do these first.")
        L.append("")
        for f in sorted(quick, key=_sev_rank):
            L.append("- **%s** `%s` (%s): %s" % (f["severity"].upper(), f["id"], f["title"],
                                                f["fix"]["summary"]))
        L.append("")

    L.append("## Findings by category")
    for key in sc["categories"]:
        group = sorted((f for f in findings if f["category"] == key), key=_sev_rank)
        if not group:
            continue
        L.append("")
        L.append("### %s" % CAT_TITLES.get(key, key))
        for f in group:
            ev = f["evidence"]
            L.append("")
            L.append("#### %s `%s`" % (f["title"], f["id"]))
            L.append("")
            meta = ["Severity: **%s**" % f["severity"],
                    "Attacker effort: %s" % f["attacker_effort"],
                    "Fix effort: %s" % f["effort"],
                    "Confidence: %d%%" % int(f["confidence"] * 100)]
            if f.get("masvs"):
                meta.append("MASVS: %s" % f["masvs"])
            L.append(" | ".join(meta))
            L.append("")
            L.append("**Evidence** (`%s`):" % ev["file"])
            L.append("")
            L.append(_fence(ev["snippet"]))
            if ev.get("limitations"):
                L.append("")
                L.append("Limitation: %s" % ev["limitations"])
            L.append("")
            L.append("**Impact:** %s" % f["impact"])
            L.append("")
            L.append("**Fix:** %s" % f["fix"]["summary"])
            if f["fix"].get("code"):
                L.append("")
                L.append(_fence(f["fix"]["code"]))
    L.append("")

    L.append("## Scope and limitations")
    L.append("")
    L.append("- Checks run: %s." % (", ".join(prov["enabled_checks"]) or "none"))
    missing = [CAT_TITLES.get(k, k) for k, c in sc["categories"].items()
               if not c["assessed"] and not c.get("inconclusive")]
    if missing:
        L.append("- Not assessed: %s." % ", ".join(missing))
    unclear = [CAT_TITLES.get(k, k) for k, c in sc["categories"].items() if c.get("inconclusive")]
    if unclear:
        L.append("- Inconclusive, left out of the score: %s. See the info findings." %
                 ", ".join(unclear))
    if prov["analysis_mode"] == "builtin":
        L.append("- Built-in static checks only. REA deep analysis (decompilation, call "
                 "graphs) was not used.")
    else:
        n = sum(1 for f in findings if f.get("source") == "rea")
        L.append("- Hybrid analysis: built-in checks plus REA deep analysis (%d REA finding(s))."
                 % n)
    refuted = scan.get("refuted") or []
    if refuted:
        L.append("- False positives removed after REA verification: %s." % ", ".join(
            "%s (%s)" % (r["id"], r["reason"]) for r in refuted))
    L.append("- String and name heuristics can miss protections that are packed or "
             "encrypted, and can flag placeholders. Confidence is shown per finding.")
    L.append("- Secret values are masked in this report.")
    L.append("")
    return "\n".join(L)
