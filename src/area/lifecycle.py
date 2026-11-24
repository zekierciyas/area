"""Fix guidance and fix verification."""
from __future__ import annotations

from typing import Any, Dict, List, Optional

from .compare import SEV_ORDER, compare, relevant

CHECK_HINTS = {
    "obfuscation": "Decompile the new build. Class and method names should be short or random, "
                   "and strings should not be readable in the output.",
    "anti_tamper": "Re-sign the build with a changed byte and run it. The app should detect the "
                   "change and refuse to continue.",
    "anti_debug": "Attach a debugger or hooking tool to the new build on a test device. The app "
                  "should detect it and react.",
    "secrets": "Search the new build for the old value. It must be gone, and the old credential "
               "must be rotated.",
    "network": "Route the new build through an intercepting proxy with a user CA. Requests "
               "should fail.",
    "storage": "Inspect the app's data and backup on a test device. The sensitive data should "
               "not be readable.",
    "exposure": "Rescan and confirm the entry point is gone or protected by a permission.",
    "third_party": "Check the dependency list of the new build for the upgraded version.",
}


def list_fixes(scan: Dict[str, Any]) -> str:
    """Priority list of findings with their ids, for choosing what to fix."""
    items = [f for f in scan["findings"] if f["severity"] != "info" and not f.get("inconclusive")]
    items.sort(key=lambda f: (SEV_ORDER.index(f["severity"]), f["effort"], f["id"]))
    L = ["# Findings to fix", "", "Highest severity first, quick fixes before large ones.", ""]
    for f in items:
        L.append("- `%s` **%s** (fix effort %s): %s" % (f["id"], f["severity"], f["effort"],
                                                       f["title"]))
    if not items:
        L.append("No open findings.")
    L += ["", "Run `area fix <scan.json> <id>` for the steps of one finding."]
    return "\n".join(L) + "\n"


def fix_text(scan: Dict[str, Any], ident: str) -> str:
    matches = [f for f in scan["findings"] if f["id"] == ident]
    if not matches:
        known = sorted({f["id"] for f in scan["findings"]})
        raise ValueError("no finding '%s'. Known ids: %s" % (ident, ", ".join(known) or "none"))
    L: List[str] = []
    for f in matches:
        ev = f["evidence"]
        L += ["# Fix %s: %s" % (f["id"], f["title"]), "",
              "Severity %s, fix effort %s, attacker effort %s." % (
                  f["severity"], f["effort"], f["attacker_effort"]),
              "", "## What was found", "", "In `%s`:" % ev["file"], "", "```", ev["snippet"], "```",
              "", "## Why it matters", "", f["impact"], "", "## Fix", "", f["fix"]["summary"]]
        if f["fix"].get("code"):
            L += ["", "```", f["fix"]["code"], "```"]
        L += ["", "## Verify", "",
              "1. Apply the change and rebuild the release artifact.",
              "2. Run `area verify <scan.json> <new-target> --authorized --ids %s`." % f["id"],
              "3. " + CHECK_HINTS.get(f["category"], "Confirm the finding is gone.")]
        if f.get("source") == "rea":
            L.append("4. This finding came from REA. `verify` cannot recheck it. Run the "
                     "matching task from `area playbook` again.")
        if ev.get("limitations"):
            L += ["", "Note: " + ev["limitations"]]
        L.append("")
    return "\n".join(L)


def verify(old: Dict[str, Any], new: Dict[str, Any],
           ids: Optional[List[str]] = None) -> Dict[str, Any]:
    old_rel, new_rel = relevant(old), relevant(new)
    if ids:
        missing = [i for i in ids if not any(k[0] == i for k in old_rel)]
        if missing:
            raise ValueError("not an open finding in the old scan: %s" % ", ".join(missing))
    chosen = {k: f for k, f in old_rel.items() if not ids or k[0] in ids}
    closed, still, accepted, unverifiable = [], [], [], []
    for k, f in sorted(chosen.items()):
        if f.get("source") == "rea":
            unverifiable.append(f)
        elif k not in new_rel:
            closed.append(f)
        elif new_rel[k].get("accepted"):
            accepted.append(new_rel[k])
        else:
            still.append(new_rel[k])
    d = compare(old, new)
    serious_new = [f for f in d["new"] if f["severity"] in ("critical", "high")]
    return {"closed": closed, "open": still, "accepted": accepted, "unverifiable": unverifiable,
            "new": d["new"], "serious_new": serious_new, "score": d["score"],
            "caveats": d["caveats"], "ok": not still and not serious_new}


def render_verify(v: Dict[str, Any]) -> str:
    s = v["score"]
    fmt = lambda f: "- **%s** `%s` %s" % (f["severity"].upper(), f["id"], f["title"])  # noqa: E731
    L = ["# Fix verification", "",
         "Score: %s (%s) to %s (%s)" % (s["old"], s["old_grade"], s["new"], s["new_grade"]), ""]

    def section(title: str, items: List[str]) -> None:
        L.extend(["## %s (%d)" % (title, len(items)), ""] + (items or ["None."]) + [""])

    section("Closed", [fmt(f) for f in v["closed"]])
    section("Still open", [fmt(f) for f in v["open"]])
    if v["accepted"]:
        section("Accepted through a baseline", [fmt(f) for f in v["accepted"]])
    if v["unverifiable"]:
        section("Needs a REA recheck", [fmt(f) for f in v["unverifiable"]])
    section("New findings", [fmt(f) for f in v["new"]])
    if v["caveats"]:
        L += ["## Caveats", ""] + ["- " + c for c in v["caveats"]] + [""]
    L.append("Result: %s" % ("all checked findings are closed" if v["ok"]
                             else "not verified: open findings or new serious findings remain"))
    return "\n".join(L) + "\n"
