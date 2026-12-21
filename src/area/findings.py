"""`area findings`: filter, sort and print the findings of a scan."""
from __future__ import annotations

import shutil
from typing import Any, Dict, List, Optional

from .compliance import controls_for
from .ui import Term

SEV = ["critical", "high", "medium", "low", "info"]
STYLE = {"critical": "red", "high": "orange", "medium": "amber", "low": "blue", "info": "gray"}
EFFORT = {"S": 0, "M": 1, "L": 2}
SORTS = ("severity", "effort", "confidence", "id")


def select(findings: List[Dict[str, Any]], severity: Optional[str] = None, category: Optional[str] = None,
           masvs: Optional[str] = None, source: Optional[str] = None, show_all: bool = False
           ) -> List[Dict[str, Any]]:
    out = []
    for f in findings:
        if not show_all and (f["severity"] == "info" or f.get("inconclusive")):
            continue
        if severity and SEV.index(f["severity"]) > SEV.index(severity):
            continue
        if category and f["category"] != category:
            continue
        if source and f.get("source", "area") != source:
            continue
        if masvs and not any(masvs.upper() in c for c in controls_for(f)):
            continue
        out.append(f)
    return out


def sort_findings(findings: List[Dict[str, Any]], key: str = "severity") -> List[Dict[str, Any]]:
    if key == "effort":
        return sorted(findings, key=lambda f: (EFFORT.get(f["effort"], 3), SEV.index(f["severity"]), f["id"]))
    if key == "confidence":
        return sorted(findings, key=lambda f: (-f["confidence"], SEV.index(f["severity"]), f["id"]))
    if key == "id":
        return sorted(findings, key=lambda f: f["id"])
    return sorted(findings, key=lambda f: (SEV.index(f["severity"]), EFFORT.get(f["effort"], 3), f["id"]))


def render(findings: List[Dict[str, Any]], total: int, t: Term, width: Optional[int] = None) -> None:
    width = width or shutil.get_terminal_size((100, 20)).columns
    if not findings:
        t.write("No findings match. (%d in the scan; info and inconclusive are hidden unless --all.)" % total)
        return
    idw = max(len(f["id"]) for f in findings)
    catw = max(len(f["category"]) for f in findings)
    title_w = max(20, width - (9 + idw + catw + 14))
    t.write(t.c("%-8s %-*s %-*s %-5s %s  %s" % ("SEV", idw, "ID", catw, "CATEGORY", "CONF", "FIX", "TITLE"), "gray"))
    for f in findings:
        title = f["title"] if len(f["title"]) <= title_w else f["title"][:title_w - 1] + "…"
        t.write("%s %-*s %-*s %4d%% %-3s %s" % (
            t.c("%-8s" % f["severity"].upper(), STYLE[f["severity"]], "bold"), idw, f["id"], catw,
            f["category"], int(f["confidence"] * 100), f["effort"], title))
    t.write()
    t.write(t.c("%d of %d finding(s) shown.  area explain <id>  |  area fix <scan.json> <id>" % (
        len(findings), total), "gray"))
