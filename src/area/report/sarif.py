"""SARIF 2.1.0 output, for GitHub code scanning and other tools that read SARIF."""
from __future__ import annotations

import json
from typing import Any, Dict, List

from .. import catalog
from ..compliance import controls_for

SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
LEVEL = {"critical": "error", "high": "error", "medium": "warning", "low": "note", "info": "note"}
SECURITY_SEVERITY = {"critical": "9.5", "high": "8.0", "medium": "5.5", "low": "3.0", "info": "0.5"}


def _uri(file: str) -> str:
    return file.replace(" ", "%20")


def render_sarif(scan: Dict[str, Any], audience: str = "developer") -> str:
    from .. import __version__

    rules: List[Dict[str, Any]] = []
    index: Dict[str, int] = {}
    results: List[Dict[str, Any]] = []

    def add(f: Dict[str, Any], suppressed: str = "") -> None:
        rid = f["id"]
        if rid not in index:
            entry = catalog.lookup(rid) or {}
            controls = controls_for(f)
            index[rid] = len(rules)
            rules.append({
                "id": rid, "name": rid.title().replace("-", ""),
                "shortDescription": {"text": f["title"]},
                "fullDescription": {"text": entry.get("why") or f.get("impact") or f["title"]},
                "help": {"text": (f.get("fix") or {}).get("summary", "") or entry.get("fix", f["title"])},
                "defaultConfiguration": {"level": LEVEL[f["severity"]]},
                "properties": {"category": f["category"],
                               "tags": ["security"] + controls + ["external/cwe/" + c.lower() for c in f.get("cwe", [])],
                               "security-severity": SECURITY_SEVERITY[f["severity"]]}})
        ev = f.get("evidence", {})
        region = {"startLine": ev["line"]} if isinstance(ev.get("line"), int) and ev["line"] > 0 else None
        loc = {"physicalLocation": dict({"artifactLocation": {"uri": _uri(ev.get("file", "unknown"))}},
                                        **({"region": region} if region else {}))}
        res: Dict[str, Any] = {
            "ruleId": rid, "ruleIndex": index[rid], "level": LEVEL[f["severity"]],
            "message": {"text": "%s: %s" % (f["title"], f.get("impact", ""))},
            "locations": [loc],
            "partialFingerprints": {"areaEvidence/v1": ev.get("id", "")},
            "properties": {"severity": f["severity"], "confidence": f.get("confidence"),
                           "fixEffort": f.get("effort"), "source": f.get("source", "area"),
                           "evidence": ev.get("snippet", "")[:500]}}
        if f.get("flow"):
            res["codeFlows"] = [{"threadFlows": [{"locations": [
                {"location": {
                    "physicalLocation": dict(
                        {"artifactLocation": {"uri": _uri(str(st.get("file", "unknown")))}},
                        **({"region": {"startLine": st["line"]}}
                           if isinstance(st.get("line"), int) and st["line"] > 0 else {})),
                    "message": {"text": "%s: %s" % (st.get("role", "step"), str(st.get("code", ""))[:200])}}}
                for st in f["flow"]]}]}]
        for k in ("basis", "tier", "likelihood", "cwe"):
            if f.get(k):
                res["properties"][k] = f[k]
        if suppressed:
            res["suppressions"] = [{"kind": "external", "justification": suppressed}]
        results.append(res)

    for f in scan["findings"]:
        if not f.get("inconclusive"):
            add(f)
    for a in scan.get("accepted") or []:
        add({"id": a["id"], "title": a["title"], "severity": a["severity"], "category": a["category"],
             "impact": "Accepted risk.", "fix": {}, "evidence": {"file": "baseline"}},
            suppressed=a["reason"])

    prov, sc = scan["provenance"], scan["score"]
    doc = {"$schema": SCHEMA, "version": "2.1.0", "runs": [{
        "tool": {"driver": {"name": "area", "version": __version__, "rules": rules}},
        "results": results,
        "properties": {"artifact": prov["artifact_name"], "sha256": prov["artifact_sha256"],
                       "analysisMode": prov["analysis_mode"], "scoringVersion": sc["scoring_version"],
                       "reResistance": sc["overall"], "reResistanceGrade": sc["grade"],
                       "dependencyRisk": sc["dependencies"]["score"],
                       "dependencyRiskGrade": sc["dependencies"]["grade"]}}]}
    return json.dumps(doc, indent=2, ensure_ascii=False) + "\n"
