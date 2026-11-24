"""Import findings and verdicts produced by an agent's REA deep analysis.

The agent runs REA (MCP or CLI), then writes a findings file. This module validates it,
masks secrets, applies verdicts on built-in findings and merges the rest into a scan.

File format::

    {
      "findings": [ {id, title, category, severity, evidence{file, snippet, line?},
                     impact, fix{summary, code?}, masvs?, attacker_effort?, effort?,
                     confidence?}, ... ],
      "verdicts": [ {id, status: "confirmed"|"refuted"|"context", note, basis?: "traced"|"pattern",
                   file?}, ... ],
      "coverage": ["third_party", ...]     # categories REA examined, even with no finding
    }
"""
from __future__ import annotations

import re
from typing import Any, Dict, List, Tuple

from .models import Category, Finding, ScanResult, Severity
from .checks.common import SECRET_RULES, mask

ID_RE = re.compile(r"^REA-[A-Z0-9]{2,12}-[0-9]{3}$")
EFFORTS = {"S", "M", "L"}
ATTACKER = {"minutes", "hours", "days"}
MAX_SNIPPET = 2000
MAX_CONFIDENCE = 0.95
PATTERN_CONFIDENCE = 0.8  # a verdict that rests on a pattern search is not as sure as a traced one
VERDICTS = {"confirmed", "refuted", "context"}
BASES = {"traced", "pattern"}


def _mask_text(text: str) -> str:
    raw = text.encode("utf-8", "replace")
    for _, _, pat, _ in SECRET_RULES:
        raw = re.sub(pat, lambda m: mask(m.group(0).decode("latin-1")).encode("ascii", "replace"),
                     raw)
    return raw.decode("utf-8", "replace")


class ImportReport:
    def __init__(self) -> None:
        self.added: List[str] = []
        self.rejected: List[Tuple[str, str]] = []
        self.refuted: List[str] = []
        self.confirmed: List[str] = []
        self.context: List[str] = []
        self.unknown_verdicts: List[str] = []

    def summary(self) -> str:
        lines = ["imported %d finding(s)" % len(self.added)]
        if self.confirmed or self.refuted or self.context:
            lines.append("verdicts: %d confirmed, %d refuted, %d context" % (
                len(self.confirmed), len(self.refuted), len(self.context)))
        for ident, why in self.rejected:
            lines.append("rejected %s: %s" % (ident, why))
        for ident in self.unknown_verdicts:
            lines.append("verdict ignored (no such finding): %s" % ident)
        return "\n".join(lines)


def _validate(raw: Any) -> Finding:
    if not isinstance(raw, dict):
        raise ValueError("finding is not an object")
    for key in ("id", "title", "category", "severity", "evidence", "impact", "fix"):
        if key not in raw:
            raise ValueError("missing '%s'" % key)
    if not isinstance(raw["id"], str) or not ID_RE.match(raw["id"]):
        raise ValueError("id must look like REA-XXX-001")
    try:
        Category(raw["category"])
        Severity(raw["severity"])
    except ValueError:
        raise ValueError("unknown category or severity")
    ev, fx = raw["evidence"], raw["fix"]
    if not isinstance(ev, dict) or not str(ev.get("file", "")).strip() \
            or not str(ev.get("snippet", "")).strip():
        raise ValueError("evidence needs a file and a snippet")
    if not isinstance(fx, dict) or not str(fx.get("summary", "")).strip():
        raise ValueError("fix needs a summary")
    if not str(raw["title"]).strip() or not str(raw["impact"]).strip():
        raise ValueError("title and impact must not be empty")

    effort = raw.get("effort", "M")
    attacker = raw.get("attacker_effort", "hours")
    try:
        conf = float(raw.get("confidence", 0.7))
    except (TypeError, ValueError):
        raise ValueError("confidence must be a number")
    line = ev.get("line")
    d = {
        "id": raw["id"],
        "title": _mask_text(str(raw["title"])),
        "category": raw["category"],
        "severity": raw["severity"],
        "evidence": {"file": str(ev["file"]), "snippet": _mask_text(str(ev["snippet"]))[:MAX_SNIPPET],
                     "line": line if isinstance(line, int) else None,
                     "limitations": _mask_text(str(ev.get("limitations", "")))},
        "impact": _mask_text(str(raw["impact"])),
        "fix": {"summary": _mask_text(str(fx["summary"])), "code": _mask_text(str(fx.get("code", "")))},
        "masvs": raw.get("masvs") if isinstance(raw.get("masvs"), str) else None,
        "effort": effort if effort in EFFORTS else "M",
        "attacker_effort": attacker if attacker in ATTACKER else "hours",
        "confidence": min(max(conf, 0.0), MAX_CONFIDENCE),
        "source": "rea",
        "inconclusive": bool(raw.get("inconclusive", False)),
    }
    return Finding.from_dict(d)


def import_rea(scan: Dict[str, Any], payload: Dict[str, Any]) -> Tuple[Dict[str, Any], ImportReport]:
    """Merge a REA payload into a scan dict. Returns the new scan dict and a report."""
    if not isinstance(payload, dict) or not isinstance(payload.get("findings", []), list):
        raise ValueError("payload must be an object with a 'findings' list")
    result = ScanResult.from_dict(scan)
    rep = ImportReport()

    builtin_ids = {f.id for f in result.findings if f.source != "rea"}
    seen = {(f.id, f.evidence.file) for f in result.findings}
    for raw in payload.get("findings", []):
        ident = raw.get("id", "?") if isinstance(raw, dict) else "?"
        try:
            f = _validate(raw)
            if f.id in builtin_ids:
                raise ValueError("id collides with a built-in finding")
            if (f.id, f.evidence.file) in seen:
                raise ValueError("duplicate of an existing finding")
        except ValueError as e:
            rep.rejected.append((str(ident), str(e)))
            continue
        seen.add((f.id, f.evidence.file))
        result.findings.append(f)
        rep.added.append(f.id)

    for v in payload.get("verdicts", []) or []:
        if not isinstance(v, dict) or v.get("status") not in VERDICTS or not v.get("id"):
            rep.rejected.append((str(v.get("id", "?")) if isinstance(v, dict) else "?",
                                 "bad verdict"))
            continue
        note = _mask_text(str(v.get("note", "")))[:500]
        targets = [f for f in result.findings if f.id == v["id"] and f.source != "rea"
                   and (not v.get("file") or f.evidence.file == v["file"])]
        if not targets:
            rep.unknown_verdicts.append(str(v["id"]))
            continue
        for f in targets:
            if v["status"] == "refuted":
                if not note:
                    rep.rejected.append((f.id, "refuted verdict needs a note"))
                    continue
                result.findings.remove(f)
                result.refuted.append({"id": f.id, "file": f.evidence.file, "reason": note})
                rep.refuted.append(f.id)
            elif v["status"] == "confirmed":
                # "traced" means REA followed the code to the conclusion. Anything else, including
                # a missing basis, is treated as a pattern search and gets less confidence.
                cap = MAX_CONFIDENCE if v.get("basis") == "traced" else PATTERN_CONFIDENCE
                f.confidence = max(f.confidence, cap)
                if note:
                    f.evidence.limitations = (f.evidence.limitations + " REA confirmed (%s): %s"
                                              % (v.get("basis") or "pattern", note)).strip()
                rep.confirmed.append(f.id)
            else:
                f.evidence.limitations = (f.evidence.limitations + " REA context: " + note).strip()
                rep.context.append(f.id)

    prov = result.provenance
    prov.analysis_mode = "hybrid"
    if "rea" not in prov.enabled_checks:
        prov.enabled_checks.append("rea")
    cats = set(prov.categories_assessed)
    cats.update(f.category.value for f in result.findings if f.source == "rea")
    for c in payload.get("coverage", []) or []:
        try:
            cats.add(Category(c).value)
        except ValueError:
            rep.rejected.append(("coverage:%s" % c, "unknown category"))
    prov.categories_assessed = sorted(cats)

    order = {s: i for i, s in enumerate(
        [Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW, Severity.INFO])}
    result.findings.sort(key=lambda f: (order[f.severity], f.id, f.evidence.file))
    return result.to_dict(), rep
