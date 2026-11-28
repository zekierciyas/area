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
FLOW_ROLES = {"source", "call", "assign", "sink", "return", "note"}
MAX_FLOW_STEPS = 16


def _flow(raw: Any) -> List[Dict[str, Any]]:
    """Validated steps of a flow. Code in a step is masked like any other evidence."""
    if raw in (None, []):
        return []
    if not isinstance(raw, list) or len(raw) > MAX_FLOW_STEPS:
        raise ValueError("flow must be a list of at most %d steps" % MAX_FLOW_STEPS)
    out = []
    for s in raw:
        if not isinstance(s, dict) or not str(s.get("file", "")).strip() or s.get("role") not in FLOW_ROLES \
                or not isinstance(s.get("line"), int):
            raise ValueError("flow step needs file, line and a role")
        out.append({"file": str(s["file"]), "line": s["line"], "method": str(s.get("method", ""))[:120],
                    "role": s["role"], "code": _mask_text(str(s.get("code", "")))[:300]})
    return out


def _chain(raw: Any) -> List[str]:
    if raw in (None, []):
        return []
    if not isinstance(raw, list) or not all(isinstance(x, str) and x for x in raw):
        raise ValueError("chain must be a list of finding ids")
    return list(raw)[:12]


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
        self.chains: List[str] = []
        self.notes: int = 0

    def summary(self, show_unknown: bool = True) -> str:
        """`show_unknown` False leaves out verdicts about findings the scan does not have. A scan's own REA
        step sends those routinely (a pinning verdict when nothing was flagged); only a hand-written
        findings file makes them worth a line."""
        lines = ["imported %d finding(s)" % len(self.added)]
        if self.confirmed or self.refuted or self.context:
            lines.append("verdicts: %d confirmed, %d refuted, %d context" % (
                len(self.confirmed), len(self.refuted), len(self.context)))
        if self.notes:
            lines.append("reviewer notes: %d added" % self.notes)
        if self.chains:
            lines.append("attack chains: %s" % ", ".join(self.chains))
        for ident, why in self.rejected:
            lines.append("rejected %s: %s" % (ident, why))
        for ident in self.unknown_verdicts if show_unknown else []:
            lines.append("verdict ignored (no such finding): %s" % ident)
        return "\n".join(lines)


CWE_RE = re.compile(r"^CWE-[0-9]+$")


def _list(value: Any, limit: int) -> List[Any]:
    return list(value)[:limit] if isinstance(value, list) else []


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
        "flow": _flow(raw.get("flow")),
        "chain": _chain(raw.get("chain")),
        "attacker_scenario": _mask_text(str(raw.get("attacker_scenario", "")))[:600],
        "preconditions": [_mask_text(str(x))[:200] for x in _list(raw.get("preconditions"), 8)],
        "likelihood": raw.get("likelihood") if raw.get("likelihood") in ("high", "medium", "low") else "",
        "cwe": [x for x in _list(raw.get("cwe"), 4) if isinstance(x, str) and CWE_RE.match(x)],
        "needs_manual_verification": bool(raw.get("needs_manual_verification", False)),
        "dynamic_check": _mask_text(str(raw.get("dynamic_check", "")))[:400],
    }
    return Finding.from_dict(d)


MAX_NOTES = 40
NOTE_SECTIONS = ("summary", "finding")


def _merge_notes(result: ScanResult, raw: Any, rep: "ImportReport") -> None:
    """Reviewer notes are statements about the result. Each one must cite evidence that exists in
    this scan (an evidence id, or a finding id), or it is rejected: a note nobody can trace is an
    opinion, not a finding."""
    if raw is None:
        return
    if not isinstance(raw, list):
        rep.rejected.append(("reviewer_notes", "must be a list"))
        return
    ev_ids = {f.evidence.id for f in result.findings}
    by_id = {f.id: f.evidence.id for f in result.findings}
    have = {(n.get("section"), n.get("finding", ""), n.get("text")) for n in result.reviewer_notes}
    for i, n in enumerate(raw[:MAX_NOTES]):
        label = "note %d" % (i + 1)
        if not isinstance(n, dict) or n.get("section") not in NOTE_SECTIONS:
            rep.rejected.append((label, "section must be summary or finding"))
            continue
        text = _mask_text(str(n.get("text", "")).strip())
        if not 10 <= len(text) <= 800:
            rep.rejected.append((label, "text must be 10 to 800 characters"))
            continue
        fid = str(n.get("finding", "") or "")
        if n["section"] == "finding" and fid not in by_id:
            rep.rejected.append((label, "finding '%s' is not in this scan" % fid))
            continue
        cites = n.get("evidence")
        if not isinstance(cites, list) or not cites:
            rep.rejected.append((label, "cite at least one evidence id"))
            continue
        resolved, bad = [], []
        for c in cites[:8]:
            c = str(c)
            e = c if c in ev_ids else by_id.get(c)
            (resolved if e else bad).append(e or c)
        if bad:
            rep.rejected.append((label, "unknown evidence: %s" % ", ".join(bad)))
            continue
        key = (n["section"], fid, text)
        if key in have:
            continue
        have.add(key)
        result.reviewer_notes.append({"section": n["section"], "finding": fid, "text": text,
                                      "evidence": sorted(set(resolved))})
        rep.notes += 1


def _rebuild_chains(result: ScanResult, rep: "ImportReport") -> None:
    """Attack chains depend on the whole finding list, so they are rebuilt after every import."""
    from .chains import build_chains

    result.findings = [f for f in result.findings if not (f.chain and f.id.startswith("REA-CHAIN-"))]
    for raw in build_chains([f.to_dict() for f in result.findings]):
        try:
            result.findings.append(_validate(raw))
            rep.chains.append(raw["id"])
        except ValueError as e:
            rep.rejected.append((raw["id"], str(e)))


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
                f.base_confidence = 0.0     # enrich() starts again from the confirmed value
                if note:
                    f.evidence.limitations = (f.evidence.limitations + " REA confirmed (%s): %s"
                                              % (v.get("basis") or "pattern", note)).strip()
                rep.confirmed.append(f.id)
            else:
                f.evidence.limitations = (f.evidence.limitations + " REA context: " + note).strip()
                rep.context.append(f.id)

    _rebuild_chains(result, rep)
    _merge_notes(result, payload.get("reviewer_notes"), rep)
    names = payload.get("names")
    if isinstance(names, dict) and names.get("blind_rules"):
        result.method["blind"] = {
            "readable": min(max(float(names.get("readable", 0)), 0.0), 1.0),
            "names": int(names.get("names", 0)), "rules_total": int(names.get("rules_total", 0)),
            "blind_rules": [r for r in names["blind_rules"] if isinstance(r, str) and ID_RE.match(r)][:20],
            "partly_blind_rules": [r for r in names.get("partly_blind_rules", [])
                                   if isinstance(r, str) and ID_RE.match(r)][:20]}
    if payload.get("steps") is not None:
        blind = result.method.get("blind")
        result.method = {
            "level": result.method.get("level", ""), "checks": result.method.get("checks", []),
            "steps": [{"step": str(s.get("step", "")), "ok": bool(s.get("ok")),
                       "skipped": bool(s.get("skipped")),
                       "interpreted": bool(s.get("interpreted", True)), "note": _mask_text(str(s.get("note", "")))[:300]}
                      for s in payload.get("steps", []) if isinstance(s, dict)],
            "rea": {"version": str((payload.get("rea") or {}).get("version", ""))[:40],
                    "via": str((payload.get("rea") or {}).get("via", ""))[:10]},
            "evidence_items": len(payload.get("evidence") or [])}
        if blind:
            result.method["blind"] = blind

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
    from .enrich import enrich

    return enrich(result).to_dict(), rep
