"""Deterministic scoring with two scores.

- RE resistance (`overall`): how hard the target is to reverse engineer or tamper with. A weighted
  average of the assessed categories in CATEGORY_WEIGHTS.
- Dependency risk (`dependencies`): known vulnerabilities and unpinned versions in what the target
  depends on (third-party category). Kept apart because it is a different risk and rests on version
  matches, not on how the code is protected.

Each score has its own caps. A finding limits the score it belongs to, and a finding we are sure of
limits it harder than one we are not. Categories that were not assessed or came out inconclusive
are left out, never counted as clean.
"""
from __future__ import annotations

from typing import Any, Dict, List, Optional, Tuple

from .models import CATEGORY_WEIGHTS, DEPENDENCY_CATEGORIES, Category, Finding, ScanResult, Severity

SCORING_VERSION = 5

PENALTY = {
    Severity.CRITICAL: 40.0,
    Severity.HIGH: 25.0,
    Severity.MEDIUM: 12.0,
    Severity.LOW: 5.0,
    Severity.INFO: 0.0,
}

# When most names in the code are unreadable, the rules that read names cannot run. A result that
# nothing contradicted is then not a clean result, so the score cannot reach an A.
BLIND_CAP = 89

# A finding at or above this confidence counts as confirmed for caps.
CONFIDENT = 0.8

# (severity, needs a confident finding, ceiling). The lowest ceiling that applies wins.
CAPS: List[Tuple[Severity, bool, int]] = [
    (Severity.CRITICAL, True, 59),
    (Severity.CRITICAL, False, 79),
    (Severity.HIGH, True, 79),
    (Severity.HIGH, False, 89),
]


def grade(score: int) -> str:
    for threshold, letter in ((90, "A"), (80, "B"), (70, "C"), (60, "D")):
        if score >= threshold:
            return letter
    return "F"


def _cap(findings: List[Finding]) -> Optional[Dict[str, Any]]:
    best: Optional[Tuple[int, Severity, bool]] = None
    for sev, confident_only, ceiling in CAPS:
        for f in findings:
            if f.severity == sev and (not confident_only or f.confidence >= CONFIDENT):
                if best is None or ceiling < best[0]:
                    best = (ceiling, sev, confident_only)
                break
    if best is None:
        return None
    return {"at": best[0], "severity": best[1].value, "confident": best[2]}


def _category_score(found: List[Finding]) -> int:
    penalty = sum(PENALTY[f.severity] * f.confidence for f in found)
    return max(0, int(100 - penalty + 0.5))


def _apply_cap(value: int, findings: List[Finding]) -> Tuple[int, Optional[Dict[str, Any]]]:
    cap = _cap(findings)
    if cap and value > cap["at"]:
        return cap["at"], cap
    return value, None


def score(result: ScanResult) -> Dict[str, Any]:
    assessed = set(result.provenance.categories_assessed)
    cats: Dict[str, Any] = {}
    weighted, weight_sum = 0.0, 0
    resistance_findings: List[Finding] = []
    dep_findings: List[Finding] = []
    dep_state = {"score": None, "assessed": False, "inconclusive": False}

    for cat in list(CATEGORY_WEIGHTS) + list(DEPENDENCY_CATEGORIES):
        # an attack chain is scored through its member findings, not a second time
        found = [f for f in result.findings if f.category == cat and not f.chain
                 and f.tier != "possible"]
        inconclusive = any(f.inconclusive for f in found)
        is_assessed = cat.value in assessed and not inconclusive
        cscore = _category_score(found) if is_assessed else None
        in_resistance = cat in CATEGORY_WEIGHTS
        if in_resistance:
            resistance_findings += found
            if is_assessed:
                weighted += cscore * CATEGORY_WEIGHTS[cat]
                weight_sum += CATEGORY_WEIGHTS[cat]
        else:
            dep_findings += found
            dep_state = {"score": cscore, "assessed": is_assessed, "inconclusive": inconclusive}
        cats[cat.value] = {
            "score": cscore,
            "weight": CATEGORY_WEIGHTS.get(cat),
            "dimension": "resistance" if in_resistance else "dependencies",
            "assessed": is_assessed,
            "inconclusive": inconclusive,
            "findings": len(found),
        }

    total_weight = sum(CATEGORY_WEIGHTS.values())
    out: Dict[str, Any] = {"scoring_version": SCORING_VERSION, "overall": None, "grade": "N/A",
                           "coverage": 0, "cap": None, "cap_at": None, "cap_confident": None}
    if weight_sum:
        overall, cap = _apply_cap(int(weighted / weight_sum + 0.5), resistance_findings)
        out.update({"overall": overall, "grade": grade(overall),
                    "coverage": int(weight_sum * 100 / total_weight + 0.5)})
        if cap:
            out.update({"cap": cap["severity"], "cap_at": cap["at"], "cap_confident": cap["confident"]})
        blind = (result.method or {}).get("blind")
        if blind and blind.get("blind_rules"):
            total = int(blind.get("rules_total") or 0)
            nb = len(blind["blind_rules"])
            out["blind"] = {"readable": blind.get("readable"), "rules": list(blind["blind_rules"]),
                            "partly": list(blind.get("partly_blind_rules", [])), "cap": BLIND_CAP,
                            "applied": out["overall"] > BLIND_CAP,
                            "rule_coverage": int((total - nb) * 100 / total + 0.5) if total else None}
            if out["overall"] > BLIND_CAP:
                out["overall"] = BLIND_CAP
                out["grade"] = grade(BLIND_CAP)

    dep: Dict[str, Any] = {"score": None, "grade": "N/A", "assessed": dep_state["assessed"],
                           "inconclusive": dep_state["inconclusive"], "cap": None, "cap_at": None,
                           "cap_confident": None, "findings": len(dep_findings)}
    if dep_state["score"] is not None:
        value, cap = _apply_cap(dep_state["score"], dep_findings)
        dep.update({"score": value, "grade": grade(value)})
        if cap:
            dep.update({"cap": cap["severity"], "cap_at": cap["at"], "cap_confident": cap["confident"]})
    out["dependencies"] = dep
    out["categories"] = cats
    return out
