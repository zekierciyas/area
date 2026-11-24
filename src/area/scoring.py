"""Deterministic scoring. Only assessed categories count; coverage says how much."""
from __future__ import annotations

from typing import Any, Dict

from .models import CATEGORY_WEIGHTS, ScanResult, Severity

SCORING_VERSION = 3

PENALTY = {
    Severity.CRITICAL: 40.0,
    Severity.HIGH: 25.0,
    Severity.MEDIUM: 12.0,
    Severity.LOW: 5.0,
    Severity.INFO: 0.0,
}

# A critical finding caps the overall score regardless of other categories.
CAPS = [(Severity.CRITICAL, 59), (Severity.HIGH, 79)]


def grade(score: int) -> str:
    for threshold, letter in ((90, "A"), (80, "B"), (70, "C"), (60, "D")):
        if score >= threshold:
            return letter
    return "F"


def score(result: ScanResult) -> Dict[str, Any]:
    assessed = set(result.provenance.categories_assessed)
    cats: Dict[str, Any] = {}
    weighted = 0.0
    weight_sum = 0
    for cat, weight in CATEGORY_WEIGHTS.items():
        found = [f for f in result.findings if f.category == cat]
        inconclusive = any(f.inconclusive for f in found)
        is_assessed = cat.value in assessed and not inconclusive
        if is_assessed:
            penalty = sum(PENALTY[f.severity] * f.confidence for f in found)
            cscore = max(0, int(100 - penalty + 0.5))
            weighted += cscore * weight
            weight_sum += weight
        else:
            cscore = None
        cats[cat.value] = {
            "score": cscore,
            "weight": weight,
            "assessed": is_assessed,
            "inconclusive": inconclusive,
            "findings": len(found),
        }

    if weight_sum == 0:
        return {"scoring_version": SCORING_VERSION, "overall": None, "grade": "N/A",
                "coverage": 0, "cap": None, "categories": cats}

    overall = int(weighted / weight_sum + 0.5)
    cap = None
    for sev, ceiling in CAPS:
        if any(f.severity == sev for f in result.findings):
            if overall > ceiling:
                overall = ceiling
                cap = sev.value
            break
    return {
        "scoring_version": SCORING_VERSION,
        "overall": overall,
        "grade": grade(overall),
        "coverage": weight_sum,
        "cap": cap,
        "categories": cats,
    }
