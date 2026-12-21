"""Data models. The JSON shape follows schema_version 3 (version 2 files are upgraded by enrich.py)."""
from __future__ import annotations

import hashlib
from dataclasses import asdict, dataclass, field
from enum import Enum
from typing import Any, Dict, List, Optional


class UnreadableTarget(Exception):
    """The target exists but cannot be parsed as the detected type."""


class Severity(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


class TargetKind(str, Enum):
    ANDROID_APK = "android_apk"
    ANDROID_AAB = "android_aab"
    ANDROID_AAR = "android_aar"
    IOS_IPA = "ios_ipa"
    IOS_DYLIB = "ios_dylib"
    ELECTRON = "electron"
    DOTNET = "dotnet"
    WEB_JS = "web_js"
    UNKNOWN = "unknown"


class Category(str, Enum):
    OBFUSCATION = "obfuscation"
    ANTI_TAMPER = "anti_tamper"
    ANTI_DEBUG = "anti_debug"
    SECRETS = "secrets"
    NETWORK = "network"
    STORAGE = "storage"
    EXPOSURE = "exposure"
    THIRD_PARTY = "third_party"


# Weights of the RE-resistance categories (see docs/scoring.md). Third-party code is not in this
# average: it has its own dependency-risk score.
CATEGORY_WEIGHTS: Dict[Category, int] = {
    Category.OBFUSCATION: 20,
    Category.ANTI_TAMPER: 15,
    Category.ANTI_DEBUG: 15,
    Category.SECRETS: 15,
    Category.NETWORK: 10,
    Category.STORAGE: 10,
    Category.EXPOSURE: 10,
}
DEPENDENCY_CATEGORIES = (Category.THIRD_PARTY,)


@dataclass
class Evidence:
    file: str
    snippet: str = ""
    line: Optional[int] = None
    limitations: str = ""

    @property
    def id(self) -> str:
        raw = "%s|%s|%s" % (self.file, self.line, self.snippet)
        return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:16]

    def to_dict(self) -> Dict[str, Any]:
        d = asdict(self)
        d["id"] = self.id
        return d


@dataclass
class Fix:
    summary: str
    code: str = ""           # the fixed code ("after")
    before: str = ""         # the weak code the fix replaces
    lang: str = ""           # java, xml, ...


@dataclass
class Finding:
    id: str
    title: str
    category: Category
    severity: Severity
    evidence: Evidence
    impact: str
    fix: Fix
    masvs: Optional[str] = None
    mastg: Optional[str] = None
    # Estimated attacker effort to exploit or bypass: minutes, hours, days.
    attacker_effort: str = "hours"
    effort: str = "M"  # developer effort to fix: S, M, L
    confidence: float = 0.9
    source: str = "area"  # "area" built-in check or "rea" MCP
    # True when the check could not rate this category. The category is then left
    # out of the score instead of counting as clean.
    inconclusive: bool = False
    # Steps from where a value enters the code to where it is used (code analysis, phase 13).
    flow: List[Dict[str, Any]] = field(default_factory=list)
    # Ids of the findings that make up an attack chain. A chain is scored through its members.
    chain: List[str] = field(default_factory=list)
    # Schema version 3 (see enrich.py). `basis` says what the claim rests on: manifest, metadata,
    # decompiled, flow, native, pattern or chain. `tier` is confirmed, likely or possible; a possible
    # finding is listed but never changes the score.
    basis: str = ""
    tier: str = ""
    attacker_scenario: str = ""
    preconditions: List[str] = field(default_factory=list)
    likelihood: str = ""
    cwe: List[str] = field(default_factory=list)
    needs_manual_verification: bool = False
    dynamic_check: str = ""
    base_confidence: float = 0.0

    def to_dict(self) -> Dict[str, Any]:
        d = asdict(self)
        d["category"] = self.category.value
        d["severity"] = self.severity.value
        d["evidence"] = self.evidence.to_dict()
        return d

    @classmethod
    def from_dict(cls, d: Dict[str, Any]) -> "Finding":
        ev, fx = d["evidence"], d["fix"]
        return cls(
            id=d["id"], title=d["title"], category=Category(d["category"]),
            severity=Severity(d["severity"]),
            evidence=Evidence(file=ev["file"], snippet=ev.get("snippet", ""),
                              line=ev.get("line"), limitations=ev.get("limitations", "")),
            impact=d["impact"],
            fix=Fix(summary=fx["summary"], code=fx.get("code", ""), before=fx.get("before", ""),
                    lang=fx.get("lang", "")),
            masvs=d.get("masvs"), mastg=d.get("mastg"),
            attacker_effort=d.get("attacker_effort", "hours"), effort=d.get("effort", "M"),
            confidence=float(d.get("confidence", 0.9)), source=d.get("source", "area"),
            inconclusive=bool(d.get("inconclusive", False)),
            flow=[dict(x) for x in d.get("flow", []) or []],
            chain=[str(x) for x in d.get("chain", []) or []],
            basis=str(d.get("basis", "") or ""), tier=str(d.get("tier", "") or ""),
            attacker_scenario=str(d.get("attacker_scenario", "") or ""),
            preconditions=[str(x) for x in d.get("preconditions", []) or []],
            likelihood=str(d.get("likelihood", "") or ""),
            cwe=[str(x) for x in d.get("cwe", []) or []],
            needs_manual_verification=bool(d.get("needs_manual_verification", False)),
            dynamic_check=str(d.get("dynamic_check", "") or ""),
            base_confidence=float(d.get("base_confidence", 0.0) or 0.0))


@dataclass
class Provenance:
    artifact_name: str
    artifact_sha256: str
    kind: TargetKind
    scan_timestamp: str
    area_version: str
    analysis_mode: str = "builtin"  # "builtin", or "hybrid" after REA import
    enabled_checks: List[str] = field(default_factory=list)
    categories_assessed: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        d = asdict(self)
        d["kind"] = self.kind.value
        return d

    @classmethod
    def from_dict(cls, d: Dict[str, Any]) -> "Provenance":
        return cls(artifact_name=d["artifact_name"], artifact_sha256=d["artifact_sha256"],
                   kind=TargetKind(d["kind"]), scan_timestamp=d["scan_timestamp"],
                   area_version=d["area_version"], analysis_mode=d.get("analysis_mode", "builtin"),
                   enabled_checks=list(d.get("enabled_checks", [])),
                   categories_assessed=list(d.get("categories_assessed", [])))


@dataclass
class ScanResult:
    provenance: Provenance
    findings: List[Finding] = field(default_factory=list)
    # Findings that a deeper analysis showed to be false positives: {id, file, reason}.
    refuted: List[Dict[str, str]] = field(default_factory=list)
    # Findings the team accepted through a baseline. They stay visible but leave the score.
    accepted: List[Dict[str, str]] = field(default_factory=list)
    # How the scan ran: {level, steps: [{step, ok, skipped, note}], rea: {version, via}, evidence}.
    method: Dict[str, Any] = field(default_factory=dict)
    # Attack surface map (surface.py), or empty when it was not built for this target kind.
    surface: Dict[str, Any] = field(default_factory=dict)
    # Statements a reviewer added; each cites evidence ids (see rea_import).
    reviewer_notes: List[Dict[str, Any]] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        from . import SCHEMA_VERSION
        from .scoring import score

        return {
            "schema_version": SCHEMA_VERSION,
            "provenance": self.provenance.to_dict(),
            "score": score(self),
            "findings": [f.to_dict() for f in self.findings],
            **({"refuted": self.refuted} if self.refuted else {}),
            **({"accepted": self.accepted} if self.accepted else {}),
            **({"method": self.method} if self.method else {}),
            **({"surface": self.surface} if self.surface else {}),
            **({"reviewer_notes": self.reviewer_notes} if self.reviewer_notes else {}),
        }

    @classmethod
    def from_dict(cls, d: Dict[str, Any]) -> "ScanResult":
        return cls(provenance=Provenance.from_dict(d["provenance"]),
                   findings=[Finding.from_dict(f) for f in d["findings"]],
                   refuted=list(d.get("refuted", [])), accepted=list(d.get("accepted", [])),
                   method=dict(d.get("method") or {}), surface=dict(d.get("surface") or {}),
                   reviewer_notes=[dict(n) for n in d.get("reviewer_notes") or []])
