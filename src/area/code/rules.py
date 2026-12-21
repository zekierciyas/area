"""Every code analysis rule, and the entry point the deep step calls."""
from __future__ import annotations

from typing import Any, Dict, List, Optional, Set

from .engine import Ctx, Rule, run_rules
from .index import Index
from .rules_app import RULES as APP
from .rules_checks import RULES as CHECKS
from .rules_crypto import RULES as CRYPTO
from .rules_flow import RULES as FLOW, covered
from .rules_logic import RULES as LOGIC

ALL_RULES: List[Rule] = CRYPTO + APP + LOGIC + CHECKS + FLOW


def analyze(index: Index, library: bool = False, exported: Optional[Set[str]] = None,
            components: Optional[Set[str]] = None, deadline: Optional[float] = None,
            skipped: Optional[List[str]] = None) -> List[Dict[str, Any]]:
    """Findings (REA findings format) from every rule on an index. A flow that proves what a one-method
    rule only suspects replaces that rule's hit at the same line."""
    ctx = Ctx(library=library, exported=exported, components=components, deadline=deadline,
              skipped=skipped)
    return run_rules(index, ALL_RULES, ctx, suppress=covered(index, ctx))


# Rules that decide from the names of classes, methods and fields (isRooted, PinGate, verifyOtp, isPremium).
# R8 and other obfuscators rename them, and the rule then cannot run: it says nothing, which is not a
# clean result. Partly name-based rules read names as well as values, so they miss less.
NAME_RULES = ("REA-LOGIC-001", "REA-LOGIC-002", "REA-AUTH-003", "REA-AUTH-004", "REA-BIZ-001")
PARTLY_NAME_RULES = ("REA-STO-001", "REA-STO-004", "REA-STO-006", "REA-IPC-003", "REA-NET-005",
                     "REA-FLOW-006", "REA-FLOW-007", "REA-FLOW-008", "REA-FLOW-009", "REA-FLOW-010")
UNREADABLE_BELOW = 0.5      # readable share of names under which the name-based rules count as blind
MIN_NAMES = 20


def name_readability(index: Index) -> Optional[Dict[str, Any]]:
    """Facts about the names in the app's own code when most of them are unreadable, else None.
    A name of one or two characters (a, b, a0) is what an obfuscator writes."""
    names = []
    for c in index.classes:
        if Index.is_library(c.file.path):
            continue
        names.append(c.name)
        names += [m.name for m in c.methods if not m.name.startswith("<")]
    if len(names) < MIN_NAMES:
        return None
    short = sum(1 for n in names if len(n) <= 2)
    readable = 1.0 - short / float(len(names))
    if readable >= UNREADABLE_BELOW:
        return None
    return {"readable": round(readable, 2), "names": len(names), "rules_total": len(ALL_RULES),
            "blind_rules": list(NAME_RULES),
            "partly_blind_rules": list(PARTLY_NAME_RULES)}
