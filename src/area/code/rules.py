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
            components: Optional[Set[str]] = None) -> List[Dict[str, Any]]:
    """Findings (REA findings format) from every rule on an index. A flow that proves what a one-method
    rule only suspects replaces that rule's hit at the same line."""
    ctx = Ctx(library=library, exported=exported, components=components)
    return run_rules(index, ALL_RULES, ctx, suppress=covered(index, ctx))
