"""Check registry. Kept apart from scan.py so checks can register without import cycles."""
from __future__ import annotations

from typing import Callable, Dict, Iterable, List

from .models import Category, Finding, TargetKind

Check = Callable[[str], List[Finding]]

REGISTRY: Dict[TargetKind, Dict[str, Check]] = {}


def register(kind: TargetKind, name: str, check: Check) -> None:
    REGISTRY.setdefault(kind, {})[name] = check


def check(name: str, kinds: Iterable[TargetKind], categories: Iterable[Category], quick: bool = True):
    """Decorator: register a check for the given target kinds."""

    def deco(fn: Check) -> Check:
        fn.categories = list(categories)  # type: ignore[attr-defined]
        fn.quick = quick  # type: ignore[attr-defined]
        for k in kinds:
            register(k, name, fn)
        return fn

    return deco
