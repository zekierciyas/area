"""Scan orchestration: detect target, run registered checks, collect findings."""
from __future__ import annotations

import hashlib
import os
from datetime import datetime, timezone
from typing import List

from . import __version__
from . import checks  # noqa: F401  (importing registers the checks)
from .detect import detect_kind
from .models import Finding, Provenance, ScanResult, Severity
from .rea_bridge import analysis_mode
from .registry import REGISTRY, register  # noqa: F401

_SEV_ORDER = {s: i for i, s in enumerate(
    [Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW, Severity.INFO])}


class AuthorizationError(Exception):
    pass


def sha256_of(path: str) -> str:
    h = hashlib.sha256()
    if os.path.isdir(path):
        for root, dirs, files in os.walk(path):
            dirs.sort()
            for fn in sorted(files):
                fp = os.path.join(root, fn)
                h.update(os.path.relpath(fp, path).encode("utf-8"))
                with open(fp, "rb") as f:
                    for chunk in iter(lambda: f.read(1 << 20), b""):
                        h.update(chunk)
        return h.hexdigest()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def run_scan(path: str, authorized: bool, quick: bool = False, progress=None) -> ScanResult:
    if not authorized:
        raise AuthorizationError(
            "Ownership or written test permission for the target is required. "
            "Confirm it, then pass --authorized."
        )
    if not os.path.exists(path):
        raise FileNotFoundError(path)

    checks.android._bundle.cache_clear()
    checks.ios._bundle.cache_clear()
    checks.js._tree.cache_clear()
    checks.dotnet._image.cache_clear()
    kind = detect_kind(path)
    selected = REGISTRY.get(kind, {})
    if quick:
        selected = {n: c for n, c in selected.items() if getattr(c, "quick", True)}

    findings: List[Finding] = []
    categories = set()
    for i, (name, fn) in enumerate(sorted(selected.items()), 1):
        if progress:
            progress("start", name, i, len(selected))
        found = fn(path)
        findings.extend(found)
        # a check that only applies to some targets of its kind says so through `categories_for`
        cats = fn.categories_for(path) if hasattr(fn, "categories_for") else getattr(fn, "categories", [])
        categories.update(c.value for c in cats)
        if progress:
            progress("done", name, len(found), len(selected))

    findings.sort(key=lambda f: (_SEV_ORDER[f.severity], f.id, f.evidence.file))

    prov = Provenance(
        artifact_name=os.path.basename(os.path.normpath(path)),
        artifact_sha256=sha256_of(path),
        kind=kind,
        scan_timestamp=datetime.now(timezone.utc).isoformat(),
        area_version=__version__,
        analysis_mode=analysis_mode(),
        enabled_checks=sorted(selected),
        categories_assessed=sorted(categories),
    )
    from .enrich import enrich

    result = ScanResult(provenance=prov, findings=findings)
    try:
        from .surface import build_surface

        result.surface = build_surface(path, kind) or {}
    except Exception:       # the map is extra; a scan never fails because of it
        result.surface = {}
    result.method = {"level": "quick" if quick else "builtin", "steps": [], "checks": sorted(selected)}
    return enrich(result)
