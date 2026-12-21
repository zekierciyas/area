"""Dependency inventory from a Maven POM, for libraries whose dependencies are declared, not bundled.

An AAR does not contain its dependencies. They are listed in the .pom published next to it, with
versions. This reads that list. There is no vulnerability data here, so versions are listed, not
judged. Version ranges and snapshots are flagged because the build is then not reproducible.
"""
from __future__ import annotations

import os
import re
from typing import Any, Dict, List, Optional
from xml.etree import ElementTree as ET

UNPINNED = re.compile(r"[\[\](),+]|SNAPSHOT|LATEST|RELEASE", re.I)
MAX_POM = 2 * 1024 * 1024


def find_pom(target: str) -> Optional[str]:
    """A .pom with the same stem next to the target, if there is one."""
    stem = os.path.splitext(target)[0]
    p = stem + ".pom"
    return p if os.path.isfile(p) else None


def _local(tag: str) -> str:
    return tag.rsplit("}", 1)[-1]


def parse_pom(data: bytes) -> List[Dict[str, str]]:
    """Dependencies of a POM: group, artifact, version, scope, optional."""
    if len(data) > MAX_POM:
        raise ValueError("POM is larger than %d bytes" % MAX_POM)
    if b"<!DOCTYPE" in data or b"<!ENTITY" in data:
        raise ValueError("DTD or entity declaration in POM")
    try:
        root = ET.fromstring(data)
    except ET.ParseError as e:
        raise ValueError("malformed POM: %s" % e)
    deps: List[Dict[str, str]] = []
    for deps_el in root:
        if _local(deps_el.tag) != "dependencies":
            continue
        for d in deps_el:
            if _local(d.tag) != "dependency":
                continue
            row = {_local(c.tag): (c.text or "").strip() for c in d}
            deps.append({"group": row.get("groupId", ""), "artifact": row.get("artifactId", ""),
                         "version": row.get("version", ""), "scope": row.get("scope", "compile"),
                         "optional": row.get("optional", "false")})
    return deps


def pom_findings(deps: List[Dict[str, str]], pom_name: str) -> List[Dict[str, Any]]:
    """REA-style findings: an inconclusive inventory, and a low finding for unpinned versions."""
    if not deps:
        return []
    lines = ["%s:%s:%s (%s)" % (d["group"], d["artifact"], d["version"] or "no version", d["scope"])
             for d in deps]
    shown = "\n".join(lines[:40]) + ("\n+%d more" % (len(lines) - 40) if len(lines) > 40 else "")
    out: List[Dict[str, Any]] = [{
        "id": "REA-SDK-001", "title": "Declared dependencies (%d, versions not judged)" % len(deps),
        "category": "third_party", "severity": "info", "inconclusive": True,
        "evidence": {"file": "pom:" + pom_name, "snippet": shown,
                     "limitations": "Read from the POM. There is no vulnerability data here, so the "
                                    "versions were listed, not judged."},
        "impact": "Every dependency is code that ships with, or runs next to, this library and "
                  "needs updates.",
        "fix": {"summary": "Check these versions against a vulnerability database (for example "
                           "OSV or the GitHub advisory database) on every release."},
        "attacker_effort": "hours", "effort": "M", "confidence": 0.9}]
    loose = [l for d, l in zip(deps, lines) if d["version"] and UNPINNED.search(d["version"])]
    if loose:
        out.append({
            "id": "REA-DEP-001", "title": "Dependencies with unpinned versions",
            "category": "third_party", "severity": "low",
            "evidence": {"file": "pom:" + pom_name, "snippet": "\n".join(loose[:20]),
                         "limitations": "Version ranges, +, SNAPSHOT, LATEST and RELEASE."},
            "impact": "The resolved version can change between builds, so a compromised or "
                      "vulnerable release can enter the app unnoticed.",
            "fix": {"summary": "Pin exact versions and update them on purpose."},
            "masvs": "MASVS-CODE-3", "attacker_effort": "hours", "effort": "S",
            "confidence": 0.8})
    return out
