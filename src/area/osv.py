"""Check declared dependencies against OSV (https://osv.dev), the open vulnerability database.

Only public Maven coordinates (group:artifact and version) are sent to api.osv.dev. Nothing about
the target, its name or its owner leaves the machine. The check is opt-in (`area deep --osv`).

A match means the dependency version is in a known-vulnerable range. It does not mean the
vulnerable code is reachable from this library, so findings carry a limitation and 0.7 confidence.
"""
from __future__ import annotations

import json
import urllib.request
from typing import Any, Callable, Dict, List, Optional, Tuple

HOST = "api.osv.dev"
BATCH_URL = "https://%s/v1/querybatch" % HOST
VULN_URL = "https://%s/v1/vulns/" % HOST
MAX_DEPS = 500
MAX_VULNS = 300
SEV_RANK = ["low", "medium", "high", "critical"]
GHSA_SEVERITY = {"LOW": "low", "MODERATE": "medium", "MEDIUM": "medium", "HIGH": "high",
                 "CRITICAL": "critical"}

Out = Callable[[str], None]
Post = Callable[[str, Dict[str, Any]], Dict[str, Any]]
Get = Callable[[str], Dict[str, Any]]


class OsvError(Exception):
    pass


def _check(url: str) -> None:
    from urllib.parse import urlparse

    u = urlparse(url)
    if u.scheme != "https" or u.hostname != HOST:
        raise OsvError("refusing to contact %s" % url)


def _open(req: urllib.request.Request) -> Dict[str, Any]:
    try:
        with urllib.request.urlopen(req, timeout=30) as r:
            _check(r.geturl())
            return json.loads(r.read(8 * 1024 * 1024).decode("utf-8"))
    except (OSError, ValueError) as e:
        raise OsvError("%s: %s" % (type(e).__name__, e))


def http_post(url: str, payload: Dict[str, Any]) -> Dict[str, Any]:
    _check(url)
    return _open(urllib.request.Request(
        url, data=json.dumps(payload).encode(), method="POST",
        headers={"Content-Type": "application/json", "User-Agent": "area-osv"}))


def http_get(url: str) -> Dict[str, Any]:
    _check(url)
    return _open(urllib.request.Request(url, headers={"User-Agent": "area-osv"}))


def coordinates(deps: List[Dict[str, str]]) -> Tuple[List[Dict[str, str]], int]:
    """Dependencies that OSV can be asked about: a concrete version, no property or range."""
    ok = [d for d in deps if d["group"] and d["artifact"] and d["version"]
          and not any(c in d["version"] for c in "${}[](),+") and "SNAPSHOT" not in d["version"]]
    return ok[:MAX_DEPS], len(deps) - len(ok)


def severity_of(v: Dict[str, Any]) -> str:
    sev = str((v.get("database_specific") or {}).get("severity", "")).upper()
    return GHSA_SEVERITY.get(sev, "medium")  # a record without a rating is not treated as minor


def fixed_versions(v: Dict[str, Any], name: str) -> List[str]:
    out: List[str] = []
    for a in v.get("affected", []):
        if (a.get("package") or {}).get("name") != name:
            continue
        for r in a.get("ranges", []):
            out += [e["fixed"] for e in r.get("events", []) if "fixed" in e]
    return sorted(set(out))


def _vkey(v: str) -> Tuple[int, ...]:
    import re

    return tuple(int(x) for x in re.findall(r"\d+", v)[:6])


def query(deps: List[Dict[str, str]], out: Out, post: Optional[Post] = None,
          get: Optional[Get] = None) -> Dict[str, List[Dict[str, Any]]]:
    """Return {"group:artifact:version": [vulnerability records]} for vulnerable dependencies."""
    post, get = post or http_post, get or http_get
    asked, skipped = coordinates(deps)
    if skipped:
        out("  %d dependencies have no concrete version and are not checked" % skipped)
    if not asked:
        return {}
    names = ["%s:%s" % (d["group"], d["artifact"]) for d in asked]
    out("  sending %d public Maven coordinates (group:artifact:version) to %s. Nothing else is sent."
        % (len(asked), HOST))
    resp = post(BATCH_URL, {"queries": [
        {"package": {"name": n, "ecosystem": "Maven"}, "version": d["version"]}
        for n, d in zip(names, asked)]})
    results = resp.get("results", [])
    if len(results) != len(asked):
        raise OsvError("OSV returned %d results for %d queries" % (len(results), len(asked)))
    ids: Dict[str, None] = {}
    for r in results:
        if r.get("next_page_token"):
            out("  note: OSV paged a result, so a dependency may list fewer vulnerabilities")
        for v in r.get("vulns", []):
            ids[v["id"]] = None
    out("  OSV knows %d vulnerabilit%s across %d dependencies" % (
        len(ids), "y" if len(ids) == 1 else "ies", sum(1 for r in results if r.get("vulns"))))
    records: Dict[str, Dict[str, Any]] = {}
    for i, vid in enumerate(list(ids)[:MAX_VULNS], 1):
        records[vid] = get(VULN_URL + vid)
        if i % 10 == 0 or i == len(ids):
            out("  ... fetched %d of %d records" % (i, len(ids)))
    found: Dict[str, List[Dict[str, Any]]] = {}
    for n, d, r in zip(names, asked, results):
        key = "%s:%s" % (n, d["version"])
        vs = [records[x["id"]] for x in r.get("vulns", []) if x["id"] in records
              and not records[x["id"]].get("withdrawn")]
        if vs:
            found[key] = vs
    return found


def _fix_summary(name: str, vs: List[Dict[str, Any]]) -> str:
    """The lowest version that fixes every advisory that has a fix.

    Each advisory lists the versions that fix it (one per release line). The advisory is fixed by
    the lowest of them. All advisories are fixed by the highest of those per-advisory minimums."""
    needed: List[str] = []
    unfixed = 0
    for v in vs:
        fx = fixed_versions(v, name)
        if fx:
            needed.append(min(fx, key=_vkey))
        else:
            unfixed += 1
    if not needed:
        return "Update %s to the latest release and re-check. No fixed version is published for " \
               "the listed advisories." % name
    target = max(needed, key=_vkey)
    text = "Update %s to %s or newer. That version fixes all %d listed advisor%s that %s a fix." % (
        name, target, len(needed), "y" if len(needed) == 1 else "ies",
        "has" if len(needed) == 1 else "have")
    return text + (" No fix is published for %d." % unfixed if unfixed else "")


def vuln_findings(found: Dict[str, List[Dict[str, Any]]], limit: int = 30) -> List[Dict[str, Any]]:
    """One REA finding per vulnerable dependency, worst first."""
    rows = []
    for key, vs in found.items():
        name = key.rsplit(":", 1)[0]
        sevs = [severity_of(v) for v in vs]
        worst = max(sevs, key=SEV_RANK.index)
        rows.append((-SEV_RANK.index(worst), key, name, vs, worst))
    out: List[Dict[str, Any]] = []
    for i, (_, key, name, vs, worst) in enumerate(sorted(rows)[:limit], 1):
        version = key.rsplit(":", 1)[1]
        lines = []
        for v in sorted(vs, key=lambda x: -SEV_RANK.index(severity_of(x)))[:6]:
            fx = fixed_versions(v, name)
            aliases = [a for a in v.get("aliases", []) if a.startswith("CVE-")]
            lines.append("%s%s [%s] %s%s" % (
                v["id"], " (%s)" % aliases[0] if aliases else "", severity_of(v),
                (v.get("summary") or "no summary")[:110], " (fixed in %s)" % ", ".join(fx[:2])
                if fx else ""))
        if len(vs) > 6:
            lines.append("+%d more" % (len(vs) - 6))
        out.append({
            "id": "REA-VULN-%03d" % i,
            "title": "%s %s has %d known vulnerabilit%s" % (
                name.split(":")[-1], version, len(vs), "y" if len(vs) == 1 else "ies"),
            "category": "third_party", "severity": worst,
            "evidence": {"file": "osv:%s" % key, "snippet": "\n".join(lines),
                         "limitations": "Version match against OSV. Whether the vulnerable code is "
                                        "reachable from this library was not assessed."},
            "impact": "A dependency that ships with this library is in a version range with "
                      "published vulnerabilities.",
            "fix": {"summary": _fix_summary(name, vs)},
            "masvs": "MASVS-CODE-3", "attacker_effort": "hours", "effort": "S",
            "confidence": 0.7})
    return out
