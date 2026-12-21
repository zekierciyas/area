"""Checks on JADX-decompiled Java sources, the deep step for Android targets.

REA's Android commands take a standalone APK. For an AAR, and as a second look for APKs, `area deep`
decompiles with JADX (the decompiler REA's Android workflow is built on) and runs these checks on the sources. They read
decompiled code, so they are more precise than string search over dex bytes, but they are still
pattern checks. Each finding says so.

Output is a REA findings payload (see rea_import.py): findings with ids REA-XXX-NNN, verdicts on
built-in findings, and an inconclusive third-party inventory.
"""
from __future__ import annotations

import os
import re
import time
from collections import Counter
from typing import Any, Dict, List, Optional, Tuple

MAX_FILES = 20000
MAX_FILE_BYTES = 2 * 1024 * 1024
SEV_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}
LIMIT = ("Pattern check on JADX-decompiled sources. Decompilation can be incomplete, and a match "
         "shows the code exists, not that it runs.")


def read_sources(root: str) -> List[Tuple[str, str]]:
    """(relative path, text) of every .java file. Paths are relative to JADX's `sources` folder
    when it exists, so package names are not prefixed with "sources"."""
    if os.path.isdir(os.path.join(root, "sources")):
        root = os.path.join(root, "sources")
    out: List[Tuple[str, str]] = []
    for base, dirs, files in os.walk(root):
        dirs.sort()
        for fn in sorted(files):
            if not fn.endswith(".java"):
                continue
            fp = os.path.join(base, fn)
            if os.path.islink(fp) or os.path.getsize(fp) > MAX_FILE_BYTES:
                continue
            with open(fp, encoding="utf-8", errors="replace") as f:
                out.append((os.path.relpath(fp, root).replace(os.sep, "/"), f.read()))
            if len(out) >= MAX_FILES:
                return out
    return out


def _excerpt(text: str, m: "re.Match[str]", lines: int = 6) -> str:
    start = text.rfind("\n", 0, m.start()) + 1
    block = text[start:m.end() + 200].split("\n")[:lines]
    return "\n".join(ln.rstrip()[:160] for ln in block)


def _line_of(text: str, pos: int) -> int:
    return text.count("\n", 0, pos) + 1


# (id, title, regex, severity, category, impact, fix, masvs, confidence, effort)
RULES: List[Tuple[str, str, "re.Pattern[str]", str, str, str, str, str, float, str]] = [
    ("REA-NET-001", "Hostname verification always succeeds",
     re.compile(r"boolean verify\(String \w+, SSLSession \w+\)\s*\{\s*return true;\s*\}|"
                r"\(\w+, \w+\) -> true"),
     "high", "network",
     "Any certificate is accepted for any host, so traffic can be intercepted.",
     "Use the default hostname verifier, or check the host name against the certificate.",
     "MASVS-NETWORK-1", 0.85, "S"),
    ("REA-NET-002", "TLS errors are ignored in a WebView",
     re.compile(r"onReceivedSslError\([^)]*\)\s*\{[^}]{0,400}?\.proceed\(\)", re.S),
     "high", "network",
     "Invalid certificates are accepted for pages loaded in the WebView.",
     "Call cancel() on SSL errors and fix the certificate instead.",
     "MASVS-NETWORK-1", 0.85, "S"),
    ("REA-NET-003", "Trust manager accepts every certificate",
     re.compile(r"void checkServerTrusted\([^)]*\)\s*(?:throws [\w., ]+)?\{\s*(?:return;\s*)?\}"),
     "high", "network",
     "The TLS trust check does nothing, so any server certificate is accepted.",
     "Remove the custom trust manager, or make it validate the chain.",
     "MASVS-NETWORK-1", 0.85, "S"),
    ("REA-CRY-001", "Cipher uses ECB mode",
     re.compile(r'Cipher\.getInstance\("(?:AES|DES|DESede|Blowfish)(?:/ECB/[^"]*)?"\)'),
     "medium", "secrets",
     "ECB mode leaks patterns in the data. A bare algorithm name defaults to ECB.",
     "Use an authenticated mode such as AES/GCM/NoPadding with a fresh IV.",
     "MASVS-CRYPTO-1", 0.8, "M"),
    ("REA-CRY-002", "Weak hash algorithm used",
     re.compile(r'MessageDigest\.getInstance\("(?:MD5|MD2|SHA-?1)"\)'),
     "low", "secrets",
     "MD5 and SHA-1 are broken for integrity and signatures.",
     "Use SHA-256 or stronger unless a protocol requires the weak one.",
     "MASVS-CRYPTO-1", 0.6, "S"),
    ("REA-WEB-001", "WebView allows file access from file URLs",
     re.compile(r"setAllow(?:Universal|File)AccessFromFileURLs\(true\)"),
     "high", "exposure",
     "A local file can read other files and origins through the WebView.",
     "Leave these settings at their default (false).",
     "MASVS-PLATFORM-2", 0.85, "S"),
    ("REA-LOG-001", "Sensitive values may be logged",
     re.compile(r"Log\.[dviwe]\([^;]*(?:password|passwd|token|secret|api[_-]?key|authorization)(?![^;]*\.(?:length|size|isEmpty)\(\))",
                re.I),
     "low", "storage",
     "Log output can be read on rooted devices and in bug reports.",
     "Do not log credentials or tokens. Strip Log calls in release builds.",
     "MASVS-STORAGE-2", 0.5, "S"),
]


def _rate(rid: str, severity: str, conf: float, text: str) -> Tuple[str, float, str]:
    """Severity, confidence and note for one matching file. A file that handles eMRTD data is
    probably required to use SHA-1, so it is rated down."""
    if rid == "REA-CRY-002" and re.search(r"jmrtd|MRTD|ICAO|MRZInfo", text):
        return "info", 0.4, (" This file handles eMRTD/ICAO 9303 data, where the standard requires "
                             "SHA-1, so this is probably mandated.")
    return severity, conf, ""


def _scan_rules(sources: List[Tuple[str, str]]) -> List[Dict[str, Any]]:
    """One finding per rule. The file with the worst rating is the evidence, the others are listed,
    so a harmless first match can not hide a real one."""
    out: List[Dict[str, Any]] = []
    for rid, title, pat, severity, cat, impact, fix, masvs, conf, effort in RULES:
        hits = []
        for p, t in sources:
            m = pat.search(t)
            if m:
                sev, c, note = _rate(rid, severity, conf, t)
                hits.append((-SEV_RANK[sev], p, m, t, sev, c, note))
        if not hits:
            continue
        hits.sort(key=lambda h: (h[0], h[1]))
        _, path, m, text, sev, c, note = hits[0]
        others = ["also: %s (%s)" % (h[1], h[4]) for h in hits[1:6]]
        if len(hits) > 6:
            others.append("(+%d more file(s))" % (len(hits) - 6))
        out.append({
            "id": rid, "title": title, "category": cat, "severity": sev,
            "evidence": {"file": "jadx:" + path, "line": _line_of(text, m.start()),
                         "snippet": "\n".join([_excerpt(text, m)] + others),
                         "limitations": LIMIT + note},
            "impact": impact, "fix": {"summary": fix}, "masvs": masvs,
            "attacker_effort": "minutes", "effort": effort, "confidence": c})
    return out


def _pinning_verdict(sources: List[Tuple[str, str]]) -> List[Dict[str, Any]]:
    real = [p for p, t in sources if "CertificatePinner" in t or "sha256/" in t or "pin-set" in t]
    anchor = [p for p, t in sources if "setCertificateEntry" in t]
    if real:
        return [{"id": "AREA-NET-001", "status": "refuted", "basis": "pattern",
                 "note": "Certificate pinning API found in decompiled code: %s." % real[0]}]
    if anchor:
        return [{"id": "AREA-NET-001", "status": "context", "basis": "pattern",
                 "note": "No pin API in decompiled code. A KeyStore is built from bundled "
                         "certificates (%s): CA anchoring, not pinning of the server key." % anchor[0]}]
    return [{"id": "AREA-NET-001", "status": "confirmed", "basis": "pattern",
             "note": "No pinning API or bundled-certificate trust setup in decompiled code."}]


def _root_verdict(sources: List[Tuple[str, str]]) -> List[Dict[str, Any]]:
    """Is a root check called? RootBeer is usually an external dependency, so the call site, not
    the library path, is the evidence."""
    call = re.compile(r"new RootBeer\(|\.isRooted(?:WithoutBusyBoxCheck)?\(")
    callers = [(p, t) for p, t in sources if "rootbeer" not in p.lower() and call.search(t)]
    if callers:
        path, text = callers[0]
        m = call.search(text)
        return [{"id": "AREA-DEBUG-001", "status": "context", "basis": "pattern",
                 "note": "A root check is called from %s:%d (%d file(s)). The code was read, but "
                         "whether the result is enforced was not traced." % (
                             path, _line_of(text, m.start()), len(callers))}]
    lib = [p for p, _ in sources if "rootbeer" in p.lower()]
    if lib:
        return [{"id": "AREA-DEBUG-001", "status": "confirmed", "basis": "pattern",
                 "note": "RootBeer classes are bundled (%d file(s)) but nothing outside the library "
                         "calls isRooted(). The root check never runs." % len(lib)}]
    return []


def _tamper_verdict(sources: List[Tuple[str, str]]) -> List[Dict[str, Any]]:
    pat = re.compile(r"GET_SIGNING_CERTIFICATES|GET_SIGNATURES|getSigningInfo|PlayIntegrity|"
                     r"IntegrityManager|SafetyNet")
    hits = [p for p, t in sources if pat.search(t)]
    if hits:
        return [{"id": "AREA-TAMPER-001", "status": "context", "basis": "pattern",
                 "note": "Signature or integrity API referenced in %s. Enforcement was not "
                         "traced." % hits[0]}]
    return [{"id": "AREA-TAMPER-001", "status": "confirmed", "basis": "pattern",
             "note": "No signature check or integrity API in %d decompiled files." % len(sources)}]


def _inventory(sources: List[Tuple[str, str]]) -> List[Dict[str, Any]]:
    """Top-level package prefixes, as a hint of embedded libraries. Versions are not known."""
    c: Counter = Counter()
    for p, _ in sources:
        parts = p.split("/")[:-1]
        if parts:
            c[".".join(parts[:2])] += 1
    top = c.most_common(15)
    if not top:
        return []
    return [{"id": "REA-SDK-002", "title": "Embedded packages (library inventory, versions unknown)",
             "category": "third_party", "severity": "info", "inconclusive": True,
             "evidence": {"file": "jadx:sources", "snippet": "\n".join(
                 "%s (%d classes)" % kv for kv in top),
                 "limitations": "Package prefixes only. No version or vulnerability data."},
             "impact": "Embedded libraries add attack surface and need updates.",
             "fix": {"summary": "Keep a list of embedded libraries and their versions and update them."},
             "attacker_effort": "hours", "effort": "M", "confidence": 0.9}]


def analyze_sources(root: str, inventory: bool = True, library: bool = False, exported=None,
                    components=None, budget: Optional[float] = None) -> Dict[str, Any]:
    """Run every check on a JADX output directory and return a REA findings payload.

    `inventory` adds the embedded-package list. Leave it off for a library (AAR): its dependencies
    are declared in the POM, not bundled, so the list would only show the library's own packages."""
    sources = read_sources(root)
    if not sources:
        raise ValueError("no decompiled .java files under %s" % root)
    from .code.index import Index
    from .code.rules import analyze, name_readability

    index = Index.load(root)
    skipped: List[str] = []
    deadline = time.monotonic() + budget if budget else None
    findings = _scan_rules(sources) + analyze(index, library=library, exported=exported,
                                              components=components, deadline=deadline,
                                              skipped=skipped)
    findings += _inventory(sources) if inventory else []
    verdicts = _pinning_verdict(sources) + _root_verdict(sources) + _tamper_verdict(sources)
    return {"findings": findings, "verdicts": verdicts, "files_scanned": len(sources),
            "names": name_readability(index), "skipped_rules": skipped}
