"""Attack chains: findings that make each other worse.

A chain names the findings it is made of and what an attacker gains when they sit together. It is
built from a scan's findings, adds no new evidence, and is scored through its members (see scoring.py:
findings with a `chain` are left out of the penalty). Chains are recomputed on every import, so a
refuted member removes its chain.
"""
from __future__ import annotations

import re
from typing import Any, Callable, Dict, List, Optional

Finding = Dict[str, Any]
SEV = ["info", "low", "medium", "high", "critical"]


def _ids(*want: str) -> Callable[[List[Finding]], List[Finding]]:
    ws = set(want)
    return lambda fs: [f for f in fs if f["id"] in ws]


def _text(f: Finding) -> str:
    e = f.get("evidence", {})
    return "%s\n%s" % (e.get("file", ""), e.get("snippet", ""))


def _provider_classes(fs: List[Finding]) -> List[str]:
    out = []
    for f in fs:
        if f["id"] == "AREA-MANIFEST-004":
            out += [m.rsplit(".", 1)[-1] for m in re.findall(r"provider:\s*([\w.$]+)", _text(f))]
    return out


def _exported_provider_traversal(fs: List[Finding]) -> List[Finding]:
    names = _provider_classes(fs)
    if not names:
        return []
    exported = [f for f in fs if f["id"] == "AREA-MANIFEST-004" and "provider:" in _text(f)]
    flaw = [f for f in fs if f["id"] in ("REA-FLOW-003", "REA-IPC-004") and any(n in _text(f) for n in names)]
    return exported[:1] + flaw[:1] if exported and flaw else []


def _exported_entry(fs: List[Finding]) -> List[Finding]:
    return [f for f in fs if f["id"] in ("AREA-MANIFEST-004", "AREA-MANIFEST-005")][:1]


def _chain_defs() -> List[Dict[str, Any]]:
    return [
        {"id": "REA-CHAIN-001", "title": "App data can be read from the device without root",
         "cat": "storage", "slots": [_ids("AREA-MANIFEST-001"), _ids("AREA-MANIFEST-002")], "bump": 0,
         "impact": "A debuggable app lets anyone with a USB cable run commands as the app (run-as), and "
                   "backups are allowed on top, so the whole private data folder can be copied off the "
                   "device. Either alone is smaller; together they need no exploit and no root.",
         "fix": "Ship release builds with debuggable=false and allowBackup=false (or data extraction rules)."},
        {"id": "REA-CHAIN-002", "title": "Another app can read private files through an exported provider",
         "cat": "exposure", "slots": [_exported_provider_traversal], "bump": 1,
         "impact": "The provider is reachable by any app and builds a file path from the request URI without "
                   "a check, so a crafted URI returns files from the app's private storage: databases, "
                   "preferences and tokens.",
         "fix": "Make the provider not exported or protect it with a signature permission, and check the "
                "canonical path against the base folder."},
        {"id": "REA-CHAIN-003", "title": "A link can open an attacker's page inside the app",
         "cat": "exposure",
         "slots": [_exported_entry, _ids("REA-FLOW-001", "REA-WEB-003")],
         "optional": [_ids("REA-WEB-002", "REA-WEB-001")], "bump": 0, "bump_optional": 1,
         "impact": "An exported component takes a URL from the intent and loads it in a WebView. A link on a "
                   "web page or in a message makes the app show an attacker's page with the app's context. "
                   "If the WebView also exposes a JavaScript bridge or file access, that page can read app "
                   "data.",
         "fix": "Allow only https URLs on a fixed list of hosts before loading, remove the bridge or limit it "
                "to trusted pages, and keep the component not exported if it is not needed."},
        {"id": "REA-CHAIN-004", "title": "Traffic can be intercepted and nothing pins the server",
         "cat": "network",
         "slots": [_ids("AREA-MANIFEST-003", "AREA-NET-002", "REA-NET-001", "REA-NET-002", "REA-NET-003",
                        "REA-NET-004", "REA-WEB-004"), _ids("AREA-NET-001")],
         "optional": [_ids("REA-NET-005", "REA-FLOW-010")], "bump": 0, "bump_optional": 1,
         "impact": "The app allows weak transport (cleartext, user CAs, a trust-all manager or old TLS) and "
                   "does not pin the server key, so a person on the same network or a user-installed CA can "
                   "read and change the traffic. Secrets in URLs make what is read more valuable.",
         "fix": "Use https only, trust system CAs, remove trust-all code and pin the server key."},
        {"id": "REA-CHAIN-005", "title": "The app can be repackaged and re-signed unnoticed",
         "cat": "anti_tamper",
         "slots": [_ids("REA-SIG-001", "REA-SIG-002"), _ids("AREA-TAMPER-001")],
         "optional": [_ids("AREA-OBF-001", "AREA-DEBUG-001")], "bump": 0, "bump_optional": 0,
         "impact": "The app is signed with a debug certificate or only the v1 scheme, and nothing in it checks "
                   "its own signature or integrity. An attacker can change the app, sign it and run it with "
                   "no check noticing. With readable code and no debugger detection that takes minutes.",
         "fix": "Sign with a private key and v2 and v3, verify the signature at run time, and use Play "
                "Integrity with a server check."},
        {"id": "REA-CHAIN-006", "title": "Another app can make this app start its internal components",
         "cat": "exposure",
         "slots": [_exported_entry, _ids("REA-FLOW-002", "REA-IPC-002")], "bump": 0,
         "impact": "An exported component starts an Intent it finds in its input, so any app can reach "
                   "components that are not exported, with this app's permissions.",
         "fix": "Do not start Intents from input, and check the target against a fixed list."},
    ]


def build_chains(findings: List[Finding]) -> List[Finding]:
    """Chain findings (REA findings format) for a list of finding dicts."""
    base = [f for f in findings if not f.get("chain")]
    out = []
    for d in _chain_defs():
        members: List[Finding] = []
        for slot in d["slots"]:
            got = slot(base)
            if not got:
                members = []
                break
            members += [g for g in got[:3] if g not in members]
        if not members:
            continue
        extra = []
        for slot in d.get("optional", []):
            extra += [g for g in slot(base) if g not in members][:1]
        members += extra
        top = max(SEV.index(m["severity"]) for m in members)
        bump = d.get("bump", 0) + (d.get("bump_optional", 0) if extra else 0)
        sev = SEV[min(4, top + (1 if bump else 0))] if top >= 1 else "low"
        sev = SEV[max(SEV.index(sev), 2)]
        conf = round(min(m.get("confidence", 0.7) for m in members) * 0.9, 2)
        lines = ["Parts of the chain:"] + ["- %s %s (%s)" % (
            m["id"], m["title"], m["evidence"]["file"] + (":%d" % m["evidence"]["line"]
                                                          if m["evidence"].get("line") else ""))
            for m in members]
        out.append({
            "id": d["id"], "title": d["title"], "category": d["cat"], "severity": sev,
            "evidence": {"file": members[0]["evidence"]["file"], "line": members[0]["evidence"].get("line"),
                         "snippet": "\n".join(lines),
                         "limitations": "Built from the findings listed. The chain is as certain as its "
                                        "weakest member, and each member's own limits apply."},
            "impact": d["impact"], "fix": {"summary": d["fix"] + " Fixing the first part usually breaks the "
                                                                 "chain."},
            "attacker_effort": "minutes" if sev in ("high", "critical") else "hours", "effort": "M",
            "confidence": conf,
            "flow": [{"file": m["evidence"]["file"], "line": int(m["evidence"].get("line") or 0),
                      "method": m["id"], "role": "note", "code": m["title"][:200]} for m in members][:16],
            "chain": [m["id"] for m in members]})
    return out
