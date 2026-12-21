"""Findings from REA's `inspect-apk-signature` evidence.

REA reports the signing schemes an APK carries and each signer's certificate. This module turns that
into findings. It reads facts only: it does not verify a signature, and REA says so too ("matching
digests do not verify authenticity"). Each finding names the scheme or certificate it rests on.
"""
from __future__ import annotations

import re
from typing import Any, Dict, List, Optional

SHA1_OIDS = {"1.3.14.3.2.26", "1.2.840.113549.1.1.5"}  # SHA-1 digest, sha1WithRSAEncryption
MD5_OIDS = {"1.2.840.113549.2.5", "1.2.840.113549.1.1.4"}
DEBUG_SUBJECT = re.compile(r"CN=Android Debug|androiddebugkey", re.I)


def _flat(subject: Any) -> str:
    return str(subject or "").replace("\n", ", ")


def _signers(doc: Dict[str, Any], scheme: str) -> List[Dict[str, Any]]:
    return list(((doc.get("schemes") or {}).get(scheme) or {}).get("signers") or [])


def _certs(doc: Dict[str, Any]) -> List[Dict[str, Any]]:
    """Distinct signer certificates over all schemes."""
    seen, out = set(), []
    for scheme in ("v1", "v2", "v3", "v3.1"):
        for s in _signers(doc, scheme):
            c = s.get("certificate") or {}
            fp = c.get("sha256_fingerprint")
            if fp and fp not in seen:
                seen.add(fp)
                out.append(c)
    return out


def _finding(ident: str, title: str, category: str, severity: str, file: str, snippet: str,
             impact: str, fix: str, confidence: float = 0.9, limitations: str = "",
             attacker: str = "hours") -> Dict[str, Any]:
    return {"id": ident, "title": title, "category": category, "severity": severity,
            "evidence": {"file": file, "snippet": snippet,
                         "limitations": limitations or "Read from REA's inspect-apk-signature. "
                         "Signatures are not verified."},
            "impact": impact, "fix": {"summary": fix}, "attacker_effort": attacker, "effort": "S",
            "confidence": confidence}


def signature_findings(doc: Dict[str, Any], is_library: bool = False) -> List[Dict[str, Any]]:
    """Findings from the `normalized_result` of REA's APK signature evidence."""
    n = doc.get("normalized_result", doc)
    out: List[Dict[str, Any]] = []
    posture = n.get("posture") or {}
    schemes = n.get("schemes") or {}
    present = [k for k in ("v1", "v2", "v3", "v3.1") if (schemes.get(k) or {}).get("present")]
    if not present:
        return out
    where = (n.get("artifact") or {}).get("path") or "APK signature"
    summary = "schemes present: %s" % ", ".join(present)

    debug = [c for c in _certs(n) if DEBUG_SUBJECT.search(_flat(c.get("subject")))]
    if debug:
        c = debug[0]
        out.append(_finding(
            "REA-SIG-001", "APK is signed with the Android debug certificate", "anti_tamper", "high",
            "signing certificate",
            "subject: %s; SHA-256 %s; %s" % (_flat(c.get("subject")), c.get("sha256_fingerprint"), summary),
            "The debug key is public and generated the same way on every build machine. Anyone can "
            "re-sign a modified app with a certificate that looks identical, and Play will not accept "
            "this key for a release.",
            "Sign release builds with a private release key kept in a key store, and rotate away from "
            "the debug certificate.", 0.95, attacker="minutes"))

    if posture.get("v1_only") or (present == ["v1"]):
        out.append(_finding(
            "REA-SIG-002", "APK uses only the v1 (JAR) signature scheme", "anti_tamper", "medium",
            "META-INF signature files",
            summary + "; no v2, v3 or v3.1 block",
            "v1 does not cover the whole file: bytes can be added without invalidating it (the Janus "
            "issue, CVE-2017-13156, on Android 5.0 to 8.0). Tamper detection is weaker.",
            "Sign with apksigner using v2 and v3 (and keep v1 only for minSdk below 24).", 0.9,
            attacker="hours"))

    if "v2" in present and "v3" not in present and "v3.1" not in present:
        out.append(_finding(
            "REA-SIG-003", "No v3 signature: signing key cannot be rotated", "anti_tamper", "low",
            "APK Signing Block", summary,
            "If the signing key leaks or must change, installed apps cannot be updated to a new key.",
            "Add the v3 scheme when signing (apksigner does this by default for minSdk 28 and up).",
            0.85))

    weak = []
    for scheme in ("v1", "v2", "v3", "v3.1"):
        for s in _signers(n, scheme):
            for si in s.get("signer_infos") or []:
                oid = si.get("digest_algorithm_oid") or ""
                alg = si.get("signature_algorithm_oid") or ""
                if oid in SHA1_OIDS | MD5_OIDS or alg in SHA1_OIDS | MD5_OIDS:
                    weak.append("%s: digest %s, signature %s" % (scheme, oid, alg))
    if weak:
        out.append(_finding(
            "REA-SIG-004", "Signature uses a SHA-1 or MD5 digest", "anti_tamper", "medium",
            "signer info", "; ".join(sorted(set(weak))),
            "SHA-1 and MD5 collisions are practical, so the signature gives less protection.",
            "Sign with SHA-256 or stronger (apksigner default).", 0.85))

    if posture.get("self_consistent") is False or posture.get("schemes_agree_on_signer") is False:
        out.append(_finding(
            "REA-SIG-005", "Signing schemes disagree about the signer", "anti_tamper", "medium",
            "APK Signing Block", "%s; REA posture: %s" % (summary, posture),
            "Different schemes name different signers, which is how a repackaged app can pass one "
            "check and fail another. It can also be a build error.",
            "Re-sign the APK with one key for every scheme and compare with apksigner verify.", 0.8,
            "Unless a declared key rotation explains it."))
    return out
