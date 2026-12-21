"""OWASP MASVS v2 mapping.

Maps every built-in rule to MASVS controls and says, per control, whether area's checks look
at it. Only control ids are mapped. MASTG test ids are not, because they cannot be verified
offline and a wrong id is worse than none.

A control with no findings is "no findings", never "passed": the checks are heuristics.
"""
from __future__ import annotations

from typing import Any, Dict, List, Tuple

CONTROLS: Dict[str, Tuple[str, str]] = {
    "MASVS-STORAGE-1": ("Storage", "The app securely stores sensitive data."),
    "MASVS-STORAGE-2": ("Storage", "The app prevents leakage of sensitive data."),
    "MASVS-CRYPTO-1": ("Crypto", "The app employs current strong cryptography and uses it "
                                  "according to industry best practices."),
    "MASVS-CRYPTO-2": ("Crypto", "The app performs key management according to industry best "
                                  "practices."),
    "MASVS-AUTH-1": ("Auth", "The app uses secure authentication and authorization protocols "
                              "and follows the relevant best practices."),
    "MASVS-AUTH-2": ("Auth", "The app performs local authentication securely according to the "
                              "platform best practices."),
    "MASVS-AUTH-3": ("Auth", "The app secures sensitive operations with additional "
                              "authentication."),
    "MASVS-NETWORK-1": ("Network", "The app secures all network traffic according to the "
                                    "current best practices."),
    "MASVS-NETWORK-2": ("Network", "The app performs identity pinning for all remote endpoints "
                                    "under the developer's control."),
    "MASVS-PLATFORM-1": ("Platform", "The app uses IPC mechanisms securely."),
    "MASVS-PLATFORM-2": ("Platform", "The app uses WebViews securely."),
    "MASVS-PLATFORM-3": ("Platform", "The app uses the user interface securely."),
    "MASVS-CODE-1": ("Code", "The app requires an up-to-date platform version."),
    "MASVS-CODE-2": ("Code", "The app has a mechanism for enforcing app updates."),
    "MASVS-CODE-3": ("Code", "The app only uses software components without known "
                              "vulnerabilities."),
    "MASVS-CODE-4": ("Code", "The app validates and sanitizes all untrusted inputs."),
    "MASVS-RESILIENCE-1": ("Resilience", "The app validates the integrity of the platform."),
    "MASVS-RESILIENCE-2": ("Resilience", "The app implements anti-tampering mechanisms."),
    "MASVS-RESILIENCE-3": ("Resilience", "The app implements anti-static analysis mechanisms."),
    "MASVS-RESILIENCE-4": ("Resilience", "The app implements anti-dynamic analysis techniques."),
    "MASVS-PRIVACY-1": ("Privacy", "The app minimizes access to sensitive data and resources."),
    "MASVS-PRIVACY-2": ("Privacy", "The app prevents identification of the user."),
    "MASVS-PRIVACY-3": ("Privacy", "The app is transparent about data collection and usage."),
    "MASVS-PRIVACY-4": ("Privacy", "The app offers user control over their data."),
}

R1, R2, R3, R4 = ("MASVS-RESILIENCE-%d" % i for i in (1, 2, 3, 4))

RULE_CONTROLS: Dict[str, List[str]] = {
    "AREA-MANIFEST-001": [R4],
    "AREA-MANIFEST-002": ["MASVS-STORAGE-1"],
    "AREA-MANIFEST-003": ["MASVS-NETWORK-1"],
    "AREA-MANIFEST-004": ["MASVS-PLATFORM-1"],
    "AREA-MANIFEST-005": ["MASVS-PLATFORM-1"],
    **{"AREA-SECRET-00%d" % i: ["MASVS-CRYPTO-2"] for i in range(1, 7)},
    "AREA-OBF-001": [R3],
    "AREA-DEBUG-001": [R1, R4],
    "AREA-TAMPER-001": [R2, R1],
    **{"REA-SIG-00%d" % i: [R2] for i in range(1, 6)},
    "REA-PKG-001": ["MASVS-CODE-1"],
    "REA-PKG-002": ["MASVS-CODE-1"],
    "REA-PKG-003": ["MASVS-PLATFORM-3"],
    "REA-PKG-004": ["MASVS-PRIVACY-1"],
    "REA-NAT-001": ["MASVS-CODE-4"],
    "REA-NAT-002": ["MASVS-CODE-4"],
    "REA-NAT-003": ["MASVS-CODE-4"],
    "REA-NAT-004": ["MASVS-CODE-4"],
    "REA-NAT-005": [R3],
    "REA-NAT-006": ["MASVS-CODE-4"],
    "REA-NAT-007": ["MASVS-CODE-4"],
    "REA-NAT-008": [R2],
    "REA-UNITY-001": [R3], "REA-JNI-001": [R3], "REA-JNI-002": ["MASVS-CODE-4"],
    "REA-FUSE-001": ["MASVS-PLATFORM-2"],
    "AREA-NET-001": ["MASVS-NETWORK-2"],
    "IOS-001": [R4], "IOS-002": ["MASVS-NETWORK-1"], "IOS-003": ["MASVS-STORAGE-1"],
    "IOS-004": ["MASVS-PLATFORM-1"],
    # No MASVS control covers memory hardening directly. CODE-4 is the closest.
    "IOS-005": ["MASVS-CODE-4"], "IOS-006": ["MASVS-CODE-4"],
    "IOS-007": [R3], "IOS-010": [R3], "IOS-012": [R1, R4], "IOS-013": [R2, R1],
    "IOS-014": ["MASVS-NETWORK-2"], "IOS-015": ["MASVS-STORAGE-1"],
    "AREA-JS-001": [R3], "AREA-JS-002": [R3], "AREA-JS-003": ["MASVS-CRYPTO-2"],
    "AREA-JS-004": ["MASVS-NETWORK-1"], "AREA-JS-005": ["MASVS-STORAGE-1"], "AREA-JS-006": ["MASVS-PLATFORM-2"],
    "AREA-JS-007": ["MASVS-PLATFORM-2"],
    "AREA-WEB-001": ["MASVS-PLATFORM-2"], "AREA-WEB-002": ["MASVS-NETWORK-1"], "AREA-WEB-003": ["MASVS-NETWORK-1"],
    "AREA-WEB-004": ["MASVS-PLATFORM-2"], "AREA-WEB-005": ["MASVS-PLATFORM-2"], "AREA-WEB-006": ["MASVS-STORAGE-1"],
    "AREA-WEB-007": ["MASVS-CODE-3"], "AREA-WEB-008": ["MASVS-CODE-4"], "AREA-WEB-009": ["MASVS-NETWORK-1"],
    "AREA-WEB-010": ["MASVS-NETWORK-1"], "AREA-WEB-011": ["MASVS-NETWORK-1"], "AREA-WEB-012": ["MASVS-NETWORK-1"],
    "AREA-WEB-013": ["MASVS-NETWORK-1"], "AREA-WEB-014": ["MASVS-CODE-3"], "AREA-WEB-015": ["MASVS-NETWORK-1"],
    **{"AREA-ELEC-00%d" % i: ["MASVS-PLATFORM-2"] for i in range(1, 7)},
    "AREA-ELEC-015": ["MASVS-PLATFORM-2"], "AREA-ELEC-016": ["MASVS-PLATFORM-2"],
    "AREA-DOTNET-007": ["MASVS-CRYPTO-1"], "AREA-DOTNET-008": ["MASVS-NETWORK-1"],
    "AREA-DOTNET-009": ["MASVS-CODE-4"], "AREA-DOTNET-010": ["MASVS-CODE-4"], "AREA-DOTNET-011": ["MASVS-CODE-4"],
    "AREA-ELEC-007": [R4], "AREA-ELEC-008": [R4], "AREA-ELEC-010": [R2],
    "AREA-ELEC-011": [R4], "AREA-ELEC-012": [R4], "AREA-ELEC-013": [R2], "AREA-ELEC-014": [R2],
    "AREA-DOTNET-001": [R3], "AREA-DOTNET-002": [R3], "AREA-DOTNET-003": [R2],
    "AREA-DOTNET-004": [R2], "AREA-DOTNET-005": [R4],
    "AREA-MANIFEST-006": ["MASVS-PLATFORM-1"], "AREA-NET-002": ["MASVS-NETWORK-2"],
    "AREA-SECRET-007": ["MASVS-CRYPTO-2"], "AREA-OBF-002": [R3],
}


def _add_code_rules() -> None:
    """The code analysis rules carry their own MASVS control."""
    from .code.rules import ALL_RULES

    for r in ALL_RULES:
        RULE_CONTROLS[r.id] = [r.masvs]


_add_code_rules()
RULE_CONTROLS.update({
    "REA-CHAIN-001": ["MASVS-STORAGE-1"], "REA-CHAIN-002": ["MASVS-PLATFORM-1"],
    "REA-CHAIN-003": ["MASVS-PLATFORM-2"], "REA-CHAIN-004": ["MASVS-NETWORK-1"],
    "REA-CHAIN-005": [R2], "REA-CHAIN-006": ["MASVS-PLATFORM-1"],
    "REA-NATIVE-001": ["MASVS-CODE-4"], "REA-NATIVE-002": ["MASVS-CODE-4"],
    "REA-NATIVE-003": ["MASVS-CRYPTO-2"], "REA-NATIVE-004": ["MASVS-CRYPTO-1"],
    "REA-NATIVE-005": ["MASVS-NETWORK-1"], "REA-NATIVE-006": ["MASVS-CODE-4"],
    "REA-NATIVE-007": [R4],
})

# Which checks look at each control, and which finding categories reflect it.
CONTROL_CHECKS: Dict[str, List[str]] = {
    "MASVS-STORAGE-1": ["manifest", "ios_plist", "ios_resilience"],
    "MASVS-CRYPTO-2": ["secrets", "ios_secrets", "js_secrets", "dotnet_secrets"],
    "MASVS-NETWORK-1": ["manifest", "ios_plist", "js_network"],
    "MASVS-NETWORK-2": ["pinning", "ios_resilience"],
    "MASVS-PLATFORM-1": ["manifest", "ios_plist"],
    "MASVS-PLATFORM-2": ["electron_config"],
    "MASVS-CODE-3": ["rea"],
    "MASVS-CODE-4": ["ios_binary"],
    R1: ["resilience", "ios_resilience"],
    R2: ["resilience", "ios_resilience", "electron_fuses", "dotnet_resilience"],
    R3: ["obfuscation", "ios_names", "ios_binary", "js_obfuscation", "dotnet_names"],
    R4: ["manifest", "resilience", "ios_plist", "ios_resilience", "electron_config",
         "electron_fuses", "dotnet_resilience"],
}
CONTROL_CATEGORIES: Dict[str, str] = {
    "MASVS-STORAGE-1": "storage", "MASVS-CRYPTO-2": "secrets", "MASVS-NETWORK-1": "network",
    "MASVS-NETWORK-2": "network", "MASVS-PLATFORM-1": "exposure", "MASVS-PLATFORM-2": "exposure",
    "MASVS-CODE-3": "third_party", "MASVS-CODE-4": "exposure", R1: "anti_debug",
    R2: "anti_tamper", R3: "obfuscation", R4: "anti_debug",
}


def controls_for(finding: Dict[str, Any]) -> List[str]:
    """MASVS controls of a finding: the rule table first, then a valid masvs field."""
    mapped = RULE_CONTROLS.get(finding["id"])
    if mapped:
        return list(mapped)
    m = finding.get("masvs")
    return [m] if isinstance(m, str) and m in CONTROLS else []


def matrix(scan: Dict[str, Any]) -> List[Dict[str, Any]]:
    """One row per control that area can look at, in MASVS order."""
    ran = set(scan["provenance"]["enabled_checks"])
    findings = [f for f in scan["findings"] if f["severity"] != "info"
                and not f.get("inconclusive")]
    inconclusive = {f["category"] for f in scan["findings"] if f.get("inconclusive")}
    accepted = scan.get("accepted") or []
    rows: List[Dict[str, Any]] = []
    for cid in CONTROLS:
        if cid not in CONTROL_CHECKS:
            continue
        group, title = CONTROLS[cid]
        hits = sorted({f["id"] for f in findings if cid in controls_for(f)})
        acc = sorted({a["id"] for a in accepted if cid in controls_for(a)})
        checked = bool(ran & set(CONTROL_CHECKS[cid]))
        if hits:
            status = "findings"
        elif acc:
            status = "accepted"
        elif not checked:
            status = "not assessed"
        elif CONTROL_CATEGORIES[cid] in inconclusive:
            status = "inconclusive"
        else:
            status = "no findings"
        rows.append({"control": cid, "group": group, "title": title, "status": status,
                     "findings": hits + acc})
    return rows


def uncovered_groups() -> List[str]:
    """MASVS groups with no control that area checks at all."""
    covered = {CONTROLS[c][0] for c in CONTROL_CHECKS}
    seen: List[str] = []
    for group, _ in CONTROLS.values():
        if group not in covered and group not in seen:
            seen.append(group)
    return seen
