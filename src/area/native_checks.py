"""Findings from REA evidence about native binaries and the Android package.

Every function reads facts REA reported and returns finding dicts for `area import`. Nothing here
runs code or claims that a weakness can be exploited: a missing hardening flag is reported as a
missing flag.
"""
from __future__ import annotations

from typing import Any, Dict, List, Tuple

READ = "Read from REA's %s. Static header and symbol facts only; a missing sign can mean the "\
       "binary is stripped or static."

# property aliases across ELF, PE and Mach-O -> rule key
ALIASES = {"nx": "nx", "dep": "nx", "nx_compat": "nx", "relro": "relro", "pie": "pie", "aslr": "pie",
           "dynamic_base": "pie", "stack_protector": "canary", "stack_canary": "canary",
           "stripped": "stripped", "rpath": "rpath", "runpath": "rpath", "cfg": "cfg",
           "control_flow_guard": "cfg", "code_signature_present": "unsigned"}

# rule key -> (state that is a weakness, id, title, category, severity, why, fix)
RULES = {
    "nx": ("disabled", "REA-NAT-001", "Native code has an executable stack (NX off)", "exposure",
           "high", "A memory-corruption bug in this library can run injected code from the stack.",
           "Link with -z noexecstack so PT_GNU_STACK is not executable."),
    "relro": ("disabled", "REA-NAT-002", "Native library has no RELRO", "exposure", "medium",
              "The relocation table stays writable, which makes GOT overwrites easier.",
              "Link with -z relro -z now."),
    "pie": ("disabled", "REA-NAT-003", "Native executable is not position independent (no ASLR)",
            "exposure", "medium", "Fixed load addresses make memory-corruption bugs easier to use.",
            "Build with -fPIE -pie (or /DYNAMICBASE on Windows)."),
    "canary": ("disabled", "REA-NAT-004", "Native code is built without stack protector",
               "exposure", "low", "Stack buffer overflows are not caught by a canary.",
               "Build with -fstack-protector-strong."),
    "stripped": ("disabled", "REA-NAT-005", "Native library keeps its symbol table", "obfuscation",
                 "low", "Function and variable names are readable in a disassembler, which saves an "
                 "attacker time.", "Strip release libraries (-s, or llvm-strip) and hide symbols "
                 "(-fvisibility=hidden)."),
    "rpath": ("enabled", "REA-NAT-006", "Native library sets RPATH or RUNPATH", "exposure", "low",
              "A writable search path lets a planted library load first.",
              "Remove RPATH and RUNPATH from release builds."),
    "cfg": ("disabled", "REA-NAT-007", "Native binary has no control-flow guard", "exposure", "low",
            "Indirect calls are not checked.", "Build with /guard:cf."),
    "unsigned": ("disabled", "REA-NAT-008", "Native Mach-O binary has no code signature",
                 "anti_tamper", "medium", "A modified binary is not detected by a signature.",
                 "Sign every binary in the bundle."),
}


def _rows(doc: Dict[str, Any]) -> List[Tuple[str, str, str, str]]:
    """(rule key, state, architecture, basis) for every row of every image."""
    n = doc.get("normalized_result", doc)
    out = []
    for im in n.get("images") or []:
        if im.get("status") != "parsed":
            continue
        for r in im.get("rows") or []:
            key = ALIASES.get(r.get("property"))
            if key:
                out.append((key, r.get("state", ""), str(im.get("architecture") or ""),
                            str(r.get("basis") or "")))
    return out


def hardening_findings(results: List[Tuple[str, Dict[str, Any]]]) -> List[Dict[str, Any]]:
    """One finding per weakness, naming every library that has it. `results` is
    [(library name, REA inspect-binary-hardening evidence)]."""
    hits: Dict[str, List[Tuple[str, str]]] = {}
    for name, doc in results:
        seen = set()
        for key, state, arch, basis in _rows(doc):
            weak = RULES[key][0]
            if state == weak and key not in seen:
                seen.add(key)
                hits.setdefault(key, []).append((name, basis))
    out = []
    for key, (_, ident, title, category, sev, why, fix) in RULES.items():
        libs = hits.get(key)
        if not libs:
            continue
        names = ", ".join(n for n, _ in libs[:10]) + (" and %d more" % (len(libs) - 10)
                                                      if len(libs) > 10 else "")
        out.append({"id": ident, "title": title, "category": category, "severity": sev,
                    "evidence": {"file": libs[0][0],
                                 "snippet": "%d librar%s: %s. REA: %s" % (
                                     len(libs), "y" if len(libs) == 1 else "ies", names,
                                     libs[0][1][:300]),
                                 "limitations": READ % "inspect_binary_hardening"},
                    "impact": why, "fix": {"summary": fix}, "attacker_effort": "hours",
                    "effort": "S", "confidence": 0.85})
    return out


OLD_MIN = 24
OLD_TARGET = 30
OVERLAY = "android.permission.SYSTEM_ALERT_WINDOW"
RISKY = ("android.permission.MANAGE_EXTERNAL_STORAGE", "android.permission.REQUEST_INSTALL_PACKAGES",
         "android.permission.BIND_ACCESSIBILITY_SERVICE", "android.permission.BIND_DEVICE_ADMIN",
         "android.permission.READ_SMS", "android.permission.RECEIVE_SMS",
         "android.permission.SEND_SMS", "android.permission.READ_CALL_LOG")


def _int(v: Any) -> Any:
    """SDK levels come as numbers or numeric strings. Codenames ("UpsideDownCake") stay as they are."""
    if isinstance(v, bool):
        return None
    if isinstance(v, int):
        return v
    try:
        return int(str(v).strip())
    except ValueError:
        return None


def _perm_names(raw: Any) -> List[str]:
    out = []
    for p in raw or []:
        out.append(p if isinstance(p, str) else str((p or {}).get("name", "")))
    return out


def package_findings(doc: Dict[str, Any]) -> List[Dict[str, Any]]:
    """From REA's inspect-android-package: SDK levels and requested permissions."""
    n = doc.get("normalized_result", doc)
    out: List[Dict[str, Any]] = []
    src = READ % "inspect_android_package"
    mn, tg = _int(n.get("min_sdk")), _int(n.get("target_sdk"))
    if isinstance(mn, int) and mn < OLD_MIN:
        out.append({"id": "REA-PKG-001", "title": "App still supports Android below 7.0 (API %d)" % mn,
                    "category": "anti_tamper", "severity": "medium" if mn < 23 else "low",
                    "evidence": {"file": "AndroidManifest.xml", "snippet": "minSdkVersion = %d" % mn,
                                 "limitations": src},
                    "impact": "Old devices accept v1-only signatures (Janus), trust user-installed "
                              "certificate authorities by default and allow cleartext traffic by "
                              "default. The app is only as safe as its weakest supported device.",
                    "fix": {"summary": "Raise minSdkVersion to 24 or higher if the user base allows."},
                    "attacker_effort": "hours", "effort": "M", "confidence": 0.9})
    if isinstance(tg, int) and tg < OLD_TARGET:
        out.append({"id": "REA-PKG-002", "title": "Target SDK is old (API %d)" % tg,
                    "category": "exposure", "severity": "medium" if tg < 28 else "low",
                    "evidence": {"file": "AndroidManifest.xml", "snippet": "targetSdkVersion = %d" % tg,
                                 "limitations": src},
                    "impact": "Platform protections that depend on the target level (exported defaults, "
                              "scoped storage, background limits, cleartext default) stay off.",
                    "fix": {"summary": "Raise targetSdkVersion to the current Play requirement and fix "
                                       "the behavior changes."},
                    "attacker_effort": "hours", "effort": "M", "confidence": 0.9})
    perms = _perm_names(n.get("permissions"))
    if OVERLAY in perms:
        out.append({"id": "REA-PKG-003", "title": "App requests the draw-over-other-apps permission",
                    "category": "exposure", "severity": "medium",
                    "evidence": {"file": "AndroidManifest.xml", "snippet": OVERLAY, "limitations": src},
                    "impact": "An overlay can cover another app's screen (tapjacking, phishing "
                              "screens) and is a common malware permission.",
                    "fix": {"summary": "Remove SYSTEM_ALERT_WINDOW unless the app really draws over "
                                       "other apps."}, "attacker_effort": "hours", "effort": "S",
                    "confidence": 0.9})
    risky = [p for p in perms if p in RISKY]
    if risky:
        out.append({"id": "REA-PKG-004", "title": "App requests high-risk permissions",
                    "category": "exposure", "severity": "low",
                    "evidence": {"file": "AndroidManifest.xml", "snippet": ", ".join(risky),
                                 "limitations": src},
                    "impact": "These permissions give broad access. If the app is compromised, an "
                              "attacker inherits it.", "fix": {"summary": "Request only what a "
                              "feature needs and prefer narrower APIs."},
                    "attacker_effort": "hours", "effort": "M", "confidence": 0.8})
    return out


def il2cpp_findings(doc: Dict[str, Any], name: str) -> List[Dict[str, Any]]:
    """A readable IL2CPP metadata file gives away type and method names."""
    n = doc.get("normalized_result", doc)
    version = n.get("version") or n.get("metadata_version") or (n.get("header") or {}).get("version")
    if not version or n.get("status") in ("unsupported", "error"):
        return []  # an unknown shape gives evidence only, never a guess
    return [{"id": "REA-UNITY-001", "title": "Unity IL2CPP metadata is readable",
             "category": "obfuscation", "severity": "medium",
             "evidence": {"file": name, "snippet": "REA parsed the metadata file (version %s)" % version,
                          "limitations": READ % "inspect_il2cpp_metadata"},
             "impact": "global-metadata.dat holds type, method and string names. Public tools rebuild "
                       "a readable project from it and the native library.",
             "fix": {"summary": "Encrypt or obfuscate the metadata file and use an IL2CPP name "
                                "obfuscator."},
             "attacker_effort": "minutes", "effort": "M", "confidence": 0.8}]


def components_from_package(doc: Dict[str, Any]):
    """(exported, components): names of the components a manifest exports without a permission, and of
    every component. Both as simple and qualified names. (None, None) when the evidence has none."""
    n = doc.get("normalized_result", doc)
    items = ((n.get("components") or {}).get("items")) or []
    if not items:
        return None, None
    exported, every = set(), set()
    for it in items:
        name = str(it.get("name") or it.get("declared_name") or "")
        if not name:
            continue
        names = {name, name.rsplit(".", 1)[-1], name.rsplit("$", 1)[-1]}
        every |= names
        if it.get("exported") and not it.get("permission"):
            exported |= names
    return exported, every
