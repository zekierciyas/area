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


def jni_findings(doc: Dict[str, Any]) -> List[Dict[str, Any]]:
    """From REA's inspect-android-jni-bindings evidence (detail complete).

    A native method found by its exported `Java_...` name is easy to locate for a reverse engineer: the
    symbol names the class and the method. A method with no match anywhere is only reported when no
    library has JNI_OnLoad, because JNI_OnLoad is where run-time registration (the likely reason) happens."""
    n = doc.get("normalized_result", doc)
    decls = {d.get("declaration_id"): d for d in n.get("declarations") or [] if isinstance(d, dict)}
    cands = {c.get("candidate_id"): c for c in n.get("candidates") or [] if isinstance(c, dict)}
    libs = [lib for lib in n.get("libraries") or [] if isinstance(lib, dict)]
    by_name, unmatched = [], []
    for b in n.get("bindings") or []:
        d = decls.get(b.get("declaration_id")) or {}
        who = "%s.%s%s" % (d.get("class_name", "?"), d.get("method_name", "?"), d.get("descriptor", ""))
        if b.get("status") == "matched":
            for cid in b.get("candidate_ids") or []:
                c = cands.get(cid) or {}
                if c.get("basis") == "jni-export":
                    by_name.append("%s -> %s at %s" % (who, c.get("name", "?"), c.get("address", "?")))
        elif b.get("status") in ("unmatched", "unknown"):
            unmatched.append(who)
    out: List[Dict[str, Any]] = []
    where = ", ".join(sorted({str(lib.get("path")) for lib in libs if lib.get("path")})) or "native libraries"
    if by_name:
        out.append({
            "id": "REA-JNI-001", "title": "Native methods are found by their exported names",
            "category": "obfuscation", "severity": "low",
            "evidence": {"file": where, "snippet": "\n".join(sorted(set(by_name))[:12]),
                         "limitations": READ % "inspect_android_jni_bindings" + " Static candidates only: "
                         "loading and calls are not shown."},
            "impact": "Each exported Java_* symbol names the Java class and method that calls it, so a reverse "
                      "engineer goes from the Java call straight to the native function.",
            "fix": {"summary": "Register native methods in JNI_OnLoad with RegisterNatives, hide all other "
                               "symbols (-fvisibility=hidden) and strip the library."},
            "attacker_effort": "minutes", "effort": "M", "confidence": 0.8})
    if unmatched and not any(lib.get("jni_on_load") for lib in libs):
        out.append({
            "id": "REA-JNI-002", "title": "Native methods have no implementation in the shipped libraries",
            "category": "exposure", "severity": "info",
            "evidence": {"file": "classes.dex", "snippet": "\n".join(sorted(set(unmatched))[:12]),
                         "limitations": READ % "inspect_android_jni_bindings" + " The code may be loaded "
                         "later or registered in a way static analysis does not see."},
            "impact": "The app declares native methods that no shipped library exports and no library "
                      "registers at load time. The code is missing, loaded from elsewhere, or registered "
                      "in a way not seen here.",
            "fix": {"summary": "Check where the implementation comes from. Remove dead native declarations."},
            "attacker_effort": "hours", "effort": "S", "confidence": 0.5})
    return out


def fuse_findings(doc: Dict[str, Any], name: str) -> List[Dict[str, Any]]:
    """From REA's inspect-electron-fuses evidence. Only fuses area's own Electron check does not read."""
    n = doc.get("normalized_result", doc)
    fuses: Dict[str, str] = {}
    for sl in n.get("slices") or []:
        for sen in (sl.get("sentinels") or [])[:1]:
            for f in sen.get("fuses") or []:
                fuses[str(f.get("name"))] = str(f.get("state"))
    if fuses.get("GrantFileProtocolExtraPrivileges") != "enabled":
        return []
    return [{
        "id": "REA-FUSE-001", "title": "file:// pages get extra privileges (Electron fuse)",
        "category": "exposure", "severity": "medium",
        "evidence": {"file": name, "snippet": "GrantFileProtocolExtraPrivileges: enabled",
                     "limitations": READ % "inspect_electron_fuses" + " It shows the fuse, not whether the "
                     "app loads file:// pages."},
        "impact": "Pages loaded from file:// run with extra privileges (they can use fetch and web APIs like "
                  "a normal origin). Content an attacker can place on disk or reach through a link then "
                  "does more than it should.",
        "fix": {"summary": "Turn the GrantFileProtocolExtraPrivileges fuse off and serve app pages from a "
                           "custom protocol."},
        "attacker_effort": "hours", "effort": "S", "confidence": 0.7}]
