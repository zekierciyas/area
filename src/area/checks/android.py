"""Android checks for APK, AAB and AAR targets (stdlib only).

All string-based checks are heuristics. Each finding states its limitation.
"""
from __future__ import annotations

import functools
import re
import zipfile
from typing import List, Optional, Tuple

from ..axml import Element, parse_manifest
from ..dex import class_descriptors, is_dex, source_file_ratio
from ..detect import detect_kind
from ..models import (Category, Evidence, Finding, Fix, Severity, TargetKind,
                      UnreadableTarget)
from ..registry import check
from .common import (list_lines as _list, make_finding as _finding, present as _present,
                     open_zip, read_zip_entry, scan_secrets)

ANDROID = (TargetKind.ANDROID_APK, TargetKind.ANDROID_AAB, TargetKind.ANDROID_AAR)
DEX_RE = re.compile(r"(?:^|/)classes\d*\.dex$")


class Bundle:
    """Read-only view of an Android archive."""

    def __init__(self, path: str):
        self.path = path
        self.kind = detect_kind(path)
        self.zip = open_zip(path)
        self.names = sorted(self.zip.namelist())

    def read(self, name: str) -> bytes:
        return read_zip_entry(self.zip, name)

    def manifest(self) -> Tuple[Optional[Element], str]:
        name = ("base/manifest/AndroidManifest.xml"
                if self.kind == TargetKind.ANDROID_AAB else "AndroidManifest.xml")
        if name not in self.names:
            return None, "AndroidManifest.xml not found"
        try:
            return parse_manifest(self.read(name)), ""
        except Exception as e:  # malformed or protobuf (AAB) manifest
            return None, "manifest not parseable (%s)" % type(e).__name__

    def code_blobs(self) -> List[Tuple[str, bytes]]:
        """Executable code: dex files, or class files of an AAR's jars, plus native libs."""
        blobs: List[Tuple[str, bytes]] = []
        for n in self.names:
            if DEX_RE.search(n) or n.endswith(".so"):
                blobs.append((n, self.read(n)))
            elif n.endswith(".jar") and (n == "classes.jar" or n.startswith("libs/")):
                blobs.extend(self._jar_blobs(n))
        return blobs

    def _jar_blobs(self, name: str) -> List[Tuple[str, bytes]]:
        import io
        try:
            with zipfile.ZipFile(io.BytesIO(self.read(name))) as jar:
                return [("%s!%s" % (name, n), read_zip_entry(jar, n))
                        for n in sorted(jar.namelist()) if n.endswith(".class")]
        except zipfile.BadZipFile:
            raise UnreadableTarget("nested jar %r is damaged" % name)

    def class_names(self) -> List[str]:
        """Fully qualified class paths (a/b/C) of app code, platform classes excluded."""
        names = set()
        skip = (b"java/", b"javax/", b"android/", b"dalvik/", b"libcore/", b"sun/")
        pat = re.compile(rb"L((?:[A-Za-z0-9_$]+/)+[A-Za-z0-9_$]+);")
        for n, blob in self.code_blobs():
            if "!" in n:  # class file inside a jar
                names.add(n.split("!", 1)[1][:-len(".class")])
            elif DEX_RE.search(n):
                found = None
                if is_dex(blob):
                    try:
                        found = [d[1:-1].encode("ascii", "replace") for d in class_descriptors(blob)
                                 if d.startswith("L") and d.endswith(";")]
                    except ValueError:
                        found = None  # not a well-formed dex: fall back to the string search
                if found is None:
                    found = [m.group(1) for m in pat.finditer(blob)]
                for c in found:
                    if c and not c.startswith(skip):
                        names.add(c.decode("ascii"))
        return sorted(names)


@functools.lru_cache(maxsize=2)
def _bundle(path: str) -> Bundle:
    return Bundle(path)


def _is_lib(path: str) -> bool:
    return detect_kind(path) == TargetKind.ANDROID_AAR


# ---------------------------------------------------------------- manifest

@check("manifest", ANDROID, [Category.ANTI_DEBUG, Category.STORAGE, Category.NETWORK,
                             Category.EXPOSURE])
def manifest_check(path: str) -> List[Finding]:
    b = _bundle(path)
    root, problem = b.manifest()
    if root is None:
        return [_finding("AREA-MANIFEST-000", "Manifest could not be analyzed", cat,
                         Severity.INFO, "AndroidManifest.xml", problem,
                         "Manifest-based checks (debuggable, backup, cleartext, exported "
                         "components) did not run.",
                         "Provide an APK or AAR, or decode the AAB manifest first.",
                         conf=1.0, limits=problem, inconclusive=True)
                for cat in (Category.ANTI_DEBUG, Category.STORAGE, Category.EXPOSURE)]
    out: List[Finding] = []
    app = root.child("application")
    lib = _is_lib(path)

    if app is not None and not lib:
        if app.get("debuggable") == "true":
            out.append(_finding(
                "AREA-MANIFEST-001", "Application is debuggable", Category.ANTI_DEBUG,
                Severity.CRITICAL, "AndroidManifest.xml", 'android:debuggable="true"',
                "Anyone can attach a debugger, inspect memory and call internals, which "
                "defeats most other protections.",
                "Never ship debuggable builds. Remove the attribute from release builds.",
                'android { buildTypes { release { isDebuggable = false } } }',
                masvs="MASVS-RESILIENCE-4", effort="S", attacker="minutes", conf=1.0))
        if app.get("allowBackup") != "false":
            out.append(_finding(
                "AREA-MANIFEST-002", "Backups are allowed", Category.STORAGE,
                Severity.MEDIUM, "AndroidManifest.xml",
                'android:allowBackup=%s' % (
                    '"true"' if app.get("allowBackup") else "(not set, defaults to true)"),
                "App data can be extracted with adb backup on devices that allow it, "
                "exposing local storage for offline analysis.",
                "Disable backups or restrict them with data extraction rules.",
                '<application android:allowBackup="false" ...>',
                masvs="MASVS-STORAGE-1", effort="S", attacker="minutes", conf=0.9))
        if app.get("usesCleartextTraffic") == "true":
            out.append(_finding(
                "AREA-MANIFEST-003", "Cleartext HTTP traffic is allowed", Category.NETWORK,
                Severity.HIGH, "AndroidManifest.xml", 'android:usesCleartextTraffic="true"',
                "Traffic can be read and modified on the network, which also reveals the "
                "API for reverse engineering.",
                "Disallow cleartext traffic and use HTTPS everywhere.",
                '<application android:usesCleartextTraffic="false" ...>',
                masvs="MASVS-NETWORK-1", effort="S", attacker="minutes", conf=1.0))

    if app is not None:
        risky: List[str] = []
        acts: List[str] = []
        for comp in app.children:
            if comp.tag not in ("activity", "activity-alias", "service", "receiver", "provider"):
                continue
            has_filter = comp.child("intent-filter") is not None
            exported = comp.get("exported")
            if not (exported == "true" or (exported is None and has_filter)):
                continue
            if comp.get("permission"):
                continue
            label = "%s: %s" % (comp.tag, comp.get("name", "?"))
            is_launcher = any(
                a.get("name") == "android.intent.action.MAIN" for a in comp.iter("action"))
            if comp.tag in ("activity", "activity-alias"):
                if not is_launcher:
                    acts.append(label)
            else:
                risky.append(label)
        hijack = ['activity: %s (allowTaskReparenting="true")' % c.get("name", "?") for c in app.children
                  if c.tag in ("activity", "activity-alias") and c.get("allowTaskReparenting") == "true"]
        if hijack and not lib:
            out.append(_finding(
                "AREA-MANIFEST-006", "Task hijacking surface (allowTaskReparenting)", Category.EXPOSURE,
                Severity.MEDIUM, "AndroidManifest.xml", _list(hijack),
                "An activity that may move to another task can be pulled under a malicious app's task, "
                "which then shows its own screen in place of the real one (StrandHogg-style phishing).",
                'Remove allowTaskReparenting, set android:taskAffinity="" on the application, and use '
                'launchMode="singleInstance" for sensitive entry points.',
                '<application android:taskAffinity="" ...>',
                masvs="MASVS-PLATFORM-1", effort="S", attacker="hours", conf=0.7,
                limits="Manifest attributes only. The attack also needs a malicious app on the device."))
        if risky:
            out.append(_finding(
                "AREA-MANIFEST-004", "Exported services, receivers or providers without permission",
                Category.EXPOSURE, Severity.MEDIUM, "AndroidManifest.xml", _list(risky),
                "Other apps can call these components, and an attacker learns the internal "
                "interface from them.",
                "Set exported=false, or protect each component with a signature permission.",
                '<service android:name=".Foo" android:exported="false" />',
                masvs="MASVS-PLATFORM-1", effort="S", attacker="hours", conf=0.85))
        if acts:
            out.append(_finding(
                "AREA-MANIFEST-005", "Exported activities without permission", Category.EXPOSURE,
                Severity.LOW, "AndroidManifest.xml", _list(acts),
                "Exported activities widen the entry points an attacker can drive.",
                "Export only activities that must be reachable, and validate their intents.",
                masvs="MASVS-PLATFORM-1", effort="S", attacker="hours", conf=0.8))
    out.extend(_network_config_findings(b, lib))
    return out


def _network_config_findings(b: "Bundle", lib: bool) -> List[Finding]:
    """User-installed CAs trusted by the network security config (outside debug-overrides)."""
    if lib:
        return []
    for n in b.names:
        if not (n.startswith(("res/xml/", "base/res/xml/")) and n.endswith(".xml")):
            continue
        try:
            root = parse_manifest(b.read(n))
        except Exception:
            continue
        if root.tag != "network-security-config":
            continue

        def trusts_user(el, in_debug=False):
            if el.tag == "debug-overrides":
                return False
            if el.tag == "certificates" and el.get("src") == "user":
                return True
            return any(trusts_user(c) for c in el.children)

        if trusts_user(root):
            return [_finding(
                "AREA-NET-002", "User-installed certificate authorities are trusted", Category.NETWORK,
                Severity.MEDIUM, n, '<certificates src="user"/> in the network security config',
                "A certificate the user (or malware) installed can intercept the app's TLS traffic, "
                "which lets an attacker read and change the API.",
                'Trust only system CAs, and pin the server key. Allow user CAs only inside '
                '<debug-overrides>.',
                '<base-config><trust-anchors><certificates src="system"/></trust-anchors></base-config>',
                masvs="MASVS-NETWORK-2", effort="S", attacker="minutes", conf=0.9,
                limits="Network security config only. Code that builds its own trust manager is not seen "
                       "here.")]
    return []


# ----------------------------------------------------------------- secrets

KEYSTORE_EXT = (".jks", ".keystore", ".bks", ".p12", ".pfx")


NESTED_JAR_LIMIT = 40 * 1024 * 1024


def _nested_entries(b: "Bundle"):
    """Members of the jars inside an archive (an AAR keeps its code in classes.jar, which is compressed
    again, so a string in a class file is invisible to a scan of the outer archive)."""
    import io

    for n in b.names:
        if not n.lower().endswith(".jar"):
            continue
        try:
            data = b.read(n)
            if len(data) > NESTED_JAR_LIMIT:
                continue
            jar = zipfile.ZipFile(io.BytesIO(data))
            for m in jar.namelist():
                if m.endswith("/") or m.lower().endswith((".png", ".jpg", ".gif", ".ttf", ".so")):
                    continue
                yield "%s!%s" % (n, m), (lambda jar=jar, m=m: read_zip_entry(jar, m))
        except (zipfile.BadZipFile, UnreadableTarget, OSError, ValueError):
            continue


@check("secrets", ANDROID, [Category.SECRETS])
def secrets_check(path: str) -> List[Finding]:
    b = _bundle(path)
    entries = [(n, (lambda n=n: b.read(n))) for n in b.names] + list(_nested_entries(b))
    out = scan_secrets(entries)
    stores = [n for n in b.names if n.lower().endswith(KEYSTORE_EXT)]
    if stores:
        out.append(_finding(
            "AREA-SECRET-007", "Keystore file shipped in the app", Category.SECRETS, Severity.HIGH,
            stores[0], _list(stores),
            "A key store holds private keys or certificates. Its password is usually in the code or "
            "easy to guess, so anyone who unpacks the app can open it.",
            "Remove key stores from the app. Keep private keys on a server or in the Android Keystore, "
            "generated on the device.", masvs="MASVS-CRYPTO-2", effort="M", attacker="minutes",
            conf=0.8, limits="File name only. Public-certificate stores used for pinning look the same."))
    return out


# ------------------------------------------------------------- obfuscation

@check("obfuscation", ANDROID, [Category.OBFUSCATION])
def obfuscation_check(path: str) -> List[Finding]:
    return _name_obfuscation(path) + _source_file_findings(path)


def _source_file_findings(path: str) -> List[Finding]:
    """Classes that keep their SourceFile attribute give every class its original file name."""
    b = _bundle(path)
    kept = total = 0
    for n in b.names:
        if DEX_RE.search(n):
            try:
                k, t = source_file_ratio(b.read(n))
            except ValueError:
                continue
            kept, total = kept + k, total + t
    if total < 20 or kept * 2 < total:
        return []
    return [_finding(
        "AREA-OBF-002", "Source file names are kept in the code", Category.OBFUSCATION,
        Severity.LOW, "classes.dex", "%d of %d classes carry a SourceFile attribute" % (kept, total),
        "Every class keeps the name of the file it came from, and stack traces point to it. Both help a "
        "reverse engineer to name and find the code.",
        "Strip the attribute in release builds (R8 does unless -keepattributes SourceFile is set) and "
        "upload the mapping file to your crash reporter.",
        masvs="MASVS-RESILIENCE-3", effort="S", attacker="minutes", conf=0.8,
        limits="Reads the dex class table. Line numbers are not checked.")]


def _name_obfuscation(path: str) -> List[Finding]:
    b = _bundle(path)
    names = b.class_names()
    if len(names) < 20:
        return [_finding(
            "AREA-OBF-000", "Too few classes to judge name obfuscation", Category.OBFUSCATION,
            Severity.INFO, "classes", "%d app classes found" % len(names),
            "Name obfuscation level could not be rated.", "Rescan a full build.",
            conf=1.0, limits="Fewer than 20 classes.", inconclusive=True)]
    short = 0
    for n in names:
        simple = n.rsplit("/", 1)[-1].split("$", 1)[0]
        if len(simple) <= 2:
            short += 1
    ratio = short / len(names)
    pct = int(ratio * 100)
    lib = _is_lib(path)
    fix_code = ("android { buildTypes { release { isMinifyEnabled = true\n"
                "  proguardFiles(getDefaultProguardFile(\"proguard-android-optimize.txt\"), "
                "\"proguard-rules.pro\") } } }")
    if ratio >= 0.5:
        return []
    if ratio >= 0.1:
        return [_finding(
            "AREA-OBF-001", "Class names are only partly obfuscated", Category.OBFUSCATION,
            Severity.LOW, "classes", "%d%% of %d classes have names of 2 characters or less"
            % (pct, len(names)),
            "Large parts of the code keep readable names, which speeds up static analysis.",
            "Tighten keep rules so only entry points keep their names.", fix_code,
            masvs="MASVS-RESILIENCE-3", effort="M", attacker="hours", conf=0.8,
            limits="Name length heuristic. Does not measure string or control-flow protection.")]
    return [_finding(
        "AREA-OBF-001", "Class names are not obfuscated", Category.OBFUSCATION,
        Severity.MEDIUM if lib else Severity.HIGH, "classes",
        "%d%% of %d classes have names of 2 characters or less" % (pct, len(names)),
        "Decompiled code keeps its original structure and names, so logic is easy to follow.",
        "Enable R8 or a commercial obfuscator for release builds."
        + (" For libraries, ship consumer keep rules for the public API only." if lib else ""),
        fix_code, masvs="MASVS-RESILIENCE-3", effort="M", attacker="minutes", conf=0.85,
        limits="Name length heuristic. Does not measure string or control-flow protection.")]


# ------------------------------------------- anti-debug, anti-tamper, network

ANTI_DEBUG_MARKERS = [b"isDebuggerConnected", b"TracerPid", b"frida", b"com.topjohnwu.magisk",
                      b"/system/xbin/su", b"rootbeer", b"RootBeer", b"ro.kernel.qemu"]
TAMPER_MARKERS = [b"GET_SIGNING_CERTIFICATES", b"GET_SIGNATURES", b"signingInfo",
                  b"IntegrityManager", b"SafetyNet", b"PlayIntegrity"]


@check("resilience", ANDROID, [Category.ANTI_DEBUG, Category.ANTI_TAMPER], quick=False)
def resilience_check(path: str) -> List[Finding]:
    b = _bundle(path)
    blobs = b.code_blobs()
    lib = _is_lib(path)
    sev = Severity.LOW if lib else Severity.MEDIUM
    out: List[Finding] = []
    limits = ("String search only. Protections hidden in packed or encrypted code are not "
              "seen, and a marker's presence does not prove it is enforced.")
    if not _present(blobs, ANTI_DEBUG_MARKERS):
        out.append(_finding(
            "AREA-DEBUG-001", "No debugger, hook or root detection found", Category.ANTI_DEBUG,
            sev, "code", "No markers among %d code files" % len(blobs),
            "Attackers can attach debuggers or hooking frameworks such as Frida without "
            "resistance.",
            "Add runtime checks for debuggers, hooking frameworks and rooted or emulated "
            "devices, and react server-side to failed checks.",
            masvs="MASVS-RESILIENCE-4", effort="L", attacker="minutes", conf=0.6, limits=limits))
    if not _present(blobs, TAMPER_MARKERS):
        out.append(_finding(
            "AREA-TAMPER-001", "No signature or integrity verification found",
            Category.ANTI_TAMPER, sev, "code", "No markers among %d code files" % len(blobs),
            "A modified and re-signed build runs without detection.",
            "Verify the app signature at runtime and use the Play Integrity API (or App Attest "
            "on iOS) with server-side verification.",
            masvs="MASVS-RESILIENCE-2", effort="L", attacker="hours", conf=0.6, limits=limits))
    return out


@check("pinning", ANDROID, [Category.NETWORK], quick=False)
def pinning_check(path: str) -> List[Finding]:
    b = _bundle(path)
    blobs = b.code_blobs()
    if _present(blobs, [b"CertificatePinner", b"pin-set"]):
        return []
    for n in b.names:
        if n.startswith(("res/xml/", "base/res/xml/")):
            data = b.read(n)
            if b"pin-set" in data or "pin-set".encode("utf-16-le") in data:
                return []
    return [_finding(
        "AREA-NET-001", "No certificate pinning found", Category.NETWORK,
        Severity.LOW if _is_lib(path) else Severity.MEDIUM, "code",
        "No pinning markers in code or network security config",
        "Traffic can be intercepted with a user-installed CA, exposing the backend API.",
        "Pin the server public key through the network security config or OkHttp "
        "CertificatePinner, and plan key rotation.",
        '<network-security-config><domain-config><domain>api.example.com</domain>'
        '<pin-set><pin digest="SHA-256">BASE64_PIN</pin></pin-set></domain-config>'
        '</network-security-config>',
        masvs="MASVS-NETWORK-2", effort="M", attacker="minutes", conf=0.6,
        limits="String search only. Custom pinning logic may use other APIs.")]
