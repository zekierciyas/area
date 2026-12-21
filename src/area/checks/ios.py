"""iOS checks for IPA and dylib targets (stdlib only).

String-based checks are heuristics. A FairPlay-encrypted binary (App Store build) hides its
strings and class names, so those checks report "inconclusive" instead of a clean result.
Scan an unencrypted build (Xcode archive export) for full coverage.
"""
from __future__ import annotations

import functools
import plistlib
import re
import zipfile
from typing import Any, Dict, List, Optional, Tuple

from ..detect import detect_kind
from ..macho import MachO, is_macho, parse_macho
from ..models import Category, Finding, Severity, TargetKind, UnreadableTarget
from ..registry import check
from .common import (MAX_ENTRY, list_lines, looks_obfuscated, make_finding as _finding, present,
                     open_zip, read_zip_entry, scan_secrets)

IOS = (TargetKind.IOS_IPA, TargetKind.IOS_DYLIB)
APP_RE = re.compile(r"^Payload/[^/]+\.app/")


class IosBundle:
    def __init__(self, path: str):
        self.path = path
        self.kind = detect_kind(path)
        self.zip: Optional[zipfile.ZipFile] = None
        self.names: List[str] = []
        self.info: Optional[Dict[str, Any]] = None
        self.problem = ""
        self.macho: Optional[MachO] = None
        self.app_dir = ""
        try:
            if self.kind == TargetKind.IOS_IPA:
                self._open_ipa()
            else:
                self._open_dylib()
        except (zipfile.BadZipFile, OSError, ValueError) as e:
            raise UnreadableTarget("cannot parse %s: %s" % (self.kind.value, e))

    def _open_dylib(self) -> None:
        with open(self.path, "rb") as f:
            data = f.read(MAX_ENTRY)
        if not is_macho(data):
            raise ValueError("not a Mach-O file")
        self.macho = parse_macho(data)
        self.names = [self.path]
        self._dylib_data = data

    def _open_ipa(self) -> None:
        self.zip = open_zip(self.path)
        self.names = sorted(self.zip.namelist())
        apps = sorted({m.group(0) for n in self.names for m in [APP_RE.match(n)] if m})
        if not apps:
            raise ValueError("no Payload/*.app directory")
        self.app_dir = apps[0]
        try:
            info = plistlib.loads(self.read(self.app_dir + "Info.plist"))
            if not isinstance(info, dict):
                raise ValueError("Info.plist root is not a dictionary")
            self.info = info
            exe = self.info.get("CFBundleExecutable")
            data = self.read(self.app_dir + exe) if isinstance(exe, str) and exe else b""
            if not is_macho(data):
                raise ValueError("main executable is not a Mach-O file")
            self.macho = parse_macho(data)
        except (KeyError, ValueError, plistlib.InvalidFileException, AttributeError) as e:
            self.problem = "%s: %s" % (type(e).__name__, e)

    def read(self, name: str) -> bytes:
        assert self.zip is not None
        return read_zip_entry(self.zip, name)

    def entries(self):
        if self.zip is None:
            return [(self.path, lambda: self._dylib_data)]
        return [(n, (lambda n=n: self.read(n))) for n in self.names if not n.endswith("/")]

    def frameworks(self) -> List[Tuple[str, bytes]]:
        out: List[Tuple[str, bytes]] = []
        if self.zip is None:
            return out
        pat = re.compile(re.escape(self.app_dir) + r"Frameworks/([^/]+)\.framework/\1$")
        for n in self.names:
            if pat.match(n) or (n.startswith(self.app_dir + "Frameworks/") and n.endswith(".dylib")):
                data = self.read(n)
                if is_macho(data):
                    out.append((n, data))
        return out

    def entitlements(self) -> Dict[str, Any]:
        merged: Dict[str, Any] = {}
        if self.zip is not None:
            prof = self.app_dir + "embedded.mobileprovision"
            if prof in self.names:
                m = re.search(rb"<\?xml.*?</plist>", self.read(prof), re.DOTALL)
                if m and b"<!ENTITY" not in m.group(0):
                    try:
                        merged.update(plistlib.loads(m.group(0)).get("Entitlements", {}))
                    except Exception:
                        pass
        if self.macho:
            merged.update(self.macho.entitlements())
        return merged


@functools.lru_cache(maxsize=2)
def _bundle(path: str) -> IosBundle:
    return IosBundle(path)


def _dict(value: Any) -> Dict[str, Any]:
    """Plist values come from the target and can have any type."""
    return value if isinstance(value, dict) else {}


def _lib(b: IosBundle) -> bool:
    return b.kind == TargetKind.IOS_DYLIB


# ------------------------------------------------------------------ plist

@check("ios_plist", [TargetKind.IOS_IPA],
       [Category.ANTI_DEBUG, Category.NETWORK, Category.STORAGE, Category.EXPOSURE])
def plist_check(path: str) -> List[Finding]:
    b = _bundle(path)
    if b.info is None:
        return [_finding("IOS-000", "Info.plist could not be analyzed", cat, Severity.INFO,
                         "Info.plist", b.problem or "Info.plist missing",
                         "Plist-based checks (ATS, file sharing, URL schemes) did not run.",
                         "Provide a complete IPA.", conf=1.0, limits=b.problem,
                         inconclusive=True)
                for cat in (Category.NETWORK, Category.STORAGE, Category.EXPOSURE)]
    out: List[Finding] = []
    if b.entitlements().get("get-task-allow") is True:
        out.append(_finding(
            "IOS-001", "Build allows debugger attach (get-task-allow)", Category.ANTI_DEBUG,
            Severity.CRITICAL, "entitlements", "get-task-allow = true",
            "A development-signed build lets anyone attach a debugger and inspect or modify "
            "the running app.",
            "Ship only builds signed with a distribution profile (App Store or Enterprise).",
            "xcodebuild archive -configuration Release  # then export with a distribution profile",
            masvs="MASVS-RESILIENCE-4", effort="S", attacker="minutes", conf=1.0))
    ats = _dict(b.info.get("NSAppTransportSecurity"))
    if ats.get("NSAllowsArbitraryLoads") is True:
        out.append(_finding(
            "IOS-002", "App Transport Security is disabled", Category.NETWORK, Severity.HIGH,
            "Info.plist", "NSAllowsArbitraryLoads = true",
            "Cleartext HTTP and weak TLS are allowed, so traffic can be read or modified.",
            "Remove the exception. Add per-domain exceptions only where unavoidable.",
            "<key>NSAppTransportSecurity</key><dict>\n"
            "  <key>NSAllowsArbitraryLoads</key><false/>\n</dict>",
            masvs="MASVS-NETWORK-1", effort="S", attacker="minutes", conf=1.0))
    if b.info.get("UIFileSharingEnabled") is True:
        out.append(_finding(
            "IOS-003", "File sharing exposes the Documents folder", Category.STORAGE,
            Severity.MEDIUM, "Info.plist", "UIFileSharingEnabled = true",
            "Users and tools can copy app documents off the device through Finder.",
            "Disable file sharing unless the feature needs it.",
            "<key>UIFileSharingEnabled</key><false/>",
            masvs="MASVS-STORAGE-1", effort="S", attacker="minutes", conf=0.9))
    schemes: List[str] = []
    url_types = b.info.get("CFBundleURLTypes")
    for t in url_types if isinstance(url_types, list) else []:
        names = _dict(t).get("CFBundleURLSchemes")
        schemes.extend(s for s in (names if isinstance(names, list) else [])
                       if isinstance(s, str))
    if schemes:
        out.append(_finding(
            "IOS-004", "Custom URL schemes are registered", Category.EXPOSURE, Severity.LOW,
            "Info.plist", list_lines(sorted(set(schemes))),
            "Any app can invoke a custom scheme, and an attacker learns app entry points.",
            "Validate all URL input. Prefer Universal Links, which are bound to your domain.",
            masvs="MASVS-PLATFORM-1", effort="M", attacker="hours", conf=0.8))
    return out


# ----------------------------------------------------------------- binary

_unreadable = looks_obfuscated


@check("ios_binary", IOS, [Category.EXPOSURE, Category.OBFUSCATION])
def binary_check(path: str) -> List[Finding]:
    b = _bundle(path)
    m = b.macho
    if m is None:
        return [_finding("IOS-000", "Executable could not be analyzed", cat, Severity.INFO,
                         "executable", b.problem, "Binary hardening checks did not run.",
                         "Provide a complete IPA.", conf=1.0, limits=b.problem,
                         inconclusive=True)
                for cat in (Category.EXPOSURE, Category.OBFUSCATION)]
    lib = _lib(b)
    out: List[Finding] = []
    if m.filetype == 2 and not m.pie:
        out.append(_finding(
            "IOS-005", "Executable is not position independent (PIE)", Category.EXPOSURE,
            Severity.MEDIUM, "executable", "MH_PIE flag not set",
            "Without ASLR, code addresses are predictable, which simplifies exploitation "
            "and patching.",
            "Build as a position independent executable.", "ENABLE_PIE = YES  # Xcode build setting",
            masvs="MASVS-CODE-4", effort="S", attacker="hours", conf=1.0))
    if not m.has(b"___stack_chk_fail"):
        out.append(_finding(
            "IOS-006", "No stack protector symbol found", Category.EXPOSURE, Severity.LOW,
            "executable", "___stack_chk_fail not referenced",
            "Stack overflows in native code are not detected at runtime.",
            "Enable stack protection for C, C++ and Objective-C code.",
            "OTHER_CFLAGS = -fstack-protector-all",
            masvs="MASVS-CODE-4", effort="S", attacker="hours", conf=0.6,
            limits="Pure Swift code may not use a stack protector, so this can be a false alarm."))
    if m.nlocalsym is not None and m.nlocalsym > 100:
        out.append(_finding(
            "IOS-007", "Local symbols are not stripped", Category.OBFUSCATION,
            Severity.LOW if lib else Severity.MEDIUM, "executable",
            "%d local symbols in the symbol table" % m.nlocalsym,
            "Function names stay visible in disassemblers, which speeds up analysis.",
            "Strip symbols in release builds.",
            "STRIP_INSTALLED_PRODUCT = YES\nSTRIP_STYLE = all\nDEPLOYMENT_POSTPROCESSING = YES",
            masvs="MASVS-RESILIENCE-3", effort="S", attacker="minutes", conf=0.9))
    return out


@check("ios_names", IOS, [Category.OBFUSCATION])
def names_check(path: str) -> List[Finding]:
    b = _bundle(path)
    m = b.macho
    if m is None:
        return []
    if m.encrypted:
        return [_finding(
            "IOS-009", "Class names unreadable: binary is encrypted", Category.OBFUSCATION,
            Severity.INFO, "executable", "LC_ENCRYPTION_INFO cryptid = 1",
            "FairPlay encryption hides the code from this scan, so obfuscation was not rated.",
            "Scan an unencrypted build, such as an Xcode archive export.",
            conf=1.0, limits="App Store builds are always encrypted.", inconclusive=True)]
    names = m.class_names
    if len(names) < 20:
        return [_finding(
            "IOS-008", "Too few Objective-C classes to judge name obfuscation",
            Category.OBFUSCATION, Severity.INFO, "executable",
            "%d Objective-C classes found" % len(names),
            "Name obfuscation level could not be rated. Swift type names are not read yet.",
            "Rescan a build with more Objective-C classes, or review Swift symbols by hand.",
            conf=1.0, limits="Only the __objc_classname section is read.", inconclusive=True)]
    unreadable = sum(1 for n in names if _unreadable(n))
    ratio = unreadable / len(names)
    pct = int(ratio * 100)
    limits = ("Heuristic on name shape. Does not measure string or control-flow protection.")
    fix = ("Use an iOS obfuscator (for example Obfuscator-LLVM, SwiftShield or a commercial "
           "tool) and keep exported API names in an exclusion list.")
    if ratio >= 0.5:
        return []
    if ratio >= 0.1:
        return [_finding(
            "IOS-010", "Class names are only partly obfuscated", Category.OBFUSCATION,
            Severity.LOW, "executable", "%d%% of %d class names look obfuscated" % (pct, len(names)),
            "Large parts of the code keep readable names, which speeds up static analysis.",
            fix, masvs="MASVS-RESILIENCE-3", effort="M", attacker="hours", conf=0.7,
            limits=limits)]
    return [_finding(
        "IOS-010", "Class names are not obfuscated", Category.OBFUSCATION,
        Severity.MEDIUM if _lib(b) else Severity.HIGH, "executable",
        "%d%% of %d class names look obfuscated" % (pct, len(names)),
        "Class and method names reveal the structure and intent of the code.",
        fix, masvs="MASVS-RESILIENCE-3", effort="M", attacker="minutes", conf=0.75,
        limits=limits)]


# ------------------------------------------------- resilience, network, keychain

DEBUG_MARKERS = [b"ptrace", b"PT_DENY_ATTACH", b"P_TRACED", b"/Applications/Cydia.app",
                 b"cydia://", b"MobileSubstrate", b"/private/var/lib/apt", b"FridaGadget",
                 b"frida"]
TAMPER_MARKERS = [b"DCAppAttestService", b"DeviceCheck", b"_dyld_get_image_name",
                  b"_dyld_image_count", b"SecCodeCheckValidity", b"embedded.mobileprovision"]
PIN_MARKERS = [b"TrustKit", b"AFSSLPinningMode", b"pinnedCertificates", b"NSPinnedDomains",
               b"SecTrustSetAnchorCertificates"]


@check("ios_resilience", IOS,
       [Category.ANTI_DEBUG, Category.ANTI_TAMPER, Category.NETWORK, Category.STORAGE], quick=False)
def resilience_check(path: str) -> List[Finding]:
    b = _bundle(path)
    m = b.macho
    if m is None:
        return []
    if m.encrypted:
        return [_finding(
            "IOS-011", "Strings unreadable: binary is encrypted", cat, Severity.INFO,
            "executable", "LC_ENCRYPTION_INFO cryptid = 1",
            "FairPlay encryption hides code strings, so this category was not rated.",
            "Scan an unencrypted build, such as an Xcode archive export.",
            conf=1.0, limits="App Store builds are always encrypted.", inconclusive=True)
            for cat in (Category.ANTI_DEBUG, Category.ANTI_TAMPER, Category.NETWORK,
                        Category.STORAGE)]
    lib = _lib(b)
    sev = Severity.LOW if lib else Severity.MEDIUM
    limits = ("String search only. Protections hidden in packed code are not seen, and a "
              "marker's presence does not prove it is enforced.")
    main = [("executable", m.data)]
    out: List[Finding] = []
    if not present(main, DEBUG_MARKERS):
        out.append(_finding(
            "IOS-012", "No debugger, jailbreak or hook detection found", Category.ANTI_DEBUG,
            sev, "executable", "No markers in the main binary",
            "Attackers can attach debuggers or hooking frameworks such as Frida without "
            "resistance.",
            "Add runtime checks for debuggers, jailbroken devices and injected libraries, and "
            "react server-side to failed checks.",
            masvs="MASVS-RESILIENCE-4", effort="L", attacker="minutes", conf=0.6, limits=limits))
    if not present(main, TAMPER_MARKERS):
        out.append(_finding(
            "IOS-013", "No integrity or attestation check found", Category.ANTI_TAMPER, sev,
            "executable", "No markers in the main binary",
            "A repackaged or modified build runs without detection.",
            "Use App Attest with server-side verification and detect injected libraries.",
            masvs="MASVS-RESILIENCE-2", effort="L", attacker="hours", conf=0.6, limits=limits))
    plist_pin = bool(b.info and _dict(b.info.get("NSAppTransportSecurity")).get("NSPinnedDomains"))
    if not plist_pin and not present(main + b.frameworks(), PIN_MARKERS):
        out.append(_finding(
            "IOS-014", "No certificate pinning found", Category.NETWORK,
            Severity.LOW if lib else Severity.MEDIUM, "executable",
            "No pinning markers in the binary, frameworks or Info.plist",
            "Traffic can be intercepted with a user-installed CA, exposing the backend API.",
            "Pin the server key with NSPinnedDomains (iOS 14+) or TrustKit, and plan key rotation.",
            masvs="MASVS-NETWORK-2", effort="M", attacker="minutes", conf=0.6,
            limits="String search only. Custom pinning may use other APIs."))
    if present(main, [b"kSecAttrAccessibleAlways"]):
        out.append(_finding(
            "IOS-015", "Keychain items may be accessible without a device lock",
            Category.STORAGE, Severity.MEDIUM, "executable", "kSecAttrAccessibleAlways referenced",
            "Items stored with this class stay readable while the device is locked.",
            "Use kSecAttrAccessibleWhenUnlockedThisDeviceOnly or a stricter class.",
            "kSecAttrAccessible: kSecAttrAccessibleWhenUnlockedThisDeviceOnly",
            masvs="MASVS-STORAGE-1", effort="S", attacker="hours", conf=0.7,
            limits="Reference presence only. The constant may be unused."))
    return out


# ---------------------------------------------------------------- secrets

@check("ios_secrets", IOS, [Category.SECRETS])
def secrets_check(path: str) -> List[Finding]:
    b = _bundle(path)
    out = scan_secrets(b.entries())
    if b.macho is not None and b.macho.encrypted:
        out.append(_finding(
            "IOS-016", "Secret scan incomplete: binary is encrypted", Category.SECRETS,
            Severity.INFO, "executable", "LC_ENCRYPTION_INFO cryptid = 1",
            "Secrets inside the encrypted code were not searched. Resource files were.",
            "Scan an unencrypted build, such as an Xcode archive export.",
            conf=1.0, limits="App Store builds are always encrypted.", inconclusive=True))
    return out
