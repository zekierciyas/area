"""Demo targets for every platform area audits, each with a vulnerable and a hardened build and the
expected result written down before the first scan.

    python3 demo/platforms.py build [apk aar dotnet js ios electron ...] [--out out/demo]
    python3 demo/platforms.py check [platform ...] [--level deep] [--out out/demo]

`build` makes the artifacts. `check` scans each one with area, compares the result with EXPECT and prints
a matrix; the details go to `out/demo/platform-results.json`. A mismatch is either a gap in area (fix the
rule) or a wrong expectation (fix it here, with the reason). The Android APK demos are built by
demo/build.py and judged by demo/ground_truth.py (via demo/evaluate.py), not by EXPECT.

Not covered, because this machine cannot build them: Flutter, Unity, native Windows PE, and an iOS app with
Swift or UIKit (no iPhone SDK without Xcode). The iOS demo is an Objective-C Mach-O built for the iOS
platform with the macOS SDK and `-undefined dynamic_lookup`; it has real load commands, symbols and
ObjC metadata but never runs.
"""
from __future__ import annotations

import argparse
import glob
import json
import os
import shutil
import subprocess
import sys
import tempfile
import zipfile
from typing import Any, Callable, Dict, List, Optional

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(ROOT, "src"))

import build as apk_build  # noqa: E402

SEV = ["critical", "high", "medium", "low", "info"]


class PlatformError(Exception):
    pass


def log(msg: str) -> None:
    print(msg, flush=True)


def sh(cmd: List[str], cwd: Optional[str] = None, what: str = "") -> str:
    r = subprocess.run(cmd, cwd=cwd, capture_output=True, text=True)
    if r.returncode:
        tail = "\n".join((r.stdout + r.stderr).strip().splitlines()[-12:])
        raise PlatformError("%s failed (exit %d):\n%s" % (what or cmd[0], r.returncode, tail))
    return r.stdout


def zip_dir(src: str, dest: str, names: Optional[List[str]] = None) -> None:
    os.makedirs(os.path.dirname(dest), exist_ok=True)
    with zipfile.ZipFile(dest, "w", zipfile.ZIP_DEFLATED) as z:
        for base, _, files in os.walk(src):
            for fn in sorted(files):
                full = os.path.join(base, fn)
                z.write(full, os.path.relpath(full, src).replace(os.sep, "/"))


# ------------------------------------------------------------------------------------------- AAR

AAR_MANIFEST_VULN = """<?xml version="1.0" encoding="utf-8"?>
<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="dev.area.demolib">
    <uses-permission android:name="android.permission.INTERNET" />
    <application android:allowBackup="true" android:usesCleartextTraffic="true">
        <service android:name="dev.area.demo.SyncService" android:exported="true" />
        <receiver android:name="dev.area.demo.BootReceiver" android:exported="true" />
        <provider android:name="dev.area.demo.NotesProvider" android:authorities="dev.area.demolib.notes"
            android:exported="true" />
        <activity android:name="dev.area.demo.LinkActivity" android:exported="true">
            <intent-filter>
                <action android:name="android.intent.action.VIEW" />
                <category android:name="android.intent.category.DEFAULT" />
                <category android:name="android.intent.category.BROWSABLE" />
                <data android:scheme="demolib" android:host="open" />
            </intent-filter>
        </activity>
    </application>
</manifest>
"""
AAR_MANIFEST_HARD = """<?xml version="1.0" encoding="utf-8"?>
<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="dev.area.demolib">
    <uses-permission android:name="android.permission.INTERNET" />
    <application android:allowBackup="false" android:usesCleartextTraffic="false">
        <service android:name="dev.area.demo.SyncService" android:exported="false" />
        <receiver android:name="dev.area.demo.BootReceiver" android:exported="false" />
        <provider android:name="dev.area.demo.NotesProvider" android:authorities="dev.area.demolib.notes"
            android:exported="false" />
    </application>
</manifest>
"""
POM_VULN = """<?xml version="1.0" encoding="UTF-8"?>
<project xmlns="http://maven.apache.org/POM/4.0.0">
  <modelVersion>4.0.0</modelVersion>
  <groupId>dev.area</groupId>
  <artifactId>demolib</artifactId>
  <version>1.0.0</version>
  <packaging>aar</packaging>
  <dependencies>
    <dependency><groupId>com.squareup.okhttp3</groupId><artifactId>okhttp</artifactId><version>[3.0,4.0)</version></dependency>
    <dependency><groupId>com.google.code.gson</groupId><artifactId>gson</artifactId><version>LATEST</version></dependency>
    <dependency><groupId>org.apache.logging.log4j</groupId><artifactId>log4j-core</artifactId><version>2.14.1</version></dependency>
  </dependencies>
</project>
"""
POM_HARD = """<?xml version="1.0" encoding="UTF-8"?>
<project xmlns="http://maven.apache.org/POM/4.0.0">
  <modelVersion>4.0.0</modelVersion>
  <groupId>dev.area</groupId>
  <artifactId>demolib</artifactId>
  <version>1.0.0</version>
  <packaging>aar</packaging>
  <dependencies>
    <dependency><groupId>com.squareup.okhttp3</groupId><artifactId>okhttp</artifactId><version>4.12.0</version></dependency>
    <dependency><groupId>com.google.code.gson</groupId><artifactId>gson</artifactId><version>2.10.1</version></dependency>
  </dependencies>
</project>
"""
LIB_KEEP = """# Hardened library: the public entry point keeps its name, everything else is renamed.
-dontoptimize
-allowaccessmodification
-repackageclasses ''
-dontwarn **
-keep public class dev.area.demo.Features { public *; }
-keep class * extends android.app.Activity
-keep class * extends android.app.Service
-keep class * extends android.content.BroadcastReceiver
-keep class * extends android.content.ContentProvider
"""


def _apk_work(out: str, variant: str, tools: Dict[str, str]) -> str:
    """The compiled classes of an Android demo build (built when missing)."""
    work = os.path.join(out, variant, "work")
    if not glob.glob(os.path.join(work, "classes", "**", "*.class"), recursive=True):
        apk_build.build_variant(variant, out, tools, None, True)
    return work


def build_aar(out: str) -> Dict[str, Dict[str, Any]]:
    tools = apk_build.find_tools(apk_build.find_sdk())
    res: Dict[str, Dict[str, Any]] = {}
    for variant, manifest, pom in (("vulnerable", AAR_MANIFEST_VULN, POM_VULN), ("hardened", AAR_MANIFEST_HARD, POM_HARD)):
        log("[aar %s] build" % variant)
        work = _apk_work(out, variant, tools)
        stage = os.path.join(out, "aar", variant, "stage")
        shutil.rmtree(stage, ignore_errors=True)
        os.makedirs(stage)
        with open(os.path.join(stage, "AndroidManifest.xml"), "w", encoding="utf-8") as f:
            f.write(manifest)
        open(os.path.join(stage, "R.txt"), "w").close()
        os.makedirs(os.path.join(stage, "res"))
        classes = os.path.join(work, "classes")
        jar = os.path.join(stage, "classes.jar")
        mapping = ""
        if variant == "vulnerable":
            # library classes only: the generated R classes belong to the app
            tmp = tempfile.mkdtemp()
            shutil.copytree(classes, os.path.join(tmp, "c"))
            for r in glob.glob(os.path.join(tmp, "c", "dev", "area", "demo", "R.class")) + glob.glob(
                    os.path.join(tmp, "c", "dev", "area", "demo", "R$*.class")):
                os.remove(r)
            sh(["jar", "cf", jar, "-C", os.path.join(tmp, "c"), "."], what="jar")
            shutil.rmtree(tmp)
            shutil.copytree(os.path.join(apk_build.APP, "vulnerable", "assets"), os.path.join(stage, "assets"))
        else:
            tmp = tempfile.mkdtemp()
            src_jar = os.path.join(tmp, "in.jar")
            sh(["jar", "cf", src_jar, "-C", classes, "."], what="jar")
            rules = os.path.join(tmp, "keep.pro")
            with open(rules, "w") as rf:
                rf.write(LIB_KEEP)
            mapping = os.path.join(out, "aar", variant, "mapping.txt")
            sh(["java", "-cp", tools["d8jar"], "com.android.tools.r8.R8", "--release", "--classfile", "--lib",
                tools["android_jar"], "--pg-conf", rules, "--pg-map-output", mapping, "--output", jar, src_jar],
               what="R8 (library)")
            shutil.rmtree(tmp)
        aar = os.path.join(out, "aar", variant, "demolib-%s.aar" % variant)
        zip_dir(stage, aar)
        with open(os.path.join(out, "aar", variant, "demolib-%s.pom" % variant), "w", encoding="utf-8") as f:
            f.write(pom)
        res[variant] = {"path": aar, "mapping": mapping or None}
        log("  %s (%d bytes)" % (aar, os.path.getsize(aar)))
    return res



# ----------------------------------------------------------------------------------------- .NET

CSPROJ = """<Project Sdk="Microsoft.NET.Sdk">
  <PropertyGroup>
    <TargetFramework>net10.0</TargetFramework>
    <OutputType>Library</OutputType>
    <AssemblyName>%(name)s</AssemblyName>
    <RootNamespace>AreaDemo</RootNamespace>
    <Optimize>true</Optimize>
    <DebugType>%(debug)s</DebugType>
    <GenerateDocumentationFile>false</GenerateDocumentationFile>
    <Deterministic>true</Deterministic>
  </PropertyGroup>
</Project>
"""


def _obfuscate_dotnet(text: str) -> str:
    """Rename the N_ identifiers to short names, as an obfuscator would."""
    import re

    names = sorted(set(re.findall(r"\bN_\w+", text)))
    for i, n in enumerate(names):
        text = re.sub(r"\b%s\b" % n, "_%s" % chr(97 + i), text)
    for old, new in (("CustomerService", "A"), ("AreaDemo.Customers", "a"), ("password", "p"), ("salt", "q"),
                     ("data", "r"), ("key", "s"), ("name", "t"), ("user", "u"), ("action", "v"), ("url", "w"),
                     ("display", "x"), ("prefix", "y"), ("width", "z")):
        text = re.sub(r"\b%s\b" % re.escape(old), new, text)
    return text


def build_dotnet(out: str) -> Dict[str, Dict[str, Any]]:
    if not shutil.which("dotnet"):
        raise PlatformError("the .NET SDK (dotnet) is needed for the .NET demo")
    res: Dict[str, Dict[str, Any]] = {}
    for variant, debug in (("vulnerable", "portable"), ("hardened", "none")):
        log("[dotnet %s] build" % variant)
        proj = os.path.join(out, "dotnet", variant, "proj")
        shutil.rmtree(proj, ignore_errors=True)
        os.makedirs(proj)
        with open(os.path.join(HERE, "dotnet", variant, "Lib.cs"), encoding="utf-8") as f:
            text = f.read()
        if variant == "hardened":
            text = _obfuscate_dotnet(text)
        with open(os.path.join(proj, "Lib.cs"), "w", encoding="utf-8") as f:
            f.write(text)
        name = "Demo.Customers" if variant == "vulnerable" else "a"
        with open(os.path.join(proj, "Demo.csproj"), "w", encoding="utf-8") as f:
            f.write(CSPROJ % {"name": name, "debug": debug})
        sh(["dotnet", "build", "-c", "Release", "--nologo", "-v", "q", "-p:ContinuousIntegrationBuild=true"],
           cwd=proj, what="dotnet build")
        built = os.path.join(proj, "bin", "Release", "net10.0")
        dll = os.path.join(out, "dotnet", variant, name + ".dll")
        for f in os.listdir(os.path.join(out, "dotnet", variant)):
            if f != "proj":
                os.remove(os.path.join(out, "dotnet", variant, f))
        shutil.copy(os.path.join(built, name + ".dll"), dll)
        if os.path.isfile(os.path.join(built, name + ".pdb")):
            shutil.copy(os.path.join(built, name + ".pdb"), os.path.join(out, "dotnet", variant, name + ".pdb"))
        res[variant] = {"path": dll, "mapping": None}
        log("  %s (%d bytes)" % (dll, os.path.getsize(dll)))
    return res



# ------------------------------------------------------------------------------------------- iOS

def _set_flags(path: str, clear: int = 0, set_: int = 0) -> None:
    """Change the flags field of a thin 64-bit Mach-O header (used to build a binary without PIE)."""
    import struct

    with open(path, "r+b") as f:
        f.seek(24)
        flags, = struct.unpack("<I", f.read(4))
        f.seek(24)
        f.write(struct.pack("<I", (flags & ~clear) | set_))


def build_ios(out: str) -> Dict[str, Dict[str, Any]]:
    import plistlib
    import re

    sdk = sh(["xcrun", "--sdk", "macosx", "--show-sdk-path"], what="xcrun").strip()
    res: Dict[str, Dict[str, Any]] = {}
    for variant in ("vulnerable", "hardened"):
        log("[ios %s] build" % variant)
        base = os.path.join(out, "ios", variant)
        shutil.rmtree(base, ignore_errors=True)
        os.makedirs(base)
        with open(os.path.join(HERE, "ios", variant, "main.m"), encoding="utf-8") as f:
            src = f.read()
        extra = ["CustomerProfile", "PaymentProcessor", "SessionStore", "NetworkRequestBuilder", "AnalyticsReporter",
                 "ThemeManager", "NotificationScheduler", "InvoiceFormatter", "LocationTracker", "CacheCoordinator",
                 "ReceiptValidator", "SettingsRepository", "OnboardingFlow", "SearchIndexer", "FeatureFlagStore",
                 "DeviceInfoProvider", "ContactSynchronizer", "MediaDownloader", "LogUploader", "PreferenceMigrator"]
        gen = "".join("\n@interface %s : NSObject\n- (NSInteger)value;\n@end\n@implementation %s\n"
                      "- (NSInteger)value { return %d; }\n@end\n" % (("N_" + n) if variant == "hardened" else n,
                                                                       ("N_" + n) if variant == "hardened" else n, i)
                      for i, n in enumerate(extra))
        src = src.replace("int main(", gen + "\nint main(", 1)
        if variant == "hardened":
            names = sorted(set(re.findall(r"\bN_\w+", src)))
            for i, n in enumerate(names):
                src = re.sub(r"\b%s\b" % n, "a%d" % i, src)
        srcfile = os.path.join(base, "main.m")
        with open(srcfile, "w", encoding="utf-8") as f:
            f.write(src)
        exe = os.path.join(base, "Demo")
        flags = (["-fno-stack-protector", "-O0", "-g"] if variant == "vulnerable"
                 else ["-fstack-protector-all", "-O2"])
        sh(["clang", "-target", "arm64-apple-macos12", "-isysroot", sdk, "-fobjc-arc"] + flags +
           ["-framework", "Foundation", "-framework", "Security", srcfile, "-o", exe], what="clang")
        sh(["vtool", "-set-build-version", "ios", "15.0", "15.0", "-replace", "-output", exe + ".ios", exe],
           what="vtool")
        os.replace(exe + ".ios", exe)
        if variant == "vulnerable":
            _set_flags(exe, clear=0x200000)         # MH_PIE off: a build that is not position independent
        else:
            sh(["strip", "-x", exe], what="strip")  # local symbols removed
        ent = os.path.join(base, "entitlements.plist")
        with open(ent, "wb") as f:
            plistlib.dump({"get-task-allow": True} if variant == "vulnerable" else
                          {"com.apple.developer.associated-domains": ["applinks:demo.invalid"]}, f)
        sh(["codesign", "-s", "-", "--force", "--entitlements", ent, exe], what="codesign")
        info = {"CFBundleExecutable": "Demo", "CFBundleIdentifier": "dev.area.demo", "CFBundleName": "Demo",
                "CFBundleShortVersionString": "1.0", "MinimumOSVersion": "15.0"}
        if variant == "vulnerable":
            info.update({"NSAppTransportSecurity": {"NSAllowsArbitraryLoads": True}, "UIFileSharingEnabled": True,
                         "CFBundleURLTypes": [{"CFBundleURLSchemes": ["demoapp"]}]})
        else:
            info.update({"NSAppTransportSecurity": {"NSPinnedDomains": {"api.demo.invalid": {
                "NSIncludesSubdomains": True, "NSPinnedCAIdentities": [{
                    "SPKI-SHA256-BASE64": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="}]}}}})
        app = os.path.join(base, "Payload", "Demo.app")
        os.makedirs(app)
        shutil.copy(exe, os.path.join(app, "Demo"))
        with open(os.path.join(app, "Info.plist"), "wb") as f:
            plistlib.dump(info, f)
        ipa = os.path.join(base, "Demo-%s.ipa" % variant)
        with zipfile.ZipFile(ipa, "w", zipfile.ZIP_DEFLATED) as z:
            for root, _, files in os.walk(os.path.join(base, "Payload")):
                for fn in files:
                    full = os.path.join(root, fn)
                    z.write(full, os.path.relpath(full, base))
        res[variant] = {"path": ipa, "mapping": None}
        log("  %s (%d bytes)" % (ipa, os.path.getsize(ipa)))
    return res



# ----------------------------------------------------------------------------- JavaScript, Electron

def _obfuscate_js(text: str) -> str:
    """What an obfuscator does to names: N_ identifiers become _0x names, comments and indentation go."""
    import re

    names = sorted(set(re.findall(r"\bN_\w+", text)))
    for i, n in enumerate(names):
        text = re.sub(r"\b%s\b" % n, "_0x%04x" % (0x1a2b + i * 37), text)
    lines = [ln.strip() for ln in text.split("\n") if ln.strip() and not ln.strip().startswith("//")]
    return " ".join(lines) + "\n"           # minified: one line


def build_js(out: str) -> Dict[str, Dict[str, Any]]:
    res: Dict[str, Dict[str, Any]] = {}
    for variant in ("vulnerable", "hardened"):
        log("[js %s] build" % variant)
        dist = os.path.join(out, "js", variant, "dist")
        shutil.rmtree(dist, ignore_errors=True)
        os.makedirs(dist)
        src = os.path.join(HERE, "js", variant)
        for fn in sorted(os.listdir(src)):
            if variant == "hardened" and fn.endswith(".js"):
                with open(os.path.join(src, fn), encoding="utf-8") as f:
                    text = _obfuscate_js(f.read())
                with open(os.path.join(dist, fn), "w", encoding="utf-8") as f:
                    f.write(text)
            else:
                shutil.copy(os.path.join(src, fn), os.path.join(dist, fn))
        if variant == "vulnerable":     # the source map a build tool writes next to a bundle
            with open(os.path.join(dist, "bundle.js.map"), "w", encoding="utf-8") as f:
                json.dump({"version": 3, "file": "bundle.js", "sources": ["src/session.js", "src/report.js"],
                           "sourcesContent": ["// original sources are in the map", "// ..."], "mappings": "AAAA"}, f)
        with open(os.path.join(dist, "package.json"), "w", encoding="utf-8") as f:
            json.dump({"name": "demo-bundle", "version": "1.0.0", "main": "bundle.js"}, f)
        res[variant] = {"path": dist, "mapping": None}
        log("  %s" % dist)
    return res


def _asar(files: Dict[str, bytes]) -> bytes:
    import struct

    tree: Dict[str, Any] = {}
    blobs, offset = b"", 0
    for path, data in files.items():
        node = tree
        parts = path.split("/")
        for d in parts[:-1]:
            node = node.setdefault(d, {"files": {}})["files"]
        node[parts[-1]] = {"size": len(data), "offset": str(offset)}
        blobs += data
        offset += len(data)
    js = json.dumps({"files": tree}).encode()
    pad = (-len(js)) % 4
    payload = 4 + len(js) + pad
    return struct.pack("<4I", 4, 4 + payload, payload, len(js)) + js + b"\0" * pad + blobs


FUSE_SENTINEL = "dL7pKGdnNz796PbbjQWNKmHXBZaB9tsX"
# RunAsNode, CookieEncryption, NodeOptionsEnvironmentVariable, NodeCliInspectArguments,
# EmbeddedAsarIntegrityValidation, OnlyLoadAppFromAsar, LoadBrowserProcessSpecificV8Snapshot,
# GrantFileProtocolExtraPrivileges
FUSES = {"vulnerable": "10110001", "hardened": "01001110"}


def build_electron(out: str) -> Dict[str, Dict[str, Any]]:
    """An Electron app folder: package.json, resources, and a stand-in `electron` executable. The stand-in is a
    real Mach-O (built with clang) that carries the Electron fuse wire; it is not Electron. Fuses can only be
    read from a real executable, and downloading the real one is a choice for whoever runs this."""
    res: Dict[str, Dict[str, Any]] = {}
    for variant in ("vulnerable", "hardened"):
        log("[electron %s] build" % variant)
        app = os.path.join(out, "electron", variant, "App")
        shutil.rmtree(app, ignore_errors=True)
        os.makedirs(os.path.join(app, "resources"))
        src = os.path.join(HERE, "electron", variant)
        pkg = json.dumps({"name": "demo-electron", "version": "1.0.0", "main": "main.js"}).encode()
        with open(os.path.join(app, "package.json"), "wb") as f:
            f.write(pkg)
        files = {"package.json": pkg}
        for fn in sorted(os.listdir(src)):
            with open(os.path.join(src, fn), encoding="utf-8") as f:
                text = f.read()
            if variant == "hardened" and fn.endswith(".js"):
                text = _obfuscate_js(text)
            files[fn] = text.encode()
        if variant == "hardened":
            with open(os.path.join(app, "resources", "app.asar"), "wb") as f:
                f.write(_asar(files))
        else:
            os.makedirs(os.path.join(app, "resources", "app"))
            for fn, data in files.items():
                with open(os.path.join(app, "resources", "app", fn), "wb") as f:
                    f.write(data)
        c = os.path.join(app, "stub.c")
        with open(c, "w") as f:
            f.write('const char fuse_wire[] = "%s" "\\x01\\x08" "%s";\nint main(void) { return fuse_wire[40]; }\n'
                    % (FUSE_SENTINEL, FUSES[variant]))
        sh(["clang", "-O0", "-o", os.path.join(app, "electron"), c], what="clang (fuse stand-in)")
        os.remove(c)
        res[variant] = {"path": app, "mapping": None}
        log("  %s" % app)
    return res


def build_apk(out: str) -> Dict[str, Dict[str, Any]]:
    """The two Android demo APKs. Their ground truth is `ground_truth.py`; this only makes one command cover them."""
    sdk = apk_build.find_sdk()
    tools = apk_build.find_tools(sdk)
    clang = apk_build.find_ndk_clang(sdk)
    res: Dict[str, Dict[str, Any]] = {}
    for variant in apk_build.DEFAULT_VARIANTS:
        apk = os.path.join(out, variant, "demo-%s.apk" % variant)
        if not os.path.isfile(apk):
            log("[apk %s] build" % variant)
            apk_build.build_variant(variant, out, tools, clang, clang is None)
        mapping = os.path.join(out, variant, "mapping.txt")
        res[variant] = {"path": apk, "mapping": mapping if os.path.isfile(mapping) else None,
                        "mapping_required": os.path.isfile(mapping)}
        log("  %s" % apk)
    return res


BUILDERS: Dict[str, Callable[[str], Dict[str, Dict[str, Any]]]] = {"apk": build_apk, "aar": build_aar, "dotnet": build_dotnet, "ios": build_ios, "js": build_js, "electron": build_electron}


# ---------------------------------------------------------------------------------- expectations
# Each item is a weakness the demo contains on purpose: (id, what it is, any of these rules reports it).
# A flow rule counts for the single-method rule it replaces. Written from the planted code, not from what
# area printed.
def X(ident: str, what: str, *rules: str) -> Dict[str, Any]:
    return {"id": ident, "what": what, "any": list(rules)}


ANDROID_CODE = [
    X("crypto-ecb", "AES in ECB mode", "REA-CRY-001"),
    X("crypto-key", "key literal in code", "REA-CRY-003"),
    X("crypto-md5", "MD5 password hash", "REA-CRY-002"),
    X("crypto-iv", "constant IV", "REA-CRY-004"),
    X("crypto-devkey", "key derived from a device id", "REA-CRY-005"),
    X("crypto-random", "java.util.Random for a code", "REA-CRY-006"),
    X("crypto-compare", "MAC compared without constant time", "REA-CRY-007"),
    X("crypto-seed", "SecureRandom seeded with a constant", "REA-CRY-008"),
    X("crypto-rsa", "RSA PKCS#1 v1.5", "REA-CRY-009"),
    X("crypto-xor", "key hidden with XOR", "REA-CRY-012"),
    X("secret-encoded", "secret hidden by encoding or splitting", "REA-SEC-001"),
    X("net-trustall", "trust manager accepts everything", "REA-NET-003"),
    X("net-hostname", "hostname verifier always true", "REA-NET-001"),
    X("net-webview-ssl", "WebView ignores TLS errors", "REA-NET-002"),
    X("net-oldtls", "TLS 1.0", "REA-NET-004"),
    X("net-url-secret", "secret in the URL", "REA-NET-005", "REA-FLOW-010"),
    X("net-local-server", "server on every interface", "REA-NET-006"),
    X("net-nopin", "no pinning", "AREA-NET-001"),
    X("web-file", "file access from file URLs", "REA-WEB-001"),
    X("web-bridge", "JavaScript bridge", "REA-WEB-002"),
    X("web-url", "untrusted URL in a WebView", "REA-WEB-003", "REA-FLOW-001"),
    X("web-mixed", "mixed content", "REA-WEB-004"),
    X("web-debug", "WebView debugging on", "REA-WEB-005"),
    X("sto-prefs", "token in plain preferences", "REA-STO-001", "REA-FLOW-007"),
    X("sto-external", "data on external storage", "REA-STO-003"),
    X("sto-clipboard", "token on the clipboard", "REA-STO-004", "REA-FLOW-008"),
    X("sto-keyboard", "password field suggestions", "REA-STO-006"),
    X("ipc-pending", "mutable PendingIntent", "REA-IPC-001"),
    X("ipc-redirect", "intent redirection", "REA-IPC-002", "REA-FLOW-002"),
    X("ipc-broadcast", "token in an implicit broadcast", "REA-IPC-003", "REA-FLOW-009"),
    X("ipc-path", "path traversal / zip slip", "REA-IPC-004", "REA-IPC-005", "REA-FLOW-003"),
    X("auth-creds", "hard-coded test credentials", "REA-AUTH-001"),
    X("auth-jwt", "JWT alg none", "REA-AUTH-002"),
    X("auth-pin", "PIN without lockout", "REA-AUTH-003", "REA-AUTH-005"),
    X("auth-otp", "OTP checked on the client", "REA-AUTH-004"),
    X("biz-premium", "premium flag on the device", "REA-BIZ-001"),
    X("log-token", "token in the log", "REA-LOG-001", "REA-FLOW-006"),
]
ANDROID_MANIFEST_LIB = [
    X("manifest-exported", "exported service, receiver or provider", "AREA-MANIFEST-004"),
    X("manifest-activity", "exported activity", "AREA-MANIFEST-005"),
]
ANDROID_RESILIENCE = [
    X("res-obf", "readable class names", "AREA-OBF-001"),
    X("res-debug", "no debugger or root detection", "AREA-DEBUG-001"),
    X("res-tamper", "no integrity check", "AREA-TAMPER-001"),
]
SECRETS_ASSETS = [
    X("secret-key", "private key file", "AREA-SECRET-002"),
    X("secret-jwt", "token in a config file", "AREA-SECRET-006"),
    X("secret-keystore", "keystore shipped", "AREA-SECRET-007"),
    X("secret-aws", "AWS key in code", "AREA-SECRET-001"),
]

DOTNET_VULN = [
    X("names", "readable type and member names", "AREA-DOTNET-001"),
    X("pdb", "debug symbol path in the assembly", "AREA-DOTNET-002"),
    X("authenticode", "no Authenticode signature", "AREA-DOTNET-003"),
    X("strongname", "no strong name", "AREA-DOTNET-004"),
    X("debugger", "no debugger detection", "AREA-DOTNET-005"),
    X("secret-aws", "AWS key in a string", "AREA-SECRET-001"),
    X("secret-jwt", "token in a string", "AREA-SECRET-006"),
    X("secret-key", "private key in a string", "AREA-SECRET-002"),
    X("weak-hash", "MD5 password hash", "AREA-DOTNET-007"),
    X("weak-cipher", "DES in ECB mode", "AREA-DOTNET-007"),
    X("cert-validation", "certificate validation switched off", "AREA-DOTNET-008"),
    X("process", "a command built from input", "AREA-DOTNET-009"),
]

IOS_VULN = [
    X("get-task-allow", "debugger can attach (get-task-allow)", "IOS-001"),
    X("ats", "App Transport Security off", "IOS-002"),
    X("file-sharing", "Documents folder shared", "IOS-003"),
    X("url-scheme", "custom URL scheme", "IOS-004"),
    X("pie", "not position independent", "IOS-005"),
    X("stack", "no stack protector", "IOS-006"),
    X("symbols", "local symbols kept", "IOS-007"),
    X("names", "readable class names", "IOS-010"),
    X("jb", "no debugger or jailbreak detection", "IOS-012"),
    X("attest", "no integrity or attestation check", "IOS-013"),
    X("pinning", "no certificate pinning", "IOS-014"),
    X("keychain", "keychain item readable while locked", "IOS-015"),
    X("secret-aws", "AWS key in the binary", "AREA-SECRET-001"),
    X("secret-jwt", "token in the binary", "AREA-SECRET-006"),
]

JS_VULN = [
    X("readable", "readable source", "AREA-JS-001"),
    X("map", "source map shipped", "AREA-JS-002"),
    X("secret-file", "secret file shipped", "AREA-JS-003"),
    X("http", "plain http endpoints", "AREA-JS-004"),
    X("secret-aws", "AWS key in code", "AREA-SECRET-001"),
    X("secret-jwt", "token in code", "AREA-SECRET-006"),
]
ELECTRON_VULN = [
    X("node", "Node integration in a renderer", "AREA-ELEC-001"),
    X("isolation", "context isolation off", "AREA-ELEC-002"),
    X("websecurity", "web security off", "AREA-ELEC-003"),
    X("sandbox", "sandbox off", "AREA-ELEC-004"),
    X("remote", "remote module", "AREA-ELEC-005"),
    X("insecure-content", "insecure content allowed", "AREA-ELEC-006"),
    X("devtools", "DevTools opened from code", "AREA-ELEC-007"),
    X("inspector", "remote debugging switch", "AREA-ELEC-008"),
    X("fuse-runasnode", "RunAsNode fuse on", "AREA-ELEC-010"),
    X("fuse-inspect", "CLI inspect fuse on", "AREA-ELEC-011"),
    X("fuse-nodeoptions", "NODE_OPTIONS fuse on", "AREA-ELEC-012"),
    X("fuse-integrity", "asar integrity off", "AREA-ELEC-013"),
    X("fuse-onlyasar", "OnlyLoadAppFromAsar off", "AREA-ELEC-014"),
    X("fuse-file", "file:// extra privileges", "REA-FUSE-001"),
    X("ipc-exec", "an IPC handler runs a command from the renderer", "AREA-ELEC-015"),
    X("open-external", "shell.openExternal with an unchecked URL", "AREA-ELEC-016"),
    X("readable", "readable source", "AREA-JS-001"),
    X("http", "plain http endpoints", "AREA-JS-004"),
    X("secret-aws", "AWS key in code", "AREA-SECRET-001"),
]

EXPECT: Dict[str, Dict[str, Any]] = {
    "aar/vulnerable": {"must": ANDROID_CODE + ANDROID_MANIFEST_LIB + ANDROID_RESILIENCE + SECRETS_ASSETS,
                       "deps": ["REA-DEP-001"]},
    "dotnet/vulnerable": {"must": DOTNET_VULN},
    # signing needs Windows tools (Authenticode) or a key file made by sn, which this machine lacks
    "dotnet/hardened": {"must": [], "clean": True, "allow": ["AREA-DOTNET-003", "AREA-DOTNET-004", "REA-SDK-001"]},
    "ios/vulnerable": {"must": IOS_VULN},
    "ios/hardened": {"must": [], "clean": True},
    "js/vulnerable": {"must": JS_VULN},
    "js/hardened": {"must": [], "clean": True},
    "electron/vulnerable": {"must": ELECTRON_VULN},
    # an asar is a plain archive, so REA always reports that its payload can be extracted: that is true
    "electron/hardened": {"must": [], "clean": True, "allow": ["REA-EXP-001"]},
    # the library is obfuscated, so without its mapping the score is capped and says so
    "aar/hardened": {"must": [], "clean": True, "blind_without_mapping": True,
                     "allow": ["REA-CRY-002", "REA-SDK-001", "AREA-NET-001"]},
}


def found_ids(scan: Dict[str, Any]) -> set:
    return {f["id"] for f in scan["findings"] if not f.get("inconclusive")}


def evaluate_apk(key: str, scan: Dict[str, Any]) -> Dict[str, Any]:
    """APK targets are judged by the locked ground truth (`expected.json`), not by `EXPECT`."""
    import evaluate as gt
    exp = gt.load_expected()
    if key.startswith("apk/hardened"):
        problems = gt.evaluate_hardened(scan, exp)
        found = total = 0
        missed: List[Dict[str, Any]] = []
    else:
        rows = gt.evaluate_vulnerable(scan, exp)
        sm = gt.summarize(rows)
        # these are found only when the NDK built libdemo.so; the ratchet is written for the build without it
        native = {"R08", "R10", "R11", "R12"}
        problems = ["%s %s: expected %s, got %s" % (r["id"], r["title"], r["expected"], r["actual"])
                    for r in sm["mismatches"] if not (r["id"] in native and r["actual"])]
        found, total, missed = sm["found"], sm["real"], []
        if scan["score"]["overall"] is not None and scan["score"]["overall"] > exp["scores"]["vulnerable"]["max_overall"]:
            problems.append("score %s is above %d" % (scan["score"]["overall"], exp["scores"]["vulnerable"]["max_overall"]))
    return {"found": found, "total": total, "missed": missed, "problems": problems,
            "score": scan["score"]["overall"], "grade": scan["score"]["grade"],
            "findings": len(scan["findings"])}


def evaluate(key: str, scan: Dict[str, Any]) -> Dict[str, Any]:
    if key.startswith("apk/"):
        return evaluate_apk(key, scan)
    exp = EXPECT[key]
    ids = found_ids(scan)
    missed = [m for m in exp.get("must", []) if not any(r in ids for r in m["any"])]
    missed += [m for m in ([{"id": "deps", "what": "unpinned or vulnerable dependency", "any": exp["deps"]}]
                           if exp.get("deps") and not any(r in ids for r in exp["deps"]) else [])]
    problems = []
    if exp.get("clean"):
        loud = [f for f in scan["findings"] if f["severity"] != "info" and f["id"] not in exp.get("allow", [])
                and not f.get("inconclusive")]
        problems += ["unexpected %s %s: %s" % (f["severity"], f["id"], f["title"]) for f in loud]
        if scan["score"].get("blind") and not exp.get("blind_without_mapping"):
            problems.append("names are unreadable but this build should be readable")
    total = len(exp.get("must", [])) + (1 if exp.get("deps") else 0)
    return {"found": total - len(missed), "total": total, "missed": missed, "problems": problems,
            "score": scan["score"]["overall"], "grade": scan["score"]["grade"],
            "findings": len(scan["findings"])}


def scan_target(path: str, level: str, mapping: Optional[str] = None) -> Dict[str, Any]:
    out = os.path.join(tempfile.mkdtemp(), "scan.json")
    cmd = [sys.executable, "-m", "area", "scan", path, "--level", level, "--authorized", "-o", out]
    if mapping:
        cmd += ["--mapping", mapping]
    r = subprocess.run(cmd, cwd=ROOT, env=dict(os.environ, PYTHONPATH=os.path.join(ROOT, "src")),
                       capture_output=True, text=True)
    if not os.path.exists(out):
        raise PlatformError("scan of %s failed (exit %d): %s" % (path, r.returncode, r.stderr[-400:]))
    with open(out, encoding="utf-8") as f:
        scan = json.load(f)
    scan["_exit"] = r.returncode
    return scan


def write_manifest(out: str, platform: str, built: Dict[str, Dict[str, Any]]) -> None:
    os.makedirs(os.path.join(out, platform), exist_ok=True)
    with open(os.path.join(out, platform, "artifacts.json"), "w", encoding="utf-8") as f:
        json.dump(built, f, indent=2, sort_keys=True)


def check(platforms: List[str], out: str, level: str) -> int:
    results: Dict[str, Any] = {}
    bad = 0
    for p in platforms:
        if not os.path.isfile(os.path.join(out, p, "artifacts.json")):
            write_manifest(out, p, BUILDERS[p](out))
        built = _existing(p, out)
        for variant, art in built.items():
            key = "%s/%s" % (p, variant)
            # the hardened APK is renamed by R8: it is only judged with its mapping, as the ground truth says
            scan = scan_target(art["path"], level, art["mapping"] if art.get("mapping_required") else None)
            ev = evaluate(key, scan)
            results[key] = dict(ev, exit=scan["_exit"])
            line = "%-22s %3s %-2s  %d/%d expected" % (key, ev["score"], ev["grade"], ev["found"], ev["total"])
            if ev["missed"]:
                line += "  MISSED: " + ", ".join(m["id"] for m in ev["missed"])
            if ev["problems"]:
                line += "  PROBLEMS: " + "; ".join(ev["problems"][:3])
            log(line)
            bad += bool(ev["missed"] or ev["problems"])
            if art.get("mapping") and not art.get("mapping_required"):
                mkey = key + "+mapping"
                EXPECT[mkey] = dict(EXPECT[key], blind_without_mapping=False)
                mscan = scan_target(art["path"], level, art["mapping"])
                mev = evaluate(mkey, mscan)
                results[mkey] = dict(mev, exit=mscan["_exit"])
                log("%-22s %3s %-2s  %d/%d expected%s" % (mkey, mev["score"], mev["grade"], mev["found"],
                                                          mev["total"], "  PROBLEMS: " + "; ".join(mev["problems"][:3])
                                                          if mev["problems"] else ""))
                bad += bool(mev["missed"] or mev["problems"])
    with open(os.path.join(out, "platform-results.json"), "w", encoding="utf-8") as f:
        json.dump(results, f, indent=2, sort_keys=True)
    return 1 if bad else 0


def _existing(p: str, out: str) -> Dict[str, Dict[str, Any]]:
    with open(os.path.join(out, p, "artifacts.json"), encoding="utf-8") as f:
        return json.load(f)


def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("action", choices=("build", "check"))
    ap.add_argument("platforms", nargs="*", default=None)
    ap.add_argument("--out", default=os.path.join(ROOT, "out", "demo"))
    ap.add_argument("--level", default="deep", choices=("quick", "standard", "deep"))
    args = ap.parse_args(argv)
    names = args.platforms or list(BUILDERS)
    out = os.path.abspath(args.out)
    try:
        if args.action == "build":
            for p in names:
                write_manifest(out, p, BUILDERS[p](out))
            return 0
        return check(names, out, args.level)
    except (PlatformError, apk_build.BuildError) as e:
        print("error: %s" % e, file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
