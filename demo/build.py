#!/usr/bin/env python3
"""Build the demo APKs without Gradle: aapt2, javac, d8 or R8, zipalign and apksigner.

  python3 demo/build.py [vulnerable|hardened|all] [--out out/demo] [--skip-native]

Needs the Android SDK (build-tools and a platform) and a JDK. The native library also needs the NDK;
without it the APK is built without a native library and the build says so.
The signing keys are generated into <out>/keys and never leave that folder.
"""
import argparse
import glob
import os
import re
import shutil
import subprocess
import sys
import zipfile

HERE = os.path.dirname(os.path.abspath(__file__))
APP = os.path.join(HERE, "app")
VARIANTS = {
    "vulnerable": {"min_sdk": 21, "target_sdk": 28, "obfuscate": False, "native_flags": ["-g", "-O0", "-fno-stack-protector"],
                   "sign": ["--v1-signing-enabled", "true", "--v2-signing-enabled", "false",
                            "--v3-signing-enabled", "false", "--v4-signing-enabled", "false"]},
    "hardened": {"min_sdk": 26, "target_sdk": 33, "obfuscate": True,
                 "native_flags": ["-O2", "-fstack-protector-strong", "-fvisibility=hidden", "-s",
                                  "-Wl,-z,relro,-z,now"],
                 "sign": ["--v1-signing-enabled", "false", "--v2-signing-enabled", "true",
                          "--v3-signing-enabled", "true", "--v4-signing-enabled", "false"]},
    # A release-mode build of the vulnerable code: not debuggable, R8, a release key, v2 and v3 signatures.
    # The weaknesses stay, so it tests what area finds in code that names no longer explain.
    "release-flawed": {"base": "vulnerable", "min_sdk": 26, "target_sdk": 33, "obfuscate": True,
                       "proguard": "hardened", "strip_debuggable": True,
                       "native_flags": ["-O2", "-fvisibility=hidden"],
                       "sign": ["--v1-signing-enabled", "false", "--v2-signing-enabled", "true",
                                "--v3-signing-enabled", "true", "--v4-signing-enabled", "false"]},
}
DEFAULT_VARIANTS = ("vulnerable", "hardened")


class BuildError(Exception):
    pass


def log(msg):
    print(msg, flush=True)


def version_key(name):
    return tuple(int(x) for x in re.findall(r"\d+", name))


def find_sdk():
    for p in (os.environ.get("ANDROID_HOME"), os.environ.get("ANDROID_SDK_ROOT"),
              os.path.expanduser("~/Library/Android/sdk"), os.path.expanduser("~/Android/Sdk")):
        if p and os.path.isdir(os.path.join(p, "build-tools")):
            return p
    raise BuildError("Android SDK not found. Set ANDROID_HOME.")


def find_tools(sdk):
    bts = sorted(os.listdir(os.path.join(sdk, "build-tools")), key=version_key, reverse=True)
    bt = next((os.path.join(sdk, "build-tools", v) for v in bts
               if os.path.isfile(os.path.join(sdk, "build-tools", v, "aapt2"))
               and os.path.isfile(os.path.join(sdk, "build-tools", v, "lib", "d8.jar"))
               and os.path.isfile(os.path.join(sdk, "build-tools", v, "apksigner"))), None)
    if not bt:
        raise BuildError("no build-tools with aapt2, d8.jar and apksigner")
    plats = sorted((d for d in os.listdir(os.path.join(sdk, "platforms"))
                    if os.path.isfile(os.path.join(sdk, "platforms", d, "android.jar"))),
                   key=version_key, reverse=True)
    if not plats:
        raise BuildError("no Android platform with android.jar")
    for exe in ("java", "javac", "jar", "keytool"):
        if not shutil.which(exe):
            raise BuildError("%s not found in PATH (a JDK is needed)" % exe)
    return {"aapt2": os.path.join(bt, "aapt2"), "d8jar": os.path.join(bt, "lib", "d8.jar"),
            "apksigner": os.path.join(bt, "apksigner"), "zipalign": os.path.join(bt, "zipalign"),
            "android_jar": os.path.join(sdk, "platforms", plats[0], "android.jar"),
            "build_tools": os.path.basename(bt), "platform": plats[0]}


def find_ndk_clang(sdk):
    cands = []
    for p in (os.environ.get("ANDROID_NDK_HOME"),):
        if p:
            cands.append(p)
    ndk_dir = os.path.join(sdk, "ndk")
    if os.path.isdir(ndk_dir):
        cands += [os.path.join(ndk_dir, v) for v in sorted(os.listdir(ndk_dir), key=version_key, reverse=True)]
    for ndk in cands:
        for clang in glob.glob(os.path.join(ndk, "toolchains", "llvm", "prebuilt", "*", "bin",
                                            "aarch64-linux-android26-clang")):
            try:
                r = subprocess.run([clang, "--version"], capture_output=True, text=True, timeout=30)
            except (OSError, subprocess.SubprocessError):
                continue
            if r.returncode == 0:
                return clang
    return None


def run(cmd, cwd=None, what=None):
    r = subprocess.run(cmd, cwd=cwd, capture_output=True, text=True)
    if r.returncode != 0:
        tail = "\n".join((r.stdout + r.stderr).strip().splitlines()[-15:])
        raise BuildError("%s failed (exit %d):\n%s" % (what or os.path.basename(cmd[0]), r.returncode, tail))
    return r.stdout + r.stderr


def copy_tree(src, dst):
    if os.path.isdir(src):
        shutil.copytree(src, dst, dirs_exist_ok=True)


def ensure_key(tools_out, variant):
    keys = os.path.join(tools_out, "keys")
    os.makedirs(keys, exist_ok=True)
    if variant == "vulnerable":
        ks, alias, dname = os.path.join(keys, "debug.keystore"), "androiddebugkey", "CN=Android Debug,O=Android,C=US"
        pw = "android"
    else:
        ks, alias, dname = os.path.join(keys, "release.keystore"), "demo-release", "CN=Area Demo Release,O=Area Demo,C=XX"
        pw = "demo-release-pass"
    if not os.path.isfile(ks):
        run(["keytool", "-genkeypair", "-keystore", ks, "-alias", alias, "-storepass", pw, "-keypass", pw,
             "-keyalg", "RSA", "-keysize", "2048", "-validity", "10000", "-dname", dname], what="keytool")
    return ks, alias, pw


def cert_sha256(ks, alias, pw):
    """SHA-256 of the key's certificate, lower-case hex without colons (what the integrity check computes)."""
    out = run(["keytool", "-list", "-v", "-keystore", ks, "-alias", alias, "-storepass", pw], what="keytool")
    m = re.search(r"SHA-?256:\s*([0-9A-Fa-f:]{95})", out)
    if not m:
        raise BuildError("keytool printed no SHA-256 for %s" % alias)
    return m.group(1).replace(":", "").lower()


def build_native(clang, variant, work, log):
    cfg = VARIANTS[variant]
    out = os.path.join(work, "libdemo.so")
    src = os.path.join(APP, cfg.get("base", variant), "native", "demo.c")
    run([clang, "-shared", "-fPIC", "-o", out, src] + cfg["native_flags"], what="clang")
    log("  native library built: %d bytes" % os.path.getsize(out))
    return out


def assemble_apk(base_apk, dex, so, out_apk):
    with zipfile.ZipFile(base_apk) as zin, zipfile.ZipFile(out_apk, "w") as zout:
        for info in zin.infolist():
            zout.writestr(info, zin.read(info))
        zout.write(dex, "classes.dex", compress_type=zipfile.ZIP_DEFLATED)
        if so:
            zi = zipfile.ZipInfo("lib/arm64-v8a/libdemo.so")
            zi.compress_type = zipfile.ZIP_STORED
            zout.writestr(zi, open(so, "rb").read())


def build_variant(variant, out_root, tools, clang, skip_native):
    cfg = VARIANTS[variant]
    work = os.path.join(out_root, variant, "work")
    shutil.rmtree(work, ignore_errors=True)
    for d in ("res", "assets", "gen", "classes", "dex"):
        os.makedirs(os.path.join(work, d))
    vdir = os.path.join(APP, cfg.get("base", variant))
    copy_tree(os.path.join(vdir, "res"), os.path.join(work, "res"))
    copy_tree(os.path.join(vdir, "assets"), os.path.join(work, "assets"))

    log("[%s 1/6] resources" % variant)
    run([tools["aapt2"], "compile", "--dir", os.path.join(work, "res"), "-o", os.path.join(work, "res.zip")])
    base = os.path.join(work, "base.apk")
    rules = os.path.join(work, "aapt-rules.pro")
    manifest = os.path.join(vdir, "AndroidManifest.xml")
    if cfg.get("strip_debuggable"):
        with open(manifest, encoding="utf-8") as f:
            text = re.sub(r'\s*android:debuggable="true"', "", f.read())
        manifest = os.path.join(work, "AndroidManifest.xml")
        with open(manifest, "w", encoding="utf-8") as f:
            f.write(text)
    run([tools["aapt2"], "link", "-o", base, "-I", tools["android_jar"], "--manifest",
         manifest, "-A", os.path.join(work, "assets"), "--java",
         os.path.join(work, "gen"), "--proguard", rules, "--min-sdk-version", str(cfg["min_sdk"]),
         "--target-sdk-version", str(cfg["target_sdk"]), "--version-code", "1", "--version-name", "1.0",
         os.path.join(work, "res.zip")])

    if cfg.get("pin_signer", cfg["obfuscate"] and variant == "hardened"):
        ks, alias, pw = ensure_key(out_root, variant)
        pin = cert_sha256(ks, alias, pw)
        gen = os.path.join(work, "gen", "dev", "area", "demo")
        os.makedirs(gen, exist_ok=True)
        with open(os.path.join(gen, "SignerPin.java"), "w", encoding="utf-8") as f:
            f.write("package dev.area.demo;\n\n/** Written by demo/build.py from the release key. */\n"
                    "final class SignerPin {\n    private SignerPin() {}\n\n"
                    "    static final String SIGNER = \"%s\";\n}\n" % pin)

    log("[%s 2/6] javac (%s)" % (variant, tools["platform"]))
    sources = (glob.glob(os.path.join(APP, "common", "java", "**", "*.java"), recursive=True)
               + glob.glob(os.path.join(vdir, "java", "**", "*.java"), recursive=True)
               + glob.glob(os.path.join(work, "gen", "**", "*.java"), recursive=True))
    run(["javac", "-Xlint:-options", "--release", "8", "-cp", tools["android_jar"], "-d",
         os.path.join(work, "classes")] + sorted(sources), what="javac")
    classes = sorted(glob.glob(os.path.join(work, "classes", "**", "*.class"), recursive=True))
    log("  %d sources, %d class files" % (len(sources), len(classes)))

    dexdir = os.path.join(work, "dex")
    if cfg["obfuscate"]:
        log("[%s 3/6] R8 (shrink, obfuscate, strip debug info)" % variant)
        jar = os.path.join(work, "classes.jar")
        run(["jar", "cf", jar, "-C", os.path.join(work, "classes"), "."], what="jar")
        run(["java", "-cp", tools["d8jar"], "com.android.tools.r8.R8", "--release", "--min-api",
             str(cfg["min_sdk"]), "--lib", tools["android_jar"], "--pg-map-output",
             os.path.join(work, "mapping.txt"), "--pg-conf", rules, "--pg-conf",
             os.path.join(APP, cfg.get("proguard", variant), "proguard.pro"), "--output", dexdir, jar],
            what="R8")
    else:
        log("[%s 3/6] D8 (no shrinking, debug info kept)" % variant)
        run(["java", "-cp", tools["d8jar"], "com.android.tools.r8.D8", "--min-api", str(cfg["min_sdk"]),
             "--lib", tools["android_jar"], "--output", dexdir] + classes, what="D8")

    if cfg["obfuscate"] and os.path.isfile(os.path.join(work, "mapping.txt")):
        shutil.copy(os.path.join(work, "mapping.txt"), os.path.join(out_root, variant, "mapping.txt"))
        log("  R8 mapping: %s" % os.path.join(out_root, variant, "mapping.txt"))

    log("[%s 4/6] native library" % variant)
    so = None
    if skip_native:
        log("  skipped (--skip-native)")
    elif not clang:
        log("  skipped: no working NDK clang found")
    else:
        try:
            so = build_native(clang, variant, work, log)
        except BuildError as e:
            log("  skipped: %s" % str(e).splitlines()[0])

    log("[%s 5/6] package and align" % variant)
    unsigned = os.path.join(work, "unsigned.apk")
    assemble_apk(base, os.path.join(dexdir, "classes.dex"), so, unsigned)
    aligned = os.path.join(work, "aligned.apk")
    run([tools["zipalign"], "-f", "-p", "4", unsigned, aligned])

    log("[%s 6/6] sign" % variant)
    ks, alias, pw = ensure_key(out_root, variant)
    apk = os.path.join(out_root, variant, "demo-%s.apk" % variant)
    run([tools["apksigner"], "sign", "--ks", ks, "--ks-key-alias", alias, "--ks-pass", "pass:" + pw,
         "--key-pass", "pass:" + pw, "--min-sdk-version", str(cfg["min_sdk"])] + cfg["sign"]
        + ["--out", apk, aligned], what="apksigner sign")
    ver = run([tools["apksigner"], "verify", "--verbose", "--min-sdk-version", str(cfg["min_sdk"]), apk],
              what="apksigner verify")
    schemes = ", ".join(l.split(":")[0].replace("Verified using ", "").strip()
                        for l in ver.splitlines() if l.startswith("Verified using") and l.endswith("true"))
    log("  %s (%d bytes), signature schemes: %s%s" % (apk, os.path.getsize(apk), schemes,
                                                       "" if so else ", no native library"))
    return apk


def main(argv=None):
    p = argparse.ArgumentParser(description="Build the demo APKs")
    p.add_argument("variant", nargs="?", default="all", choices=("all",) + tuple(VARIANTS))
    p.add_argument("--out", default=os.path.join("out", "demo"))
    p.add_argument("--skip-native", action="store_true")
    args = p.parse_args(argv)
    try:
        sdk = find_sdk()
        tools = find_tools(sdk)
        clang = None if args.skip_native else find_ndk_clang(sdk)
        log("SDK %s, build-tools %s, %s, native %s" % (sdk, tools["build_tools"], tools["platform"],
                                                      "yes" if clang else "no"))
        out_root = os.path.abspath(args.out)
        for v in (DEFAULT_VARIANTS if args.variant == "all" else [args.variant]):
            build_variant(v, out_root, tools, clang, args.skip_native)
    except BuildError as e:
        print("build failed: %s" % e, file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
