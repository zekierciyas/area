"""Find and extract the native binaries inside a target so REA can inspect each one.

Only files are written to the folder the caller gives, with names built by this module (never the
name from the archive), and nothing is executed. A cap on the number and size of files keeps a large
app fast.
"""
from __future__ import annotations

import os
import re
import zipfile
from typing import List, Optional, Tuple

from .models import TargetKind

MAX_FILES = 12
MAX_BYTES = 80 * 1024 * 1024
ABI_ORDER = ("arm64-v8a", "armeabi-v7a", "x86_64", "x86")
ANDROID = (TargetKind.ANDROID_APK, TargetKind.ANDROID_AAB, TargetKind.ANDROID_AAR)
SO_RE = re.compile(r"(?:^|/)(?:lib|jni)/([A-Za-z0-9_.-]+)/([A-Za-z0-9_.+-]+\.so)$")
MAGICS = (b"\x7fELF", b"MZ", b"\xcf\xfa\xed\xfe", b"\xce\xfa\xed\xfe", b"\xca\xfe\xba\xbe",
          b"\xbe\xba\xfe\xca")


def _is_binary(head: bytes) -> bool:
    return any(head.startswith(m) for m in MAGICS)


def _safe(name: str) -> str:
    return re.sub(r"[^A-Za-z0-9_.+-]", "_", name)[:120] or "file"


def _write(zf: zipfile.ZipFile, info: zipfile.ZipInfo, dest: str, name: str) -> Optional[str]:
    if info.file_size > MAX_BYTES:
        return None
    path = os.path.join(dest, name)
    with zf.open(info) as src, open(path, "wb") as dst:
        dst.write(src.read(MAX_BYTES + 1)[:MAX_BYTES])
    return path


def extract_native(target: str, kind: TargetKind, dest: str) -> List[Tuple[str, str]]:
    """Native binaries of the target as (name shown to the user, path on disk)."""
    os.makedirs(dest, exist_ok=True)
    out: List[Tuple[str, str]] = []
    if kind in ANDROID:
        with zipfile.ZipFile(target) as zf:
            best = {}  # library name -> (abi rank, info, abi)
            for info in zf.infolist():
                m = SO_RE.search(info.filename)
                if not m:
                    continue
                abi, lib = m.group(1), m.group(2)
                rank = ABI_ORDER.index(abi) if abi in ABI_ORDER else len(ABI_ORDER)
                if lib not in best or rank < best[lib][0]:
                    best[lib] = (rank, info, abi)
            for lib in sorted(best)[:MAX_FILES]:
                _, info, abi = best[lib]
                p = _write(zf, info, dest, _safe("%s__%s" % (abi, lib)))
                if p:
                    out.append(("%s (%s)" % (lib, abi), p))
        return out
    if kind == TargetKind.IOS_IPA:
        with zipfile.ZipFile(target) as zf:
            for info in zf.infolist():
                if len(out) >= MAX_FILES:
                    break
                parts = info.filename.split("/")
                if len(parts) < 3 or parts[0] != "Payload" or info.is_dir():
                    continue
                base = parts[-1]
                inside = len(parts) == 3 and parts[1][:-4] == base or base.endswith(".dylib") \
                    or (len(parts) >= 4 and parts[-2].endswith(".framework")
                        and parts[-2][:-10] == base)
                if not inside:
                    continue
                with zf.open(info) as f:
                    head = f.read(4)
                if _is_binary(head):
                    p = _write(zf, info, dest, _safe("%d__%s" % (len(out), base)))
                    if p:
                        out.append((info.filename.split("/", 1)[1], p))
        return out
    if os.path.isfile(target):
        with open(target, "rb") as f:
            if _is_binary(f.read(4)):
                out.append((os.path.basename(target), target))
    return out


def find_entry(target: str, kind: TargetKind, pattern: str) -> Optional[zipfile.ZipInfo]:
    """First zip entry whose name matches `pattern` (a regex), for APK, AAB, AAR and IPA."""
    if kind not in ANDROID + (TargetKind.IOS_IPA,) or not zipfile.is_zipfile(target):
        return None
    rx = re.compile(pattern)
    with zipfile.ZipFile(target) as zf:
        for info in zf.infolist():
            if rx.search(info.filename):
                return info
    return None


def extract_entry(target: str, info: zipfile.ZipInfo, dest: str, name: str) -> Optional[str]:
    os.makedirs(dest, exist_ok=True)
    with zipfile.ZipFile(target) as zf:
        return _write(zf, info, dest, _safe(name))


def features(target: str, kind: TargetKind) -> set:
    """What the target holds that decides which REA steps make sense: "native" (a native binary),
    "il2cpp" (Unity metadata) and "flutter"."""
    found = set()
    if kind in ANDROID + (TargetKind.IOS_IPA,) and zipfile.is_zipfile(target):
        with zipfile.ZipFile(target) as zf:
            for info in zf.infolist():
                n = info.filename
                if kind in ANDROID and SO_RE.search(n):
                    found.add("native")
                if n.endswith("global-metadata.dat"):
                    found.add("il2cpp")
                if n.endswith("libflutter.so"):
                    found.add("flutter")
                if kind == TargetKind.IOS_IPA and n.startswith("Payload/") and \
                        (n.endswith(".dylib") or ".framework/" in n or n.count("/") == 2):
                    found.add("native")
        return found
    if os.path.isfile(target):
        with open(target, "rb") as f:
            if _is_binary(f.read(4)):
                found.add("native")
    return found


ENGINE_HINT = ("No decompiler engine for native code was found. Set GHIDRA_INSTALL_DIR to an extracted Ghidra "
               "12.2 or newer (it needs JDK 25 and a decompiler binary for your platform: the release ships "
               "only linux_x86_64 and win_x86_64), or run `rea setup` to install Hopper. Hopper, IDA and Kuna "
               "can also be configured through HOPPER_LAUNCHER_PATH, REA_IDA_MCP_CONFIG and REA_KUNA_COMMAND. "
               "`rea doctor` says what is missing.")


def decompiler_engines() -> "list[str]":
    """Native decompiler engines that the environment points at. REA may know others (`rea doctor`)."""
    import os

    found = []
    g = os.environ.get("GHIDRA_INSTALL_DIR", "")
    if g and os.path.isdir(g):
        found.append("Ghidra (%s)" % g)
    for var, label in (("HOPPER_LAUNCHER_PATH", "Hopper"), ("REA_KUNA_COMMAND", "Kuna"),
                       ("REA_IDA_MCP_CONFIG", "IDA")):
        v = os.environ.get(var, "")
        if v and os.path.exists(v):
            found.append("%s (%s)" % (label, v))
    for app in ("/Applications/Hopper Disassembler v4.app", "/Applications/Hopper Disassembler.app"):
        if os.path.isdir(app):
            found.append("Hopper (%s)" % app)
    return found


def explain_rea_error(message: str) -> str:
    """A short, actionable reason for a REA decompile error."""
    import re

    m = re.search(r'"code":\s*"(\w+)"', message)
    code = m.group(1) if m else ""
    if code == "provider_unavailable":
        return ENGINE_HINT
    if code == "invalid_request" and "already exists" in message:
        return "REA refused the output folder because it already exists (area bug: report it)"
    text = re.search(r'"message":\s*"([^"]+)"', message)
    return "REA cannot decompile here (%s)" % ((text.group(1) if text else message)[:160])


def electron_binary(target: str) -> "str | None":
    """The file that holds the Electron fuses: an app bundle, or the Electron executable next to
    resources/app.asar. An asar alone has none."""
    import os

    if not os.path.isdir(target):
        return None
    if target.rstrip("/").endswith(".app"):
        return target
    names = {"electron", "electron.exe"}
    for root, dirs, files in os.walk(target):
        depth = root[len(target):].count(os.sep)
        if depth > 2:
            dirs[:] = []
            continue
        dirs[:] = [d for d in dirs if d not in ("node_modules", "resources", "locales")]
        for f in sorted(files):
            if f.lower() in names or (depth == 0 and f.lower().endswith(".exe")
                                      and "unins" not in f.lower() and "update" not in f.lower()):
                return os.path.join(root, f)
        for d in dirs:
            if d.endswith(".app"):
                return os.path.join(root, d)
    return None
