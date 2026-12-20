"""Target type detection by extension and archive contents."""
from __future__ import annotations

import os
import zipfile
from typing import List

from .models import TargetKind

_MACHO_MAGICS = {
    b"\xfe\xed\xfa\xce", b"\xce\xfa\xed\xfe",
    b"\xfe\xed\xfa\xcf", b"\xcf\xfa\xed\xfe",
    b"\xca\xfe\xba\xbe", b"\xbe\xba\xfe\xca",
}


def _zip_names(path: str) -> List[str]:
    try:
        with zipfile.ZipFile(path) as z:
            return z.namelist()
    except (zipfile.BadZipFile, OSError, NotImplementedError, RuntimeError, ValueError, EOFError):
        return []


def detect_kind(path: str) -> TargetKind:
    if os.path.isdir(path):
        return _detect_dir(path)
    if not os.path.isfile(path):
        return TargetKind.UNKNOWN

    ext = os.path.splitext(path)[1].lower()
    if ext == ".apk":
        return TargetKind.ANDROID_APK
    if ext == ".aab":
        return TargetKind.ANDROID_AAB
    if ext == ".aar":
        return TargetKind.ANDROID_AAR
    if ext == ".ipa":
        return TargetKind.IOS_IPA
    if ext == ".dylib":
        return TargetKind.IOS_DYLIB
    if ext == ".asar":
        return TargetKind.ELECTRON
    if ext in (".dll", ".exe"):
        return TargetKind.DOTNET
    if ext in (".js", ".mjs", ".map"):
        return TargetKind.WEB_JS
    if ext in (".zip", ".jar"):
        names = _zip_names(path)
        if "AndroidManifest.xml" in names and any(n.endswith(".dex") for n in names):
            return TargetKind.ANDROID_APK
        if "AndroidManifest.xml" in names and "classes.jar" in names:
            return TargetKind.ANDROID_AAR
        if any(n.startswith("Payload/") and ".app/" in n for n in names):
            return TargetKind.IOS_IPA
    try:
        with open(path, "rb") as f:
            if f.read(4) in _MACHO_MAGICS:
                return TargetKind.IOS_DYLIB
    except OSError:
        pass
    return TargetKind.UNKNOWN


def _detect_dir(path: str) -> TargetKind:
    names = set(os.listdir(path))
    if "area-web.json" in names:
        return TargetKind.WEB_JS            # a website snapshot written by `area scan <url>`
    if _has_asar(path) or os.path.isdir(os.path.join(path, "Contents", "Resources", "app")):
        return TargetKind.ELECTRON
    if "package.json" in names and "resources" in names:
        return TargetKind.ELECTRON
    if "package.json" in names:
        return TargetKind.WEB_JS
    return TargetKind.UNKNOWN


def _has_asar(path: str) -> bool:
    return any(os.path.isfile(os.path.join(path, *p)) for p in (
        ("app.asar",), ("resources", "app.asar"), ("Contents", "Resources", "app.asar")))
