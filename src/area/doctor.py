"""`area doctor`: what works on this machine, what does not, and the one line that fixes it."""
from __future__ import annotations

import os
import shutil
import sys
from typing import Any, Dict, List

from . import __version__, skill
from .models import TargetKind
from .rea_bridge import INSTALL, prerequisites, rea_command, tools_dir

OK, WARN, MISSING = "ok", "warn", "missing"


def _row(name: str, status: str, detail: str, fix: str = "", needed_for: str = "") -> Dict[str, Any]:
    return {"name": name, "status": status, "detail": detail, "fix": fix, "needed_for": needed_for}


def sdk_found() -> str:
    for p in (os.environ.get("ANDROID_HOME"), os.environ.get("ANDROID_SDK_ROOT"),
              os.path.expanduser("~/Library/Android/sdk"), os.path.expanduser("~/Android/Sdk")):
        if p and os.path.isdir(os.path.join(p, "build-tools")):
            return p
    return ""


def run_checks(skills_dir: str = "") -> List[Dict[str, Any]]:
    rows: List[Dict[str, Any]] = []
    v = sys.version_info
    rows.append(_row("python", OK if v >= (3, 9) else MISSING, "%d.%d.%d" % v[:3],
                     "" if v >= (3, 9) else "Install Python 3.9 or newer", "everything"))
    rows.append(_row("area", OK, "version %s" % __version__))
    launcher = shutil.which("area")
    rows.append(_row("area command", OK if launcher else WARN,
                     launcher or "not on PATH (python3 -m area still works)",
                     "" if launcher else "python3 install.py", "typing `area` instead of `python3 -m area`"))
    st = skill.status(skills_dir or None)
    state = st["state"]
    rows.append(_row("Claude skill", OK if state == "linked" else WARN,
                     {"linked": "linked", "missing": "not linked", "other": "linked to another folder",
                      "foreign": "a real folder is in the way"}[str(state)],
                     "" if state == "linked" else "area skill install", "using `/area` inside Claude Code"))

    rea = rea_command()
    rows.append(_row("REA", OK if rea else WARN, rea or "not installed",
                     "" if rea else "area setup", "deep scans"))
    for r in prerequisites(TargetKind.ANDROID_APK):
        if r["name"] == "npm":
            continue
        rows.append(_row(str(r["name"]), OK if r["ok"] else WARN, str(r["detail"]), str(r["fix"]),
                         "deep scans of Android targets" if r["name"] in ("jdk", "jadx") else "deep scans"))
    from .native import decompiler_engines
    from .setup import installed_rea_version, toolchain_problems
    from .toolchain import GHIDRA_VERSION, REA_VERSION, ghidra_decompiler, jdk_home

    tools = tools_dir()
    have = installed_rea_version(tools)
    if rea:
        rows.append(_row("REA version", OK if have == REA_VERSION else MISSING,
                         "%s (pinned)" % have if have == REA_VERSION else
                         "%s installed, area is built for %s" % (have or "unknown", REA_VERSION),
                         "" if have == REA_VERSION else "area setup", "standard and deep scans"))
    problems = toolchain_problems(tools)
    rows.append(_row("REA toolchain", OK if not problems else MISSING,
                     "complete, pinned versions" if not problems else "missing: " + ", ".join(problems),
                     "" if not problems else "area setup (downloads what is missing, once)",
                     "standard and deep scans"))
    engines = decompiler_engines()
    native_ok = bool(ghidra_decompiler(tools)) and bool(jdk_home(tools))
    rows.append(_row("native decompiler", OK if (native_ok or engines) else MISSING,
                     ("Ghidra %s with JDK 25" % GHIDRA_VERSION) if native_ok else
                     ", ".join(engines) if engines else "none",
                     "" if (native_ok or engines) else "area setup", "the native-code step of deep scans"))
    sdk = sdk_found()
    rows.append(_row("Android SDK", OK if sdk else WARN, sdk or "not found",
                     "" if sdk else "Install Android Studio or set ANDROID_HOME", "building the demo apps"))
    return rows


def features(rows: List[Dict[str, Any]]) -> Dict[str, bool]:
    by = {r["name"]: r["status"] == OK for r in rows}
    deep = by.get("REA", False) and by.get("node", False)
    return {"quick and standard scans": by.get("python", False),
            "deep scans (REA)": deep,
            "deep scans of Android targets": deep and by.get("jdk", False) and by.get("jadx", False),
            "demo apps": by.get("python", False) and by.get("Android SDK", False) and by.get("jdk", False)}
