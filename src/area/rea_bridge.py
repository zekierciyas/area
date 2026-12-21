"""REA availability and prerequisites.

REA runs through MCP or its own CLI, which the agent calls. This module reports whether REA looks
installed and whether the machine meets its requirements, so the skill can offer the deep-analysis
workflow with the right install steps. A scan is always "builtin"; importing REA findings
(area import) turns the result into "hybrid".
"""
from __future__ import annotations

import os
import re
import shutil
import subprocess
from typing import Callable, Dict, List, Optional, Tuple

from .models import TargetKind

INSTALL = "npx rea-agents setup   (or: npm install --global rea-agents; restart the agent after setup)"
NODE_REQUIREMENT = "Node.js 22.23.4+, 24.22.1+ or 26.12.1+ (from REA's supported-targets doc)"


def tools_dir() -> str:
    """Where `area setup` installs Node.js, JADX and REA. Nothing outside it is touched."""
    return os.environ.get("AREA_TOOLS") or os.path.join(os.path.expanduser("~"), ".area-tools")


def tool_path() -> str:
    """PATH with the tools directory first, so installed tools win over system ones."""
    from .toolchain import jdk_home

    t = tools_dir()
    parts = [os.path.join(t, "bin"), os.path.join(t, "node", "bin"), os.path.join(t, "jadx", "bin")]
    jdk = jdk_home(t)
    if jdk:
        parts.insert(0, os.path.join(jdk, "bin"))
    return os.pathsep.join(parts + [os.environ.get("PATH", "")])


JADX_MCP_VERSION = "0.7.1"
JADX_MCP_JAR_NAME = "jadx-headless-mcp-%s-all.jar" % JADX_MCP_VERSION


def jadx_mcp_jar() -> Optional[str]:
    """Path of the jadx-headless-mcp JAR that `area setup` installs, or None. REA's Android package
    inspection needs it. A path in REA_JADX_MCP_JAR wins."""
    forced = os.environ.get("REA_JADX_MCP_JAR")
    if forced:
        return forced if os.path.isfile(forced) else None
    jar = os.path.join(tools_dir(), "jadx-mcp", JADX_MCP_JAR_NAME)
    return jar if os.path.isfile(jar) else None


def tool_env() -> Dict[str, str]:
    """The environment REA and JADX run in: the tools directory's Node, JDK 25 and Ghidra first."""
    from .toolchain import ghidra_home, jdk_home

    env = dict(os.environ)
    env["PATH"] = tool_path()
    jar = jadx_mcp_jar()
    if jar:
        env["REA_JADX_MCP_JAR"] = jar
    t = tools_dir()
    jdk = jdk_home(t)
    if jdk:
        env["JAVA_HOME"] = jdk
    ghidra = ghidra_home(t)
    if ghidra and not os.environ.get("GHIDRA_INSTALL_DIR"):
        env["GHIDRA_INSTALL_DIR"] = ghidra
    # REA's JavaScript graphs of real apps need more than Node's default heap
    env.setdefault("NODE_OPTIONS", "--max-old-space-size=6144")
    return env


def find_tool(name: str) -> Optional[str]:
    return shutil.which(name, path=tool_path())


def rea_command() -> Optional[str]:
    """Path of the `rea` command, or None."""
    forced = os.environ.get("AREA_REA")
    if forced == "0":
        return None
    if forced == "1":
        return find_tool("rea") or "rea"
    return find_tool("rea") or find_tool("rea-agents")


def rea_available() -> bool:
    return rea_command() is not None


def analysis_mode() -> str:
    return "builtin"


def parse_version(text: str) -> Optional[Tuple[int, int, int]]:
    m = re.search(r"(\d+)\.(\d+)\.(\d+)", text or "")
    return (int(m.group(1)), int(m.group(2)), int(m.group(3))) if m else None


def node_supported(v: Tuple[int, int, int]) -> bool:
    """REA supports Node 22.x from 22.23.4, 24.x from 24.22.1, and 26.12.1 or newer."""
    if v[0] == 22:
        return v >= (22, 23, 4)
    if v[0] == 24:
        return v >= (24, 22, 1)
    return v >= (26, 12, 1)


def _run(cmd: List[str]) -> Optional[str]:
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=10, env=tool_env())
    except (OSError, subprocess.SubprocessError):
        return None
    return (r.stdout or "") + (r.stderr or "")


def prerequisites(kind: Optional[TargetKind] = None,
                  runner: Callable[[List[str]], Optional[str]] = _run,
                  which: Callable[[str], Optional[str]] = find_tool) -> List[Dict[str, object]]:
    """What REA needs on this machine. Each row: name, ok, detail, fix."""
    rows: List[Dict[str, object]] = []

    node_out = runner(["node", "--version"]) if which("node") else None
    v = parse_version(node_out or "")
    if v is None:
        rows.append({"name": "node", "ok": False, "detail": "Node.js not found",
                     "fix": "Install " + NODE_REQUIREMENT})
    else:
        ok = node_supported(v)
        rows.append({"name": "node", "ok": ok, "detail": "v%d.%d.%d" % v,
                     "fix": "" if ok else "This version is not supported. Install " + NODE_REQUIREMENT})
    rows.append({"name": "npm", "ok": bool(which("npm")), "detail": "found" if which("npm")
                 else "not found", "fix": "" if which("npm") else "Install npm with Node.js"})

    if kind in (TargetKind.ANDROID_APK, TargetKind.ANDROID_AAB, TargetKind.ANDROID_AAR):
        java = runner(["java", "-version"]) if which("java") else None
        jv = parse_version(java or "")
        rows.append({"name": "jdk", "ok": jv is not None and bool(which("javac")),
                     "detail": ("java %d.%d.%d" % jv + ("" if which("javac") else ", no javac"))
                     if jv else "Java not found",
                     "fix": "" if jv and which("javac") else
                     "Install a full JDK (REA's Android workflow needs it)"})
        rows.append({"name": "jadx", "ok": bool(which("jadx")),
                     "detail": "found" if which("jadx") else "not found",
                     "fix": "" if which("jadx") else
                     "Install JADX (headless), for example `brew install jadx`"})
    elif kind in (TargetKind.IOS_IPA, TargetKind.IOS_DYLIB):
        rows.append({"name": "native provider", "ok": any(which(c) for c in (
            "ghidraRun", "analyzeHeadless", "hopper", "idat64")), "detail":
            "Hopper, Ghidra, IDA or Kuna is needed for native decompilation (not detected here)",
            "fix": "Install one of them. Bundle and plist inspection works without it"})
    return rows
