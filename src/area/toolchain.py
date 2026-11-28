"""The pinned toolchain: every component area needs for a scan above `quick`, with exact versions.

REA is used at one fixed version. The tool arguments, evidence shapes and fixtures in this repository
were checked against it, and a different version can change any of them. To move to a new REA release:
change `REA_VERSION` here, run `scripts/rea_tools.py --json` and review new, removed and changed tools
(`tests/test_rea_catalog.py` fails until every tool is classified), refresh the fixtures in
`tests/fixtures/rea`, and run `scripts/release_check.py`.

Downloads are HTTPS only, from fixed hosts, and each one is checked against a SHA-256 kept here (or
against the official checksum list for Node.js).
"""
from __future__ import annotations

import os
import platform
from typing import Dict, Optional, Tuple

REA_VERSION = "6.10.1"
REA_SPEC = "rea-agents@%s" % REA_VERSION
NODE_VERSION = "v26.13.1"
JADX_VERSION = "1.5.7"
JADX_SHA256 = "1755e4242ade71a077438723689f404079592ec7764a3a0572f98fef94ebcbf3"
JADX_MCP_VERSION = "0.7.1"
JADX_MCP_SHA256 = "6e5eacf500b64292bfb73c49797c1958f6ee44646e43e868039ae7feb573ff75"

# Ghidra is the native decompiler REA uses. REA 6.10.1 needs Ghidra 12.2 or newer and a JDK 25 or newer.
GHIDRA_VERSION = "12.2"
GHIDRA_NAME = "ghidra_12.2_PUBLIC_20261016.zip"
GHIDRA_URL = "https://github.com/NationalSecurityAgency/ghidra/releases/download/Ghidra_12.2_build/" + GHIDRA_NAME
GHIDRA_SHA256 = "2c2cd776db3c1f6a097ba418922378ac3649cadd5e844a6f5f088ae628a7be67"
GHIDRA_SIZE = 569712708
# The Ghidra release ships a decompiler binary for these folders only. Others are built from the
# release's own C++ sources with make.
GHIDRA_SHIPPED_OS = ("linux_x86_64", "win_x86_64")

JDK_VERSION = "25.0.5.1+2"
JDK_BASE = "https://github.com/adoptium/temurin25-binaries/releases/download/jdk-25.0.5.1%2B2/"
JDK: Dict[str, Dict[str, object]] = {
    "mac-aarch64": {"name": "OpenJDK25U-jdk_aarch64_mac_hotspot_25.0.5.1_2.tar.gz", "size": 136452381, "sha256": "248353ea41be39d5d2c1c67c7ce0ae4d1668966aacd0c5308464bc1be42f677b"},
    "mac-x64": {"name": "OpenJDK25U-jdk_x64_mac_hotspot_25.0.5.1_2.tar.gz", "size": 120339006, "sha256": "b4b96fb7b9babd1b4faab1238e1835d0d7dd77b0690d220643c749a9ac00db36"},
    "linux-x64": {"name": "OpenJDK25U-jdk_x64_linux_hotspot_25.0.5.1_2.tar.gz", "size": 141362230, "sha256": "760f91b22c3efc9bd1b64ff950598231be82928cc807e30691a0e7a2995a62c0"},
    "linux-aarch64": {"name": "OpenJDK25U-jdk_aarch64_linux_hotspot_25.0.5.1_2.tar.gz", "size": 140197557, "sha256": "c37879e0d08eeb1baa69fcbb7758cd455b7b1c0ceab1e2a136ccb1713c530984"},
}
# Sizes the downloads may reach, so the generic limit does not refuse the large ones.
DOWNLOAD_LIMITS = {GHIDRA_URL: GHIDRA_SIZE + (8 << 20)}


def platform_key() -> Tuple[str, str]:
    """(os, arch) in the words the pins use: darwin or linux, x64 or arm64. Raises ValueError otherwise."""
    system, machine = platform.system().lower(), platform.machine().lower()
    arch = {"arm64": "arm64", "aarch64": "arm64", "x86_64": "x64", "amd64": "x64"}.get(machine)
    if system not in ("darwin", "linux") or arch is None:
        raise ValueError("unsupported platform %s %s" % (system, machine))
    return system, arch


def jdk_pin(system: str, arch: str) -> Dict[str, str]:
    key = "%s-%s" % ("mac" if system == "darwin" else "linux", "aarch64" if arch == "arm64" else "x64")
    pin = dict(JDK[key])
    pin["url"] = JDK_BASE + str(pin["name"]).replace("+", "%2B")
    return pin  # type: ignore[return-value]


def ghidra_os_dir(system: str, arch: str) -> str:
    """The folder name Ghidra uses under Features/Decompiler/os for this machine."""
    return {("darwin", "arm64"): "mac_arm_64", ("darwin", "x64"): "mac_x86_64",
            ("linux", "arm64"): "linux_arm_64", ("linux", "x64"): "linux_x86_64"}[(system, arch)]


def jdk_home(tools: str) -> Optional[str]:
    """JAVA_HOME of the installed JDK 25, or None."""
    for rel in (os.path.join("jdk25", "Contents", "Home"), "jdk25"):
        home = os.path.join(tools, rel)
        if os.path.isfile(os.path.join(home, "bin", "java")):
            return home
    return None


def ghidra_home(tools: str) -> Optional[str]:
    """The Ghidra folder, only when it is whole: the release file and a runnable analyzeHeadless (an
    extraction that lost the executable bits is a broken install, and setup replaces it)."""
    home = os.path.join(tools, "ghidra")
    if not os.path.isfile(os.path.join(home, "Ghidra", "application.properties")):
        return None
    head = os.path.join(home, "support", "analyzeHeadless")
    return home if os.path.isfile(head) and os.access(head, os.X_OK) else None


def ghidra_decompiler(tools: str) -> Optional[str]:
    home = ghidra_home(tools)
    if not home:
        return None
    try:
        osdir = ghidra_os_dir(*platform_key())
    except ValueError:
        return None
    p = os.path.join(home, "Ghidra", "Features", "Decompiler", "os", osdir, "decompile")
    return p if os.path.isfile(p) and os.access(p, os.X_OK) else None
