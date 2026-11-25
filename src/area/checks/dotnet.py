"""Checks for managed .NET assemblies (.dll, .exe). Native PE files are rejected."""
from __future__ import annotations

import functools
import re
from typing import List

from ..models import Category, Finding, Severity, TargetKind, UnreadableTarget
from ..pe import DotNetImage, parse_dotnet
from ..registry import check
from .common import MAX_ENTRY, list_lines, looks_obfuscated, make_finding as _finding, scan_secrets

DOTNET = (TargetKind.DOTNET,)

OBFUSCATOR_MARKERS = [b"ConfusedByAttribute", b"ConfuserEx", b"Eazfuscator", b"SmartAssembly",
                      b"Dotfuscator", b"DotNetReactor", b".NET Reactor", b"ObfuscatedByAgile",
                      b"BabelObfuscator", b"CryptoObfuscator"]
DEBUG_MARKERS = [b"IsDebuggerPresent", b"CheckRemoteDebuggerPresent", b"Debugger.IsAttached",
                 b"IsAttached", b"NtQueryInformationProcess"]
PDB_PATH = re.compile(rb"[A-Za-z]:\\[^\x00\r\n]{3,200}\.pdb|/[^\x00\r\n]{3,200}\.pdb")


@functools.lru_cache(maxsize=2)
def _image(path: str) -> DotNetImage:
    try:
        with open(path, "rb") as f:
            data = f.read(MAX_ENTRY)
        return parse_dotnet(data)
    except (OSError, ValueError) as e:
        raise UnreadableTarget("cannot parse .NET assembly: %s" % e)


@check("dotnet_names", DOTNET, [Category.OBFUSCATION, Category.EXPOSURE])
def names_check(path: str) -> List[Finding]:
    img = _image(path)
    out: List[Finding] = []
    pdb = PDB_PATH.search(img.data)
    if pdb:
        out.append(_finding(
            "AREA-DOTNET-002", "Build path leaks through the PDB reference", Category.EXPOSURE,
            Severity.LOW, "debug directory", pdb.group(0).decode("latin-1")[:200],
            "The path reveals user names and project layout.",
            "Build releases with deterministic paths or no embedded PDB path.",
            "<DebugType>none</DebugType>  <!-- or <PathMap> / <Deterministic>true</Deterministic> -->",
            masvs="MASVS-RESILIENCE-3", effort="S", attacker="minutes", conf=0.8))
    names = [n for n in img.names if not re.search(r"[<>`]", n) and n not in (".ctor", ".cctor")]
    if len(names) < 20:
        out.append(_finding(
            "AREA-DOTNET-006", "Too few names to judge obfuscation", Category.OBFUSCATION,
            Severity.INFO, "#Strings", "%d names in the metadata" % len(names),
            "Name obfuscation level could not be rated.", "Rescan a full build.", conf=1.0,
            limits="Fewer than 20 names.", inconclusive=True))
        return out
    ratio = sum(1 for n in names if looks_obfuscated(n)) / len(names)
    pct = int(ratio * 100)
    limits = ("Heuristic on name shape. References to framework types stay readable even in "
              "obfuscated assemblies. Control-flow and string protection are not measured.")
    fix = ("Obfuscate release builds (rename, control flow, string encryption) with a tool "
           "such as ConfuserEx forks, Eazfuscator.NET, .NET Reactor or Dotfuscator.")
    markers = [m.decode() for m in OBFUSCATOR_MARKERS if m in img.data]
    if ratio >= 0.4 or (markers and ratio >= 0.2):
        return out
    if ratio >= 0.1:
        out.append(_finding(
            "AREA-DOTNET-001", "Names are only partly obfuscated", Category.OBFUSCATION,
            Severity.LOW, "#Strings", "%d%% of %d names look obfuscated" % (pct, len(names)),
            "Large parts of the code keep readable names, which speeds up decompilation.",
            fix, masvs="MASVS-RESILIENCE-3", effort="M", attacker="hours", conf=0.7,
            limits=limits))
    else:
        out.append(_finding(
            "AREA-DOTNET-001", "Assembly is not obfuscated", Category.OBFUSCATION,
            Severity.HIGH, "#Strings", "%d%% of %d names look obfuscated" % (pct, len(names)),
            "IL decompilers such as ILSpy recreate near-original C# including names.",
            fix, masvs="MASVS-RESILIENCE-3", effort="M", attacker="minutes", conf=0.8,
            limits=limits))
    return out


@check("dotnet_resilience", DOTNET, [Category.ANTI_DEBUG, Category.ANTI_TAMPER], quick=False)
def resilience_check(path: str) -> List[Finding]:
    img = _image(path)
    out: List[Finding] = []
    if not any(m in img.data for m in DEBUG_MARKERS):
        out.append(_finding(
            "AREA-DOTNET-005", "No debugger detection found", Category.ANTI_DEBUG,
            Severity.MEDIUM, "code", "No debugger API markers in the assembly",
            "A debugger or profiler can attach without resistance.",
            "Add debugger checks (Debugger.IsAttached, native IsDebuggerPresent) and react "
            "server-side.", masvs="MASVS-RESILIENCE-4", effort="M", attacker="minutes", conf=0.6,
            limits="String search only. Packers and obfuscators may hide these calls."))
    if not img.authenticode:
        out.append(_finding(
            "AREA-DOTNET-003", "Assembly has no Authenticode signature", Category.ANTI_TAMPER,
            Severity.MEDIUM, "PE security directory", "security directory is empty",
            "A modified assembly cannot be told apart from the original.",
            "Sign release builds with an Authenticode certificate and verify at startup.",
            "signtool sign /fd SHA256 /tr <timestamp-url> /td SHA256 /a app.dll",
            masvs="MASVS-RESILIENCE-2", effort="M", attacker="hours", conf=0.9))
    if not img.strong_name_signed:
        out.append(_finding(
            "AREA-DOTNET-004", "Assembly is not strong-name signed", Category.ANTI_TAMPER,
            Severity.LOW, "CLR header", "StrongNameSigned flag not set",
            "Strong naming is weak integrity protection, but its absence makes swapping "
            "assemblies trivial.",
            "Strong-name sign the assembly in addition to Authenticode.",
            "<SignAssembly>true</SignAssembly><AssemblyOriginatorKeyFile>key.snk</AssemblyOriginatorKeyFile>",
            masvs="MASVS-RESILIENCE-2", effort="S", attacker="hours", conf=0.8,
            limits="Strong name signing is not a security boundary on modern .NET."))
    return out


@check("dotnet_secrets", DOTNET, [Category.SECRETS])
def secrets_check(path: str) -> List[Finding]:
    img = _image(path)
    us = img.user_strings.encode("ascii", "ignore")
    return scan_secrets([(path, lambda: img.data), (path + "#US", lambda: us)])
