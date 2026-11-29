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
    # names the assembly declares itself; the whole #Strings heap also holds every framework name it uses
    pool = img.defined_names or img.names
    names = [n for n in pool if not re.search(r"[<>`]", n) and n not in (".ctor", ".cctor")]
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
    blob = img.blob_strings.encode("ascii", "ignore")      # a `const string` is stored here, not in #US
    return scan_secrets([(path, lambda: img.data), (path + "#US", lambda: us), (path + "#Blob", lambda: blob)])


# ---------------------------------------------------------------- code (from metadata names and strings)

WEAK_CRYPTO = ("MD5", "SHA1", "DES", "TripleDES", "RC2", "RijndaelManaged", "MD5CryptoServiceProvider",
               "SHA1CryptoServiceProvider", "DESCryptoServiceProvider", "TripleDESCryptoServiceProvider",
               "RC2CryptoServiceProvider", "HMACMD5", "HMACSHA1")
UNSAFE_DESERIALIZERS = ("BinaryFormatter", "NetDataContractSerializer", "LosFormatter", "SoapFormatter",
                        "ObjectStateFormatter")
SQL_BUILT = re.compile(r"(?is)^\s*(select|insert|update|delete)\b.*(['\"]|=\s*)\s*$")


@check("dotnet_code", DOTNET, [Category.SECRETS, Category.NETWORK, Category.EXPOSURE], quick=False)
def code_check(path: str) -> List[Finding]:
    """What the assembly's metadata says it calls. The names of referenced types and members and the
    string literals are readable even when the code is obfuscated, but a name shows that something is
    referenced, not that it runs or what it is called with."""
    img = _image(path)
    names = set(img.names)

    def has(n: str) -> bool:
        # the compiler stores `System.Diagnostics.Process` once and the type name points into its tail
        return n in names or any(x.endswith("." + n) for x in names)

    def has_part(n: str) -> bool:     # property accessors: get_X, set_X
        return any(n in x for x in names)

    strings = [s for s in re.split(r"[\n\x00]", img.user_strings) if s]
    out: List[Finding] = []
    limits = ("Read from the metadata of the assembly: a referenced type or member name, not decompiled code. "
              "It shows the API is used, not how, and a renamed framework reference is not seen.")
    weak = sorted(n for n in WEAK_CRYPTO if has(n))
    ecb = has("ECB")
    if weak or ecb:
        what = weak + (["CipherMode.ECB"] if ecb else [])
        out.append(_finding(
            "AREA-DOTNET-007", "Weak cryptography is referenced", Category.SECRETS, Severity.MEDIUM,
            "metadata", "references: %s" % ", ".join(what),
            "MD5, SHA-1, DES, RC2 and ECB mode are broken or leak patterns. Hashes made with them are quickly "
            "cracked and ciphertext can be forged or analyzed.",
            "Use SHA-256 or better, PBKDF2 or Argon2 for passwords, and AES-GCM with a random nonce.",
            "var key = Rfc2898DeriveBytes.Pbkdf2(pw, salt, 310000, HashAlgorithmName.SHA256, 32);",
            masvs="MASVS-CRYPTO-1", effort="S", attacker="hours", conf=0.6, limits=limits))
    cert_names = ("DangerousAcceptAnyServerCertificateValidator", "ServerCertificateValidationCallback",
                  "ServerCertificateCustomValidationCallback")
    if any(has_part(n) for n in cert_names):
        danger = has_part("DangerousAcceptAnyServerCertificateValidator")
        out.append(_finding(
            "AREA-DOTNET-008", "Certificate validation may be switched off", Category.NETWORK,
            Severity.HIGH if danger else Severity.MEDIUM, "metadata",
            "references: %s" % ", ".join(n for n in cert_names if has_part(n)),
            "A callback that accepts every certificate lets anyone on the network read and change the traffic.",
            "Remove the callback, or compare the certificate with a pinned hash and reject everything else.",
            "handler.ServerCertificateCustomValidationCallback = (m, cert, chain, e) => cert?.GetCertHashString() == Pinned;",
            masvs="MASVS-NETWORK-1", effort="S", attacker="minutes", conf=0.8 if danger else 0.5,
            limits=limits + " A callback that checks something is fine; only the name is seen."))
    if has("Process") and has("Start") and (has("ProcessStartInfo") or any(
            "/c " in s or "cmd" in s.lower() or "/bin/sh" in s for s in strings)):
        out.append(_finding(
            "AREA-DOTNET-009", "The assembly starts external processes", Category.EXPOSURE, Severity.MEDIUM,
            "metadata", "references: Process.Start",
            "A command line built from input runs whatever the input says (command injection).",
            "Call the API directly. If a process is needed, pass a fixed file name and an argument list, never "
            "a string built from input.", masvs="MASVS-CODE-4", effort="M", attacker="hours", conf=0.5,
            limits=limits + " Whether the arguments contain outside data is not traced."))
    sql = [s for s in strings if SQL_BUILT.match(s) and len(s) > 15]
    if sql:
        out.append(_finding(
            "AREA-DOTNET-010", "SQL text looks built by joining strings", Category.EXPOSURE, Severity.MEDIUM,
            "#US", sql[0][:160],
            "A statement that ends in a quote or an equals sign is completed with a variable, which is SQL "
            "injection when the variable holds outside data.", "Use parameters (@name) instead of joining.",
            'cmd.CommandText = "SELECT * FROM Customers WHERE Name = @name";',
            masvs="MASVS-CODE-4", effort="S", attacker="hours", conf=0.45,
            limits="Judged from the string literal alone."))
    bad = sorted(n for n in UNSAFE_DESERIALIZERS if has(n))
    if bad:
        out.append(_finding(
            "AREA-DOTNET-011", "An unsafe deserializer is referenced", Category.EXPOSURE, Severity.HIGH,
            "metadata", "references: %s" % ", ".join(bad),
            "These serializers build objects of any type named in the data, so crafted input runs code.",
            "Use a serializer that does not take type names from the data (System.Text.Json, "
            "DataContractSerializer with known types).", masvs="MASVS-CODE-4", effort="M", attacker="hours",
            conf=0.7, limits=limits))
    return out
