"""REA deep-analysis playbook: what an agent should investigate per target kind.

Only REA commands that its documentation confirms are named. For anything else the task says
what to ask REA for, and the agent should check `rea --help` or the MCP tool list.
"""
from __future__ import annotations

from typing import Any, Dict, List

from .models import TargetKind

Task = Dict[str, Any]


def _t(tid: str, category: str, goal: str, how: str, look_for: str) -> Task:
    return {"id": tid, "category": category, "goal": goal, "rea": how, "look_for": look_for}


VERIFY = _t(
    "verify-builtin", "secrets",
    "Verify the built-in findings that are heuristic (secrets, obfuscation, pinning, resilience).",
    "Open each finding's evidence file in REA and trace the value or call site.",
    "Placeholder or test values, keys restricted to a package, protections that exist but "
    "were missed by string search. Report each as a verdict: confirmed, refuted or context.")

PLAYBOOK: Dict[TargetKind, List[Task]] = {
    TargetKind.ANDROID_APK: [
        _t("and-decompile", "obfuscation", "Judge how readable the decompiled code is.",
           "REA Android workflow (needs headless JADX and a JDK): classes, decompiled methods, "
           "references.", "Original class and method names, reflection or string-decrypting "
           "helpers, and whether licensing, auth or crypto logic sits in readable code."),
        _t("and-signature", "anti_tamper", "Check how the APK is signed.",
           "Done by area itself (standard and deep): REA inspect_apk_signature, findings REA-SIG-*. "
           "Review them, then look at how the app itself verifies its signature.",
           "v1-only signing, debug certificates, weak keys, missing v2/v3 signers."),
        _t("and-native", "exposure", "Inspect native libraries under lib/.",
           "Hardening and symbols are done by area itself (REA inspect_binary_hardening, findings "
           "REA-NAT-*, JNI bindings in deep). Decompile the exported functions with REA for the logic.",
           "Missing NX/RELRO/PIE-style hardening, exported JNI entry points that expose logic, "
           "unstripped symbols."),
        _t("and-resilience", "anti_debug", "Find root, debugger and hook checks and see if they "
           "are enforced.", "Trace callers of the check methods in REA.",
           "Checks whose result is ignored, only logged, or easy to patch out."),
        _t("and-sdk", "third_party", "List embedded SDKs and versions.",
           "REA class and package inventory.", "Outdated or abandoned SDKs, SDKs that add "
           "exported components or permissions."),
        VERIFY,
    ],
    TargetKind.IOS_IPA: [
        _t("ios-anatomy", "exposure", "Review the app bundle.",
           "REA Apple application analysis (bundle anatomy, plists).",
           "Entitlements, URL schemes, embedded frameworks, leftover debug files."),
        _t("ios-native", "obfuscation", "Analyze the main executable.",
           "REA native analysis with Hopper, Ghidra, IDA or Kuna. The IPA must be decrypted.",
           "Readable Objective-C and Swift names, unstripped symbols, security logic that is "
           "easy to follow."),
        _t("ios-resilience", "anti_debug", "Find ptrace, sysctl and jailbreak checks and see if "
           "they are enforced.", "Trace callers of the check functions.",
           "Checks whose result is ignored or easy to patch."),
        _t("ios-sdk", "third_party", "List frameworks and versions.",
           "REA bundle inventory.", "Outdated or abandoned frameworks."),
        VERIFY,
    ],
    TargetKind.ELECTRON: [
        _t("el-graph", "exposure", "Map modules, IPC and Electron boundaries.",
           "rea analyze-javascript-application <path> --json, then inspect-analysis-view.",
           "Preload scripts that expose powerful APIs, IPC handlers without input checks, "
           "native add-ons."),
        _t("el-exposure", "obfuscation", "Audit what the release ships.",
           "rea audit-release-exposure <path>.", "Source maps, secrets, debug files, readable "
           "source."),
        _t("el-deps", "third_party", "Review dependencies.", "REA module and import graph.",
           "Outdated packages with known issues, packages that run install scripts."),
        VERIFY,
    ],
    TargetKind.WEB_JS: [
        _t("js-exposure", "obfuscation", "Audit what the bundle exposes.",
           "rea audit-release-exposure <path> or rea analyze-javascript-application <path> --json.",
           "Source maps, internal routes, API endpoints and keys, readable business logic."),
        VERIFY,
    ],
    TargetKind.DOTNET: [
        _t("net-metadata", "obfuscation", "Inspect metadata and CIL.",
           "REA .NET managed-code analysis (static, no engine needed).",
           "Obfuscator signs, control-flow flattening, string-decryption routines, readable "
           "type and method names."),
        _t("net-resilience", "anti_debug", "Find debugger and integrity checks.",
           "Trace callers in REA.", "Checks that are present but unenforced."),
        _t("net-native", "exposure", "Check declared native dependencies.",
           "REA managed-code analysis (declared native imports).",
           "P/Invoke targets that are sensitive or outdated."),
        VERIFY,
    ],
}
PLAYBOOK[TargetKind.ANDROID_AAB] = PLAYBOOK[TargetKind.ANDROID_APK]
PLAYBOOK[TargetKind.ANDROID_AAR] = PLAYBOOK[TargetKind.ANDROID_APK]
PLAYBOOK[TargetKind.IOS_DYLIB] = PLAYBOOK[TargetKind.IOS_IPA]

FORMAT_HELP = """\
Write the results to rea-findings.json, then run:
  python3 -m area import <scan.json> rea-findings.json -o <merged.json>

{
  "findings": [{
    "id": "REA-OBF-001",              // REA-<TOPIC>-<3 digits>, must not reuse a built-in id
    "title": "...", "category": "obfuscation", "severity": "high",
    "evidence": {"file": "path/inside/target", "snippet": "exact code or data", "line": 12},
    "impact": "...", "fix": {"summary": "...", "code": "..."},
    "masvs": "MASVS-RESILIENCE-3", "attacker_effort": "minutes|hours|days",
    "effort": "S|M|L", "confidence": 0.8
  }],
  "verdicts": [{"id": "AREA-SECRET-005", "status": "refuted", "note": "why", "file": "optional"}],
  "coverage": ["third_party"]        // categories REA examined, even with no finding
}

Rules: every finding needs evidence copied from REA output. Never include a full secret.
A refuted verdict needs a note. Confidence is capped at 0.95.
"""


def render_playbook(kind: TargetKind, rea_installed: bool) -> str:
    tasks = PLAYBOOK.get(kind)
    out = ["# REA deep-analysis playbook (%s)" % kind.value, ""]
    if not rea_installed:
        out += ["REA was not found on this machine. Install it with `npx rea-agents setup` "
                "(or `npm install --global rea-agents`), restart the agent, then continue. "
                "Without REA, the built-in scan stays the only analysis.", ""]
    if not tasks:
        out += ["No playbook exists for this target kind yet.", ""]
        return "\n".join(out)
    for t in tasks:
        out += ["## %s (%s)" % (t["id"], t["category"]), "- Goal: %s" % t["goal"],
                "- Use: %s" % t["rea"], "- Look for: %s" % t["look_for"], ""]
    out += ["## Output", "", FORMAT_HELP]
    return "\n".join(out)
