"""`area deep`: run REA on a target with live progress and produce a REA findings file.

Steps depend on the target type. Every step prints what it is doing, streams the tool's own
progress lines, and prints a heartbeat while it is quiet. REA's JSON output goes to files, not to
the chat. The result is `rea-findings.json`, ready for `area import`.

REA's Android commands take a standalone APK. For an AAR the REA step is the release-exposure audit,
and the code-level look is JADX, the decompiler REA's Android workflow is built on, run directly.
"""
from __future__ import annotations

import json
import os
import subprocess
import threading
import time
from typing import Any, Callable, Dict, List, Optional

from .detect import detect_kind
from .jadx_checks import analyze_sources
from .models import TargetKind
from . import osv as osv_mod
from .pom import find_pom, parse_pom, pom_findings
from .rea_bridge import find_tool, jadx_mcp_jar, rea_command, tool_env
from .rea_mcp import McpError, McpSession, format_rea_log
from .sig_checks import signature_findings
from .setup import run_streamed

Out = Callable[[str], None]
ANDROID = (TargetKind.ANDROID_APK, TargetKind.ANDROID_AAB, TargetKind.ANDROID_AAR)
HEARTBEAT = 10.0
UNAVAILABLE = "capability_unavailable"
# MCP returns a summary view by default where the command line returns everything. These commands
# need the complete evidence.
MCP_ARGS: Dict[str, Dict[str, Any]] = {"inspect-apk-signature": {"detail": "complete"}}


class DeepError(Exception):
    pass


def run_to_file(cmd: List[str], outfile: str, out: Out, prefix: str,
                heartbeat: float = HEARTBEAT) -> int:
    """Run a command with stdout saved to a file. Its stderr lines and a heartbeat go to `out`."""
    start = time.time()
    state = {"last": start}
    stop = threading.Event()
    with open(outfile, "wb") as f:
        proc = subprocess.Popen(cmd, stdout=f, stderr=subprocess.PIPE, text=True, bufsize=1,
                                env=tool_env())

        def beat() -> None:
            while not stop.wait(1.0):
                if time.time() - state["last"] >= heartbeat:
                    out("  %s... still running (%ds)" % (prefix, time.time() - start))
                    state["last"] = time.time()

        t = threading.Thread(target=beat, daemon=True)
        t.start()
        assert proc.stderr is not None
        for line in proc.stderr:
            line = format_rea_log(line.rstrip())
            if line:
                out("  %s%s" % (prefix, line[:300]))
                state["last"] = time.time()
        code = proc.wait()
        stop.set()
    return code


def rea_via_mcp(session: Optional[McpSession], cmd: str, target: str, outfile: str,
                out: Out) -> Optional[int]:
    """Run one REA command through the MCP session and save its evidence to `outfile`.
    Returns 0 on success, 1 when REA says it cannot do it here, or None when MCP failed for another
    reason, so the caller uses the command line."""
    if session is None:
        return None
    try:
        doc = session.call(cmd, dict(MCP_ARGS.get(cmd, {}), path=os.path.abspath(target)))
    except McpError as e:
        if UNAVAILABLE in str(e):
            with open(outfile, "w", encoding="utf-8") as f:
                json.dump({"message": str(e)}, f)
            return 1
        out("  rea: MCP call failed (%s); using the rea command instead" % str(e)[:200])
        return None
    with open(outfile, "w", encoding="utf-8") as f:
        json.dump(doc, f)
    return 0


def run_rea(session: Optional[McpSession], rea: str, cmd: str, target: str, outfile: str,
            out: Out) -> int:
    """One REA command: MCP first, the `rea` command line if MCP is unavailable."""
    code = rea_via_mcp(session, cmd, target, outfile, out)
    if code is not None:
        return code
    return run_to_file([rea, cmd, target, "--json"], outfile, out, "rea: ")


def hide_jadx_noise(line: str) -> Optional[str]:
    """JADX prints a warning per unresolved type and a stack trace per method it cannot decompile.
    Obfuscated code makes that thousands of lines. Count them, show progress and real info."""
    if line.startswith("WARN"):
        return "warnings"
    if line.startswith("ERROR"):
        return "method errors"
    if line[:1] in (" ", "\t") or line.startswith(("at ", "jadx.", "java.", "Caused by")):
        return "detail lines"
    return None


def rea_error(path: str) -> str:
    """The message REA wrote when a command failed, shortened."""
    try:
        with open(path, encoding="utf-8") as f:
            msg = str(json.load(f).get("message", ""))
    except (OSError, ValueError, AttributeError):
        return ""
    return " (REA: %s)" % (msg[:230] + ("..." if len(msg) > 230 else "")) if msg else ""


def _load(path: str) -> Dict[str, Any]:
    with open(path, encoding="utf-8") as f:
        return json.load(f)


EXPOSURE_CATEGORY = ("obfuscation", "exposure")


def exposure_findings(doc: Dict[str, Any]) -> List[Dict[str, Any]]:
    """Findings from REA's release-exposure audit: only checks REA marks as exposed."""
    n = doc.get("normalized_result", {})
    out: List[Dict[str, Any]] = []
    for i, c in enumerate(c for c in n.get("checks", []) if c.get("status") == "exposed"):
        cid = str(c.get("id", "check"))
        sev = c.get("severity") if c.get("severity") in ("critical", "high", "medium", "low") \
            else "medium"
        loc = (c.get("locations") or [{}])[0]
        out.append({
            "id": "REA-EXP-%03d" % (i + 1),
            "title": "REA release exposure: %s" % cid,
            "category": EXPOSURE_CATEGORY[0] if "map" in cid or "source" in cid
            else EXPOSURE_CATEGORY[1],
            "severity": sev,
            "evidence": {"file": str(loc.get("path") or cid),
                         "snippet": json.dumps(c.get("observation"), sort_keys=True)[:900],
                         "limitations": "REA confidence: %s." % c.get("confidence", "unknown")},
            "impact": "Static analysis of the shipped artifact recovers this (%s)." % cid,
            "fix": {"summary": str(c.get("remediation") or "Remove it from the shipped artifact.")},
            "attacker_effort": "minutes", "effort": "S", "confidence": 0.9})
    return out


def exposure_summary(doc: Dict[str, Any]) -> str:
    s = doc.get("normalized_result", {}).get("summary", {}).get("by_status", {})
    total = sum(s.values())
    return "%d checks: %s" % (total, ", ".join("%d %s" % (v, k.replace("_", " "))
                                               for k, v in s.items()) or "no summary")


def plan(kind: TargetKind, pom: bool = False, level: str = "deep") -> List[str]:
    steps = ["audit"]
    if kind == TargetKind.ANDROID_APK:
        steps += ["signature"]
    if level != "deep":
        return steps
    if kind == TargetKind.ANDROID_APK:
        steps += ["package"]
    if kind in ANDROID:
        steps += ["decompile"]
        if pom:
            steps += ["dependencies"]
    if kind in (TargetKind.ELECTRON, TargetKind.WEB_JS):
        steps += ["javascript"]
    return steps


def run_deep(target: str, out_dir: str, out: Out = print, osv: bool = False,
             level: str = "deep") -> Dict[str, Any]:
    """Run REA on a target. `standard` runs REA's release-exposure audit (and the APK signature);
    `deep` adds the rest. REA is called through its MCP server (one background process), with the
    command line as fallback."""
    kind = detect_kind(target)
    rea = rea_command()
    if not rea:
        raise DeepError("REA is not installed. Run `python3 -m area setup` first.")
    pom = find_pom(target) if kind in ANDROID else None
    steps = plan(kind, pom is not None, level)
    os.makedirs(out_dir, exist_ok=True)
    out("area %s: %s (%s), %d step(s), results in %s" % (
        level, os.path.basename(target), kind.value, len(steps), out_dir))
    session: Optional[McpSession] = McpSession(rea, out)
    try:
        session.start()
        out("  rea: MCP server started")
    except McpError as e:
        out("  rea: MCP not available (%s); using the rea command" % e)
        session.close()
        session = None
    try:
        return _run_steps(target, out_dir, out, osv, kind, rea, pom, steps, session, level)
    finally:
        if session is not None:
            session.close()


def _run_steps(target: str, out_dir: str, out: Out, osv: bool, kind: TargetKind, rea: str,
               pom: Optional[str], steps: List[str], session: Optional[McpSession],
               level: str = "deep") -> Dict[str, Any]:
    findings: List[Dict[str, Any]] = []
    verdicts: List[Dict[str, Any]] = []
    coverage: List[str] = []
    log: List[Dict[str, Any]] = []
    t0 = time.time()

    def step(i: int, title: str) -> float:
        out("[%s %d/%d] %s" % (level, i, len(steps), title))
        return time.time()

    def done(name: str, started: float, ok: bool, note: str, skipped: bool = False) -> None:
        label = "skipped:" if skipped else "done:" if ok else "FAILED:"
        out("  %s %s in %.1fs" % (label, note, time.time() - started))
        entry = {"step": name, "ok": ok or skipped, "seconds": round(time.time() - started, 1),
                 "note": note}
        if skipped:
            entry["skipped"] = True
        log.append(entry)

    for i, name in enumerate(steps, 1):
        if name == "audit":
            st = step(i, "REA release-exposure audit (what static analysis of the artifact recovers)")
            f = os.path.join(out_dir, "rea-audit-release-exposure.json")
            code = run_rea(session, rea, "audit-release-exposure", target, f, out)
            if code != 0:
                done(name, st, False, "rea exited %d" % code)
                continue
            doc = _load(f)
            found = exposure_findings(doc)
            findings += found
            done(name, st, True, "%s; %d exposed" % (exposure_summary(doc), len(found)))
        elif name == "signature":
            st = step(i, "REA inspect-apk-signature (signing schemes and certificate)")
            f = os.path.join(out_dir, "rea-inspect-apk-signature.json")
            code = run_rea(session, rea, "inspect-apk-signature", target, f, out)
            if code != 0:
                done(name, st, False, "rea exited %d%s" % (code, rea_error(f)))
                continue
            found = signature_findings(_load(f))
            findings += found
            done(name, st, True, "%d signing finding(s); evidence in %s" % (
                len(found), os.path.basename(f)))
        elif name == "package":
            st = step(i, "REA inspect-android-package (evidence saved, not interpreted yet)")
            f = os.path.join(out_dir, "rea-inspect-android-package.json")
            if not jadx_mcp_jar():
                done(name, st, False, "needs the jadx-headless-mcp JAR. Run `python3 -m area setup`",
                     skipped=True)
                continue
            code = run_rea(session, rea, "inspect-android-package", target, f, out)
            if code != 0 and UNAVAILABLE in rea_error(f):
                done(name, st, False, "REA cannot run it here%s" % rea_error(f), skipped=True)
            else:
                done(name, st, code == 0, "evidence in %s" % os.path.basename(f) if code == 0
                     else "rea exited %d%s" % (code, rea_error(f)))
        elif name == "javascript":
            st = step(i, "REA analyze-javascript-application (evidence saved, not interpreted yet)")
            f = os.path.join(out_dir, "rea-analyze-javascript-application.json")
            code = run_rea(session, rea, "analyze-javascript-application", target, f, out)
            done(name, st, code == 0, "evidence in %s" % os.path.basename(f) if code == 0
                 else "rea exited %d" % code)
        elif name == "dependencies":
            st = step(i, "Declared dependencies from %s" % os.path.basename(pom or ""))
            try:
                with open(pom or "", "rb") as pf:
                    deps = parse_pom(pf.read())
            except (OSError, ValueError) as e:
                done(name, st, False, "cannot read the POM: %s" % e)
                continue
            found = pom_findings(deps, os.path.basename(pom or ""))
            loose = [x for x in found if x["id"] == "REA-DEP-001"]
            note = "%d dependencies, %d with unpinned versions" % (
                len(deps), len(loose[0]["evidence"]["snippet"].splitlines()) if loose else 0)
            ok = True
            if osv and deps:
                try:
                    vulnerable = osv_mod.query(deps, out)
                    with open(os.path.join(out_dir, "osv-vulnerabilities.json"), "w",
                              encoding="utf-8") as vf_:
                        json.dump(vulnerable, vf_, indent=2, sort_keys=True)
                    vf = osv_mod.vuln_findings(vulnerable)
                    found += vf
                    for inv in found:
                        if inv["id"] == "REA-SDK-001":
                            inv["inconclusive"] = False
                            inv["title"] = inv["title"].replace("versions not judged",
                                                                "checked against OSV")
                            inv["evidence"]["limitations"] = (
                                "Versions were checked against OSV (osv.dev) today. A clean result "
                                "means no published vulnerability for that exact version.")
                    coverage.append("third_party")
                    note += "; OSV: %d vulnerable dependenc%s" % (
                        len(vulnerable), "y" if len(vulnerable) == 1 else "ies")
                except osv_mod.OsvError as e:
                    ok = False
                    note += "; OSV check failed (%s)" % e
            findings += found
            done(name, st, ok, note)
        elif name == "decompile":
            st = step(i, "JADX decompile, then code checks")
            jadx = find_tool("jadx")
            if not jadx:
                done(name, st, False, "jadx not found. Run `python3 -m area setup`")
                continue
            jdir = os.path.join(out_dir, "jadx")
            code = run_streamed([jadx, "-d", jdir, "--no-res", "--log-level", "INFO", target], out,
                                "jadx: ", tool_env(), hide=hide_jadx_noise)
            try:
                res = analyze_sources(jdir, inventory=kind != TargetKind.ANDROID_AAR)
            except ValueError as e:
                done(name, st, False, "jadx exit %d, %s" % (code, e))
                continue
            findings += res["findings"]
            verdicts += res["verdicts"]
            note = "%d sources checked, %d finding(s), %d verdict(s)" % (
                res["files_scanned"], len([x for x in res["findings"] if x["severity"] != "info"]),
                len(res["verdicts"]))
            if code != 0:
                note += " (jadx reported errors, exit %d; partial output used)" % code
            done(name, st, True, note)

    if kind in ANDROID and pom is None:
        out("note: no %s.pom next to the target, so declared dependencies were not listed"
            % os.path.splitext(os.path.basename(target))[0])

    payload = {"findings": findings, "verdicts": verdicts, "coverage": sorted(set(coverage)),
               "steps": log, "target_kind": kind.value}
    path = os.path.join(out_dir, "rea-findings.json")
    with open(path, "w", encoding="utf-8") as f:
        json.dump(payload, f, indent=2, ensure_ascii=False)
        f.write("\n")
    failed = [s["step"] for s in log if not s["ok"]]
    skipped = [s["step"] for s in log if s.get("skipped")]
    out("area %s finished in %.0fs: %d finding(s), %d verdict(s), %d step(s) failed%s%s"
        % (level, time.time() - t0, len(findings), len(verdicts), len(failed),
           " (%s)" % ", ".join(failed) if failed else "",
           ", %d skipped (%s)" % (len(skipped), ", ".join(skipped)) if skipped else ""))
    out("findings file: %s" % path)
    return payload
