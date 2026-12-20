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
import re
import shutil
import subprocess
import threading
import time
from typing import Any, Callable, Dict, List, Optional, Tuple

from .detect import detect_kind
from .jadx_checks import analyze_sources
from .models import TargetKind
from . import osv as osv_mod
from .pom import find_pom, parse_pom, pom_findings
from .rea_bridge import find_tool, jadx_mcp_jar, rea_command, tool_env
from .rea_mcp import McpError, McpSession, McpTimeout, ReaVersionError, format_rea_log
from .native import (ENGINE_HINT, electron_binary, explain_rea_error, extract_entry, extract_native, features,
                     find_entry)
from .native_flow import analyze_pseudocode
from .native_checks import (components_from_package, fuse_findings, hardening_findings, il2cpp_findings,
                            jni_findings,
                            package_findings)
from .sig_checks import signature_findings
from .setup import run_streamed

Out = Callable[[str], None]
ANDROID = (TargetKind.ANDROID_APK, TargetKind.ANDROID_AAB, TargetKind.ANDROID_AAR)
HEARTBEAT = 10.0
UNAVAILABLE = "capability_unavailable"
TIMED_OUT = 124
# MCP returns a summary view by default where the command line returns everything. These commands
# need the complete evidence.
MCP_ARGS: Dict[str, Dict[str, Any]] = {"inspect-apk-signature": {"detail": "complete"},
                                       "inspect-android-jni-bindings": {"detail": "complete"},
                                       "analyze-javascript-application": {"detail": "summary"}}
# The tool that does not call its path argument `path`.
PATH_ARG = {"analyze-javascript-application": "input_path"}
# Steps whose evidence area turns into findings. The others only save it.
INTERPRETED = ("audit", "signature", "package", "hardening", "jni", "native-code", "il2cpp", "fuses",
               "decompile", "dependencies")


class DeepError(Exception):
    pass


def run_to_file(cmd: List[str], outfile: str, out: Out, prefix: str,
                heartbeat: float = HEARTBEAT, timeout: Optional[float] = None) -> int:
    """Run a command with stdout saved to a file. Its stderr lines and a heartbeat go to `out`."""
    start = time.time()
    state = {"last": start}
    stop = threading.Event()
    with open(outfile, "wb") as f:
        proc = subprocess.Popen(cmd, stdout=f, stderr=subprocess.PIPE, text=True, bufsize=1,
                                env=tool_env())

        def beat() -> None:
            while not stop.wait(1.0):
                if timeout and time.time() - start > timeout and proc.poll() is None:
                    state["timed_out"] = True
                    proc.kill()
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
    return TIMED_OUT if state.get("timed_out") else code


NATIVE_LIMIT = 3
PSEUDO_EXT = (".c", ".cpp", ".txt", ".md", ".h")


def read_pseudocode(folder: str, library: str, limit: int = 4000) -> Dict[str, str]:
    """Function bodies that REA's decompile_all wrote under `folder`: {"lib:function": text}."""
    out: Dict[str, str] = {}
    for base, _, names in os.walk(folder):
        for fn in sorted(names):
            if not fn.lower().endswith(PSEUDO_EXT) or fn.lower() in ("manifest.md", "index.md"):
                continue
            try:
                with open(os.path.join(base, fn), encoding="utf-8", errors="replace") as f:
                    text = f.read(400000)
            except OSError:
                continue
            name = os.path.splitext(fn)[0]
            m = re.search(r"^// name: (\S+)", text, re.M)
            if m:
                name = m.group(1)
                a = re.search(r"^// address: (\S+)", text, re.M)
                if "%s:%s" % (library.split(" ")[0], name) in out and a:
                    name = "%s@%s" % (name, a.group(1))     # two functions with one name (a stub and its import)
            # REA writes a header of `//` comment lines (provider, limitations). Rules read code only.
            text = "\n".join(ln for ln in text.split("\n") if not ln.startswith("//"))
            out["%s:%s" % (library.split(" ")[0], name)] = text
            if len(out) >= limit:
                return out
    return out


def rea_via_mcp(session: Optional[McpSession], cmd: str, target: str, outfile: str,
                out: Out, budget: float = 300.0) -> Optional[int]:
    """Run one REA command through the MCP session and save its evidence to `outfile`.
    Returns 0 on success, 1 when REA says it cannot do it here, TIMED_OUT when the budget ran out,
    or None when MCP failed for another reason, so the caller uses the command line."""
    if session is None:
        return None
    try:
        doc = session.call(cmd, dict(MCP_ARGS.get(cmd, {}),
                                     **{PATH_ARG.get(cmd, "path"): os.path.abspath(target)}), budget)
    except McpTimeout:
        return TIMED_OUT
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
            out: Out, budget: float = 300.0) -> int:
    """One REA command: MCP first, the `rea` command line if MCP is unavailable."""
    code = rea_via_mcp(session, cmd, target, outfile, out, budget)
    if code is not None:
        return code
    return run_to_file([rea, cmd, target, "--json"], outfile, out, "rea: ", timeout=budget)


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


# REA steps, in order, per target kind. `standard` runs the cheap ones; `deep` runs all of them.
STANDARD_STEPS = ("audit", "signature", "package", "hardening")
BUDGET = {"native-code": 1200, "audit": 300, "signature": 120, "package": 300, "jni": 300, "hardening": 120,
          "il2cpp": 180, "flutter": 180, "javascript": 600, "fuses": 120,
          "decompile": 1200, "dependencies": 60}


def code_budget() -> float:
    """Seconds the rule engine may run on decompiled code. `AREA_CODE_BUDGET` overrides it."""
    try:
        return float(os.environ.get("AREA_CODE_BUDGET", "") or 900)
    except ValueError:
        return 900.0


def plan(kind: TargetKind, pom: bool = False, level: str = "deep",
         feats: Optional[set] = None) -> List[str]:
    """The REA steps for a target. `feats` (see native.features) decides which optional steps apply."""
    feats = feats or set()
    steps = ["audit"]
    if kind == TargetKind.ANDROID_APK:
        steps += ["signature", "package"]
    if "native" in feats:
        steps += ["hardening"]
    if level != "deep":
        return [x for x in steps if x in STANDARD_STEPS]
    if kind == TargetKind.ANDROID_APK:
        steps += ["jni"]
    if "native" in feats:
        steps += ["native-code"]
    if "il2cpp" in feats:
        steps += ["il2cpp"]
    if "flutter" in feats:
        steps += ["flutter"]
    if kind in ANDROID:
        steps += ["decompile"]
        if pom:
            steps += ["dependencies"]
    if kind == TargetKind.ELECTRON:
        steps += ["fuses"]
    if kind in (TargetKind.ELECTRON, TargetKind.WEB_JS):
        steps += ["javascript"]
    return steps


def mapping_args(mapping: Optional[str], target: str, out: Out) -> List[str]:
    """JADX arguments that restore names from an R8 or ProGuard mapping.txt. Says when the file does not
    belong to this build (R8 writes a map id into both)."""
    if not mapping:
        return []
    path = os.path.abspath(mapping)
    if not os.path.isfile(path):
        raise DeepError("mapping file not found: %s" % mapping)
    with open(path, encoding="utf-8", errors="replace") as f:
        head = f.read(4000)
    m = re.search(r"pg_map_id:\s*([0-9a-f]+)", head)
    if m:
        try:
            import io
            import zipfile as _z

            blob = b""
            with _z.ZipFile(target) as z:
                for n in z.namelist():
                    if n.endswith(".dex"):
                        blob += z.read(n)
                    elif n.endswith(".jar") and z.getinfo(n).file_size < 40 << 20:
                        with _z.ZipFile(io.BytesIO(z.read(n))) as jar:     # an AAR keeps its code here
                            blob += b"".join(jar.read(m) for m in jar.namelist() if m.endswith(".class"))
            if m.group(1).encode() not in blob:
                out("  warning: the mapping's map id is not in this APK, so it may belong to another build")
        except (OSError, ValueError):
            pass
    out("  names restored from %s" % os.path.basename(path))
    return ["--mappings-path", path, "-Prename-mappings.format=PROGUARD_FILE",
            "-Prename-mappings.invert=yes"]


def run_deep(target: str, out_dir: str, out: Out = print, osv: bool = False,
             level: str = "deep", mapping: Optional[str] = None) -> Dict[str, Any]:
    """Run REA on a target. `standard` runs REA's release-exposure audit (and the APK signature);
    `deep` adds the rest. REA is called through its MCP server (one background process), with the
    command line as fallback."""
    kind = detect_kind(target)
    rea = rea_command()
    if not rea:
        raise DeepError("REA is not installed. Run `python3 -m area setup` first.")
    pom = find_pom(target) if kind in ANDROID else None
    steps = plan(kind, pom is not None, level, features(target, kind))
    os.makedirs(out_dir, exist_ok=True)
    out("area %s: %s (%s), %d step(s), results in %s" % (
        level, os.path.basename(target), kind.value, len(steps), out_dir))
    session: Optional[McpSession] = McpSession(rea, out)
    try:
        session.start()
        out("  rea: MCP server started")
    except ReaVersionError as e:
        session.close()
        raise DeepError(str(e))
    except McpError as e:
        out("  rea: MCP not available (%s); using the rea command" % e)
        session.close()
        session = None
    try:
        return _run_steps(target, out_dir, out, osv, kind, rea, pom, steps, session, level, mapping)
    finally:
        if session is not None:
            session.close()


def _run_steps(target: str, out_dir: str, out: Out, osv: bool, kind: TargetKind, rea: str,
               pom: Optional[str], steps: List[str], session: Optional[McpSession],
               level: str = "deep", mapping: Optional[str] = None) -> Dict[str, Any]:
    findings: List[Dict[str, Any]] = []
    verdicts: List[Dict[str, Any]] = []
    names_info: Optional[Dict[str, Any]] = None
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
                 "note": note, "interpreted": name in INTERPRETED}
        if skipped:
            entry["skipped"] = True
        log.append(entry)

    evidence: List[Dict[str, Any]] = []
    policy: Dict[str, Any] = {"exported": None, "components": None}  # from the manifest, when known

    def evidence_id(path: str) -> str:
        try:
            return str(_load(path).get("evidence_id") or "")
        except (OSError, ValueError, AttributeError):
            return ""

    def rea_step(i: int, name: str, title: str, cmd: str, fname: str, tgt: Optional[str] = None,
                 label: Optional[str] = None) -> Optional[Dict[str, Any]]:
        """Run one REA command under its time budget. Returns the evidence, or None after logging
        why the step failed or was skipped."""
        st = step(i, title) if label is None else time.time()
        f = os.path.join(out_dir, fname)
        code = run_rea(session, rea, cmd, tgt or target, f, out, BUDGET.get(name, 300))
        if code == TIMED_OUT:
            done(label or name, st, False, "ran out of its %ds budget and was cancelled"
                 % BUDGET.get(name, 300), skipped=True)
            return None
        if code != 0:
            err = rea_error(f)
            skip = UNAVAILABLE in err
            done(label or name, st, False, ("REA cannot run it here%s" % err) if skip else
                 "rea exited %d%s" % (code, err), skipped=skip)
            return None
        evidence.append({"step": label or name, "tool": cmd.replace("-", "_"),
                         "evidence_id": evidence_id(f), "file": os.path.basename(f)})
        return _load(f)

    for i, name in enumerate(steps, 1):
        if name == "audit":
            st = step(i, "REA release-exposure audit (what static analysis of the artifact recovers)")
            doc = rea_step(i, name, "", "audit-release-exposure", "rea-audit-release-exposure.json",
                           label=name)
            if doc is None:
                continue
            found = exposure_findings(doc)
            findings += found
            done(name, st, True, "%s; %d exposed" % (exposure_summary(doc), len(found)))
        elif name == "signature":
            st = step(i, "REA inspect-apk-signature (signing schemes and certificate)")
            doc = rea_step(i, name, "", "inspect-apk-signature", "rea-inspect-apk-signature.json",
                           label=name)
            if doc is None:
                continue
            found = signature_findings(doc)
            findings += found
            done(name, st, True, "%d signing finding(s)" % len(found))
        elif name == "package":
            st = step(i, "REA inspect-android-package (SDK levels, permissions, components)")
            if not jadx_mcp_jar():
                done(name, st, False, "needs the jadx-headless-mcp JAR. Run `python3 -m area setup`",
                     skipped=True)
                continue
            doc = rea_step(i, name, "", "inspect-android-package", "rea-inspect-android-package.json",
                           label=name)
            if doc is None:
                continue
            found = package_findings(doc)
            findings += found
            policy["exported"], policy["components"] = components_from_package(doc)
            n = doc.get("normalized_result", {})
            done(name, st, True, "minSdk %s, targetSdk %s, %d permission(s); %d finding(s)" % (
                n.get("min_sdk"), n.get("target_sdk"), len(n.get("permissions") or []), len(found)))
        elif name == "hardening":
            st = step(i, "REA inspect-binary-hardening on each native binary")
            libs = extract_native(target, kind, os.path.join(out_dir, "native"))
            if not libs:
                done(name, st, True, "no native binaries in the target")
                continue
            results: List[Tuple[str, Dict[str, Any]]] = []
            for j, (lname, lpath) in enumerate(libs):
                doc = rea_step(i, name, "", "inspect-binary-hardening",
                               "rea-hardening-%02d.json" % j, tgt=lpath, label="%s:%s" % (name, lname))
                if doc is not None:
                    results.append((lname, doc))
            found = hardening_findings(results)
            findings += found
            done(name, st, bool(results), "%d of %d binaries inspected; %d finding(s)" % (
                len(results), len(libs), len(found)), skipped=not results)
        elif name == "native-code":
            st = step(i, "REA decompile of native binaries (pseudo code), then area's native rules")
            if session is None:
                done(name, st, False, "needs the MCP session, which is not available", skipped=True)
                continue
            libs = extract_native(target, kind, os.path.join(out_dir, "native"))
            libs = sorted(libs, key=lambda x: -os.path.getsize(x[1]))[:NATIVE_LIMIT]
            funcs: Dict[str, str] = {}
            reason = ""
            for lname, lpath in libs:
                outdir = os.path.join(out_dir, "native-code", "%s" % os.path.basename(lpath))
                # REA refuses an output folder that exists (it would resume), so start clean and let it
                # create the folder itself
                shutil.rmtree(outdir, ignore_errors=True)
                os.makedirs(os.path.dirname(outdir), exist_ok=True)
                try:
                    session.call("open-binary", {"path": os.path.abspath(lpath)}, 300)
                    session.call("decompile-all", {"output_directory": os.path.abspath(outdir)},
                                 BUDGET["native-code"])
                except McpTimeout:
                    reason = "ran out of its time budget on %s" % lname
                    break
                except McpError as e:
                    reason = explain_rea_error(str(e))
                    break
                finally:
                    try:
                        session.call("close-binary", {}, 60)
                    except McpError:
                        pass
                funcs.update(read_pseudocode(outdir, lname))
            if not funcs:
                # setup installs the decompiler, so a missing engine is a broken toolchain: a failed
                # step, not a quiet skip
                done(name, st, False, reason or "no pseudo code came back",
                     skipped=reason != ENGINE_HINT)
                continue
            found = analyze_pseudocode(funcs)
            findings += found
            done(name, st, True, "%d function(s) from %d binar%s; %d finding(s)%s" % (
                len(funcs), len(libs), "y" if len(libs) == 1 else "ies", len(found),
                "; " + reason if reason else ""))
        elif name == "jni":
            st = step(i, "REA inspect-android-jni-bindings (Java native methods and their exports)")
            doc = rea_step(i, name, "", "inspect-android-jni-bindings",
                           "rea-inspect-android-jni-bindings.json", label=name)
            if doc is None:
                continue
            n = doc.get("normalized_result", doc)
            binds = n.get("bindings") or []
            found = jni_findings(doc)
            findings += found
            done(name, st, True, "%d native declaration(s), %d matched, %d finding(s); evidence saved" % (
                len(n.get("declarations") or []), sum(1 for b in binds if b.get("status") == "matched"),
                len(found)))
        elif name == "il2cpp":
            info = find_entry(target, kind, r"(^|/)global-metadata\.dat$")
            if info is None:
                continue
            st = step(i, "REA inspect-il2cpp-metadata (Unity)")
            mp = extract_entry(target, info, os.path.join(out_dir, "native"), "global-metadata.dat")
            doc = rea_step(i, name, "", "inspect-il2cpp-metadata", "rea-il2cpp-metadata.json",
                           tgt=mp, label=name) if mp else None
            if doc is None:
                continue
            found = il2cpp_findings(doc, info.filename)
            findings += found
            done(name, st, True, "%d finding(s)" % len(found))
        elif name == "flutter":
            if find_entry(target, kind, r"(^|/)libflutter\.so$") is None:
                continue
            st = step(i, "REA identify-flutter-build (Dart snapshot)")
            doc = rea_step(i, name, "", "identify-flutter-build", "rea-flutter-build.json", label=name)
            if doc is None:
                continue
            done(name, st, True, "Flutter app; evidence saved, not interpreted yet")
        elif name == "fuses":
            st = step(i, "REA inspect-electron-fuses")
            binary = electron_binary(target)
            if binary is None:
                done(name, st, False, "fuses live in the Electron executable, and the target has none "
                                      "(an asar or a folder without it)", skipped=True)
                continue
            doc = rea_step(i, name, "", "inspect-electron-fuses", "rea-electron-fuses.json", tgt=binary,
                           label=name)
            if doc is None:
                continue
            found = fuse_findings(doc, os.path.basename(binary))
            findings += found
            done(name, st, True, "%d finding(s); evidence saved" % len(found))
        elif name == "javascript":
            st = step(i, "REA analyze-javascript-application (evidence is saved, area does not read it yet)")
            doc = rea_step(i, name, "", "analyze-javascript-application",
                           "rea-analyze-javascript-application.json", label=name)
            if doc is None:
                continue
            done(name, st, True, "evidence in rea-analyze-javascript-application.json")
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
            # jadx only adds and overwrites, so classes from an earlier build would be analyzed again
            shutil.rmtree(jdir, ignore_errors=True)
            code = run_streamed([jadx, "-d", jdir, "--no-res", "--log-level", "INFO"]
                                + mapping_args(mapping, target, out) + [target], out,
                                "jadx: ", tool_env(), hide=hide_jadx_noise,
                                timeout=BUDGET["decompile"])
            if mapping:
                from .code.mapping import restore_method_names

                try:
                    with open(mapping, encoding="utf-8", errors="replace") as mf:
                        counts = restore_method_names(os.path.join(jdir, "sources"), mf.read())
                    out("  method names restored: %(declarations)d declaration(s), %(calls)d call(s)" % counts)
                except (OSError, ValueError) as e:
                    out("  warning: method names were not restored (%s)" % e)
            try:
                res = analyze_sources(jdir, inventory=kind != TargetKind.ANDROID_AAR,
                                  library=kind == TargetKind.ANDROID_AAR,
                                  exported=policy["exported"], components=policy["components"],
                                  budget=code_budget())
            except ValueError as e:
                done(name, st, False, "jadx exit %d, %s" % (code, e))
                continue
            findings += res["findings"]
            verdicts += res["verdicts"]
            names_info = res.get("names")
            note = "%d sources checked, %d finding(s), %d verdict(s)" % (
                res["files_scanned"], len([x for x in res["findings"] if x["severity"] != "info"]),
                len(res["verdicts"]))
            if res.get("skipped_rules"):
                # a partial code analysis must not look complete: the step fails and the exit code is 3
                done(name, st, False, note + "; the code analysis ran out of its %ds budget and %d rule(s) "
                     "did not run (%s)" % (code_budget(), len(res["skipped_rules"]),
                                           ", ".join(res["skipped_rules"][:6])
                                           + ("..." if len(res["skipped_rules"]) > 6 else "")))
                continue
            if code == TIMED_OUT:
                note += (" (jadx ran out of its %ds budget and was cancelled; the code it had written "
                         "was analyzed, the rest is not covered)" % BUDGET["decompile"])
            elif code != 0:
                note += " (jadx reported errors, exit %d; partial output used)" % code
            done(name, st, True, note)

    if kind in ANDROID and pom is None:
        out("note: no %s.pom next to the target, so declared dependencies were not listed"
            % os.path.splitext(os.path.basename(target))[0])

    payload = {"findings": findings, "verdicts": verdicts, "coverage": sorted(set(coverage)),
               "steps": log, "target_kind": kind.value,
               "rea": {"version": session.server_version if session else "", "via":
                       "mcp" if session else "cli"}, "evidence": evidence}
    if names_info:
        payload["names"] = names_info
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
