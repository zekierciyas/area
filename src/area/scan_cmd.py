"""The `scan` command: authorization, level, progress, optional deep step, summary, output."""
from __future__ import annotations

import json
import os
import queue
import re
import sys
import threading
from typing import Any, Dict, List, Optional

from . import ui
from .baseline import apply_baseline
from .detect import detect_kind
from .models import UnreadableTarget
from .rea_bridge import rea_command
from .scan import AuthorizationError, run_scan

LEVELS = ("quick", "standard", "deep")
MENU = ["quick     seconds. Manifest or plist, secrets, obfuscation level",
        "standard  seconds. Every built-in check, plus REA through MCP in the background",
        "deep      minutes. Standard plus JADX code checks (needs `area setup`)"]
GRADE_STYLE = {"A": "green", "B": "green", "C": "amber", "D": "red", "F": "red", "N/A": "gray"}
SEV_STYLE = {"critical": "red", "high": "orange", "medium": "amber", "low": "blue", "info": "gray"}
NOTE = ("note: built-in analysis only. REA did not run, so this is not a comprehensive "
        "audit. For REA and code-level checks: area scan <target> --level deep")
NOTE_STANDARD = ("note: REA ran through MCP (%s). For decompiled-code checks: "
                 "area scan <target> --level deep")


class BackgroundRea:
    """Runs REA (through its MCP server) in a thread while the built-in checks run.
    Its progress lines are collected and printed once the built-in checks are done."""

    def __init__(self, target: str, out_dir: str, level: str, osv: bool, mapping: Optional[str] = None):
        self.lines: "queue.Queue[str]" = queue.Queue()
        self.payload: Optional[Dict[str, Any]] = None
        self.error: Optional[str] = None
        self.thread = threading.Thread(target=self._run, args=(target, out_dir, level, osv, mapping),
                                       daemon=True)
        self.thread.start()

    def _run(self, target: str, out_dir: str, level: str, osv: bool, mapping: Optional[str]) -> None:
        from .deep import DeepError, run_deep

        try:
            self.payload = run_deep(target, out_dir, out=self.lines.put, osv=osv, level=level,
                                    mapping=mapping)
        except DeepError as e:
            self.error = str(e)
        except Exception as e:  # REA must never take the built-in scan down with it
            self.error = "REA failed: %s" % e

    def drain(self, write: Any) -> None:
        """Print REA's progress until it finishes."""
        while self.thread.is_alive() or not self.lines.empty():
            try:
                write(self.lines.get(timeout=0.2))
            except queue.Empty:
                pass
        self.thread.join()


def _default_output(target: str) -> str:
    name = os.path.basename(os.path.normpath(target))
    return os.path.join("out", name + ".area.json")


def _score_line(t: ui.Term, scan: Dict[str, Any]) -> str:
    s = scan["score"]
    dep = s["dependencies"]
    re_txt = "%s / 100  %s" % (s["overall"], s["grade"]) if s["overall"] is not None else "not scored"
    dep_txt = ("%d / 100  %s" % (dep["score"], dep["grade"]) if dep["score"] is not None else
               "inconclusive" if dep["inconclusive"] else "not assessed")
    return "%s  %s     %s  %s" % (
        t.c("RE resistance", "bold"), t.c(re_txt, GRADE_STYLE.get(s["grade"], "gray"), "bold"),
        t.c("Dependency risk", "bold"),
        t.c(dep_txt, GRADE_STYLE.get(dep["grade"], "gray"), "bold"))


def print_summary(t: ui.Term, scan: Dict[str, Any], path: Optional[str], level: str, target: str,
                  rea_ran: Optional[bool] = None, rea_steps: Optional[List[str]] = None) -> None:
    fs = scan["findings"]
    counts = {s: sum(1 for f in fs if f["severity"] == s) for s in ui_severities()}
    if t.mode == "json":
        t.event(event="summary", level=level, overall=scan["score"]["overall"], grade=scan["score"]["grade"],
                dependencies=scan["score"]["dependencies"]["score"], findings=len(fs), saved=path)
        return
    t.write()
    t.write(_score_line(t, scan))
    t.write(("%d finding(s): %s" % (len(fs), "  ".join(
        t.c("%d %s" % (n, sev), SEV_STYLE[sev]) for sev, n in counts.items() if n))) if fs
        else "No findings.")
    top = [f for f in fs if f["severity"] != "info" and not f.get("inconclusive")][:3]
    for f in top:
        t.write("  %s %s  %s" % (t.c("%-8s" % f["severity"].upper(), SEV_STYLE[f["severity"]], "bold"),
                                 f["id"], f["title"]))
    if path:
        t.write()
        t.write(t.c("Saved   ", "gray") + path)
        t.write(t.c("Next    ", "gray") + "area findings %s    area report %s -f pdf -o report.pdf    "
                "area fix %s" % (path, path, path))
    ran = (level != "quick") if rea_ran is None else rea_ran
    if not ran:
        t.write(t.c(NOTE.replace("<target>", target), "gray"))
    elif level == "standard":
        t.write(t.c((NOTE_STANDARD % ", ".join(rea_steps or ["release-exposure audit"]))
                    .replace("<target>", target), "gray"))


def _ensure_toolchain(t: ui.Term, interactive: bool, err: Any) -> int:
    """Install or repair the pinned toolchain. Returns 0 when it is complete, else an exit code."""
    from .setup import SetupError, run_setup, toolchain_problems

    problems = toolchain_problems()
    if not problems and rea_command():
        return 0
    t.warn("The REA toolchain is not complete: %s." % (", ".join(problems) or "REA"))
    if interactive and not t.confirm("Download and install it now into ~/.area-tools (about 1 GB, pinned "
                                     "versions, checksums verified)?", True):
        err("standard and deep need REA. Run `area setup`, or use --level quick for a static-only scan.")
        return 2
    t.info("installing the pinned toolchain (this is needed once)")
    try:
        run_setup(lambda line: print(line, file=sys.stderr, flush=True))
    except (SetupError, OSError) as e:
        err("setup did not finish: %s" % e)
        return 2
    return 0


def ui_severities() -> List[str]:
    return ["critical", "high", "medium", "low", "info"]


def _ask_level(t: ui.Term) -> str:
    return LEVELS[t.choose("Which level?", MENU, default=1)]


def execute(args: Any, name: str, capture: Optional[Dict[str, Any]] = None) -> int:
    t = ui.Term()
    if getattr(args, "progress", None):
        t = ui.Term(mode=args.progress)
    interactive = t.interactive() and not args.yes

    def err(msg: str) -> None:
        if t.mode == "json":
            t.event(event="error", text=msg)
        else:
            print("error: " + msg, file=sys.stderr)

    from .web import WebFetchError, fetch_site, is_url

    site_url = args.target if is_url(args.target) else None
    if not site_url and not os.path.exists(args.target):
        err("target not found: %s" % args.target)
        return 2
    mp = getattr(args, "mapping", None)
    if mp and not os.path.isfile(mp):
        err("mapping file not found: %s" % mp)
        return 2

    # ownership
    authorized = args.authorized
    if not authorized and interactive:
        t.write(t.c("area analyzes software. Use it only on software you own or may test.", "gray"))
        authorized = t.confirm("Do you own this target, or have written permission to test it?", False)
    if not authorized:
        err("Ownership or written test permission for the target is required. Confirm it, then pass "
            "--authorized.")
        return 2

    # level
    level = args.level or ("quick" if name == "quick" else None)
    if level is None:
        level = _ask_level(t) if interactive else "standard"
    if args.osv and level != "deep":
        if args.level is None and interactive:
            level = "deep"
        else:
            err("--osv needs --level deep")
            return 2
    # REA is required above quick: the pinned toolchain is installed first, never skipped
    if level != "quick":
        rc = _ensure_toolchain(t, interactive, err)
        if rc:
            return rc
    use_rea = level != "quick"
    osv = bool(args.osv)
    if level == "deep" and not osv and interactive:
        from .pom import find_pom

        if find_pom(args.target):
            osv = t.confirm("Check the declared dependencies against osv.dev? Only public Maven coordinates "
                            "are sent.", False)

    t.banner() if interactive and t.mode == "rich" else None
    if site_url:
        from urllib.parse import urlparse

        host = re.sub(r"[^A-Za-z0-9.-]", "_", urlparse(site_url).netloc) or "site"
        try:
            t.info("fetching %s (the page, its same-origin scripts and their source maps; plain GET requests only)"
                   % site_url)
            # next to the output file when there is one, so a program started from a read-only folder works
            base = os.path.dirname(os.path.abspath(args.output)) if args.output else "out"
            args.target = fetch_site(site_url, os.path.join(base, host + ".web"), t.info)
        except (WebFetchError, OSError) as e:
            err("cannot fetch the site: %s" % e if isinstance(e, OSError) else str(e))
            return 2
    kind = detect_kind(args.target)
    t.info("target %s (%s), level %s" % (os.path.basename(os.path.normpath(args.target)), kind.value, level))

    out = args.output
    to_stdout = out is None and not sys.stdout.isatty()
    if out is None and not to_stdout:
        out = _default_output(args.target)

    # REA runs through MCP in the background while the built-in checks run
    bg = None
    if use_rea:
        rea_dir = args.deep_dir or ((os.path.splitext(out)[0] if out else "out/" + os.path.basename(
            os.path.normpath(args.target))) + (".deep" if level == "deep" else ".rea"))
        bg = BackgroundRea(args.target, rea_dir, level, osv, getattr(args, "mapping", None))
        t.info("REA started in the background (MCP)")

    # built-in checks
    state = {"step": None}

    def progress(event: str, check: str, a: int, b: int) -> None:
        if t.mode == "rich":
            if event == "start":
                if state["step"] is None:
                    state["step"] = t.step("Running %d checks" % b).__enter__()
                state["step"].update("%s (%d/%d)" % (check, a, b))
            elif a == 0 and False:
                pass
        elif event == "done":
            t.info("%s: %d finding(s)" % (check, a))

    try:
        result = run_scan(args.target, authorized=True, quick=level == "quick", progress=progress)
    except (AuthorizationError, UnreadableTarget, FileNotFoundError) as e:
        if state["step"]:
            state["step"].fail(str(e))
        err("cannot read target: %s" % e if isinstance(e, UnreadableTarget) else str(e))
        return 2
    if state["step"]:
        state["step"].ok("%d finding(s)" % len(result.findings))
    scan = result.to_dict()

    # REA result
    rea_ran = False
    rea_steps: List[str] = []
    if bg is not None:
        from .rea_import import import_rea

        if t.mode != "json":
            t.write()
        bg.drain(lambda line: t.event(event="rea", text=line.strip()) if t.mode == "json" else t.write(line))
        if bg.error:
            err("REA did not finish (%s). A %s scan needs REA, so there is no result. Fix the cause, or "
                "use --level quick for a static-only scan." % (bg.error, level))
            return 2
        elif bg.payload is not None:
            scan, rep = import_rea(scan, bg.payload)
            rea_ran = True
            rea_steps = [{"audit": "release-exposure audit", "signature": "APK signature",
                          "package": "APK package", "hardening": "native hardening"}.get(
                st["step"], st["step"]) for st in bg.payload.get("steps", []) if not st.get("skipped")]
            for st in bg.payload.get("steps", []):
                t.info("REA %s: %s%s" % (st["step"], "skipped, " if st.get("skipped") else
                                         "" if st["ok"] else "FAILED, ", st["note"][:110]))
            for line in rep.summary(show_unknown=False).splitlines():
                t.info(line)

    if isinstance(scan.get("method"), dict):
        scan["method"]["level"] = level
    if args.baseline:
        try:
            scan = _apply(scan, args.baseline, t)
        except (OSError, ValueError, KeyError, TypeError) as e:
            err("cannot apply baseline: %s" % e)
            return 2

    if capture is not None:
        capture.update({"scan": scan, "out": out, "level": level})
    text = json.dumps(scan, indent=2, ensure_ascii=False)
    if out:
        os.makedirs(os.path.dirname(os.path.abspath(out)), exist_ok=True)
        with open(out, "w", encoding="utf-8") as f:
            f.write(text + "\n")
        if not sys.stdout.isatty():
            print("wrote " + out)
    else:
        print(text)
    print_summary(t, scan, out, level, args.target, rea_ran, rea_steps)
    gaps = [st for st in ((bg.payload or {}).get("steps", []) if bg is not None else []) if not st.get("ok")]
    if gaps:
        t.warn("INCOMPLETE: %d REA step(s) failed (%s). The result does not cover what they check. "
               "Exit code 3." % (len(gaps), ", ".join(st["step"] for st in gaps)))
        return 3
    return 0


def _apply(scan: Dict[str, Any], path: str, t: ui.Term) -> Dict[str, Any]:
    with open(path, encoding="utf-8") as f:
        merged, notes = apply_baseline(scan, json.load(f))
    for n in notes:
        t.warn("baseline: " + n)
    return merged
