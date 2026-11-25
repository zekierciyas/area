"""The `scan` command: authorization, level, progress, optional deep step, summary, output."""
from __future__ import annotations

import json
import os
import sys
from typing import Any, Dict, List, Optional

from . import ui
from .baseline import apply_baseline
from .detect import detect_kind
from .models import UnreadableTarget
from .rea_bridge import rea_command
from .scan import AuthorizationError, run_scan

LEVELS = ("quick", "standard", "deep")
MENU = ["quick     seconds. Manifest or plist, secrets, obfuscation level",
        "standard  seconds. Every built-in check",
        "deep      minutes. Standard plus REA and JADX code checks (needs `area setup`)"]
GRADE_STYLE = {"A": "green", "B": "green", "C": "amber", "D": "red", "F": "red", "N/A": "gray"}
SEV_STYLE = {"critical": "red", "high": "orange", "medium": "amber", "low": "blue", "info": "gray"}
NOTE = ("note: built-in analysis only. REA deep analysis was not run, so this is not a comprehensive "
        "audit. For code-level checks: area scan <target> --level deep")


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


def print_summary(t: ui.Term, scan: Dict[str, Any], path: Optional[str], level: str, target: str) -> None:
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
    if level != "deep":
        t.write(t.c(NOTE.replace("<target>", target), "gray"))


def ui_severities() -> List[str]:
    return ["critical", "high", "medium", "low", "info"]


def _ask_level(t: ui.Term) -> str:
    return LEVELS[t.choose("Which level?", MENU, default=1)]


def execute(args: Any, name: str, capture: Optional[Dict[str, Any]] = None) -> int:
    t = ui.Term()
    if getattr(args, "progress", None):
        t = ui.Term(mode=args.progress)
    interactive = t.interactive() and not args.yes
    err = lambda msg: print("error: " + msg, file=sys.stderr)  # noqa: E731

    if not os.path.exists(args.target):
        err("target not found: %s" % args.target)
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
    if level == "deep" and not rea_command():
        if interactive and t.confirm("REA is not installed. Install it now into ~/.area-tools "
                                     "(downloads about 150 MB)?", False):
            from .setup import main_setup

            if main_setup() != 0:
                err("setup did not finish, so deep cannot run")
                return 2
        elif interactive:
            t.warn("REA is not installed, so running the standard level instead.")
            level = "standard"
        else:
            err("deep needs REA. Run `area setup` first, or use --level standard")
            return 2
    osv = bool(args.osv)
    if level == "deep" and not osv and interactive:
        from .pom import find_pom

        if find_pom(args.target):
            osv = t.confirm("Check the declared dependencies against osv.dev? Only public Maven coordinates "
                            "are sent.", False)

    t.banner() if interactive and t.mode == "rich" else None
    kind = detect_kind(args.target)
    t.info("target %s (%s), level %s" % (os.path.basename(os.path.normpath(args.target)), kind.value, level))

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

    # output paths
    out = args.output
    to_stdout = out is None and not sys.stdout.isatty()
    if out is None and not to_stdout:
        out = _default_output(args.target)

    # deep
    if level == "deep":
        from .deep import DeepError, run_deep
        from .rea_import import import_rea

        deep_dir = args.deep_dir or ((os.path.splitext(out)[0] if out else "out/" + os.path.basename(
            os.path.normpath(args.target))) + ".deep")
        t.write()
        try:
            payload = run_deep(args.target, deep_dir, out=t.write, osv=osv)
        except DeepError as e:
            err(str(e))
            return 2
        scan, rep = import_rea(scan, payload)
        for line in rep.summary().splitlines():
            t.info(line)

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
    print_summary(t, scan, out, level, args.target)
    return 0


def _apply(scan: Dict[str, Any], path: str, t: ui.Term) -> Dict[str, Any]:
    with open(path, encoding="utf-8") as f:
        merged, notes = apply_baseline(scan, json.load(f))
    for n in notes:
        t.warn("baseline: " + n)
    return merged
