"""Command line entry point: area scan|quick|detect|status."""
from __future__ import annotations

import argparse
import json
import os
import sys
from typing import Any, List, Optional

from . import __version__
from .detect import detect_kind
from .models import UnreadableTarget
from .rea_bridge import INSTALL, analysis_mode, prerequisites, rea_command
from .scan import AuthorizationError, run_scan
from .web import WebFetchError


class _Root(argparse.ArgumentParser):
    """The root parser prints a grouped command list instead of argparse's flat one."""

    def format_help(self) -> str:
        from .commands_help import ADVANCED, COMMANDS, GROUPS

        lines = ["AREA - " + "Anti-Reverse-Engineering Auditor", "", "Usage: area <command> [options]", ""]
        for key, title in GROUPS:
            rows = [c for c in COMMANDS if c["group"] == key and (key != "advanced" or c["name"] == "tools")]
            if not rows:
                continue
            lines.append(title)
            for c in rows:
                lines.append("  %-10s %s" % (c["name"], c["summary"]))
            lines.append("")
        lines += ["Also available under `area tools` (and as plain commands): " + ", ".join(ADVANCED) + ".", "",
                  "First time? Run `area doctor`.  Modes and examples: `area explain <command>`.", ""]
        return "\n".join(lines)


def _build_parser() -> argparse.ArgumentParser:
    p = _Root(prog="area", description="Anti-reverse-engineering auditor")
    p.add_argument("--version", action="version", version="area " + __version__)
    sub = p.add_subparsers(dest="cmd", required=False, parser_class=argparse.ArgumentParser)

    for name, help_ in (("scan", "scan a target and score it"), ("quick", "alias of scan --level quick")):
        s = sub.add_parser(name, help=help_)
        s.add_argument("target")
        s.add_argument("--level", choices=("quick", "standard", "deep"),
                       help="how far to go. Asked when omitted in a terminal (default: standard)")
        s.add_argument("-o", "--output", help="write scan JSON here (default: out/<name>.area.json in a "
                                              "terminal, stdout in a pipe)")
        s.add_argument("--baseline", help="baseline file of accepted risks to apply")
        s.add_argument("--osv", action="store_true",
                       help="deep only: check dependencies against osv.dev (sends public Maven coordinates)")
        s.add_argument("--deep-dir", help="deep only: folder for REA and JADX artifacts")
        s.add_argument("--mapping", help="R8 or ProGuard mapping.txt of this build: restores class and method names before the code "
                            "checks, so the rules that read names can run on an obfuscated app")
        s.add_argument("--yes", "-y", action="store_true", help="no menus: use the defaults")
        s.add_argument("--progress", choices=("rich", "lines", "json"), help="how progress is shown")
        s.add_argument(
            "--authorized",
            action="store_true",
            help="confirm you own the target or have written test permission",
        )

    d = sub.add_parser("detect", help="print detected target type")
    d.add_argument("target")

    st = sub.add_parser("status", help="REA availability and prerequisites")
    st.add_argument("target", nargs="?", help="tailor the prerequisites to this target")

    fx = sub.add_parser("fix", help="fix steps for one finding, or the list of findings")
    fx.add_argument("scan_json")
    fx.add_argument("finding_id", nargs="?")

    hd = sub.add_parser("harden", help="website: server configuration (nginx, Apache, _headers) that closes the "
                                       "scan's header and transport findings")
    hd.add_argument("scan_json")
    hd.add_argument("-o", "--out-dir", default="hardening", help="folder to write (default: hardening)")

    ag = sub.add_parser("agent", help="optional: continue a scan with an agent or a local model "
                                      "(logic review, triage, report, fix)")
    ag.add_argument("action", choices=("list", "status", "prompt", "context", "run", "import"))
    ag.add_argument("--agent", default="claude", help="claude, codex, gemini, ollama, lmstudio, llamacpp, local or an "
                                                      "id from agents.json (see `area agent list`)")
    ag.add_argument("--endpoint", help="local model server address (Ollama or OpenAI-compatible), local network only")
    ag.add_argument("--max-context-chars", type=int, default=None,
                    help="local models: characters of data put into the prompt (default 120000)")
    ag.add_argument("scan_json", nargs="?")
    ag.add_argument("--task", choices=("logic", "triage", "report", "fix"), default="logic")
    ag.add_argument("--include-code", action="store_true",
                    help="share the target's code (decompiled sources, site copy, --code): it is NOT masked")
    ag.add_argument("--code", help="a folder or file with the target's code to share (needs --include-code)")
    ag.add_argument("--source", help="fix task: the git repository to change (a new branch is made)")
    ag.add_argument("--ids", help="fix task: comma-separated finding ids (default: open critical, high, medium)")
    ag.add_argument("--lang", choices=("en", "tr"), default="en", help="report task language")
    ag.add_argument("--model", default=None, help="model alias or id (Claude default: opus; local: the first one found)")
    ag.add_argument("--max-budget-usd", type=float, default=None, help="spending cap for one run (default 5)")
    ag.add_argument("-o", "--out-dir", help="context: folder to write (default: next to the scan)")
    ag.add_argument("--findings", help="import: an agent findings file to merge into <scan>.agent.json")
    ag.add_argument("--authorized", action="store_true", help="run: you own the target or may test it")
    ag.add_argument("--progress", choices=("rich", "lines", "json"), help="how progress is shown")
    ag.add_argument("--json", action="store_true", help="print the result as JSON")

    vf = sub.add_parser("verify", help="check that fixed findings are gone in a new build")
    vf.add_argument("old_scan", help="scan JSON from before the fix")
    vf.add_argument("new", help="new target to scan (a path or an https:// address), or a new scan JSON")
    vf.add_argument("--ids", help="comma-separated finding ids to verify (default: all)")
    vf.add_argument("-o", "--output", help="write the new scan JSON here")
    vf.add_argument("--authorized", action="store_true",
                    help="confirm you own the target or have written test permission")

    df = sub.add_parser("diff", help="compare two scans or targets")
    df.add_argument("old")
    df.add_argument("new")
    df.add_argument("--json", action="store_true", help="print JSON instead of Markdown")
    df.add_argument("--fail-on-regression", action="store_true",
                    help="exit 1 if the score dropped or a serious finding appeared")
    df.add_argument("--authorized", action="store_true",
                    help="confirm you own the targets or have written test permission")

    bl = sub.add_parser("baseline", help="accept known risks so they leave the score")
    bsub = bl.add_subparsers(dest="baseline_cmd", required=True)
    bc = bsub.add_parser("create", help="add findings from a scan to a baseline file")
    bc.add_argument("scan_json")
    bc.add_argument("-o", "--output", default="area-baseline.json")
    bc.add_argument("--reason", required=True, help="why the risk is accepted (required)")
    bc.add_argument("--ids", help="comma-separated finding ids (default: all open findings)")
    bc.add_argument("--expires", help="YYYY-MM-DD, after which the risk counts again")
    ba = bsub.add_parser("apply", help="apply a baseline to a scan")
    ba.add_argument("scan_json")
    ba.add_argument("baseline_json")
    ba.add_argument("-o", "--output", help="default: overwrite the scan")

    su = sub.add_parser("setup", help="install Node.js, JADX and REA into the tools directory")
    su.add_argument("--tools-dir", help="install here (default: ~/.area-tools or $AREA_TOOLS)")

    dp = sub.add_parser("deep", help="run REA on a target with live progress")
    dp.add_argument("target")
    dp.add_argument("-o", "--out-dir", help="results folder (default: out/deep-<target name>)")
    dp.add_argument("--authorized", action="store_true",
                    help="confirm you own the target or have written test permission")
    dp.add_argument("--osv", action="store_true",
                    help="check declared dependencies against osv.dev. Sends only public Maven "
                         "coordinates (group:artifact:version) to api.osv.dev")
    dp.add_argument("--mapping", help="R8 or ProGuard mapping.txt of this build: restores class and method names before the code "
                            "checks, so the rules that read names can run on an obfuscated app")

    ev = sub.add_parser("evidence", help="evidence bundle: create or verify")
    esub = ev.add_subparsers(dest="evidence_cmd", required=True)
    ec = esub.add_parser("create", help="write a hash-manifested bundle for a scan")
    ec.add_argument("scan_json")
    ec.add_argument("-o", "--output", required=True, help="bundle .zip to write")
    evf = esub.add_parser("verify", help="check a bundle against its manifest")
    evf.add_argument("bundle")

    am = sub.add_parser("audit-masking", help="find unmasked secrets in reports, scans, bundles")
    am.add_argument("paths", nargs="+")

    ci = sub.add_parser("ci", help="scan in a pipeline and fail on a severity")
    ci.add_argument("target")
    ci.add_argument("--fail-on", required=True, choices=("critical", "high", "medium", "low"),
                    help="exit 1 if a finding at this severity or worse exists")
    ci.add_argument("--sarif", help="also write a SARIF file here")
    ci.add_argument("--level", default="standard", choices=("quick", "standard", "deep"))
    ci.add_argument("-o", "--output", help="scan JSON (default: out/<name>.area.json)")
    ci.add_argument("--baseline", help="baseline file of accepted risks to apply")
    ci.add_argument("--osv", action="store_true", help="deep only: check dependencies against osv.dev")
    ci.add_argument("--deep-dir", help="deep only: folder for REA and JADX artifacts")
    ci.add_argument("--mapping", help="R8 or ProGuard mapping.txt of this build: restores class and method names before the code "
                            "checks, so the rules that read names can run on an obfuscated app")
    ci.add_argument("--min-confidence", type=float, default=0.0,
                    help="ignore findings below this confidence (0 to 1)")
    ci.add_argument("--authorized", action="store_true",
                    help="confirm you own the target or have written test permission")

    ex = sub.add_parser("explain", help="explain a rule id or a command in plain words")
    ex.add_argument("word", nargs="?", default="")

    fd = sub.add_parser("findings", help="list and filter the findings of a scan")
    fd.add_argument("scan_json")
    fd.add_argument("--severity", choices=("critical", "high", "medium", "low", "info"),
                    help="this severity or worse")
    fd.add_argument("--category")
    fd.add_argument("--masvs", help="part of a MASVS control, for example RESILIENCE-3")
    fd.add_argument("--source", choices=("area", "rea"))
    fd.add_argument("--sort", default="severity", choices=("severity", "effort", "confidence", "id"))
    fd.add_argument("--limit", type=int)
    fd.add_argument("--all", action="store_true", help="include info and inconclusive findings")
    fd.add_argument("--json", action="store_true")

    tl = sub.add_parser("tools", help="rarely used commands: area tools <command>")
    tl.add_argument("rest", nargs=argparse.REMAINDER)

    dc = sub.add_parser("doctor", help="what works on this machine and what to fix")
    dc.add_argument("--json", action="store_true")

    sk = sub.add_parser("skill", help="link the Claude Code skill (install, remove, status)")
    sk.add_argument("action", choices=("install", "remove", "status"))
    sk.add_argument("--dir", help="skills folder (default ~/.claude/skills)")
    sk.add_argument("--force", action="store_true", help="replace a link that points elsewhere")

    pb = sub.add_parser("playbook", help="REA deep-analysis tasks for a target")
    pb.add_argument("target")

    pk = sub.add_parser("pack", help="save a scan's reports, evidence, decompiled code and pseudo code for reuse")
    pk.add_argument("scan_json")
    pk.add_argument("-o", "--output", help="folder or .zip to write (not needed with --list)")
    pk.add_argument("--parts", help="comma-separated: report,evidence,sources,pseudocode,binaries,site "
                                    "(default: all but binaries)")
    pk.add_argument("--list", action="store_true", help="print what this scan can put in a pack, as JSON")

    im = sub.add_parser("import", help="merge REA findings and verdicts into a scan")
    im.add_argument("scan_json")
    im.add_argument("rea_json")
    im.add_argument("-o", "--output", help="write merged scan here (default: overwrite scan_json)")

    r = sub.add_parser("report", help="render a report from scan JSON")
    r.add_argument("scan_json")
    r.add_argument("-f", "--format", default="md", help="md, html, pdf, docx, json or sarif")
    r.add_argument("--audience", default="developer", choices=("developer", "executive", "reviewer"),
                   help="developer: full findings. executive: summary, top risks, quick wins")
    r.add_argument("-o", "--output", help="write report here (default: stdout)")
    r.add_argument("--baseline", help="baseline file of accepted risks to apply")
    r.add_argument("--print", action="store_true", help="pdf: a light cover that uses little ink")
    return p


def _findings(args: argparse.Namespace) -> int:
    from . import findings, ui

    try:
        scan = _read_json(args.scan_json)
        total = len(scan["findings"])
        rows = findings.select(scan["findings"], args.severity, args.category, args.masvs, args.source,
                               args.all)
    except (OSError, ValueError, KeyError, TypeError) as e:
        print("error: cannot read %s: %s" % (args.scan_json, e), file=sys.stderr)
        return 2
    rows = findings.sort_findings(rows, args.sort)
    if args.limit:
        rows = rows[:args.limit]
    if args.json:
        print(json.dumps(rows, indent=2, ensure_ascii=False))
        return 0
    findings.render(rows, total, ui.Term(sys.stdout))
    return 0


def _doctor(args: argparse.Namespace) -> int:
    from . import doctor, ui

    rows = doctor.run_checks()
    feats = doctor.features(rows)
    if args.json:
        print(json.dumps({"checks": rows, "features": feats}, indent=2))
        return 0
    t = ui.Term(sys.stdout)
    t.banner()
    for r in rows:
        mark = {"ok": t.c(t.glyph("ok"), "green"), "warn": t.c("!", "amber"),
                "missing": t.c(t.glyph("fail"), "red")}[r["status"]]
        t.write("%s %-14s %s" % (mark, r["name"], t.c(r["detail"], "gray")))
        if r["fix"]:
            t.write("    %s %s" % (t.c("fix:", "amber"), r["fix"]))
    t.write()
    t.write(t.c("What you can do now", "bold"))
    for name, ok in feats.items():
        t.write("  %s %s" % (t.c(t.glyph("ok"), "green") if ok else t.c("-", "gray"), name))
    return 0 if all(r["status"] != "missing" for r in rows) else 1


def _skill(args: argparse.Namespace) -> int:
    from . import skill

    try:
        if args.action == "status":
            st = skill.status(args.dir)
            print("%s: %s" % (st["link"], st["state"]))
            return 0 if st["state"] == "linked" else 1
        print(skill.install(args.dir, args.force) if args.action == "install" else skill.remove(args.dir))
        return 0
    except (ValueError, OSError) as e:
        print("error: %s" % e, file=sys.stderr)
        return 2


def _deep(args: argparse.Namespace) -> int:
    from .deep import DeepError, run_deep

    if not args.authorized:
        print("error: Ownership or written test permission for the target is required. "
              "Confirm it, then pass --authorized.", file=sys.stderr)
        return 2
    if not os.path.exists(args.target):
        print("error: target not found: %s" % args.target, file=sys.stderr)
        return 2
    if args.mapping and not os.path.isfile(args.mapping):
        print("error: mapping file not found: %s" % args.mapping, file=sys.stderr)
        return 2
    out_dir = args.out_dir or os.path.join(
        "out", "deep-" + os.path.basename(os.path.normpath(args.target)))
    try:
        payload = run_deep(args.target, out_dir, lambda line: print(line, flush=True),
                           osv=args.osv, mapping=args.mapping)
    except DeepError as e:
        print("error: %s" % e, file=sys.stderr)
        return 2
    print("next: python3 -m area import <scan.json> %s -o <merged.json>"
          % os.path.join(out_dir, "rea-findings.json"))
    return 1 if any(not s["ok"] for s in payload["steps"]) else 0


def _status(args: argparse.Namespace) -> int:
    cmd = rea_command()
    print("rea_available: " + ("yes (%s)" % cmd if cmd else "no"))
    print("scan_mode: " + analysis_mode())
    kind = detect_kind(args.target) if args.target else None
    rows = prerequisites(kind)
    print("REA prerequisites%s:" % (" for %s" % kind.value if kind else ""))
    for r in rows:
        print("  [%s] %s: %s" % ("ok" if r["ok"] else "missing", r["name"], r["detail"]))
        if r["fix"]:
            print("       fix: %s" % r["fix"])
    ready = all(r["ok"] for r in rows)
    if cmd:
        print("REA is installed. Run `area playbook <target>` for the deep-analysis tasks.")
    elif ready:
        print("To install REA: " + INSTALL)
    else:
        print("Fix the missing prerequisites first, then install REA: " + INSTALL)
    return 0


def _upgrade(scan: dict) -> dict:
    """Scan files of schema version 2 get the version 3 fields."""
    if isinstance(scan, dict) and scan.get("schema_version") == 2 and "findings" in scan:
        from .enrich import enrich_dict

        return enrich_dict(scan)
    return scan


def _read_json(path: str) -> dict:
    with open(path, encoding="utf-8") as f:
        return _upgrade(json.load(f))


def _apply_baseline(scan: dict, path: str) -> dict:
    from .baseline import apply_baseline

    merged, notes = apply_baseline(scan, _read_json(path))
    for n in notes:
        print("baseline: " + n, file=sys.stderr)
    return merged


def _scan_or_load(arg: str, authorized: bool) -> dict:
    """A scan JSON file is loaded. Anything else is scanned as a target."""
    if arg.lower().endswith(".json") and not os.path.exists(arg):
        raise FileNotFoundError("scan file not found: %s" % arg)
    if arg.lower().endswith(".json") and os.path.isfile(arg):
        data = _read_json(arg)
        if not isinstance(data, dict) or "findings" not in data or "score" not in data:
            raise ValueError("%s is not an area scan result" % arg)
        return data
    from .web import fetch_site, is_url

    if is_url(arg):
        if not authorized:
            raise AuthorizationError("Ownership or written test permission for the target is required. "
                                     "Confirm it, then pass --authorized.")
        import tempfile

        arg = fetch_site(arg, os.path.join(tempfile.mkdtemp(prefix="area-web-"), "site"), lambda s: None)
    return run_scan(arg, authorized=authorized).to_dict()


def _lifecycle(args: argparse.Namespace) -> int:
    from . import lifecycle
    from .baseline import create_baseline
    from .compare import compare, render_diff

    try:
        if args.cmd == "fix":
            scan = _read_json(args.scan_json)
            print(lifecycle.fix_text(scan, args.finding_id) if args.finding_id
                  else lifecycle.list_fixes(scan))
            return 0
        if args.cmd == "baseline":
            scan = _read_json(args.scan_json)
            if args.baseline_cmd == "apply":
                merged = _apply_baseline(scan, args.baseline_json)
                out = args.output or args.scan_json
                with open(out, "w", encoding="utf-8") as f:
                    f.write(json.dumps(merged, indent=2, ensure_ascii=False) + "\n")
                print("accepted %d finding(s); wrote %s" % (len(merged.get("accepted", [])), out))
                return 0
            existing = _read_json(args.output) if os.path.isfile(args.output) else None
            data = create_baseline(scan, args.reason,
                                   args.ids.split(",") if args.ids else None, args.expires,
                                   existing=existing)
            with open(args.output, "w", encoding="utf-8") as f:
                f.write(json.dumps(data, indent=2, ensure_ascii=False) + "\n")
            print("baseline has %d entr%s; wrote %s" % (
                len(data["entries"]), "y" if len(data["entries"]) == 1 else "ies", args.output))
            return 0
        if args.cmd == "diff":
            old = _scan_or_load(args.old, args.authorized)
            new = _scan_or_load(args.new, args.authorized)
            d = compare(old, new)
            print(json.dumps(d, indent=2, ensure_ascii=False) if args.json
                  else render_diff(d, args.old, args.new))
            return 1 if args.fail_on_regression and d["regression"] else 0
        old = _read_json(args.old_scan)
        new = _scan_or_load(args.new, args.authorized)
        if args.output:
            with open(args.output, "w", encoding="utf-8") as f:
                f.write(json.dumps(new, indent=2, ensure_ascii=False) + "\n")
        v = lifecycle.verify(old, new, args.ids.split(",") if args.ids else None)
        print(lifecycle.render_verify(v))
        return 0 if v["ok"] else 1
    except AuthorizationError as e:
        print("error: " + str(e), file=sys.stderr)
        return 2
    except UnreadableTarget as e:
        print("error: cannot read target: " + str(e), file=sys.stderr)
        return 2
    except WebFetchError as e:
        print("error: cannot fetch the site: %s" % e, file=sys.stderr)
        return 2
    except (OSError, ValueError, KeyError, TypeError) as e:
        print("error: %s" % e, file=sys.stderr)
        return 2


def _evidence(args: argparse.Namespace) -> int:
    from .audit import MaskingError
    from .evidence import create_bundle, verify_bundle

    try:
        if args.evidence_cmd == "create":
            data, mhash = create_bundle(_read_json(args.scan_json))
            with open(args.output, "wb") as f:
                f.write(data)
            print("wrote " + args.output)
            print("manifest sha256: " + mhash)
            print("Record this hash somewhere separate to detect replacement of the bundle.")
            return 0
        with open(args.bundle, "rb") as f:
            problems, mhash = verify_bundle(f.read())
    except MaskingError as e:
        print("error: bundle not written, %s" % e, file=sys.stderr)
        return 2
    except (OSError, ValueError, KeyError, TypeError) as e:
        print("error: %s" % e, file=sys.stderr)
        return 2
    if mhash:
        print("manifest sha256: " + mhash)
    for p in problems:
        print("problem: " + p)
    print("bundle is consistent" if not problems else "bundle FAILED verification")
    return 0 if not problems else 1


def _audit(args: argparse.Namespace) -> int:
    from .audit import audit_paths

    try:
        leaks = audit_paths(args.paths)
    except OSError as e:
        print("error: %s" % e, file=sys.stderr)
        return 2
    for leak in leaks:
        print("leak: %s" % leak)
    print("no unmasked secrets found" if not leaks else "%d unmasked secret(s) found" % len(leaks))
    return 0 if not leaks else 1


def _agent(args: argparse.Namespace) -> int:
    """`area agent`: optional Claude continuation of a scan. See agent.py."""
    import json as _json

    from . import agent, ui

    def out(data: Any, text: str) -> None:
        print(_json.dumps(data, indent=2) if args.json else text)

    if args.action == "list":
        from . import agent_providers

        rows = agent_providers.detect(endpoint=args.endpoint)
        if args.json:
            print(_json.dumps(rows, indent=2))
            return 0
        for r in rows:
            mark = "ready" if r["usable"] else ("found" if r["available"] else "not found")
            extra = (" models: " + ", ".join(r["models"][:6])) if r["models"] else ""
            print("%-10s %-26s %-9s %s%s" % (r["id"], r["name"], mark, r["path"] or "", extra))
            print("%-10s %s" % ("", ("tasks: " + ", ".join(r["tasks"]) + ". " if r["tasks"] else "") + r["limits"]))
            if r.get("setup"):
                print("%-10s to use it: %s" % ("", r["setup"]))
        print("\nCustom agents: %s (see docs/agents.md)" % agent_providers.custom_file())
        return 0
    if args.action == "status":
        st = agent.status()
        out(st, ("claude: %s (%s)" % (st["path"], st["version"] or "version unknown")) if st["available"]
            else "claude: not found. " + st["help"])
        return 0 if st["available"] else 1
    if not args.scan_json:
        print("error: give the scan JSON", file=sys.stderr)
        return 2
    if args.code and not args.include_code:
        print("error: --code shares code; add --include-code to agree to that", file=sys.stderr)
        return 2
    ids = [i.strip() for i in (args.ids or "").split(",") if i.strip()]
    try:
        if args.action == "import":
            if not args.findings:
                print("error: give --findings <agent-findings.json>", file=sys.stderr)
                return 2
            res = agent.import_result(args.scan_json, args.findings)
            out(res, "imported %d finding(s), %d note(s) into %s" % (res["imported"], res["notes"], res["agent_scan"])
                + "".join("\nrejected %s: %s" % tuple(r) for r in res["rejected"]))
            return 0
        if args.action in ("prompt", "context"):
            _, work = agent.agent_paths(args.scan_json)
            dest = args.out_dir or os.path.join(work, args.task)
            from . import agent_providers

            reply = inline = False
            if args.agent != "claude":
                try:
                    prov = agent_providers.resolve(args.agent, args.endpoint)
                except agent_providers.ProviderError as e:
                    raise agent.AgentError(str(e))
                reply, inline = bool(prov.get("reply")), prov["kind"] == "local"
            info = agent.build_context(args.scan_json, args.task, dest, args.include_code, args.code, args.lang,
                                       args.source, ids, reply=reply, inline=inline)
            if inline and args.action == "prompt":
                sys.stdout.write(open(info["prompt"], encoding="utf-8").read() + "\n\n" +
                                 agent.inline_data(info["dir"], args.task,
                                                   args.max_context_chars or agent.DEFAULT_CHARS) + "\n")
                return 0
            if args.action == "prompt":
                with open(info["prompt"], encoding="utf-8") as f:
                    sys.stdout.write(f.read())
                return 0
            out(info, "wrote %s\n  prompt   %s\n  open it  %s\n  then     area agent import %s --findings %s" % (
                info["dir"], info["prompt"], info["launcher"], args.scan_json,
                os.path.join(info["dir"], agent.OUTPUT)))
            return 0
        if not args.authorized:
            print("error: confirm with --authorized that you own the target or may test it", file=sys.stderr)
            return 2
        t = ui.Term(mode=args.progress)

        def emit(event: str = "info", text: str = "", **kw: Any) -> None:
            if t.mode == "json":
                t.event(event=event, text=text, **kw)
            elif event == "agent":
                t.write("  " + t.c(text, "gray"))
            else:
                t.info(text)
        res = agent.run(args.scan_json, args.task, emit, args.include_code, args.code, args.lang, args.source, ids,
                        args.model,
                        args.max_budget_usd if args.max_budget_usd is not None else agent.DEFAULT_BUDGET,
                        agent=args.agent, endpoint=args.endpoint,
                        max_chars=args.max_context_chars or agent.DEFAULT_CHARS)
        if t.mode == "json":
            t.event(event="agent-done", **res)
        if args.json:
            print(_json.dumps(res, indent=2))
        elif args.task == "fix":
            print("branch %s: %d file(s) changed, diff %s" % (res["branch"], len(res["changed"]), res["diff"]))
        else:
            print("wrote %s (%d imported, %d note(s))" % (res["agent_scan"], res["imported"], res["notes"]))
        return 0
    except agent.AgentError as e:
        print("error: %s" % e, file=sys.stderr)
        return 2
    except (OSError, ValueError) as e:
        print("error: %s" % e, file=sys.stderr)
        return 2


def _pack(args: argparse.Namespace) -> int:
    from . import pack

    try:
        if args.list:
            print(json.dumps(pack.available(args.scan_json), indent=2))
            return 0
        if not args.output:
            print("error: pass -o <folder or .zip>", file=sys.stderr)
            return 2
        res = pack.build_pack(args.scan_json, args.output,
                              [p for p in args.parts.split(",") if p] if args.parts else None)
    except (OSError, ValueError, KeyError, TypeError, pack.PackError) as e:
        print("error: cannot pack %s: %s" % (args.scan_json, e), file=sys.stderr)
        return 2
    except Exception as e:      # a masking failure in a report stops the pack
        print("error: pack not written, %s" % e, file=sys.stderr)
        return 2
    print("wrote %s (%d files, %d KB)" % (res["output"], res["files"], res["bytes"] >> 10))
    if res["unmasked"]:
        print("note: %s are not masked. Keep the pack private." % ", ".join(res["unmasked"]))
    if res["missing"]:
        print("note: not available in this scan: %s" % ", ".join(res["missing"]))
    return 0


def _import(args: argparse.Namespace) -> int:
    from .rea_import import import_rea

    try:
        with open(args.scan_json, encoding="utf-8") as f:
            scan = json.load(f)
        with open(args.rea_json, encoding="utf-8") as f:
            payload = json.load(f)
        merged, rep = import_rea(scan, payload)
    except (OSError, ValueError, KeyError, TypeError) as e:
        print("error: cannot import: %s" % e, file=sys.stderr)
        return 2
    out = args.output or args.scan_json
    with open(out, "w", encoding="utf-8") as f:
        f.write(json.dumps(merged, indent=2, ensure_ascii=False) + "\n")
    print(rep.summary())
    print("wrote " + out)
    return 0


def _report(args: argparse.Namespace) -> int:
    from .report import AUDIENCES, BINARY, RENDERERS

    fmt = args.format
    if fmt != "json" and fmt not in RENDERERS:
        print("error: unknown format '%s' (available: %s, json)" % (fmt, ", ".join(RENDERERS)),
              file=sys.stderr)
        return 2
    if fmt in BINARY and not args.output:
        print("error: %s is binary, pass -o <file>" % fmt, file=sys.stderr)
        return 2
    try:
        with open(args.scan_json, encoding="utf-8") as f:
            raw = f.read()
        scan = _upgrade(json.loads(raw))
        if args.baseline:
            scan = _apply_baseline(scan, args.baseline)
        if fmt == "json":
            data: object = json.dumps(scan, indent=2, ensure_ascii=False) + "\n"
        else:
            data = (RENDERERS[fmt](scan, args.audience, "print" if args.print else "dark")
                    if fmt == "pdf" else RENDERERS[fmt](scan, args.audience))
    except (OSError, ValueError, KeyError, TypeError) as e:
        print("error: cannot render %s: %s" % (args.scan_json, e), file=sys.stderr)
        return 2
    from .audit import MaskingError, assert_clean

    try:
        assert_clean("report", data if isinstance(data, bytes) else str(data).encode("utf-8"))
    except MaskingError as e:
        print("error: report not written, %s" % e, file=sys.stderr)
        return 2
    if args.output:
        mode = "wb" if isinstance(data, bytes) else "w"
        with open(args.output, mode, **({} if mode == "wb" else {"encoding": "utf-8"})) as f:
            f.write(data)  # type: ignore[arg-type]
        print("wrote " + args.output)
    else:
        print(data)
    return 0


def _implicit_scan(parser: argparse.ArgumentParser, argv: List[str]) -> List[str]:
    """`area app.aar [options]` means `area scan app.aar [options]`.
    Only when the first word is no command and is a path that exists. A command always wins."""
    if not argv or argv[0].startswith("-") or not os.path.exists(argv[0]):
        return argv
    for action in parser._actions:
        if isinstance(action, argparse._SubParsersAction) and argv[0] in action.choices:
            return argv
    return ["scan"] + argv


def main(argv: Optional[List[str]] = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(_implicit_scan(parser, list(sys.argv[1:] if argv is None else argv)))
    if args.cmd is None:
        print(parser.format_help())
        return 0
    if args.cmd == "tools":
        from .commands_help import ADVANCED

        if not args.rest or args.rest[0] not in ADVANCED:
            print("Usage: area tools <command>\nCommands: " + ", ".join(ADVANCED))
            return 0 if not args.rest else 2
        return main(args.rest)

    if args.cmd in ("detect", "status", "playbook") and getattr(args, "target", None) \
            and not os.path.exists(args.target):
        print("error: target not found: %s" % args.target, file=sys.stderr)
        return 2
    if args.cmd == "detect":
        print(detect_kind(args.target).value)
        return 0
    if args.cmd == "status":
        return _status(args)
    if args.cmd == "playbook":
        from .playbook import render_playbook

        print(render_playbook(detect_kind(args.target), rea_command() is not None))
        return 0
    if args.cmd == "import":
        return _import(args)
    if args.cmd == "pack":
        return _pack(args)
    if args.cmd in ("fix", "verify", "diff", "baseline"):
        return _lifecycle(args)
    if args.cmd == "agent":
        return _agent(args)
    if args.cmd == "harden":
        from .harden import write as _harden

        try:
            for p in _harden(_read_json(args.scan_json), args.out_dir):
                print("wrote %s" % p)
        except (OSError, ValueError) as e:
            print("error: %s" % e, file=sys.stderr)
            return 2
        return 0
    if args.cmd == "ci":
        from .ci import execute as _ci

        return _ci(args)
    if args.cmd == "explain":
        from . import explain as _explain, ui

        return _explain.explain(args.word, ui.Term(sys.stdout))
    if args.cmd == "findings":
        return _findings(args)
    if args.cmd == "doctor":
        return _doctor(args)
    if args.cmd == "skill":
        return _skill(args)
    if args.cmd == "deep":
        return _deep(args)
    if args.cmd == "setup":
        from .setup import main_setup

        if args.tools_dir:
            os.environ["AREA_TOOLS"] = os.path.abspath(args.tools_dir)
        return main_setup()
    if args.cmd == "evidence":
        return _evidence(args)
    if args.cmd == "audit-masking":
        return _audit(args)

    if args.cmd == "report":
        return _report(args)

    from .scan_cmd import execute

    return execute(args, args.cmd)


if __name__ == "__main__":
    sys.exit(main())
