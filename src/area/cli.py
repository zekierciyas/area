"""Command line entry point: area scan|quick|detect|status."""
from __future__ import annotations

import argparse
import json
import sys
from typing import List, Optional

from . import __version__
from .detect import detect_kind
from .models import UnreadableTarget
from .rea_bridge import analysis_mode, rea_command
from .scan import AuthorizationError, run_scan


def _build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="area", description="Anti-reverse-engineering auditor")
    p.add_argument("--version", action="version", version="area " + __version__)
    sub = p.add_subparsers(dest="cmd", required=True)

    for name, help_ in (("scan", "full analysis"), ("quick", "fast analysis")):
        s = sub.add_parser(name, help=help_)
        s.add_argument("target")
        s.add_argument("-o", "--output", help="write scan JSON here (default: stdout)")
        s.add_argument(
            "--authorized",
            action="store_true",
            help="confirm you own the target or have written test permission",
        )

    d = sub.add_parser("detect", help="print detected target type")
    d.add_argument("target")

    sub.add_parser("status", help="print analysis mode (rea or builtin)")

    pb = sub.add_parser("playbook", help="REA deep-analysis tasks for a target")
    pb.add_argument("target")

    im = sub.add_parser("import", help="merge REA findings and verdicts into a scan")
    im.add_argument("scan_json")
    im.add_argument("rea_json")
    im.add_argument("-o", "--output", help="write merged scan here (default: overwrite scan_json)")

    r = sub.add_parser("report", help="render a report from scan JSON")
    r.add_argument("scan_json")
    r.add_argument("-f", "--format", default="md", help="md, html, pdf, docx or json")
    r.add_argument("--audience", default="developer", choices=("developer", "executive"),
                   help="developer: full findings. executive: summary, top risks, quick wins")
    r.add_argument("-o", "--output", help="write report here (default: stdout)")
    return p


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
        if fmt == "json":
            data: object = raw
        else:
            data = RENDERERS[fmt](json.loads(raw), args.audience)
    except (OSError, ValueError, KeyError, TypeError) as e:
        print("error: cannot render %s: %s" % (args.scan_json, e), file=sys.stderr)
        return 2
    if args.output:
        mode = "wb" if isinstance(data, bytes) else "w"
        with open(args.output, mode, **({} if mode == "wb" else {"encoding": "utf-8"})) as f:
            f.write(data)  # type: ignore[arg-type]
        print("wrote " + args.output)
    else:
        print(data)
    return 0


def main(argv: Optional[List[str]] = None) -> int:
    args = _build_parser().parse_args(argv)

    if args.cmd == "detect":
        print(detect_kind(args.target).value)
        return 0
    if args.cmd == "status":
        cmd = rea_command()
        print("rea_available: " + ("yes (%s)" % cmd if cmd else "no"))
        print("scan_mode: " + analysis_mode())
        return 0
    if args.cmd == "playbook":
        from .playbook import render_playbook

        print(render_playbook(detect_kind(args.target), rea_command() is not None))
        return 0
    if args.cmd == "import":
        return _import(args)

    if args.cmd == "report":
        return _report(args)

    try:
        result = run_scan(args.target, authorized=args.authorized, quick=args.cmd == "quick")
    except AuthorizationError as e:
        print("error: " + str(e), file=sys.stderr)
        return 2
    except UnreadableTarget as e:
        print("error: cannot read target: " + str(e), file=sys.stderr)
        return 2
    except FileNotFoundError as e:
        print("error: target not found: " + str(e), file=sys.stderr)
        return 2

    text = json.dumps(result.to_dict(), indent=2, ensure_ascii=False)
    if args.output:
        with open(args.output, "w", encoding="utf-8") as f:
            f.write(text + "\n")
        print("wrote " + args.output)
    else:
        print(text)
    return 0


if __name__ == "__main__":
    sys.exit(main())
