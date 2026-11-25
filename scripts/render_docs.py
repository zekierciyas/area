#!/usr/bin/env python3
"""Write docs/commands.md from the command registry (src/area/commands_help.py).

Run: PYTHONPATH=src python3 scripts/render_docs.py   (a test checks that the file is up to date)
"""
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "src"))

from area.commands_help import COMMANDS, GROUPS  # noqa: E402


def render():
    out = ["# Commands", "",
           "Generated from the command registry by `scripts/render_docs.py`. Do not edit by hand.", "",
           "Every command has `--help`. `area explain <command>` prints the same text as this page.", "",
           "Output goes to the screen. Progress goes to stderr, so JSON on stdout stays clean. "
           "Exit codes: 0 success, 1 a finding or check failed (`ci`, `verify`, `diff`), 2 bad input or "
           "an error.", ""]
    for key, title in GROUPS:
        group = [c for c in COMMANDS if c["group"] == key]
        if not group:
            continue
        out += ["## " + title, ""]
        for c in group:
            out += ["### area %s" % c["name"], "", c["summary"] + ".", "", "```", c["usage"], "```", ""]
            out += list(c["details"])
            if c["details"]:
                out.append("")
            if c["modes"]:
                out += ["| Mode | What it does |", "|---|---|"]
                out += ["| `%s` | %s |" % (m[0], m[1]) for m in c["modes"]]
                out.append("")
            out += ["Examples:", "", "```bash"] + c["examples"] + ["```", ""]
    out += ["## Environment variables", "",
            "| Variable | Effect |", "|---|---|",
            "| `AREA_PROGRESS=rich\\|lines\\|json` | How progress is shown. Default: `rich` in a terminal, `lines` otherwise. |",
            "| `AREA_NO_ANIM=1` | No animation, plain colored output. |",
            "| `NO_COLOR=1`, `AREA_COLOR=always\\|never` | Turn colors off or force them on. |",
            "| `AREA_NO_INPUT=1` | Never ask questions, even in a terminal. |",
            "| `AREA_TOOLS=<dir>` | Where `area setup` installs REA, Node.js and JADX (default `~/.area-tools`). |",
            "| `ANDROID_HOME` | Android SDK, used by the demo build. |", ""]
    return "\n".join(out).rstrip() + "\n"


if __name__ == "__main__":
    with open(os.path.join(HERE, "..", "docs", "commands.md"), "w", encoding="utf-8") as f:
        f.write(render())
