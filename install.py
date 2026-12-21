#!/usr/bin/env python3
"""Install area from this clone.

    python3 install.py                 install the `area` command (asks about the Claude skill)
    python3 install.py --yes           no questions: install the command and link the skill
    python3 install.py --no-skill      install the command only
    python3 install.py --uninstall     remove the command and the skill link

It writes one small launcher script (default ~/.local/bin/area) that runs area from this folder. It
needs no network and installs nothing else. Keep the folder where it is.
"""
import argparse
import os
import stat
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "src"))

from area import __version__, doctor, skill, ui  # noqa: E402

LAUNCHER = """#!/bin/sh
# Written by area's install.py. Runs area from %(repo)s. Remove with: python3 install.py --uninstall
PYTHONPATH="%(src)s${PYTHONPATH:+:$PYTHONPATH}" exec "%(python)s" -m area "$@"
"""


def write_launcher(prefix, python=None):
    os.makedirs(prefix, exist_ok=True)
    path = os.path.join(prefix, "area")
    with open(path, "w") as f:
        f.write(LAUNCHER % {"repo": HERE, "src": os.path.join(HERE, "src"), "python": python or sys.executable})
    os.chmod(path, os.stat(path).st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
    return path


def on_path(prefix):
    return os.path.realpath(prefix) in [os.path.realpath(p) for p in os.environ.get("PATH", "").split(os.pathsep) if p]


def main(argv=None, term=None):
    p = argparse.ArgumentParser(description="Install area", add_help=True)
    p.add_argument("--prefix", default=os.path.join(os.path.expanduser("~"), ".local", "bin"),
                   help="where the `area` command goes (default ~/.local/bin)")
    p.add_argument("--skills-dir", default=skill.default_dir(), help="Claude Code skills folder")
    g = p.add_mutually_exclusive_group()
    g.add_argument("--skill", action="store_true", help="link the Claude skill without asking")
    g.add_argument("--no-skill", action="store_true", help="do not link the Claude skill")
    p.add_argument("--yes", "-y", action="store_true", help="no questions (links the skill)")
    p.add_argument("--no-anim", action="store_true", help="plain output, no animation")
    p.add_argument("--uninstall", action="store_true")
    args = p.parse_args(argv)
    if args.no_anim:
        os.environ["AREA_NO_ANIM"] = "1"
    t = term or ui.Term()

    if args.uninstall:
        t.banner()
        for label, fn in (("Removing the area command", lambda: _remove_launcher(args.prefix)),
                          ("Removing the Claude skill link", lambda: skill.remove(args.skills_dir))):
            with t.step(label) as st:
                try:
                    st.ok(fn())
                except ValueError as e:
                    st.fail(str(e))
        return 0

    t.banner()
    t.write(t.c("Installing area %s from %s" % (__version__, HERE), "gray"))
    t.write()

    with t.step("Checking Python") as st:
        if sys.version_info < (3, 9):
            st.fail("Python 3.9 or newer is required, this is %d.%d" % sys.version_info[:2])
            return 1
        st.ok("%d.%d.%d" % sys.version_info[:3])

    with t.step("Installing the area command") as st:
        try:
            path = write_launcher(args.prefix)
        except OSError as e:
            st.fail("cannot write to %s (%s). Try --prefix <folder>" % (args.prefix, e))
            return 1
        st.ok(path)

    link = args.skill or args.yes
    if not link and not args.no_skill and t.interactive():
        link = t.confirm("Link the skill into Claude Code (%s)?" % args.skills_dir, default=True)
    if link:
        with t.step("Linking the Claude skill") as st:
            try:
                st.ok(skill.install(args.skills_dir))
            except (ValueError, OSError) as e:
                st.fail(str(e))
    else:
        t.info("skipped the Claude skill. Later: area skill install")

    with t.step("Checking the install") as st:
        r = subprocess.run([path, "--version"], capture_output=True, text=True, timeout=60)
        if r.returncode != 0 or "area" not in r.stdout:
            st.fail((r.stderr or r.stdout).strip()[:200])
            return 1
        rows = doctor.run_checks(args.skills_dir)
        feats = doctor.features(rows)
        st.ok(r.stdout.strip())

    t.write()
    notes = ["Try:   area doctor        what works on this machine",
             "       area scan app.apk  your first scan (asks which level)",
             "       area --help        all commands"]
    if not feats["deep scans (REA)"]:
        notes.append("Deep scans need REA: area setup")
    if not on_path(args.prefix):
        notes.append("Add %s to your PATH, for example: export PATH=\"%s:$PATH\"" % (args.prefix, args.prefix))
    t.success("AREA is ready", notes)
    return 0


def _remove_launcher(prefix):
    path = os.path.join(prefix, "area")
    if not os.path.isfile(path):
        return "nothing to remove: %s" % path
    with open(path) as f:
        if "area's install.py" not in f.read():
            raise ValueError("%s was not written by area, so it was left alone" % path)
    os.remove(path)
    return "removed %s" % path


if __name__ == "__main__":
    sys.exit(main())
