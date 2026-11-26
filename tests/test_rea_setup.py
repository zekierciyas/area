import io
import json
import os
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
sys.path.insert(0, os.path.dirname(__file__))

from area.cli import main  # noqa: E402
from area.models import TargetKind  # noqa: E402
from area.rea_bridge import node_supported, parse_version, prerequisites  # noqa: E402
from area.report import render_markdown  # noqa: E402
from test_android import BAD_MANIFEST, PLAIN_NAMES, build_axml, dex_like, make_apk  # noqa: E402
from test_rea import good  # noqa: E402


def fake(found, node="v24.22.1", java="openjdk version \"21.0.2\""):
    def runner(cmd):
        return {"node": node, "java": java}.get(cmd[0])

    def which(name):
        return "/x/" + name if name in found else None

    return runner, which


class PrerequisiteTests(unittest.TestCase):
    def test_parse_version(self):
        self.assertEqual(parse_version("v23.7.0\n"), (23, 7, 0))
        self.assertEqual(parse_version('openjdk version "21.0.2" 2024-01-16'), (21, 0, 2))
        self.assertIsNone(parse_version("no digits"))
        self.assertIsNone(parse_version(None))

    def test_node_support_table(self):
        yes = [(22, 23, 4), (22, 30, 0), (24, 22, 1), (24, 30, 0), (26, 12, 1), (27, 0, 0)]
        no = [(20, 0, 0), (22, 23, 3), (23, 7, 0), (24, 21, 9), (25, 5, 0), (26, 12, 0)]
        for v in yes:
            self.assertTrue(node_supported(v), v)
        for v in no:
            self.assertFalse(node_supported(v), v)

    def rows(self, kind, **kw):
        runner, which = fake(**kw)
        return {r["name"]: r for r in prerequisites(kind, runner, which)}

    def test_android_all_present(self):
        r = self.rows(TargetKind.ANDROID_AAR, found={"node", "npm", "java", "javac", "jadx"})
        self.assertTrue(all(x["ok"] for x in r.values()))
        self.assertEqual(set(r), {"node", "npm", "jdk", "jadx"})

    def test_android_missing_pieces_have_fixes(self):
        r = self.rows(TargetKind.ANDROID_APK, found={"node", "npm", "java"}, node="v23.7.0")
        self.assertFalse(r["node"]["ok"])
        self.assertIn("not supported", r["node"]["fix"])
        self.assertFalse(r["jdk"]["ok"])  # java without javac is a JRE
        self.assertIn("no javac", r["jdk"]["detail"])
        self.assertFalse(r["jadx"]["ok"])
        self.assertIn("jadx", r["jadx"]["fix"])

    def test_no_node(self):
        r = self.rows(None, found=set())
        self.assertFalse(r["node"]["ok"])
        self.assertEqual(set(r), {"node", "npm"})

    def test_other_targets(self):
        self.assertEqual(set(self.rows(TargetKind.ELECTRON, found={"node", "npm"})),
                         {"node", "npm"})
        ios = self.rows(TargetKind.IOS_IPA, found={"node", "npm"})
        self.assertFalse(ios["native provider"]["ok"])


class StatusAndNoticeTests(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.apk = os.path.join(self.d, "a.apk")
        make_apk(self.apk, build_axml(BAD_MANIFEST), dex_like(PLAIN_NAMES))

    def status(self, rows, cmd=None):
        out = io.StringIO()
        with mock.patch("area.cli.prerequisites", return_value=rows), \
                mock.patch("area.cli.rea_command", return_value=cmd), redirect_stdout(out):
            self.assertEqual(main(["status", self.apk]), 0)
        return out.getvalue()

    def test_status_missing_prerequisites(self):
        text = self.status([{"name": "jadx", "ok": False, "detail": "not found", "fix": "Install JADX"}])
        self.assertIn("rea_available: no", text)
        self.assertIn("[missing] jadx", text)
        self.assertIn("fix: Install JADX", text)
        self.assertIn("Fix the missing prerequisites first", text)
        self.assertIn("for android_apk", text)

    def test_status_ready_to_install(self):
        text = self.status([{"name": "node", "ok": True, "detail": "v24.22.1", "fix": ""}])
        self.assertIn("To install REA: npx rea-agents setup", text)

    def test_status_installed(self):
        text = self.status([{"name": "node", "ok": True, "detail": "v24.22.1", "fix": ""}],
                           cmd="/usr/bin/rea")
        self.assertIn("rea_available: yes", text)
        self.assertIn("area playbook", text)

    def test_scan_prints_depth_note(self):
        err = io.StringIO()
        with redirect_stdout(io.StringIO()), redirect_stderr(err):
            self.assertEqual(main(["scan", self.apk, "--authorized", "--level", "quick",
                                   "-o", os.path.join(self.d, "s.json")]), 0)
        self.assertIn("built-in analysis only", err.getvalue())
        self.assertIn("not a comprehensive audit", err.getvalue())

    def test_report_states_depth_until_rea_is_imported(self):
        sp = os.path.join(self.d, "s.json")
        with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
            main(["scan", self.apk, "--authorized", "--level", "quick", "-o", sp])
        with open(sp) as f:
            scan = json.load(f)
        md = render_markdown(scan)
        self.assertIn("Analysis depth: built-in static checks only", md)
        self.assertIn("not a comprehensive audit", md)
        rea = os.path.join(self.d, "rea.json")
        with open(rea, "w") as f:
            json.dump({"findings": [good()]}, f)
        merged = os.path.join(self.d, "m.json")
        with redirect_stdout(io.StringIO()):
            main(["import", sp, rea, "-o", merged])
        with open(merged) as f:
            md2 = render_markdown(json.load(f))
        self.assertNotIn("Analysis depth: built-in", md2)
        self.assertIn("Hybrid analysis", md2)


class SkillFlowTests(unittest.TestCase):
    """The skill must not treat REA as optional."""

    def test_skill_makes_rea_a_standard_step(self):
        root = os.path.join(os.path.dirname(__file__), "..")
        with open(os.path.join(root, "SKILL.md"), encoding="utf-8") as f:
            skill = f.read()
        for needle in ("Ask six questions with the AskUserQuestion tool",
                       "REA is not a question: `area scan` starts REA by itself through its MCP server",
                       "### Standard flow", "### Showing progress", "the Monitor tool",
                       "A comprehensive audit includes the REA step",
                       "Do not present a built-in-only result as a finished audit",
                       "python3 -m area setup", "python3 -m area deep <target>",
                       "REA analysis: not run", "area status <target>"):
            self.assertIn(needle, skill)


if __name__ == "__main__":
    unittest.main()
