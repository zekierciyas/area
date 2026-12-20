"""The logic review example (examples/logic-review) stays true: its findings cite real lines, import cleanly and
show up in the reviewer report. The companion skill is linked by `area skill install`."""
import contextlib
import io
import json
import os
import re
import tempfile
import unittest

from area import skill
from area.rea_import import import_rea
from area.report.md import render_markdown
from area.scan import run_scan

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
EX = os.path.join(ROOT, "examples", "logic-review")
TARGET = os.path.join(EX, "target")


def load_findings():
    with open(os.path.join(EX, "logic-findings.json"), encoding="utf-8") as f:
        return json.load(f)


class LogicReviewExampleTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.scan = run_scan(TARGET, authorized=True, quick=True).to_dict()
        cls.merged, cls.rep = import_rea(cls.scan, load_findings())

    def test_the_built_in_scan_sees_no_logic(self):
        self.assertEqual({f["id"] for f in self.scan["findings"]}, {"AREA-JS-001"})

    def test_every_cited_line_exists(self):
        with open(os.path.join(TARGET, "app.js"), encoding="utf-8") as f:
            lines = f.read().split("\n")
        for fd in load_findings()["findings"]:
            steps = [{"line": fd["evidence"]["line"], "code": fd["evidence"]["snippet"]}] + fd.get("flow", [])
            for s in steps:
                self.assertIn(s["code"].strip(), lines[s["line"] - 1],
                              "%s cites app.js:%d, which does not hold that code" % (fd["id"], s["line"]))

    def test_import_is_clean(self):
        self.assertEqual(self.rep.rejected, [])
        self.assertEqual(len(self.rep.added), 9)
        self.assertEqual(self.rep.notes, 2)
        self.assertEqual(self.rep.context, ["AREA-JS-001"])
        by_id = {f["id"]: f for f in self.merged["findings"]}
        self.assertEqual(by_id["REA-LOGIC-003"]["severity"], "critical")
        self.assertEqual(len(by_id["REA-LOGIC-003"]["flow"]), 4)
        self.assertEqual(by_id["REA-LOGIC-009"]["chain"], ["REA-LOGIC-001", "REA-LOGIC-002"])
        self.assertTrue(by_id["REA-LOGIC-006"]["needs_manual_verification"])
        self.assertEqual(self.merged["score"]["cap"], "critical")
        self.assertLess(self.merged["score"]["overall"], self.scan["score"]["overall"])

    def test_reviewer_report_shows_the_flows(self):
        md = render_markdown(self.merged, audience="reviewer")
        self.assertIn("Flow findings", md)
        self.assertIn("REA-LOGIC-003", md)
        self.assertIn("| 1 | source | app.js:62 |", md)

    def test_example_readme_matches_the_findings_file(self):
        with open(os.path.join(EX, "README.md"), encoding="utf-8") as f:
            readme = f.read()
        for fd in load_findings()["findings"]:
            self.assertIn("| %s | %s |" % (fd["id"], fd["severity"]), readme)
        m = re.search(r"drops from (\d+) to (\d+)", readme)
        self.assertEqual((int(m.group(1)), int(m.group(2))),
                         (self.scan["score"]["overall"], self.merged["score"]["overall"]))


class CompanionSkillTests(unittest.TestCase):
    def test_skill_file_names_itself(self):
        with open(os.path.join(ROOT, "skills", "area-logic-review", "SKILL.md"), encoding="utf-8") as f:
            head = f.read(400)
        self.assertIn("name: area-logic-review", head)

    def test_install_links_and_remove_unlinks_the_companion(self):
        d = tempfile.mkdtemp()
        with contextlib.redirect_stdout(io.StringIO()):
            out = skill.install(d)
        link = os.path.join(d, "area-logic-review")
        self.assertIn("area-logic-review", out)
        self.assertTrue(os.path.isfile(os.path.join(link, "SKILL.md")))
        self.assertIn("already linked", skill.install(d))
        skill.remove(d)
        self.assertFalse(os.path.lexists(link))


if __name__ == "__main__":
    unittest.main()
