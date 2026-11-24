"""Documentation must not drift from the code."""
import os
import re
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
sys.path.insert(0, os.path.dirname(__file__))

from area.cli import _build_parser  # noqa: E402
from area.compliance import RULE_CONTROLS  # noqa: E402
from area.models import CATEGORY_WEIGHTS  # noqa: E402
from area.scoring import CAPS, CONFIDENT, PENALTY, SCORING_VERSION  # noqa: E402
from test_evidence import UNMAPPED_OK  # noqa: E402

ROOT = os.path.join(os.path.dirname(__file__), "..")


def read(*parts):
    with open(os.path.join(ROOT, *parts), encoding="utf-8") as f:
        return f.read()


class DocsTests(unittest.TestCase):
    def test_every_rule_is_documented(self):
        rules = read("docs", "rules.md")
        missing = [r for r in sorted(set(RULE_CONTROLS) | UNMAPPED_OK) if "| %s |" % r not in rules]
        self.assertEqual(missing, [])

    def test_documented_rules_exist(self):
        documented = set(re.findall(r"^\| ((?:AREA-[A-Z]+|IOS)-\d{3}) \|", read("docs", "rules.md"),
                                    re.M))
        self.assertEqual(sorted(documented - set(RULE_CONTROLS) - UNMAPPED_OK), [])

    def test_scoring_doc_matches_code(self):
        doc = read("docs", "scoring.md")
        self.assertIn("Scoring version: %d" % SCORING_VERSION, doc)
        for sev, pen in PENALTY.items():
            self.assertIn("| %s | %d |" % (sev.value, pen), doc)
        for sev, confident, cap in CAPS:
            self.assertRegex(doc, r"\| %s \| %s \| %d \|" % (
                sev.value, "yes" if confident else "no", cap))
        self.assertIn("%d%%" % int(CONFIDENT * 100), doc)
        for cat, weight in CATEGORY_WEIGHTS.items():
            self.assertRegex(doc, r"\| [^|]+ \| %d \|" % weight)

    def test_readme_and_skill_name_every_command(self):
        sub = next(a for a in _build_parser()._actions if a.dest == "cmd")
        commands = sorted(sub.choices)
        skill = read("SKILL.md")
        readme = read("README.md")
        for c in commands:
            self.assertIn("`%s`" % c, skill, "SKILL.md lacks `%s`" % c)
            self.assertIn(c, readme, "README.md lacks %s" % c)

    def test_linked_docs_exist(self):
        for doc in ("README.md", os.path.join("docs", "development.md"),
                    os.path.join("docs", "rea-hybrid.md")):
            for target in re.findall(r"\]\(((?!http)[^)#]+)", read(doc)):
                base = os.path.dirname(os.path.join(ROOT, doc))
                self.assertTrue(os.path.exists(os.path.normpath(os.path.join(base, target))),
                                "%s links to missing %s" % (doc, target))

    def test_repo_text_is_english_ascii_friendly(self):
        # No non-Latin letters in project docs and code (the project language is English).
        pat = re.compile(r"[^\x00-\x7f•—–]")
        for folder in ("docs", "src", "tests", "scripts"):
            for base, _, files in os.walk(os.path.join(ROOT, folder)):
                for fn in files:
                    if fn.endswith((".md", ".py")) and "__pycache__" not in base:
                        text = read(os.path.relpath(os.path.join(base, fn), ROOT))
                        self.assertIsNone(pat.search(text), os.path.join(base, fn))


if __name__ == "__main__":
    unittest.main()
