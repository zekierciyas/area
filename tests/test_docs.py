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
        docs = ["README.md"] + [os.path.join("docs", f) for f in sorted(os.listdir(os.path.join(ROOT, "docs")))
                                if f.endswith(".md")]
        for doc in docs:
            for target in re.findall(r"\]\(((?!http)[^)#]+)", read(doc)):
                base = os.path.dirname(os.path.join(ROOT, doc))
                self.assertTrue(os.path.exists(os.path.normpath(os.path.join(base, target))),
                                "%s links to missing %s" % (doc, target))

    def test_registry_and_cli_agree(self):
        import argparse

        from area.commands_help import BY_NAME

        parser = _build_parser()
        sub = next(a for a in parser._actions if isinstance(a, argparse._SubParsersAction))
        self.assertEqual(sorted(sub.choices), sorted(BY_NAME))

    def test_commands_doc_is_up_to_date(self):
        sys.path.insert(0, os.path.join(ROOT, "scripts"))
        import render_docs

        self.assertEqual(read("docs", "commands.md"), render_docs.render(),
                         "run: PYTHONPATH=src python3 scripts/render_docs.py")

    def test_readme_is_short_and_has_the_install_and_commands_sections(self):
        readme = read("README.md")
        self.assertLessEqual(len(readme.splitlines()), 190)
        headings = [l for l in readme.splitlines() if l.startswith("#")]
        wanted = ["## Install", "## Your first scan", "## Commands", "### Scan a target",
                  "### Read the results", "### Fix and compare", "### Set up", "### Advanced",
                  "## Scan levels", "## Reports", "## Two scores", "## Safety", "## Learn more"]
        positions = [headings.index(w) for w in wanted]
        self.assertEqual(positions, sorted(positions), "README sections are out of order")
        for needle in ("git clone", "python3 install.py", "area doctor", "area scan app.apk"):
            self.assertIn(needle, readme)
        # install comes before the command reference
        self.assertLess(readme.index("## Install"), readme.index("## Commands"))

    def test_readme_names_every_everyday_command(self):
        from area.commands_help import COMMANDS

        readme = read("README.md")
        for c in COMMANDS:
            if c["group"] != "advanced":
                self.assertIn("area " + c["name"], readme, c["name"])
        for level in ("quick", "standard", "deep"):
            self.assertIn("`%s`" % level, readme)

    def test_install_doc_covers_the_installer_flags(self):
        doc = read("docs", "install.md")
        for flag in ("--yes", "--no-skill", "--skill", "--prefix", "--no-anim", "--uninstall"):
            self.assertIn(flag, doc)
        src = read("install.py")
        for flag in ("--yes", "--no-skill", "--skill", "--prefix", "--no-anim", "--uninstall"):
            self.assertIn(flag, src)

    def test_repo_text_is_english_ascii_friendly(self):
        # No non-Latin letters in project docs and code (the project language is English).
        pat = re.compile(r"[^\x00-\x7f•—–]")
        for folder in ("docs", "src", "tests", "scripts"):
            for base, _, files in os.walk(os.path.join(ROOT, folder)):
                for fn in files:
                    if fn.endswith((".md", ".py")) and "__pycache__" not in base:
                        text = read(os.path.relpath(os.path.join(base, fn), ROOT))
                        bad = [c for c in text if c.isalpha() and not c.isascii()]
                        self.assertEqual(bad, [], os.path.join(base, fn))


if __name__ == "__main__":
    unittest.main()


class ReaToolsDocTests(unittest.TestCase):
    """docs/rea-tools.md lists REA's real tools (made by scripts/rea_tools.py). Every REA command that
    area's code or playbook names must be in it, so a renamed or removed REA tool is caught offline."""

    def test_every_rea_command_area_calls_exists(self):
        import glob
        import re

        root = os.path.join(os.path.dirname(__file__), "..")
        with open(os.path.join(root, "docs", "rea-tools.md"), encoding="utf-8") as f:
            doc = f.read()
        listed = set(re.findall(r"^\| `([a-z0-9_]+)` \|", doc, re.M))
        self.assertGreater(len(listed), 200)
        src = ""
        for fp in glob.glob(os.path.join(root, "src", "area", "*.py")):
            with open(fp, encoding="utf-8") as f:
                src += f.read()
        used = set(m.replace("-", "_") for m in re.findall(
            r'"((?:inspect|audit|identify|analyze|decode)-[a-z0-9-]+)"', src))
        used.discard("audit_masking")  # area's own command, not REA's
        self.assertTrue({"inspect_binary_hardening", "inspect_apk_signature"} <= used)
        self.assertEqual(sorted(used - listed), [])
