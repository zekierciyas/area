"""Every rule has a positive fixture in the tests, and the list of rules without one can only shrink."""
import glob
import os
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, os.path.join(ROOT, "src"))
sys.path.insert(0, HERE)

from area.catalog import CATALOG  # noqa: E402

# Rules no test names yet. Remove an id when you add its test; the gate fails if a listed rule is
# covered (so the list is kept honest) or if an unlisted rule has no test (so it cannot grow).
KNOWN_UNCOVERED = {
    "AREA-SECRET-003", "AREA-SECRET-004", "AREA-ELEC-005", "AREA-ELEC-006", "AREA-ELEC-008",
    "REA-NAT-002", "REA-NAT-004", "REA-NAT-006", "REA-NAT-007",
}
# Files that mention every rule on purpose (docs and catalog checks) do not count as a fixture.
NOT_FIXTURES = {"test_docs.py", "test_quality.py", "test_explain_findings.py", "test_rule_coverage.py"}


def mentioned():
    text = ""
    for path in glob.glob(os.path.join(HERE, "test_*.py")):
        if os.path.basename(path) not in NOT_FIXTURES:
            with open(path, encoding="utf-8") as f:
                text += f.read()
    with open(os.path.join(ROOT, "demo", "ground_truth.py"), encoding="utf-8") as f:
        return text + f.read()


class RuleCoverageGate(unittest.TestCase):
    def test_every_rule_is_named_by_a_test_or_listed_as_a_gap(self):
        text = mentioned()
        missing = {k for k in CATALOG if not k.endswith("-000") and k not in text}
        self.assertEqual(missing - KNOWN_UNCOVERED, set(),
                         "these rules have no test: add a fixture, do not extend KNOWN_UNCOVERED")
        self.assertEqual(KNOWN_UNCOVERED - missing, set(),
                         "these rules now have a test: remove them from KNOWN_UNCOVERED")

    def test_every_rule_documents_its_limits_and_confidence(self):
        for k, e in CATALOG.items():
            if k.endswith("-000"):
                continue
            for field in ("how", "why", "fix", "attack"):
                self.assertTrue(e[field].strip(), "%s has no '%s' text in the catalog" % (k, field))


if __name__ == "__main__":
    unittest.main()
