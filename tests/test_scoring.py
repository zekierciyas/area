import copy
import io
import json
import os
import sys
import tempfile
import unittest
from contextlib import redirect_stdout

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
sys.path.insert(0, os.path.dirname(__file__))

from area.cli import main  # noqa: E402
from area.compare import compare, render_diff  # noqa: E402
from area.models import (Category, Evidence, Finding, Fix, Provenance, ScanResult,  # noqa: E402
                         Severity, TargetKind)
from area.report import render_html, render_markdown  # noqa: E402
from area.scoring import grade, score  # noqa: E402

ALL_RESISTANCE = ["obfuscation", "anti_tamper", "anti_debug", "secrets", "network", "storage",
                  "exposure"]


def finding(cat, sev, conf=1.0, ident=None, inconclusive=False):
    ident = ident or "T-%s-%s-%s" % (cat.value, sev.value, int(conf * 100))
    return Finding(ident, "title " + ident, cat, sev, Evidence("f", "s"), "impact", Fix("fix"),
                   confidence=conf, inconclusive=inconclusive)


def result(findings, assessed=ALL_RESISTANCE):
    prov = Provenance("x", "0" * 64, TargetKind.ANDROID_AAR, "t", "0", "builtin",
                      categories_assessed=list(assessed))
    return ScanResult(prov, list(findings))


class CapTests(unittest.TestCase):
    def overall(self, sev, conf):
        s = score(result([finding(Category.SECRETS, sev, conf)]))
        return s["overall"], s["cap"], s["cap_at"], s["cap_confident"]

    def test_confidence_decides_how_hard_a_finding_caps(self):
        self.assertEqual(self.overall(Severity.CRITICAL, 0.9), (59, "critical", 59, True))
        self.assertEqual(self.overall(Severity.CRITICAL, 0.8), (59, "critical", 59, True))
        self.assertEqual(self.overall(Severity.CRITICAL, 0.7), (79, "critical", 79, False))
        self.assertEqual(self.overall(Severity.HIGH, 0.9), (79, "high", 79, True))
        self.assertEqual(self.overall(Severity.HIGH, 0.7), (89, "high", 89, False))

    def test_lowest_ceiling_wins(self):
        s = score(result([finding(Category.SECRETS, Severity.HIGH, 0.9),
                          finding(Category.NETWORK, Severity.CRITICAL, 0.5)]))
        self.assertEqual((s["overall"], s["cap_at"], s["cap"]), (79, 79, "critical"))
        s = score(result([finding(Category.SECRETS, Severity.CRITICAL, 0.9, "A"),
                          finding(Category.NETWORK, Severity.CRITICAL, 0.5, "B")]))
        self.assertEqual(s["cap_at"], 59)

    def test_cap_is_not_reported_when_the_score_is_already_lower(self):
        fs = []
        for i, cat in enumerate(Category):
            if cat != Category.THIRD_PARTY:
                fs += [finding(cat, Severity.CRITICAL, 1.0, "C%d" % i),
                       finding(cat, Severity.HIGH, 1.0, "H%d" % i)]
        s = score(result(fs))
        self.assertLess(s["overall"], 59)  # every category is at 35
        self.assertIsNone(s["cap"])

    def test_medium_and_low_never_cap(self):
        s = score(result([finding(Category.SECRETS, Severity.MEDIUM), finding(Category.NETWORK, Severity.LOW)]))
        self.assertIsNone(s["cap"])
        self.assertGreater(s["overall"], 95)

    def test_grades(self):
        self.assertEqual([grade(x) for x in (100, 90, 89, 80, 79, 70, 69, 60, 59, 0)],
                         ["A", "A", "B", "B", "C", "C", "D", "D", "F", "F"])


class TwoScoreTests(unittest.TestCase):
    def test_dependency_findings_do_not_move_the_resistance_score(self):
        clean = score(result([], ALL_RESISTANCE + ["third_party"]))
        dirty = score(result([finding(Category.THIRD_PARTY, Severity.CRITICAL, 0.9)],
                             ALL_RESISTANCE + ["third_party"]))
        self.assertEqual(clean["overall"], dirty["overall"], 100)
        self.assertIsNone(dirty["cap"])  # the cap belongs to the dependency score
        self.assertEqual(clean["dependencies"]["score"], 100)
        self.assertEqual(dirty["dependencies"]["score"], 59)
        self.assertEqual((dirty["dependencies"]["grade"], dirty["dependencies"]["cap"],
                          dirty["dependencies"]["cap_at"]), ("F", "critical", 59))
        self.assertEqual(dirty["categories"]["third_party"]["dimension"], "dependencies")
        self.assertIsNone(dirty["categories"]["third_party"]["weight"])

    def test_resistance_findings_do_not_move_the_dependency_score(self):
        s = score(result([finding(Category.SECRETS, Severity.CRITICAL)], ALL_RESISTANCE + ["third_party"]))
        self.assertEqual(s["dependencies"]["score"], 100)
        self.assertIsNone(s["dependencies"]["cap"])
        self.assertEqual(s["cap"], "critical")

    def test_dependency_score_is_unassessed_or_inconclusive_not_clean(self):
        s = score(result([], ALL_RESISTANCE))
        self.assertEqual((s["dependencies"]["score"], s["dependencies"]["grade"]), (None, "N/A"))
        self.assertFalse(s["dependencies"]["assessed"])
        inc = finding(Category.THIRD_PARTY, Severity.INFO, 0.9, "REA-SDK-001", inconclusive=True)
        s = score(result([inc], ALL_RESISTANCE + ["third_party"]))
        self.assertEqual(s["dependencies"]["score"], None)
        self.assertTrue(s["dependencies"]["inconclusive"])

    def test_dependency_caps_follow_confidence(self):
        s = score(result([finding(Category.THIRD_PARTY, Severity.HIGH, 0.7)], ["third_party"]))
        self.assertEqual(s["dependencies"]["score"], 83)  # 100 - 25 * 0.7 = 82.5, under the cap of 89
        self.assertIsNone(s["dependencies"]["cap"])
        s = score(result([finding(Category.THIRD_PARTY, Severity.CRITICAL, 0.7, "A")] +
                         [finding(Category.THIRD_PARTY, Severity.LOW, 0.0, "B")], ["third_party"]))
        self.assertEqual(s["dependencies"]["score"], 72)
        self.assertEqual(s["overall"], None)  # no resistance category assessed
        self.assertEqual(s["grade"], "N/A")

    def test_coverage_is_the_share_of_resistance_weight(self):
        self.assertEqual(score(result([], ALL_RESISTANCE))["coverage"], 100)
        self.assertEqual(score(result([], ["obfuscation"]))["coverage"], 21)  # 20 of 95
        self.assertEqual(score(result([], ["third_party"]))["coverage"], 0)


class ReportAndCompareTests(unittest.TestCase):
    def scan(self, findings, assessed):
        return json.loads(json.dumps(result(findings, assessed).to_dict()))

    def test_summary_shows_both_scores_and_explains_caps(self):
        scan = self.scan([finding(Category.THIRD_PARTY, Severity.CRITICAL, 0.9, "REA-VULN-001"),
                          finding(Category.SECRETS, Severity.HIGH, 0.9, "S-1")],
                         ALL_RESISTANCE + ["third_party"])
        md = render_markdown(scan)
        self.assertIn("**Overall score (RE resistance): 79 / 100 (grade C)**", md)
        self.assertIn("The RE resistance score is capped at 79 because of a high finding with "
                      "confidence of at least 80%", md)
        self.assertIn("**Dependency risk: grade F (59 / 100).**", md)
        self.assertIn("The dependency risk score is capped at 59 because of a critical finding with "
                      "confidence of at least 80%", md)
        self.assertIn("| Third-party code | - |", md)  # no weight in the resistance average
        soft = render_markdown(self.scan([finding(Category.SECRETS, Severity.CRITICAL, 0.7, "S-2")],
                                         ALL_RESISTANCE))
        self.assertIn("capped at 79 because of a critical finding with confidence below 80%, which "
                      "caps less hard than a confirmed one", soft)

    def test_summary_when_dependencies_were_not_checked(self):
        md = render_markdown(self.scan([], ALL_RESISTANCE))
        self.assertIn("Dependency risk: not assessed. No dependency check ran.", md)
        inc = finding(Category.THIRD_PARTY, Severity.INFO, 0.9, "REA-SDK-001", inconclusive=True)
        md = render_markdown(self.scan([inc], ALL_RESISTANCE + ["third_party"]))
        self.assertIn("Dependency risk: inconclusive.", md)

    def test_html_has_two_score_cards(self):
        scan = self.scan([finding(Category.THIRD_PARTY, Severity.HIGH, 0.9)],
                         ALL_RESISTANCE + ["third_party"])  # 100 - 22.5 = 78, capped at 79: C
        h = render_html(scan)
        self.assertEqual(h.count('class="score'), 2)
        self.assertIn("RE resistance, out of 100", h)
        self.assertIn("Dependency risk, grade C", h)
        self.assertIn('class="score dep warn"', h)
        self.assertEqual(h.count("<div"), h.count("</div>"))

    def test_compare_reports_both_scores(self):
        old = self.scan([finding(Category.THIRD_PARTY, Severity.CRITICAL, 0.9)],
                        ALL_RESISTANCE + ["third_party"])
        new = self.scan([], ALL_RESISTANCE + ["third_party"])
        d = compare(old, new)
        self.assertEqual((d["score"]["delta"], d["score"]["dependencies"]["delta"]), (0, 41))
        self.assertFalse(d["regression"])
        text = render_diff(d)
        self.assertIn("RE resistance: 100 (A) to 100 (A), change +0", text)
        self.assertIn("Dependency risk: 59 (F) to 100 (A), change +41", text)
        worse = compare(new, old)
        self.assertTrue(worse["regression"])  # the dependency score dropped

    def test_cli_report_writes_both_scores(self):
        d = tempfile.mkdtemp()
        sp = os.path.join(d, "s.json")
        with open(sp, "w") as f:
            json.dump(self.scan([], ALL_RESISTANCE), f)
        out = os.path.join(d, "r.md")
        with redirect_stdout(io.StringIO()):
            self.assertEqual(main(["report", sp, "-o", out]), 0)
        with open(out, encoding="utf-8") as f:
            self.assertIn("Overall score (RE resistance): 100 / 100", f.read())


if __name__ == "__main__":
    unittest.main()
