import contextlib
import copy
import io
import json
import os
import sys
import tempfile
import unittest

ROOT = os.path.join(os.path.dirname(__file__), "..")
sys.path.insert(0, os.path.join(ROOT, "src"))
sys.path.insert(0, os.path.dirname(__file__))

from area import ci as ci_mod  # noqa: E402
from area.baseline import apply_baseline, create_baseline  # noqa: E402
from area.cli import main  # noqa: E402
from area.report import RENDERERS, render_sarif  # noqa: E402
from area.scan import run_scan  # noqa: E402
from test_android import AWS_KEY, BAD_MANIFEST, PLAIN_NAMES, build_axml, dex_like, make_apk  # noqa: E402


def make_scan(d):
    apk = os.path.join(d, "a.apk")
    make_apk(apk, build_axml(BAD_MANIFEST), dex_like(PLAIN_NAMES), {"assets/c": AWS_KEY})
    return apk, run_scan(apk, authorized=True).to_dict()


class SarifTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.dir = tempfile.mkdtemp()
        cls.apk, cls.scan = make_scan(cls.dir)
        cls.doc = json.loads(render_sarif(cls.scan))
        cls.sarif = cls.doc["runs"][0]

    def test_envelope(self):
        self.assertEqual(self.doc["version"], "2.1.0")
        self.assertIn("sarif-2.1.0", self.doc["$schema"])
        self.assertEqual(len(self.doc["runs"]), 1)
        self.assertEqual(self.sarif["tool"]["driver"]["name"], "area")
        self.assertEqual(self.sarif["properties"]["reResistance"], self.scan["score"]["overall"])

    def test_rules_are_unique_and_results_point_at_them(self):
        rules = self.sarif["tool"]["driver"]["rules"]
        ids = [r["id"] for r in rules]
        self.assertEqual(len(ids), len(set(ids)))
        for res in self.sarif["results"]:
            self.assertEqual(rules[res["ruleIndex"]]["id"], res["ruleId"])
        self.assertEqual({r["ruleId"] for r in self.sarif["results"]},
                         {f["id"] for f in self.scan["findings"] if not f.get("inconclusive")})

    def test_levels_and_security_severity(self):
        by = {r["ruleId"]: r for r in self.sarif["results"]}
        self.assertEqual(by["AREA-MANIFEST-001"]["level"], "error")  # critical
        self.assertEqual(by["AREA-MANIFEST-002"]["level"], "warning")  # medium
        rules = {r["id"]: r for r in self.sarif["tool"]["driver"]["rules"]}
        self.assertEqual(rules["AREA-MANIFEST-001"]["properties"]["security-severity"], "9.5")
        self.assertEqual(rules["AREA-MANIFEST-002"]["properties"]["security-severity"], "5.5")
        for r in rules.values():
            float(r["properties"]["security-severity"])  # a number, as GitHub expects
            self.assertIn("security", r["properties"]["tags"])

    def test_rule_text_comes_from_the_catalog(self):
        rules = {r["id"]: r for r in self.sarif["tool"]["driver"]["rules"]}
        r = rules["AREA-MANIFEST-001"]
        self.assertIn("debugger", r["fullDescription"]["text"])
        self.assertTrue(r["help"]["text"])
        self.assertIn("MASVS-RESILIENCE-4", r["properties"]["tags"])

    def test_locations_fingerprints_and_secrets(self):
        for res in self.sarif["results"]:
            loc = res["locations"][0]["physicalLocation"]
            self.assertTrue(loc["artifactLocation"]["uri"])
            self.assertTrue(res["partialFingerprints"]["areaEvidence/v1"])
        self.assertNotIn(AWS_KEY, json.dumps(self.doc))

    def test_line_numbers_only_when_known(self):
        scan = copy.deepcopy(self.scan)
        scan["findings"][0]["evidence"]["line"] = 12
        scan["findings"][1]["evidence"]["line"] = None
        doc = json.loads(render_sarif(scan))
        first = doc["runs"][0]["results"][0]["locations"][0]["physicalLocation"]
        second = doc["runs"][0]["results"][1]["locations"][0]["physicalLocation"]
        self.assertEqual(first["region"], {"startLine": 12})
        self.assertNotIn("region", second)

    def test_inconclusive_findings_are_left_out_and_accepted_ones_are_suppressed(self):
        scan = copy.deepcopy(self.scan)
        scan["findings"].append(dict(scan["findings"][0], id="X-INC", inconclusive=True))
        merged, _ = apply_baseline(scan, create_baseline(scan, "legacy module", ids=["AREA-OBF-001"]))
        doc = json.loads(render_sarif(merged))
        results = {r["ruleId"]: r for r in doc["runs"][0]["results"]}
        self.assertNotIn("X-INC", results)
        self.assertEqual(results["AREA-OBF-001"]["suppressions"][0]["justification"], "legacy module")
        self.assertNotIn("suppressions", results["AREA-MANIFEST-001"])

    def test_registered_as_a_report_format(self):
        self.assertIn("sarif", RENDERERS)
        d = tempfile.mkdtemp()
        sp = os.path.join(d, "s.json")
        with open(sp, "w") as f:
            json.dump(self.scan, f)
        out = os.path.join(d, "r.sarif")
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(main(["report", sp, "-f", "sarif", "-o", out]), 0)
        with open(out) as f:
            self.assertEqual(json.load(f)["version"], "2.1.0")


class GateTests(unittest.TestCase):
    def setUp(self):
        self.scan = {"findings": [
            {"id": "A", "severity": "critical", "confidence": 1.0},
            {"id": "B", "severity": "high", "confidence": 0.7},
            {"id": "C", "severity": "medium", "confidence": 0.9},
            {"id": "D", "severity": "low", "confidence": 0.9},
            {"id": "E", "severity": "info", "confidence": 1.0},
            {"id": "F", "severity": "high", "confidence": 1.0, "inconclusive": True}]}

    def ids(self, fail_on, conf=0.0):
        return [f["id"] for f in ci_mod.gate(self.scan, fail_on, conf)]

    def test_thresholds(self):
        self.assertEqual(self.ids("critical"), ["A"])
        self.assertEqual(self.ids("high"), ["A", "B"])
        self.assertEqual(self.ids("medium"), ["A", "B", "C"])
        self.assertEqual(self.ids("low"), ["A", "B", "C", "D"])

    def test_confidence_floor_and_exclusions(self):
        self.assertEqual(self.ids("high", 0.8), ["A"])
        self.assertNotIn("E", self.ids("low"))  # info never fails a build
        self.assertNotIn("F", self.ids("high"))  # inconclusive never fails a build


class CiCommandTests(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.apk, _ = make_scan(self.d)
        self.out = os.path.join(self.d, "s.json")

    def ci(self, *argv):
        err = io.StringIO()
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(err):
            code = main(["ci", self.apk, "-o", self.out, *argv])
        return code, err.getvalue()

    def test_fails_when_the_gate_is_hit_and_lists_the_findings(self):
        code, err = self.ci("--fail-on", "high", "--authorized")
        self.assertEqual(code, 1)
        self.assertIn("ci: FAIL", err)
        self.assertIn("AREA-MANIFEST-001", err)
        self.assertTrue(os.path.isfile(self.out))

    def test_passes_when_nothing_reaches_the_gate(self):
        code, err = self.ci("--fail-on", "critical", "--authorized", "--min-confidence", "1.0")
        self.assertEqual(code, 1)  # debuggable is critical with confidence 1.0
        with open(self.out) as f:
            scan = json.load(f)
        bl = os.path.join(self.d, "b.json")
        with open(bl, "w") as f:
            json.dump(create_baseline(scan, "known", ids=["AREA-MANIFEST-001"]), f)
        code, err = self.ci("--fail-on", "critical", "--authorized", "--baseline", bl)
        self.assertEqual(code, 0)
        self.assertIn("ci: pass", err)

    def test_sarif_file_is_written(self):
        sarif = os.path.join(self.d, "out", "a.sarif")
        self.ci("--fail-on", "high", "--authorized", "--sarif", sarif)
        with open(sarif) as f:
            self.assertEqual(json.load(f)["version"], "2.1.0")

    def test_needs_authorization_and_a_sane_confidence(self):
        code, err = self.ci("--fail-on", "high")
        self.assertEqual(code, 2)
        self.assertIn("--authorized", err)
        self.assertFalse(os.path.exists(self.out))
        code, err = self.ci("--fail-on", "high", "--authorized", "--min-confidence", "2")
        self.assertEqual(code, 2)

    def test_never_asks_questions(self):
        from unittest import mock
        from area import ui
        with mock.patch.object(ui.Term, "interactive", lambda self, stdin=None: True), \
                mock.patch.object(ui.Term, "confirm", side_effect=AssertionError("asked")), \
                mock.patch.object(ui.Term, "choose", side_effect=AssertionError("asked")):
            code, _ = self.ci("--fail-on", "low", "--authorized")
        self.assertEqual(code, 1)

    def test_fail_on_is_required(self):
        with self.assertRaises(SystemExit), contextlib.redirect_stderr(io.StringIO()):
            main(["ci", self.apk])


if __name__ == "__main__":
    unittest.main()
