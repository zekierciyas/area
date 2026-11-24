import json
import os
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from io import StringIO

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
sys.path.insert(0, os.path.dirname(__file__))

from area.cli import main  # noqa: E402
from area.rea_import import import_rea  # noqa: E402
from area.scan import run_scan  # noqa: E402
from test_android import (AWS_KEY, BAD_MANIFEST, PLAIN_NAMES, build_axml, dex_like,  # noqa: E402
                          make_apk)


def good(**over):
    f = {"id": "REA-SDK-001", "title": "Outdated analytics SDK", "category": "third_party",
         "severity": "medium",
         "evidence": {"file": "classes.dex", "snippet": "Lcom/old/sdk/Tracker; v1.2", "line": 3},
         "impact": "Known issues in this SDK version.", "fix": {"summary": "Upgrade to 3.x"},
         "confidence": 0.8}
    f.update(over)
    return f


class RaeImportTests(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        apk = os.path.join(self.d, "app.apk")
        make_apk(apk, build_axml(BAD_MANIFEST), dex_like(PLAIN_NAMES),
                 {"assets/c.json": AWS_KEY})
        self.scan = run_scan(apk, authorized=True).to_dict()

    def test_import_adds_finding_and_sets_hybrid(self):
        merged, rep = import_rea(self.scan, {"findings": [good()], "coverage": ["third_party"]})
        self.assertEqual(rep.added, ["REA-SDK-001"])
        f = [x for x in merged["findings"] if x["id"] == "REA-SDK-001"][0]
        self.assertEqual(f["source"], "rea")
        self.assertEqual(merged["provenance"]["analysis_mode"], "hybrid")
        self.assertIn("rea", merged["provenance"]["enabled_checks"])
        self.assertTrue(merged["score"]["categories"]["third_party"]["assessed"])
        self.assertEqual(merged["score"]["coverage"], 100)
        self.assertEqual(self.scan["provenance"]["analysis_mode"], "builtin")

    def test_rejections(self):
        bad = [
            good(id="AREA-SDK-001"),
            good(id="REA-SDK-002", evidence={"file": "x", "snippet": "  "}),
            good(id="REA-SDK-003", category="nope"),
            good(id="REA-SDK-004", severity="huge"),
            good(id="REA-SDK-005", fix={"summary": ""}),
            "not an object",
        ]
        merged, rep = import_rea(self.scan, {"findings": bad + [good()]})
        self.assertEqual(rep.added, ["REA-SDK-001"])
        self.assertEqual(len(rep.rejected), 6)
        # duplicate import is refused
        _, rep2 = import_rea(merged, {"findings": [good()]})
        self.assertEqual(rep2.added, [])
        self.assertIn("duplicate", rep2.rejected[0][1])

    def test_secrets_masked_and_confidence_clamped(self):
        f = good(confidence=5, evidence={"file": "a", "snippet": "key=" + AWS_KEY})
        merged, _ = import_rea(self.scan, {"findings": [f]})
        text = json.dumps(merged)
        self.assertNotIn(AWS_KEY, text.replace("AREA-SECRET", ""))
        got = [x for x in merged["findings"] if x["id"] == "REA-SDK-001"][0]
        self.assertEqual(got["confidence"], 0.95)

    def test_verdicts(self):
        merged, rep = import_rea(self.scan, {"verdicts": [
            {"id": "AREA-SECRET-001", "status": "refuted", "note": "documented example key"},
            {"id": "AREA-MANIFEST-001", "status": "confirmed"},
            {"id": "AREA-OBF-001", "status": "context", "note": "library keeps names on purpose"},
            {"id": "AREA-NOPE-001", "status": "confirmed"},
            {"id": "AREA-MANIFEST-002", "status": "refuted"},
        ]})
        ids = {f["id"]: f for f in merged["findings"]}
        self.assertNotIn("AREA-SECRET-001", ids)
        self.assertEqual(merged["refuted"][0]["reason"], "documented example key")
        self.assertGreaterEqual(ids["AREA-MANIFEST-001"]["confidence"], 0.8)
        self.assertIn("REA context", ids["AREA-OBF-001"]["evidence"]["limitations"])
        self.assertEqual(rep.unknown_verdicts, ["AREA-NOPE-001"])
        self.assertIn("AREA-MANIFEST-002", ids)  # refuted without a note stays
        self.assertEqual(rep.rejected[0][0], "AREA-MANIFEST-002")

    def test_bad_payload(self):
        with self.assertRaises(ValueError):
            import_rea(self.scan, {"findings": "x"})


class RaeCliTests(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.apk = os.path.join(self.d, "app.apk")
        make_apk(self.apk, build_axml(BAD_MANIFEST), dex_like(PLAIN_NAMES))
        self.scan = os.path.join(self.d, "s.json")
        main(["scan", self.apk, "--authorized", "-o", self.scan])

    def run_cli(self, *argv):
        buf = StringIO()
        with redirect_stdout(buf):
            code = main(list(argv))
        return code, buf.getvalue()

    def test_import_and_report(self):
        rea = os.path.join(self.d, "rea.json")
        with open(rea, "w") as f:
            json.dump({"findings": [good()], "coverage": ["third_party"],
                       "verdicts": [{"id": "AREA-NET-001", "status": "refuted",
                                     "note": "pinning in custom TrustManager"}]}, f)
        merged = os.path.join(self.d, "m.json")
        code, out = self.run_cli("import", self.scan, rea, "-o", merged)
        self.assertEqual(code, 0)
        self.assertIn("imported 1 finding", out)
        md = os.path.join(self.d, "r.md")
        self.run_cli("report", merged, "-o", md)
        text = open(md, encoding="utf-8").read()
        self.assertIn("Hybrid analysis", text)
        self.assertIn("False positives removed", text)
        self.assertIn("REA-SDK-001", text)

    def test_import_errors(self):
        bad = os.path.join(self.d, "bad.json")
        with open(bad, "w") as f:
            f.write("{nope")
        self.assertEqual(self.run_cli("import", self.scan, bad)[0], 2)
        self.assertEqual(self.run_cli("import", self.scan, "/no/such.json")[0], 2)

    def test_playbook(self):
        code, out = self.run_cli("playbook", self.apk)
        self.assertEqual(code, 0)
        self.assertIn("and-signature", out)
        self.assertIn("rea-findings.json", out)
        os.environ["AREA_REA"] = "0"
        try:
            self.assertIn("npx rea-agents setup", self.run_cli("playbook", self.apk)[1])
            self.assertIn("rea_available: no", self.run_cli("status")[1])
        finally:
            del os.environ["AREA_REA"]
        unknown = os.path.join(self.d, "x.bin")
        with open(unknown, "wb") as f:
            f.write(b"zz")
        self.assertIn("No playbook", self.run_cli("playbook", unknown)[1])


if __name__ == "__main__":
    unittest.main()
