import importlib.util
import json
import os
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "src"))
sys.path.insert(0, HERE)
spec = importlib.util.spec_from_file_location("rwc", os.path.join(HERE, "..", "scripts", "real_world_check.py"))
rwc = importlib.util.module_from_spec(spec)
spec.loader.exec_module(rwc)

from test_full_report import _scan  # noqa: E402


class RealWorldCheckTests(unittest.TestCase):
    def test_summary_is_stable_and_has_no_time_or_path(self):
        a, b = _scan(), _scan()
        b["provenance"]["scan_timestamp"] = "2030-01-01T00:00:00+00:00"
        sa, sb = rwc.summarize(a), rwc.summarize(b)
        self.assertEqual(json.dumps(sa, sort_keys=True), json.dumps(sb, sort_keys=True))
        self.assertNotIn("2026", json.dumps(sa))
        self.assertEqual([f["id"] for f in sa["findings"]],
                         sorted(f["id"] for f in sa["findings"]))

    def test_diff_reports_new_gone_and_score(self):
        old = rwc.summarize(_scan())
        new = json.loads(json.dumps(old))
        gone = new["findings"].pop(0)
        new["findings"].append({"id": "REA-X-001", "severity": "high", "tier": "likely", "file": "A.java",
                                "line": 1})
        new["resistance"]["score"] = 1
        changes = rwc.diff(old, new)
        self.assertTrue(any(c.startswith("gone:") and gone["id"] in c for c in changes))
        self.assertTrue(any(c.startswith("new:") and "REA-X-001" in c for c in changes))
        self.assertTrue(any(c.startswith("resistance:") for c in changes))
        self.assertEqual(rwc.diff(old, old), [])

    def test_review_sheet_round_trip_and_precision(self):
        doc = _scan()
        sheet = rwc.review_sheet(doc)
        entries = rwc.read_sheet(sheet)
        self.assertEqual(len(entries), len([f for f in doc["findings"] if not f.get("inconclusive")]))
        self.assertTrue(all(e["verdict"] == "" for e in entries))
        marked = sheet.replace("Verdict: \n", "Verdict: true\n", 1)
        marked = marked.replace("Verdict: \n", "Verdict: false\n", 1)
        p = rwc.precision(rwc.read_sheet(marked))
        self.assertEqual(p["all"]["true"], 1)
        self.assertEqual(p["all"]["false"], 1)
        self.assertEqual(p["all"]["precision"], 50.0)
        self.assertEqual(p["unmarked"], len(entries) - 2)

    def test_precision_command_reads_sheets(self):
        d = tempfile.mkdtemp()
        with open(os.path.join(d, "a.review.md"), "w") as f:
            f.write(rwc.review_sheet(_scan()).replace("Verdict: \n", "Verdict: true\n", 1))
        self.assertEqual(rwc.main(["--precision", d]), 0)
        self.assertEqual(rwc.main(["--precision", tempfile.mkdtemp()]), 2)

    def test_save_then_check_on_a_sample(self):
        d = tempfile.mkdtemp()
        sys.path.insert(0, os.path.join(HERE, "..", "demo"))
        import samples
        target = samples.build(os.path.join(d, "s"))[1]       # the hardened iOS sample
        fx = os.path.join(d, "fx")
        self.assertEqual(rwc.main([target, "--level", "quick", "--save", fx]), 0)
        self.assertEqual(rwc.main([target, "--level", "quick", "--check", fx]), 0)
        p = rwc.fixture_path(fx, os.path.basename(target))
        data = json.load(open(p))
        data["resistance"]["score"] = 3
        json.dump(data, open(p, "w"))
        self.assertEqual(rwc.main([target, "--level", "quick", "--check", fx]), 1)


if __name__ == "__main__":
    unittest.main()
