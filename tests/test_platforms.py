"""Demo targets for every platform: a vulnerable and a hardened build each, with the expected result written
before the first scan (demo/platforms.py). The built targets are scanned with area and compared."""
import os
import re
import shutil
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, os.path.join(ROOT, "src"))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(ROOT, "demo"))

import platforms  # noqa: E402
from area.checks import js as jschecks  # noqa: E402
from test_demo import toolchain_ready  # noqa: E402


class ExpectationTests(unittest.TestCase):
    def scan(self, ids, sev="medium", blind=False, score=70):
        return {"findings": [{"id": i, "severity": sev, "title": i} for i in ids],
                "score": dict({"overall": score, "grade": "C"}, **({"blind": {"rules": ["X"]}} if blind else {}))}

    def test_any_of_a_group_counts(self):
        platforms.EXPECT["t/v"] = {"must": [platforms.X("a", "a", "R1", "R2"), platforms.X("b", "b", "R3")]}
        ev = platforms.evaluate("t/v", self.scan(["R2"]))
        self.assertEqual((ev["found"], ev["total"]), (1, 2))
        self.assertEqual([m["id"] for m in ev["missed"]], ["b"])

    def test_a_clean_build_may_only_have_allowed_findings_above_info(self):
        platforms.EXPECT["t/h"] = {"must": [], "clean": True, "allow": ["OK-1"]}
        self.assertEqual(platforms.evaluate("t/h", self.scan(["OK-1"]))["problems"], [])
        self.assertEqual(platforms.evaluate("t/h", self.scan(["INFO"], sev="info"))["problems"], [])
        self.assertEqual(len(platforms.evaluate("t/h", self.scan(["BAD"]))["problems"]), 1)

    def test_blind_names_on_a_build_that_should_be_readable_are_a_problem(self):
        platforms.EXPECT["t/r"] = {"must": [], "clean": True}
        self.assertTrue(platforms.evaluate("t/r", self.scan([], blind=True))["problems"])
        platforms.EXPECT["t/o"] = {"must": [], "clean": True, "blind_without_mapping": True}
        self.assertFalse(platforms.evaluate("t/o", self.scan([], blind=True))["problems"])

    def test_apk_targets_use_the_locked_ground_truth(self):
        self.assertIn("apk", platforms.BUILDERS)
        bad = {"findings": [{"id": "BAD", "severity": "high", "title": "x", "evidence": {"file": "", "snippet": ""}}],
               "score": {"overall": 95, "grade": "A", "coverage": 100}}
        self.assertTrue(platforms.evaluate("apk/hardened", bad)["problems"])

    def test_every_expected_rule_exists(self):
        from area.catalog import CATALOG
        for key, exp in platforms.EXPECT.items():
            if key.startswith("t/"):
                continue
            for m in exp.get("must", []):
                for r in m["any"]:
                    self.assertTrue(r in CATALOG or r.startswith(("REA-EXP", "REA-VULN")), "%s: %s" % (key, r))


class ElectronPatternTests(unittest.TestCase):
    def runs(self, text):
        data = text.encode()
        out = []
        for m in jschecks.IPC_HANDLER.finditer(data):
            nxt = jschecks.IPC_HANDLER.search(data, m.end())
            window = data[m.end(): min(nxt.start() if nxt else len(data), m.end() + 700)]
            out.append(bool(jschecks.RUNS_INPUT.search(window)))
        return out

    def test_a_handler_that_runs_its_argument(self):
        self.assertEqual(self.runs('ipcMain.handle("run", (e, cmd) => childProcess.execSync(cmd).toString());'), [True])
        self.assertEqual(self.runs('ipcMain.on("x", (e, code) => { eval(code); });'), [True])

    def test_fixed_commands_and_other_handlers_are_fine(self):
        self.assertEqual(self.runs('ipcMain.handle("v", () => execSync("git --version"));'), [False])
        self.assertEqual(self.runs('ipcMain.handle("a", () => 1); ipcMain.handle("b", (e, c) => exec(c));'),
                         [False, True])

    def test_open_external_needs_a_check_nearby(self):
        bad = b'win.webContents.on("new-window", (event, url) => shell.openExternal(url));'
        good = b'if (ALLOWED.has(new URL(url).origin)) { shell.openExternal(url); }'
        m = jschecks.OPEN_EXTERNAL.search(bad)
        self.assertFalse(jschecks.URL_GUARD.search(bad[max(0, m.start() - 250): m.end() + 60]))
        m = jschecks.OPEN_EXTERNAL.search(good)
        self.assertTrue(jschecks.URL_GUARD.search(good[max(0, m.start() - 250): m.end() + 60]))


@unittest.skipUnless(toolchain_ready() and shutil.which("dotnet") and shutil.which("clang")
                     and shutil.which("xcrun") and sys.platform == "darwin",
                     "needs the Android SDK, the pinned REA toolchain, dotnet, clang and macOS")
class BuiltPlatformTests(unittest.TestCase):
    """Builds every platform's demo targets, scans each at the deep level and checks the expectations."""

    @classmethod
    def setUpClass(cls):
        cls.out = tempfile.mkdtemp()
        cls.results = {}
        for name in ("aar", "dotnet", "ios", "js", "electron"):
            built = platforms.BUILDERS[name](cls.out)
            for variant, art in built.items():
                key = "%s/%s" % (name, variant)
                scan = platforms.scan_target(art["path"], "deep")
                cls.results[key] = (scan, platforms.evaluate(key, scan))
                if art.get("mapping"):
                    mkey = key + "+mapping"
                    platforms.EXPECT[mkey] = dict(platforms.EXPECT[key], blind_without_mapping=False)
                    mscan = platforms.scan_target(art["path"], "deep", art["mapping"])
                    cls.results[mkey] = (mscan, platforms.evaluate(mkey, mscan))

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.out, ignore_errors=True)

    def test_every_planted_weakness_is_found_and_every_hardened_build_is_clean(self):
        for key, (scan, ev) in sorted(self.results.items()):
            with self.subTest(target=key):
                self.assertEqual([m["id"] for m in ev["missed"]], [], "%s missed" % key)
                self.assertEqual(ev["problems"], [], key)

    def test_vulnerable_builds_score_badly_and_hardened_ones_well(self):
        for key, (scan, ev) in self.results.items():
            variant = key.split("/")[1]
            if variant.startswith("vulnerable"):
                self.assertLess(ev["score"], 70, key)
            elif "+mapping" in key or not key.startswith("aar"):
                self.assertGreaterEqual(ev["score"], 90, key)

    def test_the_obfuscated_library_is_capped_without_its_mapping_and_clean_with_it(self):
        without = self.results["aar/hardened"][0]["score"]
        self.assertEqual((without["overall"], without["grade"]), (89, "B"))
        self.assertTrue(without["blind"]["applied"])
        with_map = self.results["aar/hardened+mapping"][0]["score"]
        self.assertEqual(with_map["grade"], "A")
        self.assertNotIn("blind", with_map)

    def test_no_scan_ended_incomplete(self):
        for key, (scan, ev) in self.results.items():
            self.assertEqual(scan["_exit"], 0, key)


if __name__ == "__main__":
    unittest.main()
