"""The demo apps: ground truth consistency always, and the full build-and-scan run when the Android
SDK, a JDK and the area REA tools are installed (otherwise that part is skipped)."""
import json
import os
import re
import shutil
import sys
import tempfile
import unittest

ROOT = os.path.join(os.path.dirname(__file__), "..")
sys.path.insert(0, os.path.join(ROOT, "src"))
sys.path.insert(0, os.path.join(ROOT, "demo"))

import build  # noqa: E402
import evaluate  # noqa: E402
import ground_truth  # noqa: E402
import render_expected  # noqa: E402
from area.compliance import RULE_CONTROLS  # noqa: E402
from area.deep import run_deep  # noqa: E402
from area.jadx_checks import RULES  # noqa: E402
from area.rea_bridge import find_tool, rea_command  # noqa: E402
from area.rea_import import import_rea  # noqa: E402
from area.scan import run_scan  # noqa: E402

KNOWN_RULES = set(RULE_CONTROLS) | {r[0] for r in RULES}


def java_files(variant):
    out = {}
    for base in ("common", variant):
        for dirpath, _, files in os.walk(os.path.join(ROOT, "demo", "app", base, "java")):
            for fn in files:
                if fn.endswith(".java"):
                    with open(os.path.join(dirpath, fn), encoding="utf-8") as f:
                        out[fn[:-5]] = f.read()
    return out


class GroundTruthTests(unittest.TestCase):
    def test_files_are_up_to_date(self):
        with open(os.path.join(ROOT, "demo", "EXPECTED.md"), encoding="utf-8") as f:
            self.assertEqual(f.read(), render_expected.render(), "run python3 demo/render_expected.py")
        with open(os.path.join(ROOT, "demo", "expected.json"), encoding="utf-8") as f:
            self.assertEqual(json.load(f)["items"], ground_truth.ITEMS)

    def test_items_are_well_formed(self):
        ids = [i["id"] for i in ground_truth.ITEMS]
        self.assertEqual(len(ids), len(set(ids)))
        for i in ground_truth.ITEMS:
            self.assertIn(i["class"], ("static", "decompiled", "gap-static", "gap-decompiled",
                                       "gap-dynamic", "decoy"), i["id"])
            for r in i["rules"]:
                self.assertIn(r, KNOWN_RULES, i["id"])
            if not i["rules"] and i["implemented"]:
                self.assertTrue(i["needles"], "%s has no rule and no needle" % i["id"])
            if i["detected"]:
                self.assertTrue(i["rules"] or i["needles"], i["id"])
            if i["class"] in ("static", "decompiled"):
                self.assertTrue(i["rules"], i["id"])

    def test_class_needles_exist_in_the_vulnerable_sources(self):
        """A needle that names a class must name a class the app really has."""
        classes = java_files("vulnerable")
        for i in ground_truth.ITEMS:
            if not i["implemented"]:
                continue
            for n in i["needles"]:
                name = n.split(".")[0]
                if re.fullmatch(r"[A-Z][A-Za-z0-9]+", name) and name not in (
                        "SourceFile", "MainActivity", "LinkActivity", "RedirectActivity", "SyncService",
                        "BootReceiver", "NotesProvider", "MessengerService"):
                    self.assertIn(name, classes, "%s: no class %s" % (i["id"], name))

    def test_components_in_the_manifests_exist(self):
        for variant in ("vulnerable", "hardened"):
            with open(os.path.join(ROOT, "demo", "app", variant, "AndroidManifest.xml"),
                      encoding="utf-8") as f:
                names = re.findall(r'android:name="\.(\w+)"', f.read())
            classes = java_files(variant)
            self.assertGreaterEqual(len(names), 7)
            for n in names:
                self.assertIn(n, classes, "%s manifest names a missing class %s" % (variant, n))

    def test_both_variants_have_the_same_feature_classes(self):
        v, h = set(java_files("vulnerable")), set(java_files("hardened"))
        self.assertEqual(sorted(v - h), ["HostCheck", "TrustAll"])  # only the weak trust classes
        self.assertEqual(h - v, set())

    def test_demo_text_is_english(self):
        pat = re.compile(r"[^\x00-\x7f]")
        for base, _, files in os.walk(os.path.join(ROOT, "demo")):
            for fn in files:
                if fn.endswith((".java", ".py", ".md", ".xml", ".c", ".pro", ".json")):
                    with open(os.path.join(base, fn), encoding="utf-8") as f:
                        self.assertIsNone(pat.search(f.read()), os.path.join(base, fn))

    def test_secrets_in_the_demo_are_fake(self):
        text = "\n".join(java_files("vulnerable").values())
        self.assertIn("DEMO0FAKE", text)
        self.assertNotIn("AKIAIOSFODNN7EXAMPLE", text)


class EvaluatorTests(unittest.TestCase):
    def finding(self, ident, file, snippet="", inconclusive=False):
        return {"id": ident, "title": "t", "severity": "high", "inconclusive": inconclusive,
                "evidence": {"file": file, "snippet": snippet}}

    def item(self, rules=(), needles=(), detected=True, klass="static"):
        return {"id": "T", "rules": list(rules), "needles": list(needles), "detected": detected,
                "class": klass, "title": "t", "implemented": True}

    def test_rules_and_needles_must_both_match(self):
        f = [self.finding("R-1", "a.java", "uses Foo here")]
        d = evaluate.detection
        self.assertTrue(d(f, self.item(["R-1"], ["Foo"])))
        self.assertFalse(d(f, self.item(["R-1"], ["Bar"])))
        self.assertFalse(d(f, self.item(["R-2"], ["Foo"])))
        self.assertTrue(d(f, self.item(["R-1"], [])))
        self.assertTrue(d(f, self.item([], ["Foo"])))  # a gap item: any finding that mentions it
        self.assertTrue(d([self.finding("X", "dir/Foo.java")], self.item([], ["Foo"])))
        self.assertFalse(d(f, self.item([], [])))

    def test_inconclusive_findings_do_not_count(self):
        f = [self.finding("R-1", "a", "Foo", inconclusive=True)]
        self.assertFalse(evaluate.detection(f, self.item(["R-1"], ["Foo"])))

    def test_hardened_problems(self):
        exp = {"hardened_allowed": {"REA-SDK-002": "x"},
               "scores": {"hardened": {"min_overall": 90, "grade": "A", "min_coverage": 95}}}
        good = {"findings": [dict(self.finding("REA-SDK-002", "f", inconclusive=True), severity="info")],
                "score": {"overall": 100, "grade": "A", "coverage": 100}}
        self.assertEqual(evaluate.evaluate_hardened(good, exp), [])
        bad = {"findings": [self.finding("AREA-X", "f"), dict(self.finding("Y", "f"), severity="info")],
               "score": {"overall": 70, "grade": "C", "coverage": 80}}
        problems = evaluate.evaluate_hardened(bad, exp)
        self.assertEqual(len(problems), 4)

    def test_summary(self):
        rows = [{"class": "static", "actual": True, "ok": True},
                {"class": "gap-static", "actual": False, "ok": True},
                {"class": "decoy", "actual": True, "ok": False}]
        sm = evaluate.summarize(rows)
        self.assertEqual((sm["real"], sm["found"], sm["decoys"], sm["false_alarms"]), (2, 1, 1, 1))
        self.assertEqual(len(sm["mismatches"]), 1)

    def test_build_helpers(self):
        self.assertEqual(build.version_key("36.1.0"), (36, 1, 0))
        self.assertGreater(build.version_key("35.0.0"), build.version_key("34.0.0"))


def toolchain_ready():
    try:
        build.find_tools(build.find_sdk())
    except build.BuildError:
        return False
    return bool(rea_command()) and bool(find_tool("jadx"))


@unittest.skipUnless(toolchain_ready(), "needs the Android SDK, a JDK, and `area setup` (REA and JADX)")
class BuiltApkTests(unittest.TestCase):
    """Builds both APKs, scans them (built-in checks plus the REA/JADX deep step) and compares the
    result with the ground truth. Slow: about a minute."""

    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp()
        sdk = build.find_sdk()
        tools = build.find_tools(sdk)
        cls.merged = {}
        for variant in ("vulnerable", "hardened"):
            apk = build.build_variant(variant, cls.tmp, tools, None, True)
            scan = run_scan(apk, authorized=True).to_dict()
            payload = run_deep(apk, os.path.join(cls.tmp, variant, "deep"), lambda s: None)
            cls.merged[variant], _ = import_rea(scan, payload)
        cls.expected = evaluate.load_expected()

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def test_vulnerable_matches_the_ground_truth_item_by_item(self):
        rows = evaluate.evaluate_vulnerable(self.merged["vulnerable"], self.expected)
        for r in rows:
            with self.subTest(item=r["id"], title=r["title"]):
                self.assertEqual(r["actual"], r["expected"],
                                 "%s %s: the tool does %s, ground_truth.py says %s" % (
                                     r["id"], r["title"], "detect it" if r["actual"] else "miss it",
                                     "detect" if r["expected"] else "miss"))

    def test_phase_16_targets(self):
        """At least 58 of 65 first-version weaknesses (the build here has no NDK library, so 63 of 65
        count), no decoy reported, and the planted flows of version 2 found."""
        sm = evaluate.summarize(evaluate.evaluate_vulnerable(self.merged["vulnerable"], self.expected))
        self.assertGreaterEqual(sm["found"], 58)
        self.assertEqual(sm["false_alarms"], 0)
        self.assertGreaterEqual(sm["decoys"], 7)
        rows = {r["id"]: r for r in evaluate.evaluate_vulnerable(self.merged["vulnerable"], self.expected)}
        for ident in ("V01", "V02", "V03"):
            self.assertTrue(rows[ident]["actual"], ident)
        for ident in ("D01", "D02", "D03"):
            self.assertFalse(rows[ident]["actual"], ident)
        h = self.merged["hardened"]["score"]
        self.assertEqual(h["grade"], "A")
        loud = [f for f in self.merged["hardened"]["findings"] if f["severity"] != "info"]
        self.assertEqual(loud, [])

    def test_vulnerable_scores_badly(self):
        s = self.merged["vulnerable"]["score"]
        want = self.expected["scores"]["vulnerable"]
        self.assertLessEqual(s["overall"], want["max_overall"])
        self.assertEqual(s["grade"], want["grade"])

    def test_hardened_is_clean(self):
        self.assertEqual(evaluate.evaluate_hardened(self.merged["hardened"], self.expected), [])

    def test_the_two_variants_are_far_apart(self):
        v, h = (self.merged[x]["score"]["overall"] for x in ("vulnerable", "hardened"))
        self.assertGreaterEqual(h - v, 40)

    def test_apks_are_signed_as_designed(self):
        for variant, scheme in (("vulnerable", "v1"), ("hardened", "v2")):
            apk = os.path.join(self.tmp, variant, "demo-%s.apk" % variant)
            self.assertTrue(os.path.isfile(apk))
            out = build.run([build.find_tools(build.find_sdk())["apksigner"], "verify", "--verbose", apk])
            self.assertIn("Verified using %s scheme" % scheme, out)
            self.assertIn("true", [l for l in out.splitlines() if l.startswith("Verified using %s" % scheme)][0])


if __name__ == "__main__":
    unittest.main()
