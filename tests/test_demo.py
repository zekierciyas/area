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
            mapping = os.path.join(cls.tmp, variant, "mapping.txt")
            payload = run_deep(apk, os.path.join(cls.tmp, variant, "deep"), lambda s: None,
                               mapping=mapping if os.path.isfile(mapping) else None)
            cls.merged[variant], _ = import_rea(scan, payload)
        # the same hardened build without its mapping: names are unreadable
        apk = os.path.join(cls.tmp, "hardened", "demo-hardened.apk")
        scan = run_scan(apk, authorized=True).to_dict()
        payload = run_deep(apk, os.path.join(cls.tmp, "hardened", "deep-nomap"), lambda s: None)
        cls.unmapped, _ = import_rea(scan, payload)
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

    def test_hardened_without_its_mapping_is_not_called_clean(self):
        """R8 renamed everything, so the rules that read names could not run. The score says so and cannot
        reach an A, instead of reporting 100 for code that was only partly checked."""
        s = self.unmapped["score"]
        self.assertEqual((s["overall"], s["grade"]), (89, "B"))
        self.assertTrue(s["blind"]["applied"])
        for rule in ("REA-AUTH-003", "REA-AUTH-004", "REA-BIZ-001", "REA-LOGIC-001", "REA-LOGIC-002"):
            self.assertIn(rule, s["blind"]["rules"])
        self.assertLess(s["blind"]["readable"], 0.5)
        # with the mapping the same build is checked in full and is clean
        m = self.merged["hardened"]["score"]
        self.assertEqual((m["overall"], m["grade"]), (100, "A"))
        self.assertNotIn("blind", m)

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


@unittest.skipUnless(toolchain_ready(), "needs the Android SDK, a JDK, and `area setup` (REA and JADX)")
class ReleaseBuildTests(unittest.TestCase):
    """The vulnerable code as a release build: not debuggable, R8, a release key, v2 and v3 signatures.
    Names are gone, so rules that read names are blind. Flows and API-based rules must survive."""

    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp()
        apk = build.build_variant("release-flawed", cls.tmp, build.find_tools(build.find_sdk()), None, True)
        scan = run_scan(apk, authorized=True).to_dict()
        payload = run_deep(apk, os.path.join(cls.tmp, "deep"), lambda s: None)
        cls.scan, _ = import_rea(scan, payload)
        cls.ids = {f["id"] for f in cls.scan["findings"]}

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def test_release_properties_are_reported_as_fine(self):
        for gone in ("AREA-MANIFEST-001", "AREA-OBF-001", "AREA-OBF-002", "REA-SIG-001", "REA-SIG-002",
                     "REA-PKG-001"):
            self.assertNotIn(gone, self.ids)

    def test_weaknesses_survive_obfuscation(self):
        for kept in ("AREA-MANIFEST-003", "AREA-MANIFEST-004", "REA-FLOW-001", "REA-FLOW-002", "REA-FLOW-003",
                     "REA-NET-001", "REA-NET-002", "REA-NET-003", "REA-CRY-003", "REA-CRY-004", "REA-SEC-001",
                     "REA-AUTH-001", "REA-AUTH-002", "AREA-SECRET-002"):
            self.assertIn(kept, self.ids)
        self.assertLess(self.scan["score"]["overall"], 60)

    def test_name_based_rules_are_blind_without_the_mapping_and_say_so(self):
        for blind in ("REA-AUTH-003", "REA-AUTH-004"):
            self.assertNotIn(blind, self.ids)
        # the one rule that needs no names still finds the PIN constant (m0.a: "1234".equals(str))
        self.assertIn("REA-AUTH-005", self.ids)
        self.assertIn("REA-AUTH-003", self.scan["score"]["blind"]["rules"])

    def test_the_mapping_restores_names_and_the_blind_rules_run(self):
        apk = os.path.join(self.tmp, "release-flawed", "demo-release-flawed.apk")
        payload = run_deep(apk, os.path.join(self.tmp, "deep-map"), lambda s: None,
                           mapping=os.path.join(self.tmp, "release-flawed", "mapping.txt"))
        merged, _ = import_rea(run_scan(apk, authorized=True).to_dict(), payload)
        ids = {f["id"] for f in merged["findings"]}
        for found in ("REA-AUTH-003", "REA-AUTH-004", "REA-BIZ-001"):
            self.assertIn(found, ids)
        self.assertNotIn("blind", merged["score"])


if __name__ == "__main__":
    unittest.main()
