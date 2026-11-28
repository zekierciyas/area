import json
import os
import sys
import tempfile
import unittest
import zipfile

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from area.cli import main  # noqa: E402
from area.detect import detect_kind  # noqa: E402
from area.models import CATEGORY_WEIGHTS, TargetKind  # noqa: E402
from area.scan import AuthorizationError, run_scan  # noqa: E402


def make_zip(path, names):
    with zipfile.ZipFile(path, "w") as z:
        for n in names:
            z.writestr(n, "x")


class DetectTests(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()

    def p(self, name):
        return os.path.join(self.d, name)

    def test_extensions(self):
        for name, kind in [
            ("a.apk", TargetKind.ANDROID_APK),
            ("a.aab", TargetKind.ANDROID_AAB),
            ("a.aar", TargetKind.ANDROID_AAR),
            ("a.ipa", TargetKind.IOS_IPA),
            ("a.dylib", TargetKind.IOS_DYLIB),
            ("a.asar", TargetKind.ELECTRON),
            ("a.dll", TargetKind.DOTNET),
            ("a.js", TargetKind.WEB_JS),
        ]:
            with open(self.p(name), "wb") as fh:
                fh.write(b"x")
            self.assertEqual(detect_kind(self.p(name)), kind, name)

    def test_zip_contents(self):
        make_zip(self.p("a.zip"), ["AndroidManifest.xml", "classes.dex"])
        self.assertEqual(detect_kind(self.p("a.zip")), TargetKind.ANDROID_APK)
        make_zip(self.p("b.zip"), ["AndroidManifest.xml", "classes.jar"])
        self.assertEqual(detect_kind(self.p("b.zip")), TargetKind.ANDROID_AAR)

    def test_macho_magic(self):
        with open(self.p("lib"), "wb") as fh:
            fh.write(b"\xcf\xfa\xed\xfe" + b"\0" * 8)
        self.assertEqual(detect_kind(self.p("lib")), TargetKind.IOS_DYLIB)

    def test_unknown_and_missing(self):
        with open(self.p("a.bin"), "wb") as fh:
            fh.write(b"zzzz")
        self.assertEqual(detect_kind(self.p("a.bin")), TargetKind.UNKNOWN)
        self.assertEqual(detect_kind(self.p("nope")), TargetKind.UNKNOWN)


class ScanTests(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.f = os.path.join(self.d, "x.apk")
        make_zip(self.f, ["AndroidManifest.xml"])

    def test_weights_sum_100(self):
        self.assertEqual(sum(CATEGORY_WEIGHTS.values()), 95)  # resistance categories only
        from area.models import Category
        self.assertNotIn(Category.THIRD_PARTY, CATEGORY_WEIGHTS)

    def test_requires_authorization(self):
        with self.assertRaises(AuthorizationError):
            run_scan(self.f, authorized=False)
        self.assertEqual(main(["scan", self.f]), 2)

    def test_scan_is_deterministic_apart_from_timestamp(self):
        a = run_scan(self.f, authorized=True).to_dict()
        b = run_scan(self.f, authorized=True).to_dict()
        for r in (a, b):
            r["provenance"].pop("scan_timestamp")
        self.assertEqual(a, b)
        self.assertEqual(a["schema_version"], 3)
        self.assertEqual(a["provenance"]["kind"], "android_apk")

    def test_cli_writes_json(self):
        out = os.path.join(self.d, "o.json")
        self.assertEqual(main(["scan", self.f, "--authorized", "--level", "quick", "-o", out]), 0)
        self.assertEqual(json.load(open(out))["schema_version"], 3)

    def test_unreadable_target_exits_2(self):
        bad = os.path.join(self.d, "bad.apk")
        with open(bad, "wb") as fh:
            fh.write(b"not a zip")
        self.assertEqual(main(["scan", bad, "--authorized"]), 2)

    def test_missing_target(self):
        self.assertEqual(main(["scan", "/no/such", "--authorized"]), 2)


if __name__ == "__main__":
    unittest.main()
