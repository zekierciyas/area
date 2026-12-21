import io
import json
import os
import struct
import sys
import tempfile
import unittest
import zipfile

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from area.axml import parse_manifest  # noqa: E402
from area.cli import main  # noqa: E402
from area.models import Category, Evidence, Finding, Fix, Severity  # noqa: E402
from area.report import render_markdown  # noqa: E402
from area.scan import run_scan  # noqa: E402

AWS_KEY = "AKIA" + "IOSFODNN7EXAMPLE"


def build_axml(root):
    """Encode (tag, {attr: value}, [children]) as binary AXML (UTF-16 pool, string attrs)."""
    strings = []

    def sid(s):
        if s not in strings:
            strings.append(s)
        return strings.index(s)

    chunks = []

    def emit(node):
        tag, attrs, kids = node
        a = b""
        for k, v in attrs.items():
            if v in ("true", "false"):
                a += struct.pack("<IIIHBBI", 0xFFFFFFFF, sid(k), 0xFFFFFFFF, 8, 0, 0x12,
                                 0xFFFFFFFF if v == "true" else 0)
            else:
                a += struct.pack("<IIIHBBI", 0xFFFFFFFF, sid(k), sid(v), 8, 0, 0x03, sid(v))
        body = struct.pack("<IIHHHHHH", 0xFFFFFFFF, sid(tag), 20, 20, len(attrs), 0, 0, 0) + a
        chunks.append(struct.pack("<HHIII", 0x0102, 16, 16 + len(body), 1, 0xFFFFFFFF) + body)
        for k in kids:
            emit(k)
        end = struct.pack("<II", 0xFFFFFFFF, sid(tag))
        chunks.append(struct.pack("<HHIII", 0x0103, 16, 16 + len(end), 1, 0xFFFFFFFF) + end)

    emit(root)
    offsets, blob = [], b""
    for s in strings:
        offsets.append(len(blob))
        enc = s.encode("utf-16-le")
        blob += struct.pack("<H", len(s)) + enc + b"\0\0"
    while len(blob) % 4:
        blob += b"\0"
    head = 28 + 4 * len(strings)
    pool = struct.pack("<HHIIIIII", 0x0001, 28, head + len(blob), len(strings), 0, 0,
                       head, 0) + b"".join(struct.pack("<I", o) for o in offsets) + blob
    body = pool + b"".join(chunks)
    return struct.pack("<HHI", 0x0003, 8, 8 + len(body)) + body


def dex_like(names, extra=b""):
    return b"dex\n035\0" + b"".join(b"L" + n.encode() + b";\0" for n in names) + extra


def make_apk(path, manifest, dex, extra_files=None):
    with zipfile.ZipFile(path, "w") as z:
        z.writestr("AndroidManifest.xml", manifest)
        z.writestr("classes.dex", dex)
        for k, v in (extra_files or {}).items():
            z.writestr(k, v)


BAD_MANIFEST = ("manifest", {"package": "com.example"}, [
    ("application", {"debuggable": "true", "usesCleartextTraffic": "true"}, [
        ("service", {"name": "com.example.Svc", "exported": "true"}, []),
        ("activity", {"name": "com.example.Main"},
         [("intent-filter", {}, [("action", {"name": "android.intent.action.MAIN"}, [])])]),
    ]),
])

PLAIN_NAMES = ["com/example/app/Class%d" % i for i in range(40)]
SHORT_NAMES = ["a/b/%s" % c for c in "abcdefghijklmnopqrstuvwxyz"] + ["a/c/a", "a/c/b", "a/c/c"]


class AxmlTests(unittest.TestCase):
    def test_binary_roundtrip(self):
        root = parse_manifest(build_axml(BAD_MANIFEST))
        self.assertEqual(root.tag, "manifest")
        app = root.child("application")
        self.assertEqual(app.get("debuggable"), "true")
        svc = app.child("service")
        self.assertEqual(svc.get("name"), "com.example.Svc")
        self.assertEqual(len(list(root.iter("action"))), 1)

    def test_text_manifest_and_namespaces(self):
        xml = (b'<manifest xmlns:android="http://schemas.android.com/apk/res/android">'
               b'<application android:allowBackup="false"/></manifest>')
        self.assertEqual(parse_manifest(xml).child("application").get("allowBackup"), "false")

    def test_rejects_entities(self):
        with self.assertRaises(ValueError):
            parse_manifest(b'<!DOCTYPE x [<!ENTITY a "b">]><manifest/>')

    def test_truncated_axml_does_not_crash_badly(self):
        data = build_axml(BAD_MANIFEST)[:60]
        with self.assertRaises(ValueError):
            parse_manifest(data)


class AndroidScanTests(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.apk = os.path.join(self.d, "app.apk")

    def ids(self, result):
        return {f.id for f in result.findings}

    def test_bad_apk_findings_and_score(self):
        make_apk(self.apk, build_axml(BAD_MANIFEST),
                 dex_like(SHORT_NAMES[:0] + PLAIN_NAMES),
                 {"assets/cfg.json": '{"k": "%s"}' % AWS_KEY})
        r = run_scan(self.apk, authorized=True)
        ids = self.ids(r)
        for expected in ("AREA-MANIFEST-001", "AREA-MANIFEST-002", "AREA-MANIFEST-003",
                         "AREA-MANIFEST-004", "AREA-SECRET-001", "AREA-OBF-001",
                         "AREA-DEBUG-001", "AREA-TAMPER-001", "AREA-NET-001"):
            self.assertIn(expected, ids)
        # launcher activity is not reported as exported without permission
        self.assertNotIn("AREA-MANIFEST-005", ids)
        s = r.to_dict()["score"]
        self.assertEqual(s["cap"], "critical")
        self.assertLessEqual(s["overall"], 59)
        self.assertEqual(s["grade"], "F")
        self.assertFalse(s["categories"]["third_party"]["assessed"])
        self.assertEqual(s["coverage"], 100)

    def test_secret_is_masked(self):
        make_apk(self.apk, build_axml(BAD_MANIFEST), dex_like(PLAIN_NAMES),
                 {"assets/cfg.json": AWS_KEY})
        text = json.dumps(run_scan(self.apk, authorized=True).to_dict())
        self.assertNotIn(AWS_KEY, text)
        self.assertIn("AKIA...", text)

    def test_hardened_apk_scores_high(self):
        good = ("manifest", {}, [("application", {"allowBackup": "false"}, [])])
        extra = (b"isDebuggerConnected frida GET_SIGNING_CERTIFICATES "
                 b"CertificatePinner")
        make_apk(self.apk, build_axml(good), dex_like(SHORT_NAMES, extra))
        r = run_scan(self.apk, authorized=True)
        self.assertEqual(r.findings, [])
        s = r.to_dict()["score"]
        self.assertEqual(s["overall"], 100)
        self.assertEqual(s["grade"], "A")

    def test_few_classes_is_info_not_penalty(self):
        make_apk(self.apk, build_axml(BAD_MANIFEST), dex_like(["a/b/C"]))
        self.assertIn("AREA-OBF-000", self.ids(run_scan(self.apk, authorized=True)))

    def test_aar_library(self):
        aar = os.path.join(self.d, "lib.aar")
        jar = io.BytesIO()
        with zipfile.ZipFile(jar, "w") as j:
            for i in range(30):
                j.writestr("com/example/lib/Thing%d.class" % i, b"\xca\xfe\xba\xbe")
        xml = (b'<manifest xmlns:android="http://schemas.android.com/apk/res/android">'
               b'<application><service android:name=".S" android:exported="true"/>'
               b'</application></manifest>')
        with zipfile.ZipFile(aar, "w") as z:
            z.writestr("AndroidManifest.xml", xml)
            z.writestr("classes.jar", jar.getvalue())
        r = run_scan(aar, authorized=True)
        ids = self.ids(r)
        self.assertIn("AREA-OBF-001", ids)
        self.assertIn("AREA-MANIFEST-004", ids)
        self.assertNotIn("AREA-MANIFEST-002", ids)  # app-level checks skip libraries
        obf = [f for f in r.findings if f.id == "AREA-OBF-001"][0]
        self.assertEqual(obf.severity, Severity.MEDIUM)

    def test_unparseable_manifest_is_reported(self):
        make_apk(self.apk, b"\x03\x00\x08\x00\x10\x00\x00\x00zz", dex_like(PLAIN_NAMES))
        self.assertIn("AREA-MANIFEST-000", self.ids(run_scan(self.apk, authorized=True)))


class ReportTests(unittest.TestCase):
    def test_markdown_report_and_cli(self):
        d = tempfile.mkdtemp()
        apk = os.path.join(d, "app.apk")
        make_apk(apk, build_axml(BAD_MANIFEST), dex_like(PLAIN_NAMES))
        js = os.path.join(d, "s.json")
        md = os.path.join(d, "r.md")
        self.assertEqual(main(["scan", apk, "--authorized", "--level", "quick", "-o", js]), 0)
        self.assertEqual(main(["report", js, "-o", md]), 0)
        text = open(md, encoding="utf-8").read()
        for needle in ("# Reverse-Engineering Resistance Report", "Overall score",
                       "## Quick wins", "AREA-MANIFEST-001", "Not assessed: Anti-tamper, Third-party code",
                       "## Scope and limitations"):
            self.assertIn(needle, text)
        self.assertEqual(main(["report", js, "-f", "pdf"]), 2)

    def test_no_assessed_categories(self):
        from area.models import Provenance, ScanResult, TargetKind
        prov = Provenance("x", "0" * 64, TargetKind.UNKNOWN, "t", "0", "builtin")
        out = ScanResult(prov).to_dict()
        self.assertIsNone(out["score"]["overall"])
        self.assertIn("no score", render_markdown(out))

    def test_scoring_penalties(self):
        from area.models import Provenance, ScanResult, TargetKind
        prov = Provenance("x", "0" * 64, TargetKind.ANDROID_APK, "t", "0", "builtin",
                          categories_assessed=["secrets"])
        f = Finding("R", "t", Category.SECRETS, Severity.HIGH, Evidence("f", "s"), "i",
                    Fix("x"), confidence=1.0)
        s = ScanResult(prov, [f]).to_dict()["score"]
        self.assertEqual(s["categories"]["secrets"]["score"], 75)
        self.assertEqual(s["overall"], 75)
        self.assertEqual(s["cap"], None)


if __name__ == "__main__":
    unittest.main()
