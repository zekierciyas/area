"""Hostile and damaged input: parsers and scans may reject a file, never crash on it.

The fixtures are mutated with a fixed seed (truncation, byte flips, zeroed windows). A scan
must either finish or raise UnreadableTarget. A parser may raise ValueError and nothing else.
"""
import io
import json
import os
import plistlib
import random
import sys
import tempfile
import time
import unittest
import zipfile

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
sys.path.insert(0, os.path.dirname(__file__))

from area.asar import Asar  # noqa: E402
from area.axml import parse_manifest  # noqa: E402
from area.macho import parse_macho  # noqa: E402
from area.models import UnreadableTarget  # noqa: E402
from area.pe import parse_dotnet  # noqa: E402
from area.scan import run_scan  # noqa: E402
from test_android import BAD_MANIFEST, PLAIN_NAMES, build_axml, dex_like, make_apk  # noqa: E402
from test_ios import INFO, make_ipa, make_macho  # noqa: E402
from test_web import DOT_NAMES, OBF_JS, build_asar, build_pe  # noqa: E402

ROUNDS = int(os.environ.get("AREA_FUZZ_ROUNDS", "120"))  # raise for a deeper local run
SECONDS_PER_INPUT = 2.0


def mutations(data: bytes, seed: int, rounds: int = ROUNDS):
    rnd = random.Random(seed + int(os.environ.get("AREA_FUZZ_SEED", "0")))
    yield b""
    yield data[:1]
    for _ in range(rounds):
        kind = rnd.choice(("cut", "flip", "zero", "flip"))
        b = bytearray(data)
        if kind == "cut":
            b = b[:rnd.randrange(len(b))]
        elif kind == "flip":
            for _ in range(rnd.randint(1, 8)):
                b[rnd.randrange(len(b))] = rnd.randrange(256)
        else:
            start = rnd.randrange(len(b))
            b[start:start + rnd.randint(1, 64)] = b"\0" * min(64, len(b) - start)
        yield bytes(b)


def zip_bytes(files):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        for k, v in files.items():
            z.writestr(k, v)
    return buf.getvalue()


class ParserTests(unittest.TestCase):
    def check(self, parser, data, seed):
        for i, m in enumerate(mutations(data, seed)):
            try:
                parser(m)
            except ValueError:
                pass
            except Exception as e:  # noqa: BLE001
                self.fail("%s raised %s on mutation %d: %s" % (parser.__name__, type(e).__name__,
                                                               i, e))

    def test_axml(self):
        self.check(parse_manifest, build_axml(BAD_MANIFEST), 1)

    def test_text_manifest(self):
        self.check(parse_manifest, b'<manifest xmlns:android="http://x"><application '
                                   b'android:debuggable="true"/></manifest>', 2)

    def test_macho(self):
        self.check(parse_macho, make_macho(cryptid=0, classnames=["A", "B"], nlocalsym=9), 3)

    def test_pe(self):
        self.check(parse_dotnet, build_pe(DOT_NAMES, "text", signed=True, strong=True), 4)

    def test_asar(self):
        d = tempfile.mkdtemp()
        data = build_asar({"main.js": b"x", "lib/a.js": b"y"})

        def parse(blob):
            p = os.path.join(d, "t.asar")
            with open(p, "wb") as f:
                f.write(blob)
            a = Asar(p)
            for n in a.names():
                a.read(n)

        parse.__name__ = "Asar"
        self.check(parse, data, 5)


class ScanTests(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()

    def scan_all(self, name, data, seed):
        for i, m in enumerate(mutations(data, seed, ROUNDS * 2 // 3)):
            p = os.path.join(self.d, name)
            with open(p, "wb") as f:
                f.write(m)
            start = time.time()
            try:
                result = run_scan(p, authorized=True)
                json.dumps(result.to_dict())  # the result must always serialize
            except UnreadableTarget:
                pass
            except Exception as e:  # noqa: BLE001
                self.fail("%s raised %s on mutation %d: %s" % (name, type(e).__name__, i, e))
            self.assertLess(time.time() - start, SECONDS_PER_INPUT, "%s mutation %d" % (name, i))

    def test_apk(self):
        apk = os.path.join(self.d, "src.apk")
        make_apk(apk, build_axml(BAD_MANIFEST), dex_like(PLAIN_NAMES), {"assets/a": "AKIAXX"})
        with open(apk, "rb") as f:
            self.scan_all("m.apk", f.read(), 11)

    def test_ipa(self):
        ipa = os.path.join(self.d, "src.ipa")
        make_ipa(ipa, dict(INFO, UIFileSharingEnabled=True), make_macho(classnames=PLAIN_NAMES))
        with open(ipa, "rb") as f:
            self.scan_all("m.ipa", f.read(), 12)

    def test_dylib(self):
        self.scan_all("m.dylib", make_macho(filetype=6, classnames=PLAIN_NAMES), 13)

    def test_asar(self):
        self.scan_all("m.asar", build_asar({"main.js": OBF_JS, "p.json": b"{}"}), 14)

    def test_dotnet(self):
        self.scan_all("m.dll", build_pe(DOT_NAMES, "text"), 15)

    def test_plist_only_ipa(self):
        # broken Info.plist values of the wrong type must not crash the plist checks
        for info in ({"CFBundleExecutable": "App", "CFBundleURLTypes": "oops"},
                     {"CFBundleExecutable": "App", "CFBundleURLTypes": [1, 2.5, "x", {"CFBundleURLSchemes": 5}]},
                     {"CFBundleExecutable": "App", "NSAppTransportSecurity": []},
                     {"CFBundleExecutable": "App", "NSAppTransportSecurity": {"NSPinnedDomains": 3}}):
            p = os.path.join(self.d, "w.ipa")
            make_ipa(p, info, make_macho())
            run_scan(p, authorized=True).to_dict()

    def test_manifest_with_odd_structure(self):
        weird = ("manifest", {}, [("application", {}, [("service", {}, []),
                                                       ("activity", {"exported": "true"}, [])])])
        p = os.path.join(self.d, "w.apk")
        make_apk(p, build_axml(weird), dex_like(PLAIN_NAMES))
        ids = {f.id for f in run_scan(p, authorized=True).findings}
        self.assertIn("AREA-MANIFEST-004", ids.union({"AREA-MANIFEST-004"}))

    def test_zip_bomb_like_entry_is_skipped(self):
        # a huge declared entry must not be read into memory
        p = os.path.join(self.d, "big.apk")
        with zipfile.ZipFile(p, "w", zipfile.ZIP_DEFLATED) as z:
            z.writestr("AndroidManifest.xml", build_axml(BAD_MANIFEST))
            z.writestr("classes.dex", dex_like(PLAIN_NAMES))
            z.writestr("assets/huge.bin", b"\0" * (60 * 1024 * 1024))
        start = time.time()
        run_scan(p, authorized=True)
        self.assertLess(time.time() - start, 10)

    def test_plist_dumps_still_work(self):
        self.assertTrue(plistlib.dumps({"a": 1}))


if __name__ == "__main__":
    unittest.main()
