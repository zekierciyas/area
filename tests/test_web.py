import json
import os
import struct
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from area.asar import Asar  # noqa: E402
from area.cli import main  # noqa: E402
from area.detect import detect_kind  # noqa: E402
from area.models import TargetKind, UnreadableTarget  # noqa: E402
from area.pe import parse_dotnet  # noqa: E402
from area.scan import run_scan  # noqa: E402

AWS_KEY = "AKIA" + "IOSFODNN7EXAMPLE"
SENTINEL = b"dL7pKGdnNz796PbbjQWNKmHXBZaB9tsX"


def build_asar(files):
    tree, blobs, offset = {}, b"", 0
    for path, data in files.items():
        parts = path.split("/")
        node = tree
        for d in parts[:-1]:
            node = node.setdefault(d, {"files": {}})["files"]
        node[parts[-1]] = {"size": len(data), "offset": str(offset)}
        blobs += data
        offset += len(data)
    js = json.dumps({"files": tree}).encode()
    pad = (-len(js)) % 4
    payload = 4 + len(js) + pad
    return struct.pack("<4I", 4, 4 + payload, payload, len(js)) + js + b"\0" * pad + blobs


def build_pe(names, user_strings="", signed=False, strong=False, extra=b"", native=False):
    strings = b"\0" + b"\0".join(n.encode() for n in names) + b"\0"
    us = b"\0" + b"".join(struct.pack("B", len(s) * 2 + 1) + s.encode("utf-16-le") + b"\0"
                          for s in ([user_strings] if user_strings else []))
    while len(strings) % 4:
        strings += b"\0"
    while len(us) % 4:
        us += b"\0"
    version = b"v4.0.30319\0\0"
    hdrs = [("#Strings", strings), ("#US", us)]
    hdr_size = 16 + len(version) + 4 + sum(8 + ((len(n) + 1 + 3) & ~3) for n, _ in hdrs)
    off, heads = hdr_size, b""
    for n, blob in hdrs:
        heads += struct.pack("<II", off, len(blob)) + n.encode() + b"\0" * (
            ((len(n) + 1 + 3) & ~3) - len(n))
        off += len(blob)
    md = (struct.pack("<IHHII", 0x424A5342, 1, 1, 0, len(version)) + version
          + struct.pack("<HH", 0, len(hdrs)) + heads + strings + us)
    clr = struct.pack("<IHHIIII", 72, 2, 5, 0x1000 + 72, len(md), 1 | (8 if strong else 0), 0)
    clr += struct.pack("<II", 0, 0) + struct.pack("<II", 0x2000 if strong else 0,
                                                    128 if strong else 0)
    clr += b"\0" * (72 - len(clr))
    section = clr + md + extra
    dirs = [(0, 0)] * 16
    if not native:
        dirs[14] = (0x1000, 72)
    if signed:
        dirs[4] = (0x400, 0x100)
    opt = struct.pack("<H", 0x10B) + b"\0" * 94 + b"".join(struct.pack("<II", *d) for d in dirs)
    coff = struct.pack("<HHIIIHH", 0x14C, 1, 0, 0, 0, len(opt), 0x2102)
    dos = b"MZ" + b"\0" * 58 + struct.pack("<I", 0x40)
    sec = struct.pack("<8sIIIIIIHHI", b".text", len(section), 0x1000, len(section), 0x200,
                      0, 0, 0, 0, 0x60000020)
    head = dos + b"PE\0\0" + coff + opt + sec
    return head + b"\0" * (0x200 - len(head)) + section


READABLE_JS = b"\n".join(b"function handleRequest%d(request) {\n  return request.value;\n}" % i
                         for i in range(40))
MINIFIED_JS = b"var a=1;" * 400 + b"function f(e){return e*2}" * 100
OBF_JS = b";".join(b"var _0x%04x=function(_0x%04x){return _0x%04x}" % (i, i + 1, i + 2)
                    for i in range(150))
DOT_NAMES = ["CustomerService", "PaymentProcessor", "LicenseValidator", "OrderRepository",
             "GetCustomerById", "CalculateTotalPrice", "UserSession", "ConnectionManager",
             "ProcessOrderAsync", "ValidateLicenseKey"] * 3
DOT_NAMES = list(dict.fromkeys(DOT_NAMES + ["Handler%sAlpha" % c for c in "ABCDEFGHIJ"]))
OBF_DOT = ["a", "b", "c", "d", "e", "f", "g", "h", "i", "j", "k", "l", "m", "n", "o", "p", "q",
           "r", "s", "t", "u", "v", "w", "x", "y", "z", "aa", "ab"]


class AsarPeTests(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()

    def test_asar_roundtrip(self):
        p = os.path.join(self.d, "app.asar")
        with open(p, "wb") as f:
            f.write(build_asar({"main.js": b"hello", "lib/util.js": b"world!"}))
        a = Asar(p)
        self.assertEqual(a.names(), ["lib/util.js", "main.js"])
        self.assertEqual(a.read("lib/util.js"), b"world!")

    def test_bad_asar(self):
        p = os.path.join(self.d, "bad.asar")
        with open(p, "wb") as f:
            f.write(b"x" * 40)
        with self.assertRaises(ValueError):
            Asar(p)

    def test_pe_parse(self):
        img = parse_dotnet(build_pe(["Foo", "Bar"], user_strings="secret text", signed=True,
                                    strong=True))
        self.assertEqual(img.names, ["Foo", "Bar"])
        self.assertTrue(img.authenticode and img.strong_name_signed and img.ilonly)
        self.assertIn("secret text", img.user_strings)
        self.assertEqual(img.version, "v4.0.30319")

    def test_native_pe_rejected(self):
        with self.assertRaises(ValueError):
            parse_dotnet(build_pe(["x"], native=True))
        with self.assertRaises(ValueError):
            parse_dotnet(b"not a pe")


class ElectronTests(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()

    def asar(self, files, name="app.asar"):
        p = os.path.join(self.d, name)
        with open(p, "wb") as f:
            f.write(build_asar(files))
        return p

    def ids(self, r):
        return {f.id for f in r.findings}

    def test_weak_electron_asar(self):
        main_js = (b"new BrowserWindow({webPreferences:{nodeIntegration:true,"
                   b"contextIsolation:false,webSecurity:!1,sandbox:false}});"
                   b"win.webContents.openDevTools();fetch('http://api.example-corp.com/v1');\n")
        p = self.asar({"main.js": main_js + READABLE_JS, "bundle.js.map": b"{}",
                       ".env": b"X=1", "cfg.json": ('{"k":"%s"}' % AWS_KEY).encode(),
                       "node_modules/dep/index.js": b"nodeIntegration:true"})
        self.assertEqual(detect_kind(p), TargetKind.ELECTRON)
        r = run_scan(p, authorized=True)
        ids = self.ids(r)
        for e in ("AREA-ELEC-001", "AREA-ELEC-002", "AREA-ELEC-003", "AREA-ELEC-004",
                  "AREA-ELEC-007", "AREA-JS-001", "AREA-JS-002", "AREA-JS-003", "AREA-JS-004",
                  "AREA-SECRET-001", "AREA-ELEC-009"):
            self.assertIn(e, ids)
        # node_modules is third-party code and not judged as app code
        hit = [f for f in r.findings if f.id == "AREA-ELEC-001"][0]
        self.assertNotIn("node_modules", hit.evidence.snippet)
        s = r.to_dict()["score"]
        self.assertEqual(s["grade"], "F")
        self.assertTrue(s["categories"]["anti_tamper"]["inconclusive"])
        self.assertNotIn(AWS_KEY, json.dumps(r.to_dict()))

    def test_obfuscated_and_minified(self):
        r = run_scan(self.asar({"main.js": OBF_JS}), authorized=True)
        self.assertNotIn("AREA-JS-001", self.ids(r))
        r = run_scan(self.asar({"main.js": MINIFIED_JS}, "m.asar"), authorized=True)
        f = [f for f in r.findings if f.id == "AREA-JS-001"][0]
        self.assertEqual(f.severity.value, "medium")

    def test_directory_with_fuses(self):
        app = os.path.join(self.d, "App")
        os.makedirs(os.path.join(app, "resources"))
        with open(os.path.join(app, "resources", "app.asar"), "wb") as f:
            f.write(build_asar({"main.js": OBF_JS}))
        with open(os.path.join(app, "package.json"), "w") as f:
            f.write("{}")
        # fuse wire: RunAsNode on, inspect on, asar integrity off, onlyLoadFromAsar on
        fuses = SENTINEL + b"\x01\x08" + b"1" + b"0" + b"0" + b"1" + b"0" + b"1" + b"0" + b"0"
        with open(os.path.join(app, "electron"), "wb") as f:
            f.write(b"\0" * (5 * 1024 * 1024 + 10) + fuses)
        self.assertEqual(detect_kind(app), TargetKind.ELECTRON)
        r = run_scan(app, authorized=True)
        ids = self.ids(r)
        for e in ("AREA-ELEC-010", "AREA-ELEC-011", "AREA-ELEC-013"):
            self.assertIn(e, ids)
        for e in ("AREA-ELEC-012", "AREA-ELEC-014", "AREA-ELEC-009"):
            self.assertNotIn(e, ids)
        self.assertFalse(r.to_dict()["score"]["categories"]["anti_tamper"]["inconclusive"])

    def test_ipc_exec_and_open_external(self):
        bad = (b"const {ipcMain, shell} = require('electron');\n"
               b"ipcMain.handle('run', (e, cmd) => { require('child_process').exec(cmd); });\n"
               b"function go(url) { shell.openExternal(url); }\n")
        r = run_scan(self.asar({"main.js": bad}), authorized=True)
        ids = self.ids(r)
        self.assertIn("AREA-ELEC-015", ids)  # IPC argument reaches exec
        self.assertIn("AREA-ELEC-016", ids)  # openExternal without a URL check
        good = (b"const {ipcMain, shell} = require('electron');\n"
                b"ipcMain.handle('open-report', (e, id) => openReport(String(id)));\n"
                b"function go(url) { if (new URL(url).protocol === 'https:') shell.openExternal(url); }\n")
        r = run_scan(self.asar({"main.js": good}, "good.asar"), authorized=True)
        ids = self.ids(r)
        self.assertNotIn("AREA-ELEC-015", ids)
        self.assertNotIn("AREA-ELEC-016", ids)

    def test_bytecode_counts_as_protected(self):
        r = run_scan(self.asar({"main.jsc": b"\0\1\2", "x.js": b"//"}), authorized=True)
        self.assertNotIn("AREA-JS-001", self.ids(r))

    def test_bad_asar_exits_2(self):
        p = os.path.join(self.d, "bad.asar")
        with open(p, "wb") as f:
            f.write(b"x" * 40)
        self.assertEqual(main(["scan", p, "--authorized"]), 2)


class WebJsTests(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()

    def test_single_bundle(self):
        p = os.path.join(self.d, "app.js")
        with open(p, "wb") as f:
            f.write(READABLE_JS + b"\n//# sourceMappingURL=app.js.map\n")
        r = run_scan(p, authorized=True)
        ids = {f.id for f in r.findings}
        self.assertEqual(r.provenance.kind, TargetKind.WEB_JS)
        self.assertIn("AREA-JS-001", ids)
        self.assertIn("AREA-JS-002", ids)
        s = r.to_dict()["score"]
        self.assertEqual(sorted(k for k, c in s["categories"].items() if c["assessed"]),
                         ["network", "obfuscation", "secrets"])

    def test_code_patterns(self):
        bad = (READABLE_JS +
               b"\nlocalStorage.setItem('access_token', res.token);\n"
               b"window.addEventListener('message', (e) => { apply(e.data); });\n"
               b"document.getElementById('out').innerHTML = 'Hi ' + location.hash.slice(1);\n")
        p = os.path.join(self.d, "bad.js")
        with open(p, "wb") as f:
            f.write(bad)
        r = run_scan(p, authorized=True)
        found = {f.id: f for f in r.findings}
        for e in ("AREA-JS-005", "AREA-JS-006", "AREA-JS-007"):
            self.assertIn(e, found)
        self.assertRegex(found["AREA-JS-007"].evidence.snippet, r"bad\.js:\d+: ")
        good = (READABLE_JS +
                b"\nlocalStorage.setItem('theme', 'dark');\n"
                b"window.addEventListener('message', (e) => { if (e.origin !== ORIGIN) return; apply(e.data); });\n"
                b"document.getElementById('out').textContent = 'Hi ' + location.hash.slice(1);\n")
        p = os.path.join(self.d, "good.js")
        with open(p, "wb") as f:
            f.write(good)
        ids = {f.id for f in run_scan(p, authorized=True).findings}
        for e in ("AREA-JS-005", "AREA-JS-006", "AREA-JS-007"):
            self.assertNotIn(e, ids)

    def test_map_only_target(self):
        p = os.path.join(self.d, "app.js.map")
        with open(p, "wb") as f:
            f.write(b'{"version":3,"sourcesContent":["x"]}')
        r = run_scan(p, authorized=True)
        self.assertIn("AREA-JS-002", {f.id for f in r.findings})

    def test_empty_dir_is_unreadable(self):
        e = os.path.join(self.d, "empty")
        os.makedirs(e)
        with open(os.path.join(e, "package.json"), "w") as f:
            f.write("{}")
        r = run_scan(e, authorized=True)  # package.json only: no app code
        self.assertIn("AREA-JS-000", {f.id for f in r.findings})
        self.assertTrue(r.to_dict()["score"]["categories"]["obfuscation"]["inconclusive"])


class DotnetTests(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()

    def write(self, data, name="app.dll"):
        p = os.path.join(self.d, name)
        with open(p, "wb") as f:
            f.write(data)
        return p

    def test_plain_assembly(self):
        pdb = b"C:\\Users\\dev\\proj\\obj\\Release\\app.pdb\0"
        p = self.write(build_pe(DOT_NAMES, user_strings=AWS_KEY, extra=pdb))
        r = run_scan(p, authorized=True)
        ids = {f.id for f in r.findings}
        for e in ("AREA-DOTNET-001", "AREA-DOTNET-002", "AREA-DOTNET-003", "AREA-DOTNET-004",
                  "AREA-DOTNET-005", "AREA-SECRET-001"):
            self.assertIn(e, ids)
        self.assertNotIn(AWS_KEY, json.dumps(r.to_dict()))
        # no critical finding, but a high one: the score is held at 79 or below
        self.assertLessEqual(r.to_dict()["score"]["overall"], 79)

    def test_hardened_assembly(self):
        p = self.write(build_pe(OBF_DOT, signed=True, strong=True,
                                extra=b"Debugger.IsAttached IsDebuggerPresent"))
        r = run_scan(p, authorized=True)
        self.assertEqual(r.findings, [])
        s = r.to_dict()["score"]
        self.assertEqual((s["overall"], s["grade"]), (100, "A"))

    def test_native_dll_exits_2(self):
        p = self.write(build_pe(["x"], native=True), "native.dll")
        self.assertEqual(main(["scan", p, "--authorized"]), 2)
        with self.assertRaises(UnreadableTarget):
            run_scan(p, authorized=True)


if __name__ == "__main__":
    unittest.main()
