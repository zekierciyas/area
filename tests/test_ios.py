import os
import plistlib
import struct
import sys
import tempfile
import unittest
import zipfile

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from area.cli import main  # noqa: E402
from area.macho import MH_PIE, is_macho, parse_macho  # noqa: E402
from area.models import UnreadableTarget  # noqa: E402
from area.scan import run_scan  # noqa: E402

GOOD_NAMES = ["CustomerAccountManager", "PaymentViewController", "NetworkRequestBuilder",
              "SessionTokenStore", "ProfileSettingsView"] * 5
GOOD_NAMES = ["%s%d" % (n, i // 5) if i >= 5 else n for i, n in enumerate(GOOD_NAMES)]
GOOD_NAMES = [n.replace("0", "").replace("1", "A").replace("2", "B").replace("3", "C")
              .replace("4", "D") for n in GOOD_NAMES]
OBF_NAMES = ["x%dQ%dz%d" % (i, i * 7, i * 13) for i in range(30)]


def make_macho(filetype=2, flags=MH_PIE, cryptid=None, nlocalsym=0, classnames=(), extra=b""):
    cmds = []
    blob = b"".join(c.encode() + b"\0" for c in classnames)
    # sizes first so the section offset is known
    seg_size = 72 + 80
    enc_size = 24 if cryptid is not None else 0
    total = seg_size + enc_size + 24 + 80
    off = 32 + total
    seg = struct.pack("<II16sQQQQIIII", 0x19, seg_size, b"__TEXT", 0, 0, 0, 0, 7, 5, 1, 0)
    seg += struct.pack("<16s16sQQIIIIIIII", b"__objc_classname", b"__TEXT", 0, len(blob),
                       off, 0, 0, 0, 0, 0, 0, 0)
    cmds.append(seg)
    if cryptid is not None:
        cmds.append(struct.pack("<IIIIII", 0x2C, 24, 0, 0, cryptid, 0))
    cmds.append(struct.pack("<IIIIII", 0x2, 24, 0, 0, 0, 0))
    cmds.append(struct.pack("<II", 0xB, 80) + struct.pack("<I", 0) + struct.pack("<I", nlocalsym)
                + b"\0" * 64)
    body = b"".join(cmds)
    header = struct.pack("<8I", 0xFEEDFACF, 0x0100000C, 0, filetype, len(cmds), len(body),
                         flags, 0)
    return header + body + blob + extra


def make_ipa(path, info, macho, files=None, exe="App"):
    with zipfile.ZipFile(path, "w") as z:
        z.writestr("Payload/App.app/Info.plist", plistlib.dumps(info))
        z.writestr("Payload/App.app/" + exe, macho)
        for k, v in (files or {}).items():
            z.writestr("Payload/App.app/" + k, v)


INFO = {"CFBundleExecutable": "App", "CFBundleIdentifier": "com.example.app"}
HARDENED = (b"___stack_chk_fail ptrace DCAppAttestService TrustKit")


class MachOTests(unittest.TestCase):
    def test_parse_fields(self):
        data = make_macho(cryptid=1, nlocalsym=7, classnames=["A", "B"])
        self.assertTrue(is_macho(data))
        m = parse_macho(data)
        self.assertTrue(m.pie)
        self.assertTrue(m.encrypted)
        self.assertEqual(m.nlocalsym, 7)
        self.assertEqual(m.class_names, [])  # hidden while encrypted
        m2 = parse_macho(make_macho(cryptid=0, classnames=["Foo", "Bar"]))
        self.assertEqual(m2.class_names, ["Foo", "Bar"])
        self.assertFalse(parse_macho(make_macho(flags=0)).pie)

    def test_fat_binary_selects_arm64(self):
        thin = make_macho()
        fat = struct.pack(">II", 0xCAFEBABE, 1) + struct.pack(">IIIII", 0x0100000C, 0, 28,
                                                              len(thin), 0) + thin
        self.assertEqual(parse_macho(fat).filetype, 2)

    def test_garbage_rejected(self):
        self.assertFalse(is_macho(b"nope"))
        with self.assertRaises(ValueError):
            parse_macho(b"\xcf\xfa\xed\xfe" + b"\0" * 8)

    def test_entitlements_from_signature_blob(self):
        ent = plistlib.dumps({"get-task-allow": True})
        m = parse_macho(make_macho(extra=b"\0\0" + ent))
        self.assertIs(m.entitlements().get("get-task-allow"), True)


class IosScanTests(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.ipa = os.path.join(self.d, "app.ipa")

    def ids(self, r):
        return {f.id for f in r.findings}

    def test_weak_ipa(self):
        info = dict(INFO, NSAppTransportSecurity={"NSAllowsArbitraryLoads": True},
                    UIFileSharingEnabled=True,
                    CFBundleURLTypes=[{"CFBundleURLSchemes": ["myapp"]}])
        ent = plistlib.dumps({"get-task-allow": True})
        macho = make_macho(flags=0, nlocalsym=500, classnames=OBF_NAMES[:0] + GOOD_NAMES,
                           extra=ent + b"kSecAttrAccessibleAlways")
        make_ipa(self.ipa, info, macho, {"config.json": '{"k": "AKIA' + 'IOSFODNN7EXAMPLE"}'})
        r = run_scan(self.ipa, authorized=True)
        ids = self.ids(r)
        for expected in ("IOS-001", "IOS-002", "IOS-003", "IOS-004", "IOS-005", "IOS-006",
                         "IOS-007", "IOS-010", "IOS-012", "IOS-013", "IOS-014", "IOS-015",
                         "AREA-SECRET-001"):
            self.assertIn(expected, ids)
        s = r.to_dict()["score"]
        self.assertEqual(s["cap"], "critical")
        self.assertEqual(s["grade"], "F")
        self.assertNotIn("AKIA" + "IOSFODNN7EXAMPLE", str(r.to_dict()))

    def test_hardened_ipa(self):
        macho = make_macho(classnames=OBF_NAMES, extra=HARDENED)
        make_ipa(self.ipa, INFO, macho)
        r = run_scan(self.ipa, authorized=True)
        self.assertEqual(r.findings, [])
        s = r.to_dict()["score"]
        self.assertEqual((s["overall"], s["grade"]), (100, "A"))
        self.assertEqual(s["coverage"], 100)

    def test_encrypted_binary_is_inconclusive_not_clean(self):
        make_ipa(self.ipa, INFO, make_macho(cryptid=1, extra=b"___stack_chk_fail"))
        r = run_scan(self.ipa, authorized=True)
        s = r.to_dict()["score"]
        for cat in ("obfuscation", "anti_debug", "anti_tamper", "network", "storage", "secrets"):
            self.assertTrue(s["categories"][cat]["inconclusive"], cat)
            self.assertFalse(s["categories"][cat]["assessed"], cat)
        self.assertLess(s["coverage"], 30)

    def test_distribution_profile_is_clean(self):
        prof = b"\x30\x82junk" + plistlib.dumps({"Entitlements": {"get-task-allow": False}})
        make_ipa(self.ipa, INFO, make_macho(extra=HARDENED), {"embedded.mobileprovision": prof})
        self.assertNotIn("IOS-001", self.ids(run_scan(self.ipa, authorized=True)))
        prof = b"\x30\x82junk" + plistlib.dumps({"Entitlements": {"get-task-allow": True}})
        make_ipa(self.ipa, INFO, make_macho(extra=HARDENED), {"embedded.mobileprovision": prof})
        self.assertIn("IOS-001", self.ids(run_scan(self.ipa, authorized=True)))

    def test_ats_pinning_in_plist_counts(self):
        info = dict(INFO, NSAppTransportSecurity={"NSPinnedDomains": {"a.com": {}}})
        make_ipa(self.ipa, info, make_macho(classnames=OBF_NAMES, extra=b"ptrace "
                                            b"DCAppAttestService ___stack_chk_fail"))
        self.assertNotIn("IOS-014", self.ids(run_scan(self.ipa, authorized=True)))

    def test_dylib(self):
        lib = os.path.join(self.d, "libx.dylib")
        with open(lib, "wb") as fh:
            fh.write(make_macho(filetype=6, flags=0, classnames=GOOD_NAMES))
        r = run_scan(lib, authorized=True)
        ids = self.ids(r)
        self.assertIn("IOS-010", ids)
        self.assertNotIn("IOS-005", ids)  # PIE only applies to executables
        self.assertNotIn("IOS-001", ids)
        obf = [f for f in r.findings if f.id == "IOS-010"][0]
        self.assertEqual(obf.severity.value, "medium")

    def test_unreadable_inputs(self):
        with zipfile.ZipFile(self.ipa, "w") as z:
            z.writestr("readme.txt", "x")
        with self.assertRaises(UnreadableTarget):
            run_scan(self.ipa, authorized=True)
        bad = os.path.join(self.d, "bad.dylib")
        with open(bad, "wb") as fh:
            fh.write(b"not macho")
        self.assertEqual(main(["scan", bad, "--authorized"]), 2)

    def test_broken_plist_is_reported(self):
        with zipfile.ZipFile(self.ipa, "w") as z:
            z.writestr("Payload/App.app/Info.plist", b"garbage")
            z.writestr("Payload/App.app/App", make_macho())
        r = run_scan(self.ipa, authorized=True)
        self.assertIn("IOS-000", self.ids(r))
        self.assertTrue(r.to_dict()["score"]["categories"]["network"]["inconclusive"])


if __name__ == "__main__":
    unittest.main()
