import copy
import glob
import io
import json
import os
import re
import sys
import tempfile
import unittest
import zipfile
from contextlib import redirect_stderr, redirect_stdout

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
sys.path.insert(0, os.path.dirname(__file__))

from area.audit import MaskingError, audit_bytes  # noqa: E402
from area.baseline import apply_baseline, create_baseline  # noqa: E402
from area.cli import main  # noqa: E402
from area.compliance import (CONTROLS, RULE_CONTROLS, matrix,  # noqa: E402
                             uncovered_groups)
from area.evidence import create_bundle, verify_bundle  # noqa: E402
from area.report import render_markdown  # noqa: E402
from area.scan import run_scan  # noqa: E402
from test_android import (AWS_KEY, BAD_MANIFEST, PLAIN_NAMES, SHORT_NAMES,  # noqa: E402
                          build_axml, dex_like, make_apk)

ROOT = os.path.join(os.path.dirname(__file__), "..")
# rule ids that only ever produce info or inconclusive findings, so they need no control
UNMAPPED_OK = {"AREA-MANIFEST-000", "AREA-OBF-000", "IOS-000", "IOS-008", "IOS-009", "IOS-011",
               "IOS-016", "AREA-JS-000", "AREA-ELEC-009", "AREA-DOTNET-006", "AREA-WEB-000"}
HARD_MANIFEST = ("manifest", {}, [("application", {"allowBackup": "false"}, [])])
HARD_CODE = b"isDebuggerConnected frida GET_SIGNING_CERTIFICATES CertificatePinner"


def scan_apk(manifest, names, extra=b"", files=None):
    p = os.path.join(tempfile.mkdtemp(), "a.apk")
    make_apk(p, build_axml(manifest), dex_like(names, extra), files)
    return run_scan(p, authorized=True).to_dict()


def source_rule_ids():
    ids = set()
    for fp in glob.glob(os.path.join(ROOT, "src", "area", "checks", "*.py")):
        with open(fp, encoding="utf-8") as f:
            ids.update(re.findall(r'"((?:AREA-[A-Z]+|IOS)-\d{3})"', f.read()))
    for name in ("sig_checks.py", "native_checks.py"):
        with open(os.path.join(ROOT, "src", "area", name), encoding="utf-8") as f:
            ids.update(re.findall(r'"(REA-(?:SIG|PKG|NAT|UNITY|JNI|FUSE)-\d{3})"', f.read()))
    for fp in glob.glob(os.path.join(ROOT, "src", "area", "code", "rules_*.py")):
        with open(fp, encoding="utf-8") as f:
            ids.update(re.findall(r'Rule\("(REA-[A-Z]+-\d{3})"', f.read()))
    for name in ("chains.py", "native_flow.py"):
        with open(os.path.join(ROOT, "src", "area", name), encoding="utf-8") as f:
            ids.update(re.findall(r'"(REA-(?:CHAIN|NATIVE)-\d{3})"', f.read()))
    ids.update({"AREA-MANIFEST-006", "AREA-NET-002", "AREA-SECRET-007", "AREA-OBF-002"})
    return ids


class MappingTests(unittest.TestCase):
    def test_every_rule_is_mapped_or_informational(self):
        ids = source_rule_ids()
        self.assertGreater(len(ids), 50)
        self.assertEqual(sorted(i for i in ids if i not in RULE_CONTROLS and i not in UNMAPPED_OK),
                         [])

    def test_no_stale_mappings(self):
        self.assertEqual(sorted(set(RULE_CONTROLS) - source_rule_ids()), [])

    def test_control_ids_are_valid(self):
        for rule, controls in RULE_CONTROLS.items():
            for c in controls:
                self.assertIn(c, CONTROLS, rule)
        src = ""
        for fp in glob.glob(os.path.join(ROOT, "src", "area", "checks", "*.py")):
            with open(fp, encoding="utf-8") as f:
                src += f.read()
        for c in re.findall(r'masvs="(MASVS-[A-Z]+-\d)"', src):
            self.assertIn(c, CONTROLS)

    def test_stored_masvs_matches_table(self):
        scan = scan_apk(BAD_MANIFEST, PLAIN_NAMES, files={"assets/c": AWS_KEY})
        self.assertGreater(len(scan["findings"]), 5)
        for f in scan["findings"]:
            if f["id"] in RULE_CONTROLS and f.get("masvs"):
                self.assertIn(f["masvs"], RULE_CONTROLS[f["id"]], f["id"])

    def test_matrix_statuses(self):
        rows = {r["control"]: r for r in matrix(
            scan_apk(BAD_MANIFEST, PLAIN_NAMES, files={"assets/c": AWS_KEY}))}
        self.assertEqual(rows["MASVS-RESILIENCE-4"]["status"], "findings")
        self.assertIn("AREA-MANIFEST-001", rows["MASVS-RESILIENCE-4"]["findings"])
        self.assertEqual(rows["MASVS-CRYPTO-2"]["status"], "findings")
        self.assertEqual(rows["MASVS-PLATFORM-2"]["status"], "not assessed")  # no WebView check
        self.assertEqual(rows["MASVS-CODE-3"]["status"], "not assessed")  # REA only
        good = {r["control"]: r for r in matrix(scan_apk(HARD_MANIFEST, SHORT_NAMES, HARD_CODE))}
        self.assertEqual(good["MASVS-RESILIENCE-3"]["status"], "no findings")
        self.assertEqual(good["MASVS-NETWORK-2"]["status"], "no findings")
        few = {r["control"]: r for r in matrix(scan_apk(BAD_MANIFEST, ["a/b/C"]))}
        self.assertEqual(few["MASVS-RESILIENCE-3"]["status"], "inconclusive")

    def test_accepted_status_and_report(self):
        scan = scan_apk(BAD_MANIFEST, PLAIN_NAMES)
        merged, _ = apply_baseline(scan, create_baseline(scan, "legacy", ids=["AREA-OBF-001"]))
        rows = {r["control"]: r for r in matrix(merged)}
        self.assertEqual(rows["MASVS-RESILIENCE-3"]["status"], "accepted")
        md = render_markdown(merged)
        self.assertIn("## MASVS coverage", md)
        self.assertIn("MASVS: MASVS-RESILIENCE-1, MASVS-RESILIENCE-4", render_markdown(scan))
        self.assertEqual(uncovered_groups(), ["Auth", "Privacy"])
        self.assertIn("Groups area does not check: Auth, Privacy", md)


class BundleTests(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.scan = scan_apk(BAD_MANIFEST, PLAIN_NAMES, files={"assets/c": AWS_KEY})

    def rewrite(self, data, edit):
        out = io.BytesIO()
        with zipfile.ZipFile(io.BytesIO(data)) as zin, zipfile.ZipFile(out, "w") as zout:
            for info in zin.infolist():
                body = zin.read(info)
                res = edit(info.filename, body)
                if res is not None:
                    zout.writestr(info.filename, res)
            edit(None, None)
        return out.getvalue()

    def test_roundtrip_and_determinism(self):
        data, mhash = create_bundle(self.scan)
        self.assertEqual(create_bundle(self.scan), (data, mhash))
        problems, h = verify_bundle(data)
        self.assertEqual((problems, h), ([], mhash))
        with zipfile.ZipFile(io.BytesIO(data)) as z:
            names = z.namelist()
            manifest = json.loads(z.read("MANIFEST.json"))
        self.assertEqual(sum(n.startswith("evidence/") for n in names), len(self.scan["findings"]))
        self.assertEqual(manifest["artifact"]["sha256"], self.scan["provenance"]["artifact_sha256"])
        self.assertNotIn(AWS_KEY, data.decode("latin-1"))

    def test_detects_tampering(self):
        data, _ = create_bundle(self.scan)
        mod = self.rewrite(data, lambda n, b: b + b"x" if n == "report.md" else b)
        self.assertIn("modified: report.md", verify_bundle(mod)[0])
        gone = self.rewrite(data, lambda n, b: None if n == "README.txt" else b)
        self.assertIn("missing: README.txt", verify_bundle(gone)[0])
        extra = io.BytesIO()
        with zipfile.ZipFile(io.BytesIO(data)) as zin, zipfile.ZipFile(extra, "w") as zout:
            for i in zin.infolist():
                zout.writestr(i.filename, zin.read(i))
            zout.writestr("evil.txt", "x")
        self.assertIn("not in manifest: evil.txt", verify_bundle(extra.getvalue())[0])
        self.assertEqual(verify_bundle(b"junk")[0], ["not a zip file"])
        no_manifest = self.rewrite(data, lambda n, b: None if n == "MANIFEST.json" else b)
        self.assertIn("MANIFEST.json is missing", verify_bundle(no_manifest)[0])

    def test_manifest_edit_changes_hash(self):
        data, h = create_bundle(self.scan)
        edited = self.rewrite(
            data, lambda n, b: json.dumps(dict(json.loads(b), tool="other")).encode()
            if n == "MANIFEST.json" else b)
        problems, h2 = verify_bundle(edited)
        self.assertNotEqual(h, h2)  # a separately recorded hash would catch this

    def test_unsafe_paths_rejected(self):
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as z:
            z.writestr("../x", "1")
            z.writestr("MANIFEST.json", json.dumps({"bundle_version": 1, "files": []}))
        self.assertTrue(any("unsafe path" in p for p in verify_bundle(buf.getvalue())[0]))

    def test_unmasked_secret_blocks_bundle(self):
        scan = copy.deepcopy(self.scan)
        scan["findings"][0]["evidence"]["snippet"] = "key " + AWS_KEY
        with self.assertRaises(MaskingError):
            create_bundle(scan)

    def test_cli(self):
        sp = os.path.join(self.d, "s.json")
        with open(sp, "w") as f:
            json.dump(self.scan, f)
        bp = os.path.join(self.d, "b.zip")
        out = io.StringIO()
        with redirect_stdout(out):
            self.assertEqual(main(["evidence", "create", sp, "-o", bp]), 0)
        self.assertIn("manifest sha256:", out.getvalue())
        with redirect_stdout(io.StringIO()):
            self.assertEqual(main(["evidence", "verify", bp]), 0)
        bad = os.path.join(self.d, "bad.zip")
        with open(bad, "wb") as f:
            f.write(b"junk")
        with redirect_stdout(io.StringIO()):
            self.assertEqual(main(["evidence", "verify", bad]), 1)
        leaky = copy.deepcopy(self.scan)
        leaky["findings"][0]["evidence"]["snippet"] = AWS_KEY
        lp = os.path.join(self.d, "l.json")
        with open(lp, "w") as f:
            json.dump(leaky, f)
        out_zip = os.path.join(self.d, "l.zip")
        with redirect_stderr(io.StringIO()):
            self.assertEqual(main(["evidence", "create", lp, "-o", out_zip]), 2)
        self.assertFalse(os.path.exists(out_zip))


class AuditTests(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()

    def test_detects_full_not_masked(self):
        self.assertEqual(len(audit_bytes("x", ("k=" + AWS_KEY).encode())), 1)
        self.assertEqual(audit_bytes("x", b"AKIA...**** (20 chars)"), [])
        leak = audit_bytes("x", AWS_KEY.encode())[0]
        self.assertNotIn(AWS_KEY, str(leak))

    def test_private_key_header_alone_is_fine(self):
        header = b"-----BEGIN RSA PRIVATE KEY-----"
        self.assertEqual(audit_bytes("x", header), [])
        body = header + b"\n" + b"MIIEowIBAAKCAQEA" * 6
        self.assertEqual([l.rule_id for l in audit_bytes("x", body)], ["AREA-SECRET-002"])

    def test_looks_inside_zips(self):
        inner = io.BytesIO()
        with zipfile.ZipFile(inner, "w") as z:
            z.writestr("deep.txt", AWS_KEY)
        outer = io.BytesIO()
        with zipfile.ZipFile(outer, "w") as z:
            z.writestr("inner.zip", inner.getvalue())
        leaks = audit_bytes("o.zip", outer.getvalue())
        self.assertEqual(len(leaks), 1)
        self.assertIn("inner.zip!deep.txt", leaks[0].where)

    def test_cli_audit(self):
        clean, dirty = os.path.join(self.d, "c.txt"), os.path.join(self.d, "d.txt")
        with open(clean, "w") as f:
            f.write("nothing here")
        with open(dirty, "w") as f:
            f.write(AWS_KEY)
        out = io.StringIO()
        with redirect_stdout(out):
            self.assertEqual(main(["audit-masking", clean]), 0)
            self.assertEqual(main(["audit-masking", clean, dirty]), 1)
            self.assertEqual(main(["audit-masking", self.d]), 1)
        self.assertNotIn(AWS_KEY, out.getvalue())
        with redirect_stderr(io.StringIO()):
            self.assertEqual(main(["audit-masking", "/no/such/file"]), 2)

    def test_report_refuses_to_write_a_leak(self):
        scan = scan_apk(BAD_MANIFEST, PLAIN_NAMES)
        reason = "see key " + AWS_KEY  # user text in a baseline reason is not masked at creation
        merged, _ = apply_baseline(scan, create_baseline(scan, reason, ids=["AREA-OBF-001"]))
        sp = os.path.join(self.d, "m.json")
        with open(sp, "w") as f:
            json.dump(merged, f)
        for fmt in ("md", "html", "pdf", "docx"):
            out = os.path.join(self.d, "r." + fmt)
            with redirect_stderr(io.StringIO()) as err:
                self.assertEqual(main(["report", sp, "-f", fmt, "-o", out]), 2, fmt)
            self.assertFalse(os.path.exists(out), fmt)
            self.assertNotIn(AWS_KEY, err.getvalue())


if __name__ == "__main__":
    unittest.main()
