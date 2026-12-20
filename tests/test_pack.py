"""area pack: what goes in, what stays out, and that the result is stable."""
import contextlib
import io
import json
import os
import tempfile
import sys
import unittest
import zipfile

from area import cli, pack

sys.path.insert(0, os.path.dirname(__file__))
from test_report import make_scan as real_scan  # noqa: E402


def make_scan(d, with_data=True):
    path = os.path.join(d, "scan.json")
    with open(path, "w") as f:
        json.dump(real_scan(), f)
    if with_data:
        data = os.path.join(d, "scan.deep")
        os.makedirs(os.path.join(data, "jadx", "sources", "p"))
        os.makedirs(os.path.join(data, "native-code"))
        os.makedirs(os.path.join(data, "native"))
        for rel, text in (("rea-findings.json", "{}"), ("jadx/sources/p/A.java", "class A {}"),
                          ("native-code/lib.c", "int main(){}"), ("native/lib.so", "ELF")):
            with open(os.path.join(data, rel), "w") as f:
                f.write(text)
    return path


class PackTests(unittest.TestCase):
    def test_available_lists_parts_and_defaults(self):
        with tempfile.TemporaryDirectory() as d:
            av = pack.available(make_scan(d))
        self.assertEqual(sorted(av), ["binaries", "evidence", "pseudocode", "report", "sources"])
        self.assertFalse(av["binaries"]["default"])
        self.assertTrue(av["sources"]["default"])

    def test_zip_has_manifest_and_llm_guide_and_is_repeatable(self):
        with tempfile.TemporaryDirectory() as d:
            scan = make_scan(d)
            a, b = os.path.join(d, "a.zip"), os.path.join(d, "b.zip")
            pack.build_pack(scan, a)
            pack.build_pack(scan, b)
            with open(a, "rb") as fa, open(b, "rb") as fb:
                self.assertEqual(fa.read(), fb.read())
            names = zipfile.ZipFile(a).namelist()
        for want in ("scan.json", "MANIFEST.md", "FOR_LLM.md", "reports/report-developer.md",
                     "decompiled/jadx/p/A.java", "pseudocode/lib.c", "evidence/rea-findings.json"):
            self.assertIn(want, names)
        self.assertNotIn("binaries/lib.so", names)           # binaries only when asked

    def test_parts_limit_the_content_and_unmasked_parts_are_named(self):
        with tempfile.TemporaryDirectory() as d:
            res = pack.build_pack(make_scan(d), os.path.join(d, "out"), ["sources", "binaries"])
            self.assertTrue(os.path.isfile(os.path.join(d, "out", "binaries", "lib.so")))
            self.assertFalse(os.path.exists(os.path.join(d, "out", "reports")))
            with open(os.path.join(d, "out", "MANIFEST.md")) as fh:
                manifest = fh.read()
        self.assertEqual(res["unmasked"], ["sources", "binaries"])
        self.assertIn("Not masked", manifest)

    def test_missing_part_is_reported_and_bad_part_refused(self):
        with tempfile.TemporaryDirectory() as d:
            scan = make_scan(d, with_data=False)
            res = pack.build_pack(scan, os.path.join(d, "o.zip"), ["report", "pseudocode"])
            self.assertEqual(res["missing"], ["pseudocode"])
            with self.assertRaises(pack.PackError):
                pack.build_pack(scan, os.path.join(d, "o2.zip"), ["everything"])

    def test_folder_must_be_empty_and_site_copy_is_found(self):
        with tempfile.TemporaryDirectory() as d:
            scan = make_scan(d, with_data=False)
            site = os.path.join(d, "scan.site", "x.example.web")
            os.makedirs(site)
            with open(os.path.join(site, "area-web.json"), "w") as f:
                f.write("{}")
            with open(os.path.join(site, "index.html"), "w") as f:
                f.write("<html></html>")
            res = pack.build_pack(scan, os.path.join(d, "out"), ["site"])
            self.assertEqual(res["parts"]["site"], 2)
            with self.assertRaises(pack.PackError):
                pack.build_pack(scan, os.path.join(d, "out"), ["site"])

    def test_cli_pack(self):
        with tempfile.TemporaryDirectory() as d:
            scan = make_scan(d)
            out, err = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                self.assertEqual(cli.main(["pack", scan, "-o", os.path.join(d, "p.zip")]), 0, err.getvalue())
                self.assertEqual(cli.main(["pack", scan]), 2)
                self.assertEqual(cli.main(["pack", os.path.join(d, "none.json"), "-o", os.path.join(d, "q.zip")]), 2)
        self.assertIn("not masked", out.getvalue())


if __name__ == "__main__":
    unittest.main()
