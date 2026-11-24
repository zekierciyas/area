import copy
import io
import json
import os
import re
import sys
import tempfile
import unittest
import zipfile
from xml.etree import ElementTree as ET

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
sys.path.insert(0, os.path.dirname(__file__))

from area.cli import main  # noqa: E402
from area.report import (render_docx, render_html, render_markdown, render_pdf)  # noqa: E402
from area.scan import run_scan  # noqa: E402
from test_android import (AWS_KEY, BAD_MANIFEST, PLAIN_NAMES, build_axml, dex_like,  # noqa: E402
                          make_apk)

ROOT = os.path.join(os.path.dirname(__file__), "..")


def make_scan():
    d = tempfile.mkdtemp()
    apk = os.path.join(d, "app.apk")
    make_apk(apk, build_axml(BAD_MANIFEST), dex_like(PLAIN_NAMES), {"assets/c.json": AWS_KEY})
    return run_scan(apk, authorized=True).to_dict()


def with_hostile_finding(scan):
    scan = copy.deepcopy(scan)
    f = copy.deepcopy(scan["findings"][0])
    f["id"] = "AREA-TEST-001"
    f["title"] = "Title <b>bold</b> & (parens) \\ back"
    f["evidence"]["snippet"] = "<script>alert(1)</script>\n(unbalanced \\ \u00e9\u4e2d \x01"
    f["fix"]["code"] = "a = '<img src=x onerror=alert(1)>'"
    scan["findings"].append(f)
    return scan


class FormatTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.scan = make_scan()
        cls.hostile = with_hostile_finding(cls.scan)

    def test_markdown_executive_vs_developer(self):
        dev = render_markdown(self.scan)
        ex = render_markdown(self.scan, "executive")
        self.assertIn("## Findings by category", dev)
        self.assertNotIn("## Findings by category", ex)
        self.assertIn("## Top risks", ex)
        self.assertIn("## Quick wins", ex)
        self.assertNotIn("```", ex)
        with self.assertRaises(ValueError):
            render_markdown(self.scan, "nobody")

    def test_html_is_escaped_and_scriptless(self):
        h = render_html(self.hostile)
        self.assertNotIn("<script", h.lower())
        self.assertNotIn("<img", h.lower())
        self.assertNotIn("<b>bold</b>", h)
        self.assertIn("&lt;script&gt;", h)
        self.assertIn("Content-Security-Policy", h)
        self.assertIn("prefers-color-scheme:dark", h)
        self.assertIn("AREA-MANIFEST-001", h)
        self.assertIn('class="card critical"', h)
        self.assertIn("grade", h.lower())

    def test_html_wellformed(self):
        h = render_html(self.scan)
        for tag in ("main", "table", "pre", "div", "ul", "tr"):
            self.assertEqual(h.count("<%s>" % tag) + h.count("<%s " % tag), h.count("</%s>" % tag), tag)
        self.assertEqual(h.count("<pre>"), h.count("</pre>"))

    def test_docx_package(self):
        data = render_docx(self.hostile)
        self.assertEqual(data, render_docx(self.hostile))  # deterministic
        with zipfile.ZipFile(io.BytesIO(data)) as z:
            self.assertIsNone(z.testzip())
            names = set(z.namelist())
            self.assertEqual(names, {"[Content_Types].xml", "_rels/.rels", "word/document.xml",
                                     "word/styles.xml", "word/_rels/document.xml.rels"})
            for n in names:
                ET.fromstring(z.read(n))  # every part is well-formed XML
            doc = z.read("word/document.xml").decode("utf-8")
        self.assertIn("Reverse-Engineering Resistance Report", doc)
        self.assertIn("AREA-MANIFEST-001", doc)
        self.assertIn("&lt;script&gt;", doc)
        self.assertNotIn("\x01", doc)
        self.assertIn("<w:tbl>", doc)

    def test_pdf_structure(self):
        pdf = render_pdf(self.hostile)
        self.assertTrue(pdf.startswith(b"%PDF-1.4"))
        self.assertTrue(pdf.rstrip().endswith(b"%%EOF"))
        start = int(re.search(rb"startxref\n(\d+)\n", pdf).group(1))
        self.assertTrue(pdf[start:].startswith(b"xref"))
        count = int(re.search(rb"/Count (\d+)", pdf).group(1))
        n_objs = 5 + 2 * count
        xref_entries = pdf[start:].split(b"\n")[3:3 + n_objs]
        for i, line in enumerate(xref_entries, 1):
            off = int(line[:10])
            self.assertTrue(pdf[off:].startswith(b"%d 0 obj" % i), i)
        self.assertIn(b"(Reverse-Engineering Resistance Report)", pdf)
        self.assertIn(b"AREA-MANIFEST-001", pdf)
        self.assertIn(b"Page 1 of %d" % count, pdf)
        # parentheses and backslashes are escaped inside the string literals
        self.assertIn(b"\\(parens\\)", pdf)
        self.assertEqual(pdf, render_pdf(self.hostile))

    def test_pdf_paginates(self):
        scan = copy.deepcopy(self.scan)
        base = scan["findings"][0]
        for i in range(60):
            f = copy.deepcopy(base)
            f["id"] = "AREA-BULK-%03d" % i
            f["evidence"]["snippet"] = "line\n" * 12
            scan["findings"].append(f)
        pdf = render_pdf(scan)
        count = int(re.search(rb"/Count (\d+)", pdf).group(1))
        self.assertGreater(count, 5)
        self.assertIn(b"Page %d of %d" % (count, count), pdf)
        # no text line may start below the bottom margin or above the top
        positions = re.findall(rb"Tf ([\d.]+) ([\d.]+) Td", pdf)
        self.assertGreater(len(positions), 100)
        for x, y in positions:
            self.assertGreaterEqual(float(y), 20.0)
            self.assertLessEqual(float(y), 842.0)


class CliFormatTests(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.scan = os.path.join(self.d, "s.json")
        with open(self.scan, "w") as f:
            json.dump(make_scan(), f)

    def test_all_formats_write_files(self):
        for fmt, magic in (("md", b"# Reverse"), ("html", b"<!doctype html>"), ("pdf", b"%PDF"),
                           ("docx", b"PK"), ("json", b"{")):
            out = os.path.join(self.d, "r." + fmt)
            self.assertEqual(main(["report", self.scan, "-f", fmt, "-o", out]), 0, fmt)
            with open(out, "rb") as f:
                self.assertTrue(f.read().startswith(magic), fmt)

    def test_errors(self):
        self.assertEqual(main(["report", self.scan, "-f", "pdf"]), 2)
        self.assertEqual(main(["report", self.scan, "-f", "docx"]), 2)
        self.assertEqual(main(["report", self.scan, "-f", "rtf"]), 2)
        self.assertEqual(main(["report", "/no/such.json"]), 2)
        with self.assertRaises(SystemExit):
            main(["report", self.scan, "--audience", "nobody"])

    def test_executive_audience_flag(self):
        out = os.path.join(self.d, "e.md")
        self.assertEqual(main(["report", self.scan, "--audience", "executive", "-o", out]), 0)
        self.assertIn("Top risks", open(out, encoding="utf-8").read())


class SchemaTests(unittest.TestCase):
    """No jsonschema library: check required keys and enums by hand."""

    def load(self, name):
        with open(os.path.join(ROOT, "schemas", name)) as f:
            return json.load(f)

    def test_scan_output_matches_schema(self):
        schema = self.load("scan.schema.json")
        scan = make_scan()
        for key in schema["required"]:
            self.assertIn(key, scan)
        prov = schema["properties"]["provenance"]
        for key in prov["required"]:
            self.assertIn(key, scan["provenance"])
        self.assertIn(scan["provenance"]["kind"], prov["properties"]["kind"]["enum"])
        fdef = schema["$defs"]["finding"]
        cats = schema["$defs"]["category"]["enum"]
        self.assertEqual(sorted(scan["score"]["categories"]), sorted(cats))
        for f in scan["findings"]:
            for key in fdef["required"]:
                self.assertIn(key, f)
            self.assertIn(f["category"], cats)
            self.assertIn(f["severity"], fdef["properties"]["severity"]["enum"])
            self.assertIn(f["effort"], fdef["properties"]["effort"]["enum"])
            self.assertIn(f["attacker_effort"], fdef["properties"]["attacker_effort"]["enum"])
            for key in fdef["properties"]["evidence"]["required"]:
                self.assertIn(key, f["evidence"])
        for key in schema["properties"]["score"]["required"]:
            self.assertIn(key, scan["score"])

    def test_rea_schema_agrees_with_validator(self):
        from area import rea_import
        schema = self.load("rea-findings.schema.json")
        item = schema["properties"]["findings"]["items"]
        self.assertEqual(item["properties"]["id"]["pattern"], "^%s$" % rea_import.ID_RE.pattern[1:-1])
        self.assertEqual(set(item["properties"]["effort"]["enum"]), rea_import.EFFORTS)
        self.assertEqual(set(item["properties"]["attacker_effort"]["enum"]), rea_import.ATTACKER)
        self.assertEqual(set(schema["properties"]["verdicts"]["items"]["properties"]["status"]["enum"]),
                         rea_import.VERDICTS)
        self.assertEqual(set(schema["properties"]["verdicts"]["items"]["properties"]["basis"]["enum"]),
                         rea_import.BASES)


if __name__ == "__main__":
    unittest.main()
