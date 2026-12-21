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
        n_objs = 6 + 2 * count  # catalog, pages, four fonts, then a page and a stream per page
        xref_entries = pdf[start:].split(b"\n")[3:3 + n_objs]
        for i, line in enumerate(xref_entries, 1):
            off = int(line[:10])
            self.assertTrue(pdf[off:].startswith(b"%d 0 obj" % i), i)
        for needle in (b"(AREA)", b"(ANTI-REVERSE-ENGINEERING AUDITOR)", b"(Reverse-Engineering Resistance Report)",
                       b"(Summary)", b"(AREA-MANIFEST-001)", b"(MASVS coverage)",
                       b"(Page 2 of %d)" % count, b"(CONFIDENTIAL: contains vulnerability details)"):
            self.assertIn(needle, pdf)
        self.assertNotIn(b"(Page 1 of", pdf)  # the cover has no footer
        # parentheses and backslashes are escaped inside the string literals
        self.assertIn(b"\\(parens\\)", pdf)
        self.assertEqual(pdf, render_pdf(self.hostile))

    def test_pdf_themes_and_audiences(self):
        dark, light = render_pdf(self.scan), render_pdf(self.scan, "developer", "print")
        self.assertNotEqual(dark, light)
        navy_page = b"0.043 0.075 0.133 rg 0.00 0.00 595.28 841.89 re f"
        self.assertIn(navy_page, dark)  # the navy page background is only on the dark cover
        self.assertNotIn(navy_page, light)
        ex = render_pdf(self.scan, "executive")
        self.assertNotIn(b"(Findings)", ex)
        self.assertIn(b"(Top risks)", ex)
        self.assertIn(b"(Findings)", dark)
        self.assertLess(len(ex), len(dark))
        with self.assertRaises(ValueError):
            render_pdf(self.scan, "nobody")
        with self.assertRaises(ValueError):
            render_pdf(self.scan, "developer", "neon")

    def test_pdf_cover_shows_both_scores(self):
        pdf = render_pdf(self.scan)
        s = self.scan["score"]
        self.assertIn(("(%d)" % s["overall"]).encode(), pdf)
        self.assertIn(("(grade %s)" % s["grade"]).encode(), pdf)
        self.assertIn(b"(N/A)", pdf)  # no dependency check ran
        self.assertIn(b"(RE RESISTANCE)", pdf)
        self.assertIn(b"(DEPENDENCY RISK)", pdf)
        self.assertIn(b"(FINDINGS)", pdf)

    def test_pdf_text_metrics(self):
        from area.report.pdf import text_width, wrap
        self.assertAlmostEqual(text_width("AREA", "F2", 10), 28.33, places=2)
        self.assertAlmostEqual(text_width("AREA", "F2", 10, 2.0), 36.33, places=2)
        self.assertAlmostEqual(text_width("abc", "F3", 10), 18.0)  # Courier is 0.6 em wide
        lines = wrap("the quick brown fox jumps over the lazy dog", "F1", 10, 90)
        self.assertGreater(len(lines), 2)
        self.assertTrue(all(text_width(l, "F1", 10) <= 90 for l in lines))
        self.assertEqual(" ".join(lines), "the quick brown fox jumps over the lazy dog")
        long = wrap("x" * 200, "F1", 10, 90)
        self.assertTrue(all(text_width(l, "F1", 10) <= 90 for l in long))
        self.assertEqual("".join(long), "x" * 200)
        self.assertEqual(wrap("a\nb", "F1", 10, 90), ["a", "b"])

    def test_pdf_paginates(self):
        scan = copy.deepcopy(self.scan)
        base = scan["findings"][0]
        for i in range(40):
            f = copy.deepcopy(base)
            f["id"] = "AREA-BULK-%03d" % i
            f["evidence"]["snippet"] = "line\n" * 12
            scan["findings"].append(f)
        pdf = render_pdf(scan)
        count = int(re.search(rb"/Count (\d+)", pdf).group(1))
        self.assertGreater(count, 8)
        self.assertIn(b"(Page %d of %d)" % (count, count), pdf)
        # no text line may start below the bottom margin or above the top of the page
        positions = re.findall(rb"Tc (-?[\d.]+) (-?[\d.]+) Td", pdf)
        self.assertGreater(len(positions), 100)
        for x, y in positions:
            self.assertGreaterEqual(float(y), 20.0)
            self.assertLessEqual(float(y), 842.0)
            self.assertGreaterEqual(float(x), 0.0)
            self.assertLessEqual(float(x), 595.0)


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


class CapTextTests(unittest.TestCase):
    def test_cap_text_for_a_finding_below_the_confidence_threshold(self):
        from area.report.pdf import _cap_text

        text = _cap_text("The RE resistance score", {"cap": "high", "cap_at": 89, "cap_confident": False})
        self.assertEqual(text, "The RE resistance score is capped at 89 because of a high finding below 80% confidence.")
        self.assertIn("a confirmed high finding", _cap_text("x", {"cap": "high", "cap_at": 89, "cap_confident": True}))
