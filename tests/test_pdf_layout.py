"""PDF layout: no two lines of text are drawn on top of each other, in any audience or theme. Each text call is
recorded with its box (glyph widths, font size) and every pair on a page is compared."""
import json
import os
import unittest
from unittest import mock

from area.rea_import import import_rea
from area.report import pdf as P
from area.scan import run_scan

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
EX = os.path.join(ROOT, "examples", "logic-review")


def text_boxes(scan, audience, theme):
    boxes = []
    orig = P.Page.text

    def rec(page, x, top, s, font="F1", size=10.0, color=P.INK, cs=0.0):
        if s.strip():
            boxes.append((id(page), x, top, P.text_width(s, font, size, cs), size, s))
        return orig(page, x, top, s, font, size, color, cs)
    with mock.patch.object(P.Page, "text", rec):
        P.render_pdf(scan, audience, theme)
    return boxes


def overlaps(boxes):
    pages = {}
    for b in boxes:
        pages.setdefault(b[0], []).append(b)
    out = []
    for n, bs in enumerate(pages.values(), 1):
        for i in range(len(bs)):
            for j in range(i + 1, len(bs)):
                a, b = bs[i], bs[j]
                dx = min(a[1] + a[3], b[1] + b[3]) - max(a[1], b[1])
                dy = min(a[2] + a[4], b[2] + b[4]) - max(a[2], b[2])
                if dx > 1.5 and dy > 0.3 * min(a[4], b[4]):
                    out.append("page %d: %r over %r" % (n, a[5][:40], b[5][:40]))
    return out


class PdfLayoutTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        scan = run_scan(os.path.join(EX, "target"), authorized=True, quick=True).to_dict()
        with open(os.path.join(EX, "logic-findings.json"), encoding="utf-8") as f:
            cls.scan, _ = import_rea(scan, json.load(f))      # flows, chains, notes, verdicts: every section

    def test_no_text_is_drawn_over_other_text(self):
        for audience in ("developer", "executive", "reviewer"):
            for theme in ("dark", "print"):
                with self.subTest(audience=audience, theme=theme):
                    self.assertEqual(overlaps(text_boxes(self.scan, audience, theme)), [])

    def test_reviewer_report_starts_after_the_cover(self):
        boxes = text_boxes(self.scan, "reviewer", "dark")
        cover = boxes[0][0]
        self.assertFalse(any(b[5].startswith("1. Executive summary") and b[0] == cover for b in boxes))


if __name__ == "__main__":
    unittest.main()
