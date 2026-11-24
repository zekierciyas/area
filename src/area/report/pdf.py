"""PDF renderer using only the standard library.

Plain layout with the built-in Helvetica and Courier fonts (WinAnsi text; characters outside
it become '?'). For richer visuals use the HTML report and print it from a browser.
"""
from __future__ import annotations

import textwrap
from typing import Any, Dict, List, Tuple

from .model import build_blocks, finding_blocks, plain

PAGE_W, PAGE_H, MARGIN = 595.28, 841.89, 50.0
WIDTH_FACTOR = {"F1": 0.55, "F2": 0.6, "F3": 0.6}  # conservative average glyph width, in em
Item = Tuple[float, float, str, str, float, bool, float]  # x, y, text, font, size, shade, width


def _encode(text: str) -> str:
    text = text.expandtabs(4).replace("\r", "")
    text = text.encode("cp1252", "replace").decode("cp1252")
    text = "".join(c if 32 <= ord(c) < 256 else " " for c in text)
    return text.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")


class _Layout:
    def __init__(self) -> None:
        self.pages: List[List[Item]] = [[]]
        self.y = PAGE_H - MARGIN

    def max_chars(self, font: str, size: float, indent: float) -> int:
        return max(10, int((PAGE_W - 2 * MARGIN - indent) / (size * WIDTH_FACTOR[font])))

    def line(self, text: str, font: str, size: float, indent: float = 0.0, shade: bool = False,
             before: float = 0.0, after: float = 0.0, keep: float = 0.0) -> None:
        lead = size * 1.3
        if self.y - before - lead - keep < MARGIN:
            self.pages.append([])
            self.y = PAGE_H - MARGIN
            before = 0.0
        self.y -= before + lead
        self.pages[-1].append((MARGIN + indent, self.y + lead * 0.28, text, font, size, shade,
                               PAGE_W - 2 * MARGIN - indent))
        self.y -= after

    def para(self, text: str, font: str = "F1", size: float = 10.0, indent: float = 0.0,
             before: float = 0.0, after: float = 3.0, prefix: str = "", keep: float = 0.0) -> None:
        width = self.max_chars(font, size, indent)
        lines = textwrap.wrap(plain(text), width=width - len(prefix), break_long_words=True,
                              replace_whitespace=True) or [""]
        for i, ln in enumerate(lines):
            lead = prefix if i == 0 else " " * len(prefix)
            self.line(lead + ln, font, size, indent, before=before if i == 0 else 0.0,
                      after=after if i == len(lines) - 1 else 0.0, keep=keep if i == 0 else 0.0)

    def code(self, text: str) -> None:
        width = self.max_chars("F3", 8.5, 8)
        out: List[str] = []
        for raw in text.expandtabs(4).split("\n"):
            out.extend([raw[i:i + width] for i in range(0, max(len(raw), 1), width)] or [""])
        for i, ln in enumerate(out):
            self.line(ln, "F3", 8.5, indent=8, shade=True, before=3 if i == 0 else 0,
                      after=3 if i == len(out) - 1 else 0)


def _layout(blocks: List[Any], lay: _Layout) -> None:
    for b in blocks:
        kind = b[0]
        if kind == "finding":
            _layout(finding_blocks(b[1]), lay)
        elif kind == "title":
            lay.para(b[1], "F2", 20, after=8)
        elif kind == "h2":
            lay.para(b[1], "F2", 14, before=14, after=4, keep=60)
        elif kind == "h3":
            lay.para(b[1], "F2", 12, before=10, after=3, keep=50)
        elif kind == "h4":
            lay.para(b[1], "F2", 10.5, before=8, after=2, keep=50)
        elif kind == "p":
            lay.para(b[1])
        elif kind == "lines":
            for ln in b[1]:
                lay.para(ln, after=1)
        elif kind == "ul":
            for item in b[1]:
                lay.para(item, indent=8, prefix="- ")
        elif kind == "code":
            lay.code(b[1])
        elif kind == "score":
            s = b[1]
            lay.para("Overall score (RE resistance): %d / 100 (grade %s)" % (s["overall"], s["grade"]), "F2", 14,
                     before=4, after=4)
        elif kind in ("table", "categories"):
            if kind == "categories":
                header = ["Category", "Weight", "Score", "Findings"]
                rows = [[r["label"], str(r["weight"]), r["status"], str(r["findings"])]
                        for r in b[1]]
            else:
                header, rows = b[1], b[2]
            lay.para(" | ".join(header), "F2", 9.5, after=1)
            for r in rows:
                lay.para(" | ".join(r), "F1", 9.5, after=1)
            lay.para("", after=2)


def render_pdf(scan: Dict[str, Any], audience: str = "developer") -> bytes:
    lay = _Layout()
    _layout(build_blocks(scan, audience), lay)
    total = len(lay.pages)

    objs: List[bytes] = []  # object bodies; object n is objs[n-1]
    objs.append(b"<< /Type /Catalog /Pages 2 0 R >>")
    kids = " ".join("%d 0 R" % (6 + 2 * i) for i in range(total))
    objs.append(("<< /Type /Pages /Kids [%s] /Count %d >>" % (kids, total)).encode())
    for name in ("Helvetica", "Helvetica-Bold", "Courier"):
        objs.append(("<< /Type /Font /Subtype /Type1 /BaseFont /%s /Encoding /WinAnsiEncoding >>"
                     % name).encode())
    for i, items in enumerate(lay.pages):
        cmds: List[str] = []
        for x, y, text, font, size, shade, width in items:
            if shade:
                cmds.append("0.94 0.95 0.96 rg %.2f %.2f %.2f %.2f re f 0 g"
                            % (x - 3, y - size * 0.3, width + 3, size * 1.3))
            cmds.append("BT /%s %.1f Tf %.2f %.2f Td (%s) Tj ET" % (font, size, x, y,
                                                                    _encode(text)))
        cmds.append("BT /F1 8 Tf %.2f 28 Td (Page %d of %d) Tj ET" % (PAGE_W / 2 - 25, i + 1, total))
        stream = "\n".join(cmds).encode("latin-1")
        objs.append(("<< /Type /Page /Parent 2 0 R /MediaBox [0 0 %.2f %.2f] /Resources << /Font "
                     "<< /F1 3 0 R /F2 4 0 R /F3 5 0 R >> >> /Contents %d 0 R >>"
                     % (PAGE_W, PAGE_H, 7 + 2 * i)).encode())
        objs.append(b"<< /Length %d >>\nstream\n" % len(stream) + stream + b"\nendstream")

    out = bytearray(b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n")
    offsets = []
    for n, body in enumerate(objs, 1):
        offsets.append(len(out))
        out += b"%d 0 obj\n" % n + body + b"\nendobj\n"
    xref = len(out)
    out += b"xref\n0 %d\n0000000000 65535 f \n" % (len(objs) + 1)
    for off in offsets:
        out += b"%010d 00000 n \n" % off
    out += b"trailer\n<< /Size %d /Root 1 0 R >>\nstartxref\n%d\n%%%%EOF\n" % (len(objs) + 1, xref)
    return bytes(out)
