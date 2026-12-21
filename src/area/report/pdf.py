"""PDF report with the AREA look, written by hand (standard library only).

A dark cover with the AREA wordmark and a radar, two score rings and a severity bar, then light
pages: summary with category bars, finding cards with colored severity strips and code boxes, the
MASVS table and the scope notes. `theme="print"` gives a light cover that uses little ink.

The PDF uses the built-in Helvetica and Courier fonts (WinAnsi text; other characters become "?") and
vector drawing only, so there is nothing to embed and the output is the same everywhere.
"""
from __future__ import annotations

import math
from typing import Any, Dict, List, Optional, Sequence, Tuple

from ..compliance import controls_for, matrix, uncovered_groups
from .model import CAT_TITLES, SEV_ORDER, inline_runs, plain

PAGE_W, PAGE_H = 595.28, 841.89
MX, TOP, BOTTOM = 42.0, 62.0, 52.0
CW = PAGE_W - 2 * MX  # content width
Color = Tuple[float, float, float]

NAVY: Color = (0.043, 0.075, 0.133)
NAVY_2: Color = (0.075, 0.118, 0.19)
TEAL: Color = (0.0, 0.76, 0.66)
TEAL_DIM: Color = (0.06, 0.27, 0.30)
INK: Color = (0.10, 0.13, 0.18)
GRAY: Color = (0.45, 0.50, 0.57)
LIGHT: Color = (0.955, 0.965, 0.975)
LINE: Color = (0.85, 0.87, 0.90)
WHITE: Color = (1.0, 1.0, 1.0)
CODE_BG: Color = (0.075, 0.105, 0.16)
CODE_FG: Color = (0.84, 0.89, 0.94)
SEV: Dict[str, Color] = {"critical": (0.82, 0.13, 0.33), "high": (0.93, 0.45, 0.13),
                          "medium": (0.89, 0.62, 0.05), "low": (0.20, 0.50, 0.85),
                          "info": (0.50, 0.55, 0.62)}
GOOD: Color = (0.12, 0.70, 0.45)
AMBER: Color = (0.89, 0.62, 0.05)
BAD: Color = (0.88, 0.27, 0.35)
GRADE_COLOR = {"A": GOOD, "B": GOOD, "C": AMBER, "D": BAD, "F": BAD, "N/A": GRAY}
STATUS_COLOR = {"findings": BAD, "accepted": SEV["low"], "inconclusive": AMBER, "no findings": GOOD,
                "not assessed": GRAY}

_REG = {" ": 278, "!": 278, '"': 355, "#": 556, "$": 556, "%": 889, "&": 667, "'": 191, "(": 333,
        ")": 333, "*": 389, "+": 584, ",": 278, "-": 333, ".": 278, "/": 278, ":": 278, ";": 278,
        "<": 584, "=": 584, ">": 584, "?": 556, "@": 1015, "A": 667, "B": 667, "C": 722, "D": 722,
        "E": 667, "F": 611, "G": 778, "H": 722, "I": 278, "J": 500, "K": 667, "L": 556, "M": 833,
        "N": 722, "O": 778, "P": 667, "Q": 778, "R": 722, "S": 667, "T": 611, "U": 722, "V": 667,
        "W": 944, "X": 667, "Y": 667, "Z": 611, "[": 278, "\\": 278, "]": 278, "^": 469, "_": 556,
        "`": 333, "a": 556, "b": 556, "c": 500, "d": 556, "e": 556, "f": 278, "g": 556, "h": 556,
        "i": 222, "j": 222, "k": 500, "l": 222, "m": 833, "n": 556, "o": 556, "p": 556, "q": 556,
        "r": 333, "s": 500, "t": 278, "u": 556, "v": 500, "w": 722, "x": 500, "y": 500, "z": 500,
        "{": 334, "|": 260, "}": 334, "~": 584}
_BOLD = {" ": 278, "!": 333, '"': 474, "#": 556, "$": 556, "%": 889, "&": 722, "'": 238, "(": 333,
         ")": 333, "*": 389, "+": 584, ",": 278, "-": 333, ".": 278, "/": 278, ":": 333, ";": 333,
         "<": 584, "=": 584, ">": 584, "?": 611, "@": 975, "A": 722, "B": 722, "C": 722, "D": 722,
         "E": 667, "F": 611, "G": 778, "H": 722, "I": 278, "J": 556, "K": 722, "L": 611, "M": 833,
         "N": 722, "O": 778, "P": 667, "Q": 778, "R": 722, "S": 667, "T": 611, "U": 722, "V": 667,
         "W": 944, "X": 667, "Y": 667, "Z": 611, "[": 333, "\\": 278, "]": 333, "^": 584, "_": 556,
         "`": 333, "a": 556, "b": 611, "c": 556, "d": 611, "e": 556, "f": 333, "g": 611, "h": 611,
         "i": 278, "j": 278, "k": 556, "l": 278, "m": 889, "n": 611, "o": 611, "p": 611, "q": 611,
         "r": 389, "s": 556, "t": 333, "u": 611, "v": 556, "w": 778, "x": 556, "y": 556, "z": 500,
         "{": 389, "|": 280, "}": 389, "~": 584}
for _d in (_REG, _BOLD):
    for _c in "0123456789":
        _d[_c] = 556


def text_width(s: str, font: str, size: float, cs: float = 0.0) -> float:
    if font in ("F3", "F4"):
        return len(s) * (0.6 * size + cs)
    table = _BOLD if font == "F2" else _REG
    return sum(table.get(c, 556) for c in s) * size / 1000.0 + cs * len(s)


def wrap(s: str, font: str, size: float, width: float, cs: float = 0.0) -> List[str]:
    """Greedy word wrap by real glyph widths. Words longer than a line are broken."""
    out: List[str] = []
    for para in s.split("\n"):
        line = ""
        for word in para.split(" "):
            cand = word if not line else line + " " + word
            if text_width(cand, font, size, cs) <= width:
                line = cand
                continue
            if line:
                out.append(line)
            while text_width(word, font, size, cs) > width:
                n = max(1, int(width / max(text_width("m", font, size, cs), 1)))
                while n > 1 and text_width(word[:n], font, size, cs) > width:
                    n -= 1
                out.append(word[:n])
                word = word[n:]
            line = word
        out.append(line)
    return out


def _esc(text: str) -> str:
    text = text.expandtabs(4).replace("\r", "")
    text = text.encode("cp1252", "replace").decode("cp1252")
    text = "".join(c if 32 <= ord(c) < 256 else " " for c in text)
    return text.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")


def _c(color: Color) -> str:
    return "%.3f %.3f %.3f" % color


class Page:
    """One page of drawing operations. y is measured from the top of the page."""

    def __init__(self) -> None:
        self.ops: List[str] = []

    def rect(self, x: float, top: float, w: float, h: float, fill: Optional[Color] = None,
             stroke: Optional[Color] = None, lw: float = 0.8) -> None:
        y = PAGE_H - top - h
        self.ops.append("%s%s%.2f %.2f %.2f %.2f re %s" % (
            "%s rg " % _c(fill) if fill else "", "%s RG %.2f w " % (_c(stroke), lw) if stroke else "",
            x, y, w, h, "B" if fill and stroke else "f" if fill else "S"))

    def rounded(self, x: float, top: float, w: float, h: float, r: float, fill: Optional[Color] = None,
                stroke: Optional[Color] = None, lw: float = 0.8) -> None:
        y = PAGE_H - top - h
        r = min(r, w / 2, h / 2)
        k = 0.5523 * r
        p = ["%.2f %.2f m" % (x + r, y), "%.2f %.2f l" % (x + w - r, y),
             "%.2f %.2f %.2f %.2f %.2f %.2f c" % (x + w - r + k, y, x + w, y + r - k, x + w, y + r),
             "%.2f %.2f l" % (x + w, y + h - r),
             "%.2f %.2f %.2f %.2f %.2f %.2f c" % (x + w, y + h - r + k, x + w - r + k, y + h, x + w - r, y + h),
             "%.2f %.2f l" % (x + r, y + h),
             "%.2f %.2f %.2f %.2f %.2f %.2f c" % (x + r - k, y + h, x, y + h - r + k, x, y + h - r),
             "%.2f %.2f l" % (x, y + r),
             "%.2f %.2f %.2f %.2f %.2f %.2f c h" % (x, y + r - k, x + r - k, y, x + r, y)]
        self.ops.append("%s%s%s %s" % ("%s rg " % _c(fill) if fill else "",
                                      "%s RG %.2f w " % (_c(stroke), lw) if stroke else "", " ".join(p),
                                      "B" if fill and stroke else "f" if fill else "S"))

    def line(self, x1: float, top1: float, x2: float, top2: float, color: Color, lw: float = 0.8) -> None:
        self.ops.append("%s RG %.2f w %.2f %.2f m %.2f %.2f l S" % (_c(color), lw, x1, PAGE_H - top1,
                                                                    x2, PAGE_H - top2))

    @staticmethod
    def _arc_path(cx: float, cy: float, r: float, a0: float, a1: float) -> List[str]:
        """Bezier segments for an arc, angles in degrees, counter-clockwise from +x, y up."""
        segs, span = [], a1 - a0
        n = max(1, int(math.ceil(abs(span) / 90.0)))
        step = math.radians(span / n)
        for i in range(n):
            s = math.radians(a0) + i * step
            e = s + step
            k = 4.0 / 3.0 * math.tan((e - s) / 4.0)
            x0, y0 = cx + r * math.cos(s), cy + r * math.sin(s)
            x3, y3 = cx + r * math.cos(e), cy + r * math.sin(e)
            segs.append("%.2f %.2f %.2f %.2f %.2f %.2f c" % (
                x0 - k * r * math.sin(s), y0 + k * r * math.cos(s),
                x3 + k * r * math.sin(e), y3 - k * r * math.cos(e), x3, y3))
        return segs

    def circle(self, cx: float, top: float, r: float, fill: Optional[Color] = None,
               stroke: Optional[Color] = None, lw: float = 0.8) -> None:
        cy = PAGE_H - top
        path = ["%.2f %.2f m" % (cx + r, cy)] + self._arc_path(cx, cy, r, 0, 360) + ["h"]
        self.ops.append("%s%s%s %s" % ("%s rg " % _c(fill) if fill else "",
                                      "%s RG %.2f w " % (_c(stroke), lw) if stroke else "", " ".join(path),
                                      "B" if fill and stroke else "f" if fill else "S"))

    def arc(self, cx: float, top: float, r: float, a0: float, a1: float, color: Color, lw: float) -> None:
        cy = PAGE_H - top
        path = ["%.2f %.2f m" % (cx + r * math.cos(math.radians(a0)), cy + r * math.sin(math.radians(a0)))]
        path += self._arc_path(cx, cy, r, a0, a1)
        self.ops.append("1 J %s RG %.2f w %s S 0 J" % (_c(color), lw, " ".join(path)))

    def wedge(self, cx: float, top: float, r: float, a0: float, a1: float, fill: Color) -> None:
        cy = PAGE_H - top
        path = ["%.2f %.2f m" % (cx, cy), "%.2f %.2f l" % (cx + r * math.cos(math.radians(a0)),
                                                       cy + r * math.sin(math.radians(a0)))]
        path += self._arc_path(cx, cy, r, a0, a1) + ["h"]
        self.ops.append("%s rg %s f" % (_c(fill), " ".join(path)))

    def text(self, x: float, top: float, s: str, font: str = "F1", size: float = 10.0,
             color: Color = INK, cs: float = 0.0) -> float:
        """Draw one line with its top at `top`. Returns the width."""
        base = PAGE_H - top - size * 0.78
        self.ops.append("BT /%s %.2f Tf %s rg %.2f Tc %.2f %.2f Td (%s) Tj ET" % (
            font, size, _c(color), cs, x, base, _esc(s)))
        return text_width(s, font, size, cs)


def mix(a: Color, b: Color, t: float) -> Color:
    return (a[0] + (b[0] - a[0]) * t, a[1] + (b[1] - a[1]) * t, a[2] + (b[2] - a[2]) * t)


class Doc:
    def __init__(self, theme: str):
        self.theme = theme
        self.pages: List[Page] = [Page()]
        self.top = TOP
        self.cover_pages = 1

    @property
    def page(self) -> Page:
        return self.pages[-1]

    def new_page(self) -> Page:
        self.pages.append(Page())
        self.top = TOP
        return self.page

    def need(self, h: float) -> None:
        if self.top + h > PAGE_H - BOTTOM:
            self.new_page()

    # ---- text blocks
    def para(self, text: str, size: float = 9.5, font: str = "F1", color: Color = INK, x: float = MX,
             width: float = CW, after: float = 4.0, lead: float = 1.38) -> None:
        for line in wrap(plain(text), font, size, width):
            self.need(size * lead)
            self.page.text(x, self.top, line, font, size, color)
            self.top += size * lead
        self.top += after

    def runs(self, text: str, size: float = 9.5, x: float = MX, width: float = CW, color: Color = INK,
             after: float = 4.0) -> None:
        """A paragraph where **bold** and `code` runs keep their style."""
        words: List[Tuple[str, str]] = []
        for seg, style in inline_runs(text):
            for i, w in enumerate(seg.split(" ")):
                if w:
                    words.append((w, style))
        line: List[Tuple[str, str]] = []
        cur = 0.0
        lead = size * 1.38
        space = text_width(" ", "F1", size)

        def flush() -> None:
            self.need(lead)
            px = x
            for w, st in line:
                font = "F2" if st == "b" else "F3" if st == "c" else "F1"
                px += self.page.text(px, self.top, w, font, size - (0.8 if st == "c" else 0),
                                     TEAL if st == "c" else color) + space
            self.top += lead

        for w, st in words:
            font = "F2" if st == "b" else "F3" if st == "c" else "F1"
            ww = text_width(w, font, size - (0.8 if st == "c" else 0))
            if line and cur + ww > width:
                flush()
                line, cur = [], 0.0
            line.append((w, st))
            cur += ww + space
        if line:
            flush()
        self.top += after

    def heading(self, text: str, level: int = 2) -> None:
        size = {1: 22, 2: 15, 3: 11.5}[level]
        self.need(size * 2.6)
        self.top += {1: 0, 2: 12, 3: 8}[level]
        self.page.text(MX, self.top, text, "F2", size, INK if level > 1 else NAVY)
        self.top += size * 1.25
        if level == 2:
            self.page.rect(MX, self.top, 28, 2.4, fill=TEAL)
            self.top += 9
        else:
            self.top += 3

    def code(self, text: str, max_lines: int, x: float = MX + 10, width: float = CW - 14,
             label: Optional[str] = None) -> None:
        size = 7.6
        cap = int((width - 12) / (0.6 * size))
        lines: List[str] = []
        for raw in text.expandtabs(4).split("\n"):
            lines.extend([raw[i:i + cap] for i in range(0, max(len(raw), 1), cap)] or [""])
        more = len(lines) - max_lines
        lines = lines[:max_lines] + (["... %d more line(s)" % more] if more > 0 else [])
        h = len(lines) * size * 1.35 + 10 + (11 if label else 0)
        self.need(h + 2)
        self.page.rounded(x, self.top, width, h, 3.5, fill=CODE_BG)
        t = self.top + 5
        if label:
            self.page.text(x + 6, t, label, "F3", size, TEAL)
            t += 11
        for ln in lines:
            self.page.text(x + 6, t, ln, "F3", size, CODE_FG)
            t += size * 1.35
        self.top += h + 5

    def chip(self, x: float, top: float, label: str, fill: Color, fg: Color = WHITE, size: float = 7.2,
             outline: bool = False) -> float:
        w = text_width(label, "F2", size, 0.4) + 11
        if outline:
            self.page.rounded(x, top, w, size + 7, (size + 7) / 2, stroke=fill, lw=0.8)
        else:
            self.page.rounded(x, top, w, size + 7, (size + 7) / 2, fill=fill)
        self.page.text(x + 5.5, top + 3.4, label, "F2", size, fill if outline else fg, 0.4)
        return w + 5

    def ring(self, cx: float, top: float, r: float, value: Optional[int], grade: str, lw: float,
             track: Color, big: float, label_color: Color) -> None:
        pg = self.page
        pg.circle(cx, top, r, stroke=track, lw=lw)
        color = GRADE_COLOR.get(grade, GRAY)
        if value is not None and value > 0:
            pg.arc(cx, top, r, 90, 90 - 359.9 * min(value, 100) / 100.0, color, lw)
        txt = "N/A" if value is None else str(value)
        w = text_width(txt, "F2", big)
        pg.text(cx - w / 2, top - big * 0.55, txt, "F2", big, label_color)
        if value is not None:
            sub = "grade " + grade
            pg.text(cx - text_width(sub, "F2", big * 0.30) / 2, top + big * 0.42, sub, "F2", big * 0.30, color)


def _grade_color(g: str) -> Color:
    return GRADE_COLOR.get(g, GRAY)


# ------------------------------------------------------------------- cover
def _radar(pg: Page, cx: float, top: float, r: float, theme: str) -> None:
    ring = TEAL_DIM if theme == "dark" else (0.78, 0.88, 0.88)
    for k in (1.0, 0.72, 0.46, 0.22):
        pg.circle(cx, top, r * k, stroke=ring, lw=0.9)
    pg.line(cx - r, top, cx + r, top, ring, 0.6)
    pg.line(cx, top - r, cx, top + r, ring, 0.6)
    bg = NAVY if theme == "dark" else WHITE
    peak = TEAL if theme == "dark" else (0.45, 0.80, 0.78)
    slices = 22
    for i in range(slices):  # the sweep fades out behind its leading edge
        a1 = 68.0 - i * 2.4
        pg.wedge(cx, top, r * 0.985, a1 - 2.5, a1, mix(bg, peak, (1 - i / slices) ** 1.7 * 0.55))
    pg.line(cx, top, cx + r * math.cos(math.radians(68)), top - r * math.sin(math.radians(68)), TEAL, 1.6)
    for rr, ang in ((0.62, 142), (0.38, 205), (0.84, 318)):
        bx = cx + r * rr * math.cos(math.radians(ang))
        by = top - r * rr * math.sin(math.radians(ang))
        pg.circle(bx, by, 5.5, stroke=mix(bg, TEAL, 0.45), lw=0.8)
        pg.circle(bx, by, 2.4, fill=TEAL)


def _cover(doc: Doc, scan: Dict[str, Any]) -> None:
    pg = doc.page
    dark = doc.theme == "dark"
    fg = WHITE if dark else NAVY
    sub = (0.70, 0.78, 0.86) if dark else GRAY
    prov, sc = scan["provenance"], scan["score"]
    if dark:
        pg.rect(0, 0, PAGE_W, PAGE_H, fill=NAVY)
        pg.rect(0, PAGE_H - 7, PAGE_W, 7, fill=TEAL)
    else:
        pg.rect(0, 0, PAGE_W, 7, fill=TEAL)
    _radar(pg, PAGE_W - 150, 178, 138, doc.theme)

    pg.text(MX, 70, "A R E A".replace(" ", ""), "F2", 84, fg, 22)
    pg.rect(MX, 168, 74, 5, fill=TEAL)
    pg.text(MX, 190, "ANTI-REVERSE-ENGINEERING AUDITOR", "F2", 10.5, TEAL, 3.0)
    pg.text(MX, 232, "Reverse-Engineering Resistance Report", "F2", 19, fg)

    rows = [("TARGET", prov["artifact_name"]), ("TYPE", prov["kind"]),
            ("SHA-256", prov["artifact_sha256"][:32]), ("", prov["artifact_sha256"][32:]),
            ("SCANNED", prov["scan_timestamp"][:19].replace("T", "  ") + " UTC"),
            ("MODE", prov["analysis_mode"] + (" (built-in checks + REA)" if prov["analysis_mode"] == "hybrid"
                                               else " (built-in checks only)")),
            ("TOOL", "area %s, scoring v%s" % (prov["area_version"], sc["scoring_version"]))]
    top = 290.0
    for k, v in rows:
        pg.text(MX, top + 1, k, "F2", 7.4, TEAL, 1.6)
        pg.text(MX + 76, top, v, "F3" if k in ("SHA-256", "") else "F1", 9.2, fg)
        top += 17

    # score rings
    ring_top, r = 520.0, 54.0
    track = NAVY_2 if dark else LINE
    track = (0.17, 0.23, 0.32) if dark else LINE
    dep = sc["dependencies"]
    doc.ring(MX + 70, ring_top, r, sc["overall"], sc["grade"], 11, track, 36, fg)
    doc.ring(MX + 70 + 190, ring_top, r, dep["score"], dep["grade"], 11, track, 36, fg)
    for cx, label in ((MX + 70, "RE RESISTANCE"), (MX + 260, "DEPENDENCY RISK")):
        pg.text(cx - text_width(label, "F2", 7.6, 1.6) / 2, ring_top + r + 20, label, "F2", 7.6, sub, 1.6)

    # severity bar
    fs = [f for f in scan["findings"]]
    counts = {s: sum(1 for f in fs if f["severity"] == s) for s in SEV_ORDER}
    total = sum(counts.values())
    bx, by, bw = MX, 650.0, PAGE_W - 2 * MX
    pg.text(bx, by - 22, "FINDINGS", "F2", 7.6, TEAL, 1.6)
    pg.text(bx + 62, by - 23, "%d total" % total, "F1", 9, sub)
    if total:
        x = bx
        for s in SEV_ORDER:
            if counts[s]:
                w = bw * counts[s] / total
                pg.rect(x, by, w, 9, fill=SEV[s])
                x += w
    else:
        pg.rect(bx, by, bw, 9, fill=GOOD)
    lx = bx
    for s in SEV_ORDER:
        pg.circle(lx + 3.5, by + 26, 3.5, fill=SEV[s])
        label = "%d %s" % (counts[s], s)
        lx += 12 + pg.text(lx + 12, by + 21.2, label, "F1", 8.6, sub) + 14

    note = ("Built-in static checks only. REA deep analysis was not run, so this is not a comprehensive "
            "audit." if prov["analysis_mode"] == "builtin" else
            "Hybrid analysis: built-in checks plus REA deep analysis.")
    blind = scan["score"].get("blind")
    if blind:
        note += (" Names are unreadable, so %d name-based rule(s) could not run%s." % (
            len(blind["rules"]), "; the score is capped at %d" % blind["cap"] if blind.get("applied") else ""))
    for i, line in enumerate(wrap(note, "F1", 8.6, PAGE_W - 2 * MX)):
        pg.text(MX, 704 + i * 12, line, "F1", 8.6, AMBER if (prov["analysis_mode"] == "builtin" or blind) else sub)
    pg.text(MX, PAGE_H - 46, "Generated by area", "F1", 8, sub)
    pg.text(PAGE_W - MX - text_width("CONFIDENTIAL: contains vulnerability details", "F1", 8),
            PAGE_H - 46, "CONFIDENTIAL: contains vulnerability details", "F1", 8, sub)


# ----------------------------------------------------------------- sections
def _cap_text(subject: str, s: Dict[str, Any]) -> str:
    how = "a confirmed %s finding" if s["cap_confident"] else "a %s finding below 80%% confidence"
    return "%s is capped at %d because of %s." % (subject, s["cap_at"], how % s["cap"])


def _summary(doc: Doc, scan: Dict[str, Any], audience: str) -> None:
    sc, prov = scan["score"], scan["provenance"]
    findings = scan["findings"]
    doc.new_page()
    doc.heading("Summary", 1)
    pg = doc.page
    top = doc.top + 2
    card_w, card_h = (CW - 12) / 2, 96
    dep = sc["dependencies"]
    for i, (title, val, grade, blurb) in enumerate((
            ("RE RESISTANCE", sc["overall"], sc["grade"], "How hard the target is to reverse engineer or tamper with."),
            ("DEPENDENCY RISK", dep["score"], dep["grade"],
             "Known vulnerabilities and unpinned versions in what it depends on."
             if dep["score"] is not None else "Not assessed: dependencies were not checked against OSV."))):
        x = MX + i * (card_w + 12)
        pg.rounded(x, top, card_w, card_h, 7, fill=LIGHT, stroke=LINE)
        doc.ring(x + 44, top + card_h / 2, 27, val, grade, 7, LINE, 17, INK)
        pg.text(x + 86, top + 14, title, "F2", 7.6, GRAY, 1.5)
        for j, line in enumerate(wrap(blurb, "F1", 8.2, card_w - 98)[:3]):
            pg.text(x + 86, top + 30 + j * 11, line, "F1", 8.2, INK)
        cap_src = sc if i == 0 else dep
        if cap_src.get("cap"):
            pg.text(x + 86, top + 70, "capped at %d" % cap_src["cap_at"], "F2", 7.8, AMBER)
    doc.top = top + card_h + 12

    counts = {s: sum(1 for f in findings if f["severity"] == s) for s in SEV_ORDER}
    x = MX
    for s in SEV_ORDER:
        x += doc.chip(x, doc.top, "%d %s" % (counts[s], s.upper()), SEV[s])
    doc.top += 24

    for text in ([_cap_text("The RE resistance score", sc)] if sc["cap"] else []) + (
            [_cap_text("The dependency risk score", dep)] if dep["cap"] else []):
        doc.para(text, 8.8, color=GRAY)
    if sc.get("blind"):
        from .model import blind_text
        h = 52
        doc.need(h + 6)
        pg = doc.page
        pg.rounded(MX, doc.top, CW, h, 5, fill=(1.0, 0.97, 0.90), stroke=AMBER)
        top = doc.top
        for i, ln in enumerate(wrap(plain(blind_text(sc["blind"])), "F1", 8.2, CW - 20)[:4]):
            pg.text(MX + 10, top + 7 + i * 11, ln, "F1", 8.2, (0.45, 0.32, 0.0))
        doc.top += h + 8
    if prov["analysis_mode"] == "builtin":
        h = 38
        doc.need(h + 6)
        pg = doc.page
        pg.rounded(MX, doc.top, CW, h, 5, fill=(1.0, 0.97, 0.90), stroke=AMBER)
        pg.text(MX + 10, doc.top + 7, "Analysis depth: built-in static checks only", "F2", 9, (0.55, 0.38, 0.0))
        pg.text(MX + 10, doc.top + 21, "REA deep analysis was not run, so this is not a comprehensive audit.",
                "F1", 8.6, (0.45, 0.32, 0.0))
        doc.top += h + 8

    doc.heading("Categories", 2)
    for key, c in sc["categories"].items():
        doc.need(20)
        pg = doc.page
        label = CAT_TITLES.get(key, key)
        pg.text(MX, doc.top + 1, label, "F1", 9.2, INK)
        if c["weight"] is None:  # the third-party category has its own score
            pg.text(MX + text_width(label, "F1", 9.2) + 5, doc.top + 2.6, "(dependency risk)", "F1", 7, GRAY)
        track_x, track_w = MX + 168, 220
        pg.rounded(track_x, doc.top + 2.5, track_w, 8, 4, fill=LIGHT, stroke=LINE, lw=0.5)
        if c["assessed"]:
            v = max(0, min(100, c["score"]))
            col = GOOD if v >= 80 else AMBER if v >= 60 else BAD
            if v > 0:
                pg.rounded(track_x, doc.top + 2.5, max(8, track_w * v / 100), 8, 4, fill=col)
            pg.text(track_x + track_w + 10, doc.top + 1, str(v), "F2", 9.2, col)
        else:
            state = "inconclusive" if c.get("inconclusive") else "not assessed"
            pg.text(track_x + 8, doc.top + 1.4, state, "F1", 8, GRAY)
        n = c["findings"]
        pg.text(track_x + track_w + 44, doc.top + 1.4, "%d finding%s" % (n, "" if n == 1 else "s"), "F1", 8, GRAY)
        doc.top += 19

    quick = [f for f in findings if f["effort"] == "S" and SEV_ORDER.index(f["severity"]) <= 2]
    if audience == "executive":
        risky = sorted((f for f in findings if SEV_ORDER.index(f["severity"]) <= 2 and not f.get("inconclusive")),
                       key=lambda f: (SEV_ORDER.index(f["severity"]), f["id"]))[:5]
        if risky:
            doc.heading("Top risks", 2)
            for f in risky:
                _bullet(doc, f)
    if quick:
        doc.heading("Quick wins", 2)
        doc.para("Small fixes with medium or higher severity. Do these first.", 9, color=GRAY)
        for f in sorted(quick, key=lambda f: (SEV_ORDER.index(f["severity"]), f["id"])):
            _bullet(doc, f)


def _bullet(doc: Doc, f: Dict[str, Any]) -> None:
    lines = wrap(f["title"] + ": " + f["fix"]["summary"], "F1", 9, CW - 78)
    doc.need(len(lines) * 12.4 + 5)
    pg = doc.page
    doc.chip(MX, doc.top - 1, f["severity"].upper(), SEV[f["severity"]], size=6.4)
    for j, line in enumerate(lines):
        pg.text(MX + 64, doc.top + j * 12.4, line, "F1", 9, INK)
    doc.top += len(lines) * 12.4 + 4


def _card(doc: Doc, f: Dict[str, Any]) -> None:
    ev = f["evidence"]
    sev = f["severity"] if f["severity"] in SEV else "info"
    meta_h = 14
    title_lines = wrap(f["title"], "F2", 10.2, CW - 24)
    est = (len(title_lines) * 13.5 + 12 + meta_h + 20 + 56)
    doc.need(min(est, 300))
    start_page, start_top = doc.page, doc.top
    pg = doc.page
    top = doc.top
    x0 = MX + 12
    for line in title_lines:
        pg.text(x0, doc.top + 2, line, "F2", 10.2, INK)
        doc.top += 13.5
    pg.text(x0, doc.top, f["id"], "F3", 7.8, GRAY)
    doc.top += 13
    x = x0
    x += doc.chip(x, doc.top, sev.upper(), SEV[sev])
    for label in ("%d%% confidence" % int(f["confidence"] * 100), "fix %s" % f["effort"],
                  "attacker: %s" % f["attacker_effort"]) + tuple(c.replace("MASVS-", "") for c in controls_for(f)):
        x += doc.chip(x, doc.top, label, GRAY, outline=True, size=6.8)
    doc.top += meta_h + 8
    ev_label = ev["file"] + (":%s" % ev["line"] if ev.get("line") else "")
    doc.code(ev["snippet"], 9, x=x0, width=CW - 24, label=ev_label[:92])
    if ev.get("limitations"):
        doc.para("Limitation: " + ev["limitations"], 7.8, color=GRAY, x=x0, width=CW - 24, after=3)
    doc.runs("**Impact.** " + f["impact"], 8.8, x=x0, width=CW - 24, after=2)
    doc.runs("**Fix.** " + f["fix"]["summary"], 8.8, x=x0, width=CW - 24, after=3)
    if f["fix"].get("code"):
        doc.code(f["fix"]["code"], 7, x=x0, width=CW - 24)
    # The card background goes behind everything already drawn on the page it started on.
    if doc.page is start_page:
        h = doc.top - top + 4
        bg = Page()
        bg.rounded(MX, top - 5, CW, h + 4, 6, fill=(0.985, 0.988, 0.992), stroke=LINE, lw=0.6)
        bg.rect(MX, top - 5, 4, h + 4, fill=SEV[sev])
        start_page.ops[0:0] = bg.ops
    else:  # the card runs over a page break: a colored strip on both parts
        start_page.rect(MX, top - 5, 4, PAGE_H - BOTTOM - top + 5, fill=SEV[sev])
        doc.page.rect(MX, TOP - 5, 4, doc.top - TOP + 5, fill=SEV[sev])
    doc.top += 12


def _findings(doc: Doc, scan: Dict[str, Any]) -> None:
    doc.new_page()
    doc.heading("Findings", 1)
    sc = scan["score"]
    any_found = False
    for key in sc["categories"]:
        group = sorted((f for f in scan["findings"] if f["category"] == key),
                       key=lambda f: (SEV_ORDER.index(f["severity"]), f["id"]))
        if not group:
            continue
        any_found = True
        doc.heading(CAT_TITLES.get(key, key), 2)
        for f in group:
            _card(doc, f)
    if not any_found:
        doc.para("No findings.", 10)


def _accepted(doc: Doc, scan: Dict[str, Any]) -> None:
    acc = scan.get("accepted") or []
    if not acc:
        return
    doc.heading("Accepted risks", 2)
    doc.para("Accepted through a baseline. They are not part of the scores. Review them before they expire.",
             9, color=GRAY)
    for a in acc:
        lines = wrap("%s  %s: %s (expires %s)" % (a["id"], a["title"], a["reason"], a.get("expires") or "never"),
                     "F1", 8.8, CW - 10)
        doc.need(len(lines) * 12 + 4)
        for line in lines:
            doc.page.text(MX + 6, doc.top, line, "F1", 8.8, INK)
            doc.top += 12
        doc.top += 3


def _masvs(doc: Doc, scan: Dict[str, Any]) -> None:
    doc.heading("MASVS coverage", 2)
    doc.para("OWASP MASVS v2 controls that area checks. \"No findings\" is not a pass: the checks are "
             "heuristics. Groups area does not check: %s." % ", ".join(uncovered_groups()), 9, color=GRAY)
    for r in matrix(scan):
        doc.need(17)
        pg = doc.page
        pg.text(MX, doc.top + 2, r["control"], "F3", 8.4, INK)
        doc.chip(MX + 118, doc.top - 1, r["status"].upper(), STATUS_COLOR[r["status"]], size=6.4)
        pg.text(MX + 214, doc.top + 2, ", ".join(r["findings"])[:70] or "-", "F1", 8.2, GRAY)
        doc.top += 17


def _scope(doc: Doc, scan: Dict[str, Any]) -> None:
    prov, sc = scan["provenance"], scan["score"]
    doc.heading("Scope and limitations", 2)
    items = ["Checks run: %s." % (", ".join(prov["enabled_checks"]) or "none")]
    missing = [CAT_TITLES.get(k, k) for k, c in sc["categories"].items()
               if not c["assessed"] and not c.get("inconclusive")]
    if missing:
        items.append("Not assessed: %s." % ", ".join(missing))
    unclear = [CAT_TITLES.get(k, k) for k, c in sc["categories"].items() if c.get("inconclusive")]
    if unclear:
        items.append("Inconclusive, left out of the scores: %s. See the info findings." % ", ".join(unclear))
    refuted = scan.get("refuted") or []
    if refuted:
        items.append("False positives removed after REA verification: %s." % ", ".join(
            "%s (%s)" % (r["id"], r["reason"]) for r in refuted))
    items += ["String and name heuristics can miss protections that are packed or encrypted, and can flag "
              "placeholders. Confidence is shown per finding.", "Secret values are masked in this report."]
    for it in items:
        lines = wrap(it, "F1", 9, CW - 14)
        doc.need(len(lines) * 12.4 + 4)
        doc.page.circle(MX + 3, doc.top + 5, 1.7, fill=TEAL)
        for line in lines:
            doc.page.text(MX + 14, doc.top, line, "F1", 9, INK)
            doc.top += 12.4
        doc.top += 3


def _chrome(doc: Doc, scan: Dict[str, Any]) -> None:
    """Header band and footer on every page after the cover."""
    total = len(doc.pages)
    prov = scan["provenance"]
    for i, pg in enumerate(doc.pages):
        if i < doc.cover_pages:
            continue
        pg.rect(0, 0, PAGE_W, 30, fill=NAVY)
        pg.rect(0, 30, PAGE_W, 2.2, fill=TEAL)
        pg.text(MX, 9.5, "AREA", "F2", 11, WHITE, 4.0)
        name = prov["artifact_name"]
        pg.text(PAGE_W - MX - text_width(name, "F1", 8.6), 11, name, "F1", 8.6, (0.70, 0.78, 0.86))
        pg.line(MX, PAGE_H - 38, PAGE_W - MX, PAGE_H - 38, LINE, 0.6)
        foot = "AREA  -  area %s  -  scoring v%s  -  %s" % (prov["area_version"], scan["score"]["scoring_version"],
                                                           prov["analysis_mode"])
        pg.text(MX, PAGE_H - 31, foot, "F1", 7.6, GRAY)
        pg_txt = "Page %d of %d" % (i + 1, total)
        pg.text(PAGE_W - MX - text_width(pg_txt, "F1", 7.6), PAGE_H - 31, pg_txt, "F1", 7.6, GRAY)


def _table(doc: Doc, header: List[str], rows: List[List[str]]) -> None:
    n = max(len(header), 1)
    widths = [CW / n] * n
    if n == 4 and header[0] == "#":
        widths = [18, 70, 150, CW - 238]
    size = 7.6

    def draw(cells: List[str], bold: bool) -> None:
        wrapped = [wrap(str(c), "F2" if bold else "F1", size, widths[i] - 6)[:6] or [""]
                   for i, c in enumerate(cells[:n])]
        h = max(len(w) for w in wrapped) * size * 1.3 + 5
        doc.need(h)
        if bold:
            doc.page.rect(MX, doc.top - 2, CW, h, fill=LIGHT)
        x = MX
        for i, lines in enumerate(wrapped):
            for j, ln in enumerate(lines):
                doc.page.text(x + 3, doc.top + j * size * 1.3, ln, "F2" if bold else "F1", size,
                              INK if bold else GRAY)
            x += widths[i]
        doc.top += h

    draw(header, True)
    for r in rows:
        draw(r, False)
    doc.top += 6


def _blocks(doc: Doc, blocks: Sequence[Any]) -> None:
    """Generic rendering of format-neutral blocks (the reviewer report)."""
    for i, b in enumerate(blocks):
        kind = b[0]
        nxt = blocks[i + 1][0] if i + 1 < len(blocks) else ""
        if kind in ("p", "lines", "h4") and nxt in ("table", "code"):
            doc.need(64)                                  # a label stays on the page of the table or code it introduces
        if kind == "h2":
            doc.heading(b[1], 2)
        elif kind == "h3":
            doc.heading(b[1], 3)
        elif kind == "h4":
            doc.need(40)
            doc.para(b[1], 10, "F2", INK, after=2)
        elif kind == "p":
            doc.runs(b[1], 9)
        elif kind == "lines":
            for ln in b[1]:
                doc.runs(ln, 9, after=0)
            doc.top += 4
        elif kind == "ul":
            for item in b[1]:
                doc.runs("-  " + item, 9, x=MX + 8, width=CW - 8, after=1.5)
            doc.top += 3
        elif kind == "code":
            doc.code(b[1], 14)
        elif kind == "table":
            _table(doc, b[1], b[2])


def render_pdf(scan: Dict[str, Any], audience: str = "developer", theme: str = "dark") -> bytes:
    if audience not in ("developer", "executive", "reviewer"):
        raise ValueError("audience must be developer, executive or reviewer")
    if theme not in ("dark", "print"):
        raise ValueError("theme must be dark or print")
    doc = Doc(theme)
    _cover(doc, scan)
    if audience == "reviewer":
        from .full import build_reviewer_blocks

        doc.new_page()                                    # the report starts below the cover, never on it
        _blocks(doc, build_reviewer_blocks(scan)[2:])    # the cover replaces the title and metadata
        _chrome(doc, scan)
        return _write(doc.pages)
    _summary(doc, scan, audience)
    if audience == "developer":
        _findings(doc, scan)
    _accepted(doc, scan)
    _masvs(doc, scan)
    _scope(doc, scan)
    _chrome(doc, scan)
    return _write(doc.pages)


def _write(pages: Sequence[Page]) -> bytes:
    total = len(pages)
    objs: List[bytes] = [b"<< /Type /Catalog /Pages 2 0 R >>"]
    kids = " ".join("%d 0 R" % (7 + 2 * i) for i in range(total))
    objs.append(("<< /Type /Pages /Kids [%s] /Count %d >>" % (kids, total)).encode())
    for name in ("Helvetica", "Helvetica-Bold", "Courier", "Courier-Bold"):
        objs.append(("<< /Type /Font /Subtype /Type1 /BaseFont /%s /Encoding /WinAnsiEncoding >>"
                     % name).encode())
    for i, pg in enumerate(pages):
        stream = "\n".join(op for op in pg.ops if op).encode("latin-1")
        objs.append(("<< /Type /Page /Parent 2 0 R /MediaBox [0 0 %.2f %.2f] /Resources << /Font "
                     "<< /F1 3 0 R /F2 4 0 R /F3 5 0 R /F4 6 0 R >> >> /Contents %d 0 R >>"
                     % (PAGE_W, PAGE_H, 8 + 2 * i)).encode())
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
