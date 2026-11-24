"""DOCX renderer using only the standard library (minimal WordprocessingML package)."""
from __future__ import annotations

import io
import re
import zipfile
from typing import Any, Dict, List
from xml.sax.saxutils import escape

from .model import build_blocks, finding_blocks, inline_runs

W = "http://schemas.openxmlformats.org/wordprocessingml/2006/main"
_BAD = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\ufffe\uffff]")

CONTENT_TYPES = (
    '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
    '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
    '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>'
    '<Default Extension="xml" ContentType="application/xml"/>'
    '<Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-'
    'officedocument.wordprocessingml.document.main+xml"/>'
    '<Override PartName="/word/styles.xml" ContentType="application/vnd.openxmlformats-'
    'officedocument.wordprocessingml.styles+xml"/></Types>')
ROOT_RELS = (
    '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
    '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
    '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/'
    'relationships/officeDocument" Target="word/document.xml"/></Relationships>')
DOC_RELS = (
    '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
    '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
    '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/'
    'relationships/styles" Target="styles.xml"/></Relationships>')


def _style(sid: str, name: str, rpr: str = "", ppr: str = "", based: str = "Normal") -> str:
    return ('<w:style w:type="paragraph" w:styleId="%s"><w:name w:val="%s"/><w:basedOn w:val="%s"/>'
            '<w:qFormat/>%s%s</w:style>' % (sid, name, based,
                                            "<w:pPr>%s</w:pPr>" % ppr if ppr else "",
                                            "<w:rPr>%s</w:rPr>" % rpr if rpr else ""))


STYLES = (
    '<?xml version="1.0" encoding="UTF-8" standalone="yes"?><w:styles xmlns:w="%s">'
    '<w:docDefaults><w:rPrDefault><w:rPr><w:rFonts w:ascii="Calibri" w:hAnsi="Calibri" '
    'w:cs="Calibri"/><w:sz w:val="22"/></w:rPr></w:rPrDefault><w:pPrDefault><w:pPr>'
    '<w:spacing w:after="100" w:line="264" w:lineRule="auto"/></w:pPr></w:pPrDefault>'
    '</w:docDefaults>'
    '<w:style w:type="paragraph" w:default="1" w:styleId="Normal"><w:name w:val="Normal"/>'
    '<w:qFormat/></w:style>' % W
    + _style("Title", "Title", '<w:b/><w:sz w:val="44"/>', '<w:spacing w:after="160"/>')
    + _style("Heading1", "heading 1", '<w:b/><w:sz w:val="32"/>',
             '<w:keepNext/><w:spacing w:before="320" w:after="120"/>')
    + _style("Heading2", "heading 2", '<w:b/><w:sz w:val="26"/>',
             '<w:keepNext/><w:spacing w:before="240" w:after="100"/>')
    + _style("Heading3", "heading 3", '<w:b/><w:sz w:val="23"/>',
             '<w:keepNext/><w:spacing w:before="200" w:after="80"/>')
    + _style("Code", "Code", '<w:rFonts w:ascii="Consolas" w:hAnsi="Consolas" w:cs="Consolas"/>'
             '<w:sz w:val="18"/>',
             '<w:shd w:val="clear" w:color="auto" w:fill="EEF1F4"/><w:spacing w:after="0" '
             'w:line="240" w:lineRule="auto"/><w:ind w:left="120"/>')
    + '<w:style w:type="table" w:styleId="TableGrid"><w:name w:val="Table Grid"/>'
      '<w:tblPr><w:tblBorders>'
    + "".join('<w:%s w:val="single" w:sz="4" w:space="0" w:color="BFC5CC"/>' % s
              for s in ("top", "left", "bottom", "right", "insideH", "insideV"))
    + '</w:tblBorders><w:tblCellMar><w:left w:w="80" w:type="dxa"/><w:right w:w="80" '
      'w:type="dxa"/></w:tblCellMar></w:tblPr></w:style></w:styles>')


def _t(text: str) -> str:
    return '<w:t xml:space="preserve">%s</w:t>' % escape(_BAD.sub("", text))


def _runs(text: str, bold: bool = False) -> str:
    out = []
    for seg, style in inline_runs(text):
        rpr = ""
        if bold or style == "b":
            rpr += "<w:b/>"
        if style == "c":
            rpr += ('<w:rFonts w:ascii="Consolas" w:hAnsi="Consolas" w:cs="Consolas"/>'
                    '<w:sz w:val="20"/>')
        out.append("<w:r>%s%s</w:r>" % ("<w:rPr>%s</w:rPr>" % rpr if rpr else "", _t(seg)))
    return "".join(out)


def _p(text: str, style: str = "", ppr: str = "", bold: bool = False) -> str:
    props = ('<w:pStyle w:val="%s"/>' % style if style else "") + ppr
    return "<w:p>%s%s</w:p>" % ("<w:pPr>%s</w:pPr>" % props if props else "", _runs(text, bold))


def _code(text: str) -> str:
    lines = text.split("\n") or [""]
    return "".join(
        '<w:p><w:pPr><w:pStyle w:val="Code"/></w:pPr><w:r>%s</w:r></w:p>' % _t(ln.expandtabs(4))
        for ln in lines)


def _table(header: List[str], rows: List[List[str]]) -> str:
    def cell(text: str, bold: bool) -> str:
        return "<w:tc><w:tcPr/>%s</w:tc>" % _p(text, bold=bold)

    out = ['<w:tbl><w:tblPr><w:tblStyle w:val="TableGrid"/><w:tblW w:w="5000" w:type="pct"/>'
           '</w:tblPr>']
    out.append("<w:tr>%s</w:tr>" % "".join(cell(h, True) for h in header))
    for r in rows:
        out.append("<w:tr>%s</w:tr>" % "".join(cell(c, False) for c in r))
    out.append("</w:tbl>" + _p(""))
    return "".join(out)


def _body(blocks: List[Any]) -> str:
    out: List[str] = []
    for b in blocks:
        kind = b[0]
        if kind == "finding":
            out.append(_body(finding_blocks(b[1])))
        elif kind == "title":
            out.append(_p(b[1], "Title"))
        elif kind in ("h2", "h3", "h4"):
            out.append(_p(b[1], "Heading%d" % (int(kind[1]) - 1)))
        elif kind == "p":
            out.append(_p(b[1]))
        elif kind == "lines":
            out.extend(_p(ln, ppr='<w:spacing w:after="20"/>') for ln in b[1])
        elif kind == "ul":
            out.extend(_p("• " + i, ppr='<w:ind w:left="360" w:hanging="260"/>') for i in b[1])
        elif kind == "code":
            out.append(_code(b[1]))
        elif kind == "score":
            s = b[1]
            out.append(_p("**Overall score (RE resistance): %d / 100 (grade %s)**"
                          % (s["overall"], s["grade"])))
        elif kind == "table":
            out.append(_table(b[1], b[2]))
        elif kind == "categories":
            out.append(_table(["Category", "Weight", "Score", "Findings"],
                              [[r["label"], str(r["weight"]), r["status"], str(r["findings"])]
                               for r in b[1]]))
    return "".join(out)


def render_docx(scan: Dict[str, Any], audience: str = "developer") -> bytes:
    document = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?><w:document xmlns:w="%s"><w:body>'
        '%s<w:sectPr><w:pgSz w:w="11906" w:h="16838"/><w:pgMar w:top="1134" w:right="1134" '
        'w:bottom="1134" w:left="1134" w:header="708" w:footer="708" w:gutter="0"/></w:sectPr>'
        '</w:body></w:document>' % (W, _body(build_blocks(scan, audience))))
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        for name, data in (("[Content_Types].xml", CONTENT_TYPES), ("_rels/.rels", ROOT_RELS),
                           ("word/document.xml", document), ("word/styles.xml", STYLES),
                           ("word/_rels/document.xml.rels", DOC_RELS)):
            info = zipfile.ZipInfo(name, date_time=(1980, 1, 1, 0, 0, 0))
            info.compress_type = zipfile.ZIP_DEFLATED
            z.writestr(info, data.encode("utf-8"))
    return buf.getvalue()
