"""Self-contained HTML renderer: no scripts, no external resources, all text escaped."""
from __future__ import annotations

from html import escape
from typing import Any, Dict, List

from ..compliance import controls_for
from .model import build_blocks, inline_runs

CSS = """
:root{--bg:#fff;--fg:#1b1f24;--muted:#5b6570;--line:#d8dde3;--card:#f6f8fa;--code:#eef1f4;
--critical:#b3261e;--high:#c2570c;--medium:#9a6b00;--low:#2f6f9f;--info:#5b6570;--ok:#1f7a4d}
@media (prefers-color-scheme:dark){:root:not([data-theme="light"]){--bg:#14171a;--fg:#e6e9ec;
--muted:#9aa5b1;--line:#2c333a;--card:#1b1f24;--code:#0f1214;--critical:#ff6b61;--high:#ff9a52;
--medium:#e2b43b;--low:#6db3e8;--info:#9aa5b1;--ok:#5ccf93}}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--fg);font:16px/1.55 system-ui,-apple-system,"Segoe UI",sans-serif}
main{max-width:920px;margin:0 auto;padding:24px 16px 64px}
h1{font-size:1.9rem;margin:0 0 8px}h2{font-size:1.35rem;margin:36px 0 12px;border-bottom:1px solid var(--line);padding-bottom:6px}
h3{font-size:1.1rem;margin:24px 0 8px}p{margin:8px 0}
code{background:var(--code);padding:1px 5px;border-radius:4px;font:0.9em ui-monospace,Menlo,Consolas,monospace;word-break:break-all}
pre{background:var(--code);border:1px solid var(--line);border-radius:6px;padding:10px 12px;overflow-x:auto;margin:8px 0}
pre code{background:none;padding:0;word-break:normal}
.meta{color:var(--muted);margin:0 0 8px}.meta div{margin:2px 0}
.score{display:flex;align-items:center;gap:20px;background:var(--card);border:1px solid var(--line);border-radius:10px;padding:16px 20px;margin:12px 0}
.score .num{font-size:3rem;font-weight:700;line-height:1}
.score.dep.bad .num{color:var(--critical)}.score.dep.warn .num{color:var(--medium)}.score .grade{font-size:1.4rem;font-weight:700}
.bars{display:grid;gap:8px;margin:12px 0}.bar{display:grid;grid-template-columns:minmax(120px,220px) 1fr 110px;gap:10px;align-items:center}
.track{height:10px;background:var(--code);border-radius:5px;overflow:hidden}.fill{height:100%;background:var(--ok)}.fill.warn{background:var(--medium)}.fill.bad{background:var(--critical)}
.na{color:var(--muted);font-style:italic}
table{width:100%;border-collapse:collapse;margin:8px 0}th,td{text-align:left;padding:6px 8px;border-bottom:1px solid var(--line)}
ul{padding-left:22px}li{margin:4px 0}
.card{background:var(--card);border:1px solid var(--line);border-left-width:5px;border-radius:8px;padding:10px 16px;margin:14px 0}
.card h4{margin:6px 0;font-size:1.02rem}.badge{display:inline-block;font-size:.75rem;font-weight:700;text-transform:uppercase;
letter-spacing:.04em;padding:1px 8px;border-radius:10px;color:#fff;margin-right:8px;vertical-align:middle}
.card.critical{border-left-color:var(--critical)}.card.critical .badge{background:var(--critical)}
.card.high{border-left-color:var(--high)}.card.high .badge{background:var(--high)}
.card.medium{border-left-color:var(--medium)}.card.medium .badge{background:var(--medium)}
.card.low{border-left-color:var(--low)}.card.low .badge{background:var(--low)}
.card.info{border-left-color:var(--info)}.card.info .badge{background:var(--info)}
.facts{color:var(--muted);font-size:.9rem}
@media (max-width:560px){.bar{grid-template-columns:1fr 90px}.bar .track{grid-column:1/-1;order:3}.score{flex-wrap:wrap}}
@media print{body{background:#fff;color:#000}.card{break-inside:avoid}}
"""


def _inline(text: str) -> str:
    out = []
    for seg, style in inline_runs(text):
        e = escape(seg)
        out.append("<strong>%s</strong>" % e if style == "b" else
                   "<code>%s</code>" % e if style == "c" else e)
    return "".join(out)


def _table(header: List[str], rows: List[List[str]]) -> str:
    head = "".join("<th>%s</th>" % escape(h) for h in header)
    body = "".join("<tr>%s</tr>" % "".join("<td>%s</td>" % _inline(c) for c in r) for r in rows)
    return "<table><thead><tr>%s</tr></thead><tbody>%s</tbody></table>" % (head, body)


def _finding(f: Dict[str, Any]) -> str:
    ev = f["evidence"]
    facts = ["Attacker effort: %s" % f["attacker_effort"], "Fix effort: %s" % f["effort"],
             "Confidence: %d%%" % int(f["confidence"] * 100)]
    controls = controls_for(f)
    if controls:
        facts.append("MASVS: %s" % ", ".join(controls))
    sev = f["severity"] if f["severity"] in ("critical", "high", "medium", "low", "info") else "info"
    parts = [
        '<div class="card %s">' % sev,
        '<h4><span class="badge">%s</span>%s <code>%s</code></h4>'
        % (escape(f["severity"]), escape(f["title"]), escape(f["id"])),
        '<div class="facts">%s</div>' % escape(" | ".join(facts)),
        "<p><strong>Evidence</strong> (<code>%s</code>):</p>" % escape(ev["file"]),
        "<pre><code>%s</code></pre>" % escape(ev["snippet"]),
    ]
    if ev.get("limitations"):
        parts.append("<p>Limitation: %s</p>" % escape(ev["limitations"]))
    parts.append("<p><strong>Impact:</strong> %s</p>" % escape(f["impact"]))
    parts.append("<p><strong>Fix:</strong> %s</p>" % escape(f["fix"]["summary"]))
    if f["fix"].get("code"):
        parts.append("<pre><code>%s</code></pre>" % escape(f["fix"]["code"]))
    parts.append("</div>")
    return "\n".join(parts)


def render_html(scan: Dict[str, Any], audience: str = "developer") -> str:
    blocks = build_blocks(scan, audience)
    body: List[str] = []
    for b in blocks:
        kind = b[0]
        if kind == "title":
            body.append("<h1>%s</h1>" % escape(b[1]))
        elif kind in ("h2", "h3", "h4"):
            body.append("<%s>%s</%s>" % (kind, _inline(b[1]), kind))
        elif kind == "p":
            body.append("<p>%s</p>" % _inline(b[1]))
        elif kind == "lines":
            body.append('<div class="meta">%s</div>' % "".join(
                "<div>%s</div>" % _inline(ln) for ln in b[1]))
        elif kind == "ul":
            body.append("<ul>%s</ul>" % "".join("<li>%s</li>" % _inline(i) for i in b[1]))
        elif kind == "code":
            body.append("<pre><code>%s</code></pre>" % escape(b[1]))
        elif kind == "score":
            s = b[1]
            d = s["deps"]
            card = ('<div class="score"><div class="num">%d</div><div><div class="grade">'
                    'Grade %s</div><div class="facts">RE resistance, out of 100, %d%% coverage</div>'
                    '</div></div>' % (s["overall"], escape(s["grade"]), s["coverage"]))
            if d["score"] is None:
                card += ('<div class="score dep"><div class="num na">-</div><div><div class="grade">'
                         'Dependency risk</div><div class="facts">%s</div></div></div>'
                         % escape(d["status"]))
            else:
                level = "" if d["score"] >= 80 else " warn" if d["score"] >= 60 else " bad"
                card += ('<div class="score dep%s"><div class="num">%d</div><div><div class="grade">'
                         'Dependency risk, grade %s</div><div class="facts">out of 100</div></div>'
                         '</div>' % (level, d["score"], escape(d["grade"])))
            body.append(card)
        elif kind == "table":
            body.append(_table(b[1], b[2]))
        elif kind == "categories":
            bars = []
            for r in b[1]:
                if r["score"] is None:
                    track = '<div class="na">%s</div>' % escape(r["status"])
                else:
                    pct = max(0, min(100, int(r["score"])))
                    level = "" if pct >= 80 else " warn" if pct >= 60 else " bad"
                    track = ('<div class="track"><div class="fill%s" style="width:%d%%"></div>'
                             '</div>' % (level, pct))
                n = r["findings"]
                bars.append('<div class="bar"><div>%s</div>%s<div class="facts">%d finding%s, '
                            'weight %s</div></div>' % (escape(r["label"]), track, n,
                                                       "" if n == 1 else "s", r["weight"]))
            body.append('<div class="bars">%s</div>' % "".join(bars))
            body.append(_table(["Category", "Weight", "Score", "Findings"],
                               [[r["label"], str(r["weight"]), r["status"], str(r["findings"])]
                                for r in b[1]]))
        elif kind == "finding":
            body.append(_finding(b[1]))
    title = "Reverse-Engineering Resistance Report"
    return ('<!doctype html>\n<html lang="en"><head><meta charset="utf-8">'
            '<meta name="viewport" content="width=device-width,initial-scale=1">'
            '<meta http-equiv="Content-Security-Policy" content="default-src \'none\'; '
            'style-src \'unsafe-inline\'">'
            '<title>%s</title><style>%s</style></head><body><main>\n%s\n</main></body></html>\n'
            % (title, CSS, "\n".join(body)))
