"""Markdown renderer."""
from __future__ import annotations

from typing import Any, Dict, List

from .model import build_blocks, finding_blocks


def _fence(text: str) -> str:
    return "```\n%s\n```" % text.replace("```", "'''")


def _table(header: List[str], rows: List[List[str]]) -> List[str]:
    esc = lambda s: str(s).replace("|", "\\|").replace("\n", " ")  # noqa: E731
    out = ["| " + " | ".join(esc(h) for h in header) + " |", "|" + "---|" * len(header)]
    out += ["| " + " | ".join(esc(c) for c in r) + " |" for r in rows]
    return out


def blocks_to_markdown(blocks: List[Any]) -> str:
    L: List[str] = []
    for b in blocks:
        kind = b[0]
        if kind == "finding":
            L.append(blocks_to_markdown(finding_blocks(b[1])))
            continue
        if kind == "title":
            L += ["# " + b[1], ""]
        elif kind in ("h2", "h3", "h4"):
            L += ["#" * (int(kind[1]) ) + " " + b[1], ""]
        elif kind == "p":
            L += [b[1], ""]
        elif kind == "lines":
            L += [ln + "  " for ln in b[1]] + [""]
        elif kind == "ul":
            L += ["- " + i for i in b[1]] + [""]
        elif kind == "code":
            L += [_fence(b[1]), ""]
        elif kind == "score":
            s = b[1]
            L += ["**Overall score (RE resistance): %d / 100 (grade %s)**" % (s["overall"], s["grade"]),
                  ""]
        elif kind == "table":
            L += _table(b[1], b[2]) + [""]
        elif kind == "categories":
            L += _table(["Category", "Weight", "Score", "Findings"],
                        [[r["label"], str(r["weight"]), r["status"], str(r["findings"])]
                         for r in b[1]]) + [""]
    return "\n".join(L)


def render_markdown(scan: Dict[str, Any], audience: str = "developer") -> str:
    return blocks_to_markdown(build_blocks(scan, audience)).rstrip("\n") + "\n"
