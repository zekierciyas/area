"""Rule and finding plumbing for the code analysis rules.

A rule is a function `detect(index, ctx) -> [Hit]` plus the facts that make a finding. The engine runs
every rule, keeps the worst hit as the evidence and lists the others, and rates findings in library
code (androidx, okhttp, ...) one step lower, because the app does not control that code.
"""
from __future__ import annotations

import time

import re
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Optional

from .index import Index
from .java import ClassInfo, Method

SEV_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}
SEV_DOWN = {"critical": "high", "high": "medium", "medium": "low", "low": "info", "info": "info"}
LIMIT = ("Pattern check on JADX-decompiled sources. Decompilation can be incomplete, and a match shows "
         "the code exists, not that it runs or that the input is attacker controlled.")


@dataclass
class Ctx:
    library: bool = False          # the target is a library (AAR): app-level absence rules are off
    app_package: str = ""
    exported: Optional[set] = None     # names of exported components from the manifest, None = unknown
    components: Optional[set] = None   # every component the manifest declares
    deadline: Optional[float] = None   # time.monotonic() value after which no new rule starts
    skipped: Optional[list] = None     # ids of the rules that did not run because the deadline passed


@dataclass
class Hit:
    path: str
    line: int
    snippet: str
    note: str = ""
    severity: Optional[str] = None
    confidence: Optional[float] = None
    library_code: bool = False
    flow: Optional[List[Dict[str, Any]]] = None
    label: str = ""             # the method the hit is in, shown in the "also" list


@dataclass
class Rule:
    id: str
    title: str
    severity: str
    category: str
    masvs: str
    impact: str
    fix: str
    confidence: float
    effort: str
    detect: Callable[[Index, Ctx], List[Hit]]
    attacker: str = "hours"
    limits: str = ""
    fixed_code: str = ""


def hit_at(m: Method, line: int, note: str = "", sev: Optional[str] = None,
           conf: Optional[float] = None, before: int = 0, after: int = 2) -> Hit:
    f = m.cls.file
    body = f.lines(line, before, after)
    gap = line - before - m.line      # lines between the method header and the shown lines
    if not m.name.startswith("<") and gap >= 1:
        # say which method the hit is in
        body = f.lines(m.line, 0, 0) + ("\n" if gap == 1 else "\n    ...\n") + body
    return Hit(f.path, line, body, note, sev, conf, Index.is_library(f.path))


def class_hit(c: ClassInfo, line: int, note: str = "", sev: Optional[str] = None,
              conf: Optional[float] = None) -> Hit:
    f = c.file
    return Hit(f.path, line, f.lines(line, 0, 2), note, sev, conf, Index.is_library(f.path))


def run_rules(index: Index, rules: List[Rule], ctx: Ctx,
              suppress: Optional[Dict[str, set]] = None) -> List[Dict[str, Any]]:
    """`suppress` maps a rule id to (file, line) places to leave out, where a stronger rule already
    reports the same code."""
    out: List[Dict[str, Any]] = []
    for pos, r in enumerate(rules):
        if ctx.deadline is not None and time.monotonic() > ctx.deadline:
            if ctx.skipped is not None:
                ctx.skipped.extend(x.id for x in rules[pos:])
            break
        try:
            hits = r.detect(index, ctx)
        except (IndexError, KeyError, ValueError, RecursionError):
            continue  # one broken rule never stops the others
        if suppress and r.id in suppress:
            hits = [h for h in hits if (h.path, h.line) not in suppress[r.id]]
        if not hits:
            continue
        rated = []
        for h in hits:
            sev = h.severity or r.severity
            conf = h.confidence if h.confidence is not None else r.confidence
            note = h.note
            if h.library_code:
                sev = SEV_DOWN[sev]
                conf = min(conf, 0.5)
                note = (note + " " if note else "") + "This is library code the app does not own."
            rated.append((-SEV_RANK[sev], h.library_code, h.path, h.line, sev, conf, note, h))
        rated.sort(key=lambda x: x[:4])
        seen, unique = set(), []
        for x in rated:
            if (x[2], x[3]) not in seen:
                seen.add((x[2], x[3]))
                unique.append(x)
        rated = unique
        _, _, path, line, sev, conf, note, h = rated[0]
        others = ["also: %s:%d%s (%s)" % (x[2], x[3], " " + x[7].label if x[7].label else "", x[4])
                  for x in rated[1:6]]
        if len(rated) > 6:
            others.append("(+%d more place(s))" % (len(rated) - 6))
        snippet = "\n".join([h.snippet] + others)
        out.append({
            "id": r.id, "title": r.title, "category": r.category, "severity": sev,
            "evidence": {"file": "jadx:" + path, "line": line, "snippet": snippet,
                         "limitations": (r.limits or LIMIT) + (" " + note if note else "")},
            "impact": r.impact, "fix": {"summary": r.fix, "code": r.fixed_code},
            "masvs": r.masvs, "attacker_effort": r.attacker, "effort": r.effort,
            "confidence": conf, "flow": h.flow or []})
    return out


# --- shared helpers for rules
SENSITIVE = re.compile(r"(?i)(pass(word|wd|code)?|pwd|secret|token|api[_-]?key|credential|auth|session|"
                       r"jwt|private|refresh|\botp\b|\bpin\b|seed)")
NET_HINT = re.compile(r"(?i)\b(Backend|HttpURLConnection|HttpsURLConnection|OkHttp|newCall|enqueue|"
                      r"Retrofit|URLConnection|HttpClient|Volley|execute|ApiService|RestClient)\b")


def words(name: str) -> List[str]:
    """Lower-case words of a camelCase or snake_case name: "PinGate" -> ["pin", "gate"]."""
    parts = re.findall(r"[A-Z]+(?![a-z])|[A-Z]?[a-z]+|\d+", name)
    return [p.lower() for p in parts]


def has_word(name: str, *want: str) -> bool:
    w = words(name)
    return any(x in w for x in want)


def is_sensitive(text: str) -> bool:
    return bool(SENSITIVE.search(text))


def literal(arg: str) -> Optional[str]:
    """The value of a plain string literal argument, or None."""
    m = re.fullmatch(r'"((?:[^"\\]|\\.)*)"', arg.strip())
    return m.group(1) if m else None


def number(arg: str) -> Optional[int]:
    a = arg.strip().rstrip("lL")
    try:
        return int(a, 16) if a.lower().startswith("0x") else int(a)
    except ValueError:
        return None


def param_names(params: str) -> List[str]:
    out = []
    depth, cur = 0, ""
    for ch in params + ",":
        if ch in "<([":
            depth += 1
        elif ch in ">)]":
            depth -= 1
        if ch == "," and depth == 0:
            ids = re.findall(r"[A-Za-z_$][\w$]*", cur)
            if ids:
                out.append(ids[-1])
            cur = ""
        else:
            cur += ch
    return out
