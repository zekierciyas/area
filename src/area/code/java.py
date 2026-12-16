"""A tokenizer and a structure parser for Java source.

`parse_file` returns a FileInfo with its classes, each with methods, fields and call sites. Comments
are blanked (their characters become spaces and newlines stay), so every token keeps its original line.
The parser is tolerant: code it does not understand is skipped, never an exception.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple

KEYWORDS_NOT_CALLS = {"if", "for", "while", "switch", "catch", "synchronized", "return", "new", "throw",
                      "super", "this", "else", "do", "try", "case", "assert", "instanceof"}
MODIFIERS = {"public", "private", "protected", "static", "final", "abstract", "native", "synchronized",
             "transient", "volatile", "strictfp", "default", "sealed"}
TOKEN_RE = re.compile(r'''
    (?P<str>"(?:[^"\\\n]|\\.)*")
  | (?P<chr>'(?:[^'\\\n]|\\.)+')
  | (?P<num>0[xX][0-9a-fA-F_]+[lL]?|\d[\d_]*\.?\d*(?:[eE][+-]?\d+)?[fFdDlL]?)
  | (?P<id>[A-Za-z_$][A-Za-z0-9_$]*)
  | (?P<p>\S)
''', re.X)


@dataclass
class Tok:
    kind: str      # id, str, chr, num, p
    val: str
    line: int
    start: int
    end: int


@dataclass
class Call:
    name: str                    # method name, or the type name for `new Type(...)`
    kind: str                    # "call" or "new"
    qual: str                    # dotted qualifier right before the name ("Cipher", "this.cipher")
    recv_call: str               # name of the call whose result is the receiver (a().b())
    args: List[str]              # source text of each argument
    line: int
    tok: int                     # index of the name token
    close: int                   # index of the closing parenthesis
    arg_toks: List[Tuple[int, int]] = field(default_factory=list)  # token range of each argument


@dataclass
class Method:
    name: str
    cls: "ClassInfo"
    params: str
    ret: str
    annotations: List[str]
    modifiers: List[str]
    line: int
    end_line: int
    body: Tuple[int, int]        # token range [start, end) inside the braces
    is_ctor: bool = False

    @property
    def key(self) -> str:
        return "%s.%s@%d" % (self.cls.qname, self.name, self.line)


@dataclass
class Field:
    name: str
    type: str
    modifiers: List[str]
    line: int
    init: Tuple[int, int]        # token range of the initializer, empty when none


@dataclass
class ClassInfo:
    name: str
    qname: str
    kind: str
    file: "FileInfo"
    extends: List[str]
    implements: List[str]
    annotations: List[str]
    line: int
    methods: List[Method] = field(default_factory=list)
    fields: List[Field] = field(default_factory=list)

    @property
    def supers(self) -> List[str]:
        return self.extends + self.implements


@dataclass
class FileInfo:
    path: str
    raw: str
    text: str
    toks: List[Tok]
    classes: List[ClassInfo] = field(default_factory=list)
    package: str = ""
    _calls: Dict[Tuple[int, int], List[Call]] = field(default_factory=dict)
    _rows: Optional[List[str]] = field(default=None, repr=False, compare=False)

    def lines(self, line: int, before: int = 0, after: int = 2) -> str:
        rows = self._rows
        if rows is None:
            rows = self._rows = self.raw.split("\n")      # once per file: this runs for every call site
        lo, hi = max(0, line - 1 - before), min(len(rows), line + after)
        return "\n".join(r.rstrip()[:170] for r in rows[lo:hi])

    def src(self, a: int, b: int) -> str:
        """Source text of tokens a..b inclusive."""
        if a > b or a < 0 or b >= len(self.toks):
            return ""
        return self.text[self.toks[a].start:self.toks[b].end]


def blank_comments(src: str) -> str:
    """Replace comments with spaces, keep strings, characters and newlines."""
    out: List[str] = []
    i, n = 0, len(src)
    while i < n:
        c = src[i]
        if c == '"':
            j = i + 1
            while j < n and src[j] != '"' and src[j] != "\n":
                j += 2 if src[j] == "\\" else 1
            out.append(src[i:j + 1])
            i = j + 1
        elif c == "'":
            j = i + 1
            while j < n and src[j] != "'" and src[j] != "\n":
                j += 2 if src[j] == "\\" else 1
            out.append(src[i:j + 1])
            i = j + 1
        elif src.startswith("//", i):
            j = src.find("\n", i)
            j = n if j < 0 else j
            out.append(" " * (j - i))
            i = j
        elif src.startswith("/*", i):
            j = src.find("*/", i + 2)
            j = n if j < 0 else j + 2
            out.append("".join(ch if ch == "\n" else " " for ch in src[i:j]))
            i = j
        else:
            out.append(c)
            i += 1
    return "".join(out)


def tokenize(text: str) -> List[Tok]:
    toks: List[Tok] = []
    line = 1
    pos = 0
    for m in TOKEN_RE.finditer(text):
        line += text.count("\n", pos, m.start())
        pos = m.start()
        kind = m.lastgroup or "p"
        toks.append(Tok(kind, m.group(), line, m.start(), m.end()))
    return toks


def _match(toks: List[Tok], i: int, open_: str, close: str) -> int:
    """Index of the token that closes the bracket at i, or len(toks)-1 when unbalanced."""
    depth = 0
    for k in range(i, len(toks)):
        t = toks[k]
        if t.kind == "p":
            if t.val == open_:
                depth += 1
            elif t.val == close:
                depth -= 1
                if depth == 0:
                    return k
    return len(toks) - 1


def _split_args(fi: FileInfo, a: int, b: int) -> List[str]:
    """Top-level comma separated argument texts between tokens a..b inclusive."""
    toks, out, depth, start = fi.toks, [], 0, a
    for k in range(a, b + 1):
        t = toks[k]
        if t.kind == "p":
            if t.val in "([{":
                depth += 1
            elif t.val in ")]}":
                depth -= 1
            elif t.val == "," and depth == 0:
                out.append(fi.src(start, k - 1).strip())
                start = k + 1
    last = fi.src(start, b).strip()
    if last or out:
        out.append(last)
    return out


def _arg_ranges(fi: FileInfo, a: int, b: int) -> List[Tuple[int, int]]:
    """Token ranges (inclusive) of the top-level arguments between tokens a..b inclusive."""
    toks, out, depth, start = fi.toks, [], 0, a
    for k in range(a, b + 1):
        t = toks[k]
        if t.kind == "p":
            if t.val in "([{":
                depth += 1
            elif t.val in ")]}":
                depth -= 1
            elif t.val == "," and depth == 0:
                out.append((start, k - 1))
                start = k + 1
    if start <= b:
        out.append((start, b))
    return out


def calls_in(fi: FileInfo, a: int, b: int) -> List[Call]:
    """Call sites and object creations between tokens a and b (exclusive end)."""
    key = (a, b)
    if key in fi._calls:
        return fi._calls[key]
    toks, out = fi.toks, []
    for k in range(a, min(b, len(toks) - 1)):
        t = toks[k]
        if t.kind != "id" or toks[k + 1].val != "(" or toks[k + 1].kind != "p":
            continue
        if t.val in KEYWORDS_NOT_CALLS and not (k > a and toks[k - 1].val == "new"):
            continue
        close = _match(toks, k + 1, "(", ")")
        args = _split_args(fi, k + 2, close - 1) if close > k + 2 else []
        ranges = _arg_ranges(fi, k + 2, close - 1) if close > k + 2 else []
        if k > a and toks[k - 1].val == "new":
            # `new a.b.Type(...)`: the type name is the last id before the parenthesis
            out.append(Call(t.val, "new", "", "", args, t.line, k, close, ranges))
            continue
        qual, recv_call = "", ""
        j = k - 1
        if j >= a and toks[j].val == ".":
            j -= 1
            if j >= a and toks[j].val == ")":
                o = j
                depth = 0
                while o >= a:
                    if toks[o].val == ")":
                        depth += 1
                    elif toks[o].val == "(":
                        depth -= 1
                        if depth == 0:
                            break
                    o -= 1
                if o - 1 >= a and toks[o - 1].kind == "id":
                    recv_call = toks[o - 1].val
            else:
                parts = []
                while j >= a and toks[j].kind == "id":
                    parts.append(toks[j].val)
                    if j - 1 >= a and toks[j - 1].val == ".":
                        j -= 2
                    else:
                        break
                qual = ".".join(reversed(parts))
        out.append(Call(t.val, "call", qual, recv_call, args, t.line, k, close, ranges))
    fi._calls[key] = out
    return out


def _annotations(toks: List[Tok], i: int, end: int) -> Tuple[List[str], int]:
    names: List[str] = []
    while i < end and toks[i].val == "@" and i + 1 < end and toks[i + 1].kind == "id" \
            and toks[i + 1].val != "interface":
        j = i + 1
        name = toks[j].val
        while j + 2 < end and toks[j + 1].val == "." and toks[j + 2].kind == "id":
            j += 2
            name = toks[j].val
        names.append(name)
        i = j + 1
        if i < end and toks[i].val == "(":
            i = _match(toks, i, "(", ")") + 1
    return names, i


def _find_class_header_end(toks: List[Tok], i: int, end: int) -> int:
    """Index of the `{` that opens a class body, starting at the name."""
    depth = 0
    for k in range(i, end):
        v = toks[k].val
        if toks[k].kind == "p":
            if v == "<":
                depth += 1
            elif v == ">":
                depth -= 1
            elif v == "{" and depth <= 0:
                return k
    return -1


def _type_names(toks: List[Tok], a: int, b: int) -> List[str]:
    return [t.val for t in toks[a:b] if t.kind == "id"]


class _Parser:
    def __init__(self, fi: FileInfo):
        self.fi = fi
        self.anon = 0

    def members(self, i: int, end: int, cls: ClassInfo) -> None:
        toks, fi = self.fi.toks, self.fi
        while i < end:
            if toks[i].val in (";", "}"):
                i += 1
                continue
            anns, i = _annotations(toks, i, end)
            start = i
            mods: List[str] = []
            while i < end and toks[i].kind == "id" and toks[i].val in MODIFIERS:
                mods.append(toks[i].val)
                i += 1
            if i >= end:
                break
            # nested class
            if toks[i].kind == "id" and toks[i].val in ("class", "interface", "enum", "record") and \
                    (toks[i - 1].val != "." if i else True):
                i = self.class_decl(i, end, cls, anns)
                continue
            if toks[i].val == "@" and toks[i + 1].val == "interface":
                i = self.class_decl(i + 1, end, cls, anns)
                continue
            # a statement: find what ends or classifies it
            j, depth = i, 0
            kind = ""
            while j < end:
                t = toks[j]
                if t.kind == "p":
                    if t.val == "(" and depth == 0:
                        kind = "method"
                        break
                    if t.val in ("=", ";") and depth == 0:
                        kind = "field"
                        break
                    if t.val == "{" and depth == 0:
                        kind = "block"
                        break
                    if t.val == "<":
                        depth += 1
                    elif t.val == ">":
                        depth = max(0, depth - 1)
                j += 1
            if kind == "method" and j > i and toks[j - 1].kind == "id":
                i = self.method_decl(start, i, j, end, cls, anns, mods)
            elif kind == "block":
                close = _match(toks, j, "{", "}")
                m = Method("<init-block>", cls, "", "", [], mods, toks[j].line, toks[close].line,
                           (j + 1, close))
                cls.methods.append(m)
                self.nested(m, j + 1, close, cls)
                i = close + 1
            elif kind == "field":
                i = self.field_decl(i, j, end, cls, mods)
            else:
                i = max(j, i + 1)

    def class_decl(self, i: int, end: int, outer: Optional[ClassInfo], anns: List[str]) -> int:
        toks, fi = self.fi.toks, self.fi
        kind = toks[i].val
        name = toks[i + 1].val if i + 1 < end and toks[i + 1].kind == "id" else "?"
        brace = _find_class_header_end(toks, i + 2, end)
        if brace < 0:
            return end
        header = toks[i + 2:brace]
        ext, impl, mode = [], [], ""
        for t in header:
            if t.kind == "id" and t.val in ("extends", "implements", "permits"):
                mode = t.val
            elif t.kind == "id" and mode == "extends":
                ext.append(t.val)
            elif t.kind == "id" and mode == "implements":
                impl.append(t.val)
        if outer is not None and outer.kind == "file":
            outer = None
        qname = (outer.qname + "." + name) if outer else (fi.package + "." + name if fi.package else name)
        c = ClassInfo(name, qname, kind, fi, ext[-1:] if ext and kind == "class" else ext, impl,
                      anns, toks[i].line)
        if kind == "interface":
            c.extends, c.implements = [], ext + impl
        fi.classes.append(c)
        close = _match(toks, brace, "{", "}")
        self.members(brace + 1, close, c)
        return close + 1

    def method_decl(self, start: int, i: int, paren: int, end: int, cls: ClassInfo,
                    anns: List[str], mods: List[str]) -> int:
        toks, fi = self.fi.toks, self.fi
        name = toks[paren - 1].val
        close = _match(toks, paren, "(", ")")
        j = close + 1
        while j < end and toks[j].val not in ("{", ";"):
            j += 1
        if j >= end or toks[j].val == ";":
            return min(j + 1, end)
        body_close = _match(toks, j, "{", "}")
        m = Method(name, cls, fi.src(paren + 1, close - 1) if close > paren + 1 else "",
                   fi.src(i, paren - 2) if paren - 2 >= i else "", anns, mods, toks[paren - 1].line,
                   toks[body_close].line, (j + 1, body_close), is_ctor=(name == cls.name and paren - 1 == i))
        cls.methods.append(m)
        self.nested(m, j + 1, body_close, cls)
        return body_close + 1

    def field_decl(self, i: int, j: int, end: int, cls: ClassInfo, mods: List[str]) -> int:
        toks = self.fi.toks
        depth, k = 0, j
        while k < end:
            t = toks[k]
            if t.kind == "p":
                if t.val in "([{":
                    depth += 1
                elif t.val in ")]}":
                    depth -= 1
                elif t.val == ";" and depth <= 0:
                    break
            k += 1
        name_i = j - 1 if toks[j].val == "=" else j - 1
        while name_i > i and toks[name_i].kind != "id":
            name_i -= 1
        if toks[name_i].kind == "id":
            init = (j + 1, k) if toks[j].val == "=" else (k, k)
            cls.fields.append(Field(toks[name_i].val, self.fi.src(i, name_i - 1) if name_i > i else "",
                                    mods, toks[name_i].line, init))
            if init[1] > init[0]:
                holder = Method("<field-init:%s>" % toks[name_i].val, cls, "", "", [], mods,
                                toks[name_i].line, toks[min(k, len(toks) - 1)].line, init)
                self.nested(holder, init[0], init[1], cls)
                cls.methods.append(holder)
        return k + 1

    def nested(self, m: Method, a: int, b: int, cls: ClassInfo) -> None:
        """Anonymous and local classes inside a method body: their methods are methods too."""
        toks = self.fi.toks
        k = a
        while k < b - 1:
            t = toks[k]
            if t.kind == "id" and t.val == "new":
                j = k + 1
                names = []
                while j < b and (toks[j].kind == "id" or toks[j].val == "."):
                    if toks[j].kind == "id":
                        names.append(toks[j].val)
                    j += 1
                if j < b and toks[j].val == "<":
                    j = _match(toks, j, "<", ">") + 1
                if j < b and toks[j].val == "(" and names:
                    close = _match(toks, j, "(", ")")
                    if close + 1 < b and toks[close + 1].val == "{":
                        self.anon += 1
                        c = ClassInfo("%s$%d" % (m.name, self.anon), "%s.%s$%d" % (
                            cls.qname, m.name, self.anon), "anonymous", self.fi, [], [names[-1]], [],
                            toks[k].line)
                        self.fi.classes.append(c)
                        end = _match(toks, close + 1, "{", "}")
                        self.members(close + 2, end, c)
                        k = end
            elif t.kind == "id" and t.val == "class" and toks[k - 1].val != "." and k + 1 < b:
                k = self.class_decl(k, b, cls, []) - 1
            k += 1


def parse_file(path: str, raw: str) -> FileInfo:
    text = blank_comments(raw)
    toks = tokenize(text)
    fi = FileInfo(path, raw, text, toks)
    m = re.search(r"\bpackage\s+([\w.]+)\s*;", text)
    fi.package = m.group(1) if m else ""
    try:
        _Parser(fi).members(0, len(toks), ClassInfo("", "", "file", fi, [], [], [], 1))
    except (IndexError, RecursionError):
        pass  # a file the parser cannot follow keeps what it found so far
    return fi
