"""Restore method names from an R8 or ProGuard mapping.txt in JADX's output.

JADX restores class names from a mapping file but leaves the method names (`a`, `b`). The rules that read
method names (isPremium, verifyOtp, isRooted) then cannot run. This pass reads the mapping and renames
method declarations in the decompiled sources, and the calls that clearly reach them, so the rules see
the original names. Only names change: nothing else in the sources is touched.
"""
from __future__ import annotations

import re
from typing import Dict, List, Optional, Tuple

from .index import Index
from .java import Method

# `    1:7:boolean check(java.lang.String):10:10 -> a`, with or without line numbers
METHOD_RE = re.compile(r"^\s+(?:\d+:\d+:)?([\w.$\[\]<>]+)\s+([\w$<>]+)\((.*?)\)(?::\d+(?::\d+)?)?\s+->\s+([\w$<>]+)\s*$")
CLASS_RE = re.compile(r"^([\w.$]+)\s+->\s+([\w.$]+):\s*$")


def simple(t: str) -> str:
    t = re.sub(r"<.*>", "", t.strip())
    arr = "[]" * t.count("[]")
    t = t.replace("[]", "")
    return t.rsplit(".", 1)[-1].rsplit("$", 1)[-1] + arr


def split_params(s: str) -> List[str]:
    out, depth, cur = [], 0, ""
    for ch in s:
        if ch == "<":
            depth += 1
        elif ch == ">":
            depth -= 1
        if ch == "," and depth == 0:
            out.append(cur)
            cur = ""
        else:
            cur += ch
    if cur.strip():
        out.append(cur)
    return out


def parse_mapping(text: str) -> Dict[str, Dict[str, object]]:
    """{original class name: {"obf": obfuscated name, "methods": [(original, param types, obfuscated)]}}."""
    classes: Dict[str, Dict[str, object]] = {}
    cur: Optional[Dict[str, object]] = None
    for line in text.split("\n"):
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        m = CLASS_RE.match(line)
        if m:
            cur = {"obf": m.group(2), "methods": []}
            classes[m.group(1)] = cur
            continue
        mm = METHOD_RE.match(line)
        if mm and cur is not None and mm.group(2) not in ("<init>", "<clinit>"):
            ptypes = tuple(simple(p) for p in split_params(mm.group(3)))
            cur["methods"].append((mm.group(2), ptypes, mm.group(4)))  # type: ignore[union-attr]
    return classes


def _decl_name_tok(m: Method) -> Optional[int]:
    """Index of the token that holds a method's name: the identifier before the `(` of its parameters."""
    toks = m.cls.file.toks
    k = m.body[0] - 2            # the token before the opening brace
    depth = 0
    while k > 0:
        v = toks[k].val
        if v == ")":
            depth += 1
        elif v == "(":
            depth -= 1
            if depth == 0:
                return k - 1 if toks[k - 1].kind == "id" else None
        k -= 1
    return None


def _param_types(m: Method) -> Tuple[str, ...]:
    out = []
    for p in split_params(m.params):
        words = re.sub(r"\bfinal\b|@\w+(\([^)]*\))?", "", p).split()
        if len(words) >= 2:
            out.append(simple(" ".join(words[:-1])))
        elif words:
            out.append(simple(words[0]))
    return tuple(out)


def restore_method_names(root: str, mapping_text: str) -> Dict[str, int]:
    """Rename method declarations and clear calls in the Java files under `root`. Returns counts."""
    mapping = parse_mapping(mapping_text)
    by_obf = {v["obf"]: v for v in mapping.values()}
    ix = Index.load(root)
    renamed: Dict[int, str] = {}            # id(Method) -> original name
    for c in ix.classes:
        entry = mapping.get(c.qname) or by_obf.get(c.qname) or by_obf.get(c.name)
        if not entry:
            continue
        for m in c.methods:
            if m.is_ctor or m.name.startswith("<"):
                continue
            have = _param_types(m)
            cands = [(o, p, b) for (o, p, b) in entry["methods"] if b == m.name and len(p) == len(have)]  # type: ignore[union-attr]
            if len(cands) > 1:
                cands = [x for x in cands if x[1] == have]
            if len(cands) == 1 and cands[0][0] != m.name:
                renamed[id(m)] = cands[0][0]
    edits: Dict[str, List[Tuple[int, int, str]]] = {}
    declared = 0
    for c in ix.classes:
        for m in c.methods:
            new = renamed.get(id(m))
            k = _decl_name_tok(m) if new else None
            if new and k is not None:
                t = c.file.toks[k]
                edits.setdefault(c.file.path, []).append((t.start, t.end, new))
                declared += 1
    called = 0
    for m in ix.methods:
        for call in ix.calls(m):
            if call.kind != "call":
                continue
            targets = ix.resolve(m, call)
            if len(targets) == 1 and id(targets[0]) in renamed:
                t = m.cls.file.toks[call.tok]
                edits.setdefault(m.cls.file.path, []).append((t.start, t.end, renamed[id(targets[0])]))
                called += 1
    import os
    files = {f.path: f for f in ix.files}
    for path, items in edits.items():
        f = files[path]
        raw = f.raw
        for start, end, new in sorted(set(items), reverse=True):
            raw = raw[:start] + new + raw[end:]
        with open(os.path.join(root, path), "w", encoding="utf-8") as fh:
            fh.write(raw)
    return {"declarations": declared, "calls": called, "files": len(edits)}
