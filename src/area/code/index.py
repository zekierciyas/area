"""An index of every class and method in a JADX output folder, with a call graph.

`Index.load(root)` reads and parses the `.java` files. Rules ask it for call sites (`find_calls`), the
methods of a class, subclasses, and callers or callees. Call resolution is by name: a call is matched
to the methods with that name in the class it names, or in the caller's own class and outer classes,
or (when the receiver is a variable) to a method name that is unique enough. It can be wrong, so a
rule that depends on it says so.
"""
from __future__ import annotations

import os
from typing import Dict, Iterator, List, Optional, Set, Tuple

from .java import Call, ClassInfo, FileInfo, Method, calls_in, parse_file

MAX_FILES = 20000
MAX_FILE_BYTES = 2 * 1024 * 1024
LIBRARY_PREFIXES = (
    "android/", "androidx/", "kotlin/", "kotlinx/", "java/", "javax/", "com/google/", "com/squareup/",
    "okhttp3/", "okio/", "retrofit2/", "org/apache/", "org/bouncycastle/", "org/jetbrains/",
    "org/intellij/", "com/scottyab/", "io/reactivex/", "io/sentry/", "com/facebook/", "com/fasterxml/",
    "dagger/", "org/jmrtd/", "net/sf/scuba/", "com/airbnb/", "com/bumptech/", "org/slf4j/", "org/json/",
    "com/android/", "j$/", "io/grpc/", "io/netty/", "com/github/", "org/greenrobot/", "com/crashlytics/",
    "io/flutter/", "com/unity3d/", "com/adjust/", "com/appsflyer/", "com/amplitude/", "com/mixpanel/")


# A class name shared by more classes than this is not followed when climbing a hierarchy.
AMBIGUOUS_NAME = 4


class Index:
    def __init__(self, files: List[FileInfo]):
        self.files = files
        self.classes: List[ClassInfo] = [c for f in files for c in f.classes]
        self.methods: List[Method] = [m for c in self.classes for m in c.methods]
        self.by_name: Dict[str, List[ClassInfo]] = {}
        for c in self.classes:
            self.by_name.setdefault(c.name, []).append(c)
        self._methods_by_name: Dict[str, List[Method]] = {}
        for m in self.methods:
            self._methods_by_name.setdefault(m.name, []).append(m)
        self._callers: Optional[Dict[str, List[Tuple[Method, Call]]]] = None
        self._body: Dict[int, str] = {}
        self._arities: Dict[int, int] = {}
        self._types: Dict[Tuple[int, str], Optional[str]] = {}
        self._resolved: Dict[Tuple[int, int], List[Method]] = {}
        self._ancestors: Dict[int, Set[str]] = {}
        self._by_arity: Dict[Tuple[str, int], List[Method]] = {}

    @classmethod
    def load(cls, root: str) -> "Index":
        if os.path.isdir(os.path.join(root, "sources")):
            root = os.path.join(root, "sources")
        files: List[FileInfo] = []
        for base, dirs, names in os.walk(root):
            dirs.sort()
            for fn in sorted(names):
                if not fn.endswith(".java"):
                    continue
                fp = os.path.join(base, fn)
                if os.path.islink(fp) or os.path.getsize(fp) > MAX_FILE_BYTES:
                    continue
                with open(fp, encoding="utf-8", errors="replace") as f:
                    raw = f.read()
                files.append(parse_file(os.path.relpath(fp, root).replace(os.sep, "/"), raw))
                if len(files) >= MAX_FILES:
                    return cls(files)
        return cls(files)

    @classmethod
    def from_sources(cls, sources: Dict[str, str]) -> "Index":
        """Build from {path: java text}. For tests and small inputs."""
        return cls([parse_file(p, t) for p, t in sorted(sources.items())])

    # --- helpers for rules
    @staticmethod
    def is_library(path: str) -> bool:
        return path.startswith(LIBRARY_PREFIXES)

    def calls(self, m: Method) -> List[Call]:
        return calls_in(m.cls.file, m.body[0], m.body[1])

    def find_calls(self, name: Optional[str] = None, qual: Optional[str] = None, kind: str = "call",
                   cls_filter=None) -> Iterator[Tuple[Method, Call]]:
        for m in self.methods:
            if cls_filter and not cls_filter(m.cls):
                continue
            for c in self.calls(m):
                if c.kind != kind and kind != "any":
                    continue
                if name is not None and c.name != name:
                    continue
                if qual is not None and c.qual.split(".")[-1] != qual:
                    continue
                yield m, c

    def body_text(self, m: Method) -> str:
        t = self._body.get(id(m))
        if t is None:
            f = m.cls.file
            a, b = m.body
            t = self._body[id(m)] = f.src(a, b - 1) if b > a else ""
        return t

    def class_text(self, c: ClassInfo) -> str:
        """The bodies of every method of a class, joined."""
        return "\n".join(self.body_text(m) for m in c.methods)

    def body_calls_named(self, m: Method, *names: str) -> List[Call]:
        return [c for c in self.calls(m) if c.name in names]

    def _ancestor_names(self, c: ClassInfo) -> Set[str]:
        """Every superclass and interface name above a class, found once and kept. Obfuscated apps reuse
        short names, so one name can lead to hundreds of classes: walking them again for every call made a
        real AAB scan run for hours, and a recursive walk went past Python's limit."""
        got = self._ancestors.get(id(c))
        if got is not None:
            return got
        names: Set[str] = set()
        seen = {id(c)}
        stack = [c]
        while stack:
            cur = stack.pop()
            for s in cur.supers:
                names.add(s)
                parents = self.by_name.get(s, [])
                if len(parents) > AMBIGUOUS_NAME:
                    continue      # a short obfuscated name shared by many classes tells nothing
                for parent in parents:
                    if id(parent) not in seen:
                        seen.add(id(parent))
                        stack.append(parent)
        self._ancestors[id(c)] = names
        return names

    def is_subclass_of(self, c: ClassInfo, *supers: str) -> bool:
        names = self._ancestor_names(c)
        return any(s in names for s in supers)

    def methods_of(self, c: ClassInfo, name: str) -> List[Method]:
        return [m for m in c.methods if m.name == name]

    # --- call graph
    def _arity(self, m: Method) -> int:
        n = self._arities.get(id(m))
        if n is None:
            from .engine import param_names
            n = self._arities[id(m)] = len(param_names(m.params))
        return n

    def declared_type(self, caller: Method, name: str) -> Optional[str]:
        """The declared type of a parameter, field or local variable of the caller, by name."""
        key = (id(caller), name)
        if key not in self._types:
            self._types[key] = self._declared_type(caller, name)
        return self._types[key]

    def _declared_type(self, caller: Method, name: str) -> Optional[str]:
        import re

        for part in re.split(r",\s*(?![^<]*>)", caller.params):
            ids = re.findall(r"[A-Za-z_$][\w$.]*", part)
            if len(ids) >= 2 and ids[-1] == name:
                return ids[-2].split(".")[-1]
        c = caller.cls
        while c is not None:
            for f in c.fields:
                if f.name == name and f.type:
                    ids = re.findall(r"[A-Za-z_$][\w$.]*", f.type)
                    if ids:
                        return ids[-1].split(".")[-1]
            c = next((k for k in self.classes if c.qname.startswith(k.qname + ".") and k is not c), None)
        body = self.body_text(caller)
        m = re.search(r"\b([A-Z][\w$.]*)(?:<[^;=()]*>)?(?:\[\])*\s+%s\s*(?:=|;|,|:)" % re.escape(name), body)
        return m.group(1).split(".")[-1] if m else None

    def _candidates(self, name: str, arity: int) -> List[Method]:
        """Methods with this name and number of parameters, listed once (obfuscated names have thousands)."""
        key = (name, arity)
        got = self._by_arity.get(key)
        if got is None:
            got = self._by_arity[key] = [m for m in self._methods_by_name.get(name, []) if self._arity(m) == arity]
        return got

    def resolve(self, caller: Method, call: Call) -> List[Method]:
        key = (id(caller), call.tok)
        r = self._resolved.get(key)
        if r is None:
            r = self._resolved[key] = self._resolve(caller, call)
        return r

    def _resolve(self, caller: Method, call: Call) -> List[Method]:
        """Methods a call may reach. Matched by name and number of arguments, and by the declared type
        of the receiver when it is a variable. Obfuscated code reuses short names everywhere, so a call
        that cannot be pinned to a few candidates resolves to nothing."""
        if call.kind == "new":
            return [m for t in self.by_name.get(call.name, []) for m in t.methods
                    if m.is_ctor and self._arity(m) == len(call.args)]
        cands = self._candidates(call.name, len(call.args))
        if not cands:
            return []
        last = call.qual.split(".")[-1] if call.qual else ""
        if last and last in self.by_name:
            return [m for m in cands if m.cls.name == last]
        if not call.qual or call.qual in ("this", "super"):
            own = [m for m in cands if m.cls is caller.cls]
            if own:
                return own
            outer = [m for m in cands if caller.cls.qname.startswith(m.cls.qname + ".")]
            if outer:
                return outer
            parents = [m for m in cands if m.cls.name in caller.cls.supers]
            return parents
        if "." not in call.qual:
            t = self.declared_type(caller, call.qual)
            if t is None:
                return cands if len(cands) <= 2 else []
            if t not in self.by_name:
                return []   # a type outside the app (Context, WebView, ...)
            related = [m for m in cands if m.cls.name == t or self.is_subclass_of(self.by_name[t][0], m.cls.name)
                       or self.is_subclass_of(m.cls, t)]
            return related if len(related) <= 3 else []
        return cands if len(cands) <= 2 else []

    def callers_of(self, m: Method) -> List[Tuple[Method, Call]]:
        if self._callers is None:
            table: Dict[str, List[Tuple[Method, Call]]] = {}
            for caller in self.methods:
                for call in self.calls(caller):
                    for target in self.resolve(caller, call):
                        table.setdefault(target.key, []).append((caller, call))
            self._callers = table
        return self._callers.get(m.key, [])

    def callees_of(self, m: Method) -> List[Method]:
        seen: Dict[str, Method] = {}
        for c in self.calls(m):
            for t in self.resolve(m, c):
                seen.setdefault(t.key, t)
        return list(seen.values())

    def reachable_from(self, roots: List[Method], limit: int = 5000) -> Set[str]:
        seen: Set[str] = set()
        stack = list(roots)
        while stack and len(seen) < limit:
            m = stack.pop()
            if m.key in seen:
                continue
            seen.add(m.key)
            stack.extend(self.callees_of(m))
        return seen
