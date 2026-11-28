"""Flow rules: findings from the taint analysis, each with the path the value takes."""
from __future__ import annotations

import re
from typing import Dict, List, Set, Tuple

from .engine import Ctx, Hit, Rule
from .flow import Analysis, Policy, SinkHit, Step
from .index import Index

FLOW_LIMITS = ("Taint analysis on decompiled code. It follows values through assignments, calls and "
               "the call graph by name. It does not follow reflection, callbacks, lambdas with captured "
               "variables or fields in all cases. A path shows what the code can do, not that an "
               "attacker can reach the entry point.")


def format_flow(h: SinkHit) -> str:
    lines = ["Flow of %d step(s):" % len(h.steps)]
    for i, s in enumerate(h.steps, 1):
        lines.append("%d. %-6s %s (%s:%d)  %s" % (i, s.role, s.method, s.path.rsplit("/", 1)[-1], s.line,
                                                  s.text[:100]))
    return "\n".join(lines)


def flow_dicts(h: SinkHit) -> List[Dict[str, object]]:
    return [s.to_dict() for s in h.steps]


def _hit(h: SinkHit, note: str, sev=None, conf=None) -> Hit:
    sink = h.steps[-1]
    return Hit(h.path, h.line, format_flow(h), note, sev, conf, Index.is_library(h.path),
               flow=flow_dicts(h), label=sink.method)


def flows(ix: Index, ctx: Ctx) -> List[SinkHit]:
    """The flows of an index, computed once per index and policy (kept on the index itself)."""
    cached = getattr(ix, "_flows", None)
    key = (frozenset(ctx.exported) if ctx.exported is not None else None,
           frozenset(ctx.components) if ctx.components is not None else None)
    if cached is None or cached[0] != key:
        cached = (key, Analysis(ix, Policy(exported=ctx.exported, components=ctx.components)).run())
        ix._flows = cached
    return cached[1]


def _of(kinds: Set[str], build):
    def detect(ix: Index, ctx: Ctx) -> List[Hit]:
        out = []
        for h in flows(ix, ctx):
            if h.kind in kinds and not h.guarded:
                out.append(build(ix, h))
        return out
    return detect


def _rated(h: SinkHit, sev: str, note: str, ix: Index) -> Hit:
    conf = 0.8 if h.origin.entry else 0.55
    n = note
    if not h.origin.entry:
        n += " The source is in a helper: which component calls it was not shown."
    return _hit(h, n.strip(), sev, conf)


def webview(ix: Index, h: SinkHit) -> Hit:
    js = False
    for m in ix.methods:
        if m.cls.file.path == h.path and "setJavaScriptEnabled(true)" in ix.class_text(m.cls):
            js = True
            break
    return _rated(h, "high" if js else "medium",
                  "A URL that comes from outside is loaded into a WebView%s." % (
                      " that has JavaScript on" if js else ""), ix)


def intent(ix: Index, h: SinkHit) -> Hit:
    return _rated(h, "high", "An Intent that came in another Intent's extras is started.", ix)


def file_(ix: Index, h: SinkHit) -> Hit:
    return _rated(h, "high", "A path that comes from outside decides which file is opened or written.", ix)


def sql(ix: Index, h: SinkHit) -> Hit:
    return _rated(h, "high", "Outside data is put into an SQL statement as text.", ix)


def exec_(ix: Index, h: SinkHit) -> Hit:
    return _rated(h, "critical" if h.kind == "exec" else "high",
                  "Outside data decides which command runs or which code loads." if h.kind == "exec" else
                  "Outside data decides which class or library is loaded.", ix)


def leak(note: str, sev: str = "medium"):
    def build(ix: Index, h: SinkHit) -> Hit:
        return _hit(h, note, sev, 0.7)
    return build


RULES = [
    Rule("REA-FLOW-001", "Outside data reaches a WebView load", "medium", "exposure", "MASVS-PLATFORM-2",
         "A link, intent or web page can choose what the WebView loads. With JavaScript on, that page runs "
         "with the app's cookies and bridges.",
         "Check the scheme and host against a fixed list before loadUrl, and refuse anything else.", 0.8, "S",
         _of({"webview"}, webview), limits=FLOW_LIMITS),
    Rule("REA-FLOW-002", "Outside data decides which Intent the app starts", "high", "exposure",
         "MASVS-PLATFORM-1",
         "An app that sends the right extra makes this app start any component, including ones that are not "
         "exported (Intent redirection).",
         "Do not start Intents from extras. If you must, check the target component against a fixed list.",
         0.8, "M", _of({"intent"}, intent), limits=FLOW_LIMITS),
    Rule("REA-FLOW-003", "Outside data decides a file path", "high", "exposure", "MASVS-PLATFORM-1",
         "A path with ../ reaches files outside the intended folder (path traversal), so private files can "
         "be read or overwritten.",
         "Resolve the file, check getCanonicalPath() against the base folder, or use only the file name.",
         0.8, "S", _of({"file"}, file_), limits=FLOW_LIMITS),
    Rule("REA-FLOW-004", "Outside data is put into an SQL statement", "high", "exposure",
         "MASVS-PLATFORM-1",
         "Text built into a query lets the caller change its meaning (SQL injection) and read other rows.",
         "Use placeholders (?) and the argument array of rawQuery, never string concatenation.", 0.8, "S",
         _of({"sql"}, sql), limits=FLOW_LIMITS),
    Rule("REA-FLOW-005", "Outside data decides a command or a loaded class", "high", "exposure",
         "MASVS-CODE-4",
         "The caller runs commands or loads code of its choice inside the app's process.",
         "Do not build commands or class names from outside data. Use a fixed list.", 0.75, "M",
         _of({"exec", "code"}, exec_), limits=FLOW_LIMITS),
    Rule("REA-FLOW-006", "A secret is written to the log", "medium", "storage", "MASVS-STORAGE-2",
         "Log output can be read on a rooted device, in bug reports and by tools with log access.",
         "Do not log tokens, passwords or keys. Log a length or a hash prefix if you need a trace.", 0.7, "S",
         _of({"log"}, leak("A value that holds a secret is passed to Log or standard output.")),
         limits=FLOW_LIMITS),
    Rule("REA-FLOW-007", "A secret is stored in plain preferences", "medium", "storage", "MASVS-STORAGE-1",
         "Preference files are plain XML. A rooted device, a backup or another bug reads them.",
         "Keep tokens in EncryptedSharedPreferences or the Android Keystore.", 0.7, "M",
         _of({"prefs"}, leak("A value that holds a secret is written to SharedPreferences.")),
         limits=FLOW_LIMITS),
    Rule("REA-FLOW-008", "A secret is put on the clipboard", "medium", "storage", "MASVS-STORAGE-2",
         "Clipboard managers, other apps on older Android and cloud sync can read the clip.",
         "Do not copy secrets. If you must, mark the clip EXTRA_IS_SENSITIVE and clear it soon.", 0.7, "S",
         _of({"clipboard"}, leak("A value that holds a secret is copied to the clipboard.")),
         limits=FLOW_LIMITS),
    Rule("REA-FLOW-009", "A secret is sent in an implicit broadcast", "medium", "exposure",
         "MASVS-PLATFORM-1",
         "Any app that registers for the action receives the broadcast and its extras.",
         "Use an explicit broadcast (setPackage), a permission, or in-process messaging.", 0.7, "S",
         _of({"broadcast"}, leak("A value that holds a secret is an extra of a broadcast with no target.")),
         limits=FLOW_LIMITS),
    Rule("REA-FLOW-010", "A secret is put into a URL", "medium", "network", "MASVS-NETWORK-1",
         "URLs are logged by proxies and servers and kept in history.",
         "Send secrets in a header or the body.", 0.65, "S",
         _of({"url"}, leak("A value that holds a secret is part of a URL.")), limits=FLOW_LIMITS),
]

# heuristic one-method rules that a proven flow at the same line replaces
COVERED_BY_FLOW = {
    "REA-WEB-003": {"webview"}, "REA-IPC-002": {"intent"}, "REA-IPC-004": {"file"}, "REA-IPC-005": {"file"},
    "REA-STO-001": {"prefs"}, "REA-STO-004": {"clipboard"}, "REA-IPC-003": {"broadcast"},
}


def covered(ix: Index, ctx: Ctx) -> Dict[str, Set[Tuple[str, int]]]:
    """Per heuristic rule id, the (file, line) places a flow already judged: a proven flow replaces the
    heuristic, and a guarded one shows the check sits upstream, so the heuristic is wrong there too."""
    out: Dict[str, Set[Tuple[str, int]]] = {}
    for rid, kinds in COVERED_BY_FLOW.items():
        out[rid] = {(h.path, h.line) for h in flows(ix, ctx) if h.kind in kinds}
    return out
