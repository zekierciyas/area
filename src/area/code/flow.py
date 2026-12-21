"""Taint tracking on decompiled Java: from where outside data or secrets enter to where they are used.

What it does, in short:
  * Sources: data an outside app or web page controls (intent extras and data, deep links, URI
    parameters, JavaScript bridge arguments, provider arguments, network responses) and secrets (a
    token or password in a variable, or returned by login()).
  * Sinks: a WebView load, starting an Intent, a file path, SQL, a command or class load; and for secrets
    a log line, the clipboard, an implicit broadcast, plain preferences or a URL.
  * Propagation inside a method: assignments, string building, calls (the result of a call is tainted
    when an argument or the receiver is, except calls that reduce the value to a number or a flag).
  * Across methods: each method gets a summary (which parameters reach which sinks and the return
    value). Summaries are computed over the call graph in a few rounds, so a path through three
    methods is found.
  * Every flow is a list of steps with file, line and code. A check in the path (a host check, a
    canonical path check, ...) removes the flow: the code is guarded.

Limits, stated in every finding: values moved through fields are followed by name only, lambdas and
anonymous classes do not see captured locals, reflection and callbacks are not followed, call resolution
is by name. A path means "the code can do this", not that an attacker reaches it.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field, replace
from typing import Dict, Iterable, List, Optional, Set, Tuple

from .index import Index
from .java import Call, FileInfo, Method, calls_in

MAX_STEPS = 8
MAX_ROUNDS = 4

EXTERNAL_CALLS = {"getData", "getDataString", "getStringExtra", "getExtras", "getStringArrayExtra",
                  "getQueryParameter", "getQueryParameters", "getPathSegments", "getLastPathSegment",
                  "getEncodedPath", "getAction", "getCharSequenceExtra", "getIntExtra",
                  "getBundleExtra", "readLine", "getInputStream", "getUrl", "getRequestLine",
                  "getNextEntry", "nextElement"}
INTENT_OBJECT_CALLS = {"getParcelableExtra", "getParcelable", "getSerializableExtra", "parseUri",
                       "getParcelableArrayExtra"}
INTENT_SOURCE_CALLS = {"getIntent"}
SENSITIVE_CALLS = {"login", "getToken", "getAccessToken", "getRefreshToken", "getPassword", "getSecret",
                   "getApiKey", "getSessionId", "getAuthToken", "authenticate", "signIn", "getCredentials"}
SENS_ID = re.compile(r"(?i)^\w*(token|password|passwd|secret|apikey|api_key|credential|privatekey|"
                     r"sessionid)\w*$")
STORE_READS = {"getString", "getStringSet"}
SENS_KEY = re.compile(r"(?i)(token|password|passwd|secret|api_?key|credential|private_?key|session_?id)")
SENS_ID_NOT = re.compile(r"(?i)tokeniz|tokentype|tokencount|tokenlen|secretary|isempty|hasToken|expire")
# calls whose result is only a size, a flag or a number: the value is not carried through
KILL = {"length", "size", "isEmpty", "equals", "equalsIgnoreCase", "hashCode", "contains", "startsWith",
        "endsWith", "matches", "compareTo", "booleanValue", "isNull", "nonNull", "intValue", "longValue",
        "isDigitsOnly", "indexOf", "getHost", "getScheme", "getPort"}
KILL_SENSITIVE = {"encrypt", "doFinal", "digest", "hash", "sha256", "wrap", "seal", "mask", "redact",
                  "encode", "getBytes_unused"}
KILL_QUAL = {"Integer", "Long", "Boolean", "Double", "Float", "Short"}   # parseInt, valueOf, ...
ADD_METHODS = {"append", "add", "put", "putExtra", "putString", "putExtras", "write", "addAll", "insert",
               "setData", "setDataAndType", "setAction", "setClassName", "setComponent", "set",
               "putParcelable", "putSerializable", "concat", "format"}
PASS_THROUGH_OBJECT = {"toString", "getPath", "parse", "getBytes", "trim", "substring", "replace",
                       "replaceAll", "toLowerCase", "toUpperCase", "valueOf", "format", "concat",
                       "split", "decode", "encode", "getEncodedPath"}
ENTRY_PARAMS = (
    # (superclass names, method names, which params; None = all)
    (("BroadcastReceiver",), {"onReceive"}, {1}),
    (("Service", "IntentService", "JobIntentService"), {"onStartCommand", "onBind", "onHandleIntent",
                                                        "onRebind", "onHandleWork"}, {0}),
    (("ContentProvider",), {"query", "insert", "update", "delete", "openFile", "openAssetFile",
                            "openTypedAssetFile", "call", "getType"}, None),
    (("Handler",), {"handleMessage"}, {0}),
    (("WebViewClient",), {"shouldOverrideUrlLoading", "shouldInterceptRequest", "onPageStarted"}, {1}),
    (("WebChromeClient",), {"onJsAlert", "onJsPrompt", "onConsoleMessage"}, None),
)
COMPONENT_BASES = ("Activity", "AppCompatActivity", "FragmentActivity", "ComponentActivity", "Service",
                   "IntentService", "JobIntentService", "BroadcastReceiver", "ContentProvider")


class _SortedCalls(list):
    """The calls of one method. Statements ask for the calls between two tokens; scanning the whole list for
    each statement made big methods quadratic, so the slice is found by bisection when the list is in
    token order (it normally is)."""

    def __init__(self, items):
        super().__init__(items)
        toks = [c.tok for c in self]
        self._toks = toks if toks == sorted(toks) else None

    def between(self, a, b):
        if self._toks is None:
            return [c for c in self if a <= c.tok <= b]
        import bisect
        return self[bisect.bisect_left(self._toks, a):bisect.bisect_right(self._toks, b)]


@dataclass(frozen=True)
class Step:
    path: str
    line: int
    method: str
    role: str       # source, call, assign, sink, return
    text: str

    def to_dict(self) -> Dict[str, object]:
        return {"file": self.path, "line": self.line, "method": self.method, "role": self.role,
                "code": self.text}


@dataclass(frozen=True)
class Origin:
    kind: str                     # external, sensitive, param
    tag: str                      # data, intent_obj, any
    steps: Tuple[Step, ...]
    param: int = -1
    entry: bool = False           # born in an exported component or a known entry point

    def with_step(self, step: Step) -> "Origin":
        if len(self.steps) >= MAX_STEPS:
            return self
        return replace(self, steps=self.steps + (step,))


@dataclass
class Spec:
    kind: str                     # webview, intent, file, sql, exec, code, log, clipboard, prefs, broadcast, url
    origin: str                   # external or sensitive
    names: Set[str]
    new: bool = False
    qual: Optional[Set[str]] = None
    args: Optional[Tuple[int, ...]] = None    # None = any argument
    tags: Optional[Set[str]] = None           # origin tags accepted (None = any)
    skip_first_if_many: bool = False


SPECS: List[Spec] = [
    Spec("webview", "external", {"loadUrl", "loadData", "loadDataWithBaseURL", "evaluateJavascript",
                                 "postUrl"}),
    Spec("intent", "external", {"startActivity", "startActivityForResult", "startService",
                                "startForegroundService", "bindService", "sendBroadcast",
                                "sendOrderedBroadcast", "startActivities"}, args=(0,),
         tags={"intent_obj"}),
    Spec("file", "external", {"File"}, new=True),
    Spec("file", "external", {"FileOutputStream", "FileInputStream", "FileWriter", "FileReader",
                              "RandomAccessFile"}, new=True, args=(0,)),
    Spec("file", "external", {"openFileOutput", "openFileInput", "getFileStreamPath"}, args=(0,)),
    Spec("sql", "external", {"rawQuery", "execSQL", "compileStatement", "rawQueryWithFactory"}, args=(0,)),
    Spec("exec", "external", {"exec"}, qual={"Runtime", "getRuntime", "runtime"}),
    Spec("exec", "external", {"ProcessBuilder"}, new=True),
    Spec("code", "external", {"DexClassLoader", "PathClassLoader", "InMemoryDexClassLoader"}, new=True),
    Spec("code", "external", {"load", "loadLibrary"}, qual={"System"}, args=(0,)),
    Spec("code", "external", {"forName", "loadClass"}, args=(0,)),
    Spec("log", "sensitive", {"d", "i", "w", "e", "v", "wtf"}, qual={"Log"}),
    Spec("log", "sensitive", {"println", "print"}, qual={"out", "err"}),
    Spec("clipboard", "sensitive", {"setPrimaryClip", "newPlainText"}),
    Spec("prefs", "sensitive", {"putString", "putStringSet"}, args=(1,)),
    Spec("broadcast", "sensitive", {"sendBroadcast", "sendStickyBroadcast"}, args=(0,)),
    Spec("url", "sensitive", {"URL", "HttpGet", "HttpPost"}, new=True, args=(0,)),
]
SINK_NAMES = {n for s in SPECS for n in s.names}
SOURCE_NAMES = EXTERNAL_CALLS | INTENT_OBJECT_CALLS | INTENT_SOURCE_CALLS | SENSITIVE_CALLS

# a check in the method that makes the flow safe, by sink kind
GUARDS = {
    "webview": re.compile(r"getHost\(|getAuthority\(|getScheme\(|isHttpsUrl\(|startsWith\(\"https?://|"
                          r"(?i:allow|whitelist|trusted)"),
    "intent": re.compile(r"getComponent\(|setComponent\(|getPackage\(|setPackage\(|resolveActivity\(|"
                         r"(?i:allow|whitelist|trusted)"),
    "file": re.compile(r"getCanonicalPath\(|getCanonicalFile\(|toRealPath\(|normalize\(|startsWith\(|"
                       r"new File\([^;]*\)\.getName\(\)|contains\(\"\.\.\""),
    "sql": re.compile(r"\bmatches\(|Pattern\.|DatabaseUtils\.sqlEscapeString|isDigitsOnly\("),
    "exec": re.compile(r"\bmatches\(|Pattern\.|(?i:allow|whitelist)"),
    "code": re.compile(r"\bmatches\(|Pattern\.|(?i:allow|whitelist)|equals\(\"[^\"]+\"\)"),
}


@dataclass
class SinkHit:
    kind: str
    path: str
    line: int
    call: str
    origin: Origin
    steps: Tuple[Step, ...]
    methods: Tuple[str, ...] = ()
    guarded: bool = False
    sink_method: str = ""

    @property
    def length(self) -> int:
        return len(self.steps)


@dataclass
class Summary:
    param_sinks: Dict[int, List[SinkHit]] = field(default_factory=dict)
    param_returns: Set[int] = field(default_factory=set)
    returns: List[Origin] = field(default_factory=list)       # non-parameter origins that are returned

    def key(self) -> Tuple:
        return (tuple(sorted((i, tuple((h.kind, h.line, h.path) for h in v))
                             for i, v in self.param_sinks.items())), tuple(sorted(self.param_returns)),
                len(self.returns))


@dataclass
class Policy:
    """What the analysis may assume about the app."""
    exported: Optional[Set[str]] = None      # simple or qualified names of exported components, or None = unknown
    components: Optional[Set[str]] = None    # every declared component


def short(m: Method) -> str:
    return "%s.%s" % (m.cls.name, m.name)


class Analysis:
    def __init__(self, ix: Index, policy: Optional[Policy] = None):
        self.ix = ix
        self.policy = policy or Policy()
        self.summaries: Dict[str, Summary] = {}
        self.hits: List[SinkHit] = []
        self._is_component: Dict[str, bool] = {}

    # ---- classification
    def component_of(self, c) -> Optional[str]:
        """Simple name of the component class this class is (or None)."""
        if c.qname in self._is_component:
            return c.name if self._is_component[c.qname] else None
        r = self.ix.is_subclass_of(c, *COMPONENT_BASES)
        self._is_component[c.qname] = r
        return c.name if r else None

    def external_allowed(self, c) -> bool:
        """Does outside input reach this class? Unknown manifest = yes. A component the manifest does not
        export = no."""
        comp = self.component_of(c)
        pol = self.policy
        if comp is None or pol.exported is None:
            return True
        return comp in pol.exported or c.qname in pol.exported or c.name in pol.exported

    def entry_params(self, m: Method) -> Set[int]:
        """Parameter indexes of m that outside input fills, from the method's role."""
        c = m.cls
        out: Set[int] = set()
        if "JavascriptInterface" in m.annotations:
            return set(range(len(self.ix_params(m))))
        for supers, names, which in ENTRY_PARAMS:
            if m.name in names and self.ix.is_subclass_of(c, *supers):
                n = len(self.ix_params(m))
                out |= set(range(n)) if which is None else {i for i in which if i < n}
        if out and not self.external_allowed(c):
            return set()
        return out

    @staticmethod
    def ix_params(m: Method) -> List[str]:
        from .engine import param_names
        return param_names(m.params)

    # ---- one method
    def run_method(self, m: Method, summary_mode: bool) -> Tuple[List[SinkHit], Summary]:
        fi = m.cls.file
        toks = fi.toks
        a, b = m.body
        mname = short(m)
        env: Dict[str, List[Origin]] = {}
        params = self.ix_params(m)
        entry = set() if summary_mode else self.entry_params(m)
        for i, p in enumerate(params):
            if summary_mode:
                env[p] = [Origin("param", "any", (Step(fi.path, m.line, mname, "source",
                                                       "parameter %s of %s" % (p, m.name)),), param=i)]
            elif i in entry:
                env[p] = [Origin("external", "data", (Step(fi.path, m.line, mname, "source",
                                                           "%s parameter %s is filled by another app or page"
                                                           % (m.name, p)),), entry=True)]
            elif SENS_ID.match(p) and not SENS_ID_NOT.search(p):
                env[p] = [Origin("sensitive", "data", (Step(fi.path, m.line, mname, "source",
                                                            "parameter %s holds a secret" % p),))]
        hits: Dict[Tuple[str, int, int], SinkHit] = {}
        summary = Summary()
        guard_text = self.ix.body_text(m)
        calls = _SortedCalls(calls_in(fi, a, b))
        stmts = self.statements(fi, a, b)
        ext_ok = self.external_allowed(m.cls)
        is_comp = self.component_of(m.cls) is not None

        def line_text(line: int) -> str:
            return fi.lines(line, 0, 0).strip()[:140]

        def kill_spans(x: int, y: int) -> List[Tuple[int, int]]:
            spans = []
            for c in calls:
                if not (x <= c.tok <= y):
                    continue
                if c.name in KILL or (c.kind == "call" and c.qual.split(".")[-1] in KILL_QUAL):
                    spans.append((self.expr_start(fi, c, x), c.close))
            return spans

        def eval_expr(x: int, y: int, sensitive_only_kill: bool = True) -> List[Origin]:
            if x > y:
                return []
            out: List[Origin] = []
            dead = kill_spans(x, y)
            sens_dead = [(self.expr_start(fi, c, x), c.close) for c in calls
                         if x <= c.tok <= y and c.name in KILL_SENSITIVE]
            k = x
            while k <= y:
                if any(s <= k <= e for s, e in dead):
                    k += 1
                    continue
                t = toks[k]
                if t.kind == "id":
                    is_call = k + 1 < len(toks) and toks[k + 1].val == "(" and toks[k + 1].kind == "p"
                    prev = toks[k - 1].val if k > x else ""
                    in_sens_dead = any(s <= k <= e for s, e in sens_dead)
                    if is_call:
                        got = self.call_origins(t, k, fi, m, mname, summary_mode, ext_ok, is_comp,
                                                env, calls, line_text)
                        out.extend(o for o in got if not (o.kind == "sensitive" and in_sens_dead))
                    elif prev != "." or (k - 2 >= x and toks[k - 2].val == "this"):
                        for o in env.get(t.val, []):
                            if o.kind == "sensitive" and in_sens_dead:
                                continue
                            out.append(o)
                        if t.val not in env and not summary_mode and SENS_ID.match(t.val) and \
                                not SENS_ID_NOT.search(t.val) and not in_sens_dead and \
                                t.val[:1].islower() and not (k + 1 < len(toks) and toks[k + 1].val == "="
                                                             and toks[k + 2].val != "="):
                            out.append(Origin("sensitive", "data", (Step(
                                fi.path, t.line, mname, "source", "secret value %s: %s" % (
                                    t.val, line_text(t.line))),)))
                        elif t.val not in env and (m.cls.qname, t.val) in self.field_taint:
                            out.extend(self.field_taint[(m.cls.qname, t.val)])
                k += 1
            return dedupe(out)

        for _pass in range(2):
            for sa, sb in stmts:
                self.statement(fi, m, mname, sa, sb, env, eval_expr, summary, calls, hits,
                               summary_mode, line_text, guard_text, _pass == 1)
        sh = list(hits.values())
        if summary_mode:
            for h in sh:
                if h.origin.kind == "param":
                    summary.param_sinks.setdefault(h.origin.param, []).append(h)
        return sh, summary

    field_taint: Dict[Tuple[str, str], List[Origin]] = {}

    @staticmethod
    def expr_start(fi: FileInfo, c: Call, floor: int) -> int:
        """Token index where the receiver of a call starts (best effort)."""
        k = c.tok
        toks = fi.toks
        while k - 1 >= floor and toks[k - 1].val == ".":
            k -= 2
            if k >= floor and toks[k].val == ")":
                depth = 0
                while k >= floor:
                    if toks[k].val == ")":
                        depth += 1
                    elif toks[k].val == "(":
                        depth -= 1
                        if depth == 0:
                            k -= 1
                            break
                    k -= 1
            if k < floor:
                return floor
        return max(floor, k)

    @staticmethod
    def statements(fi: FileInfo, a: int, b: int) -> List[Tuple[int, int]]:
        out, start, toks = [], a, fi.toks
        for k in range(a, b):
            if toks[k].kind == "p" and toks[k].val in (";", "{", "}"):
                if k > start:
                    out.append((start, k - 1))
                start = k + 1
        if b > start:
            out.append((start, b - 1))
        return out

    def call_origins(self, t, k, fi, m, mname, summary_mode, ext_ok, is_comp, env, calls, line_text):
        """Origins a call produces on its own: a source, or the carried value of its receiver/arguments."""
        name = t.val
        out: List[Origin] = []
        step = lambda role, text: Step(fi.path, t.line, mname, role, text)  # noqa: E731
        c = next((x for x in calls if x.tok == k), None)
        if not summary_mode:
            if name in INTENT_SOURCE_CALLS and ext_ok:
                out.append(Origin("external", "data", (step("source", "incoming Intent: " + line_text(t.line)),),
                                  entry=self.component_of(m.cls) is not None))
            elif name in EXTERNAL_CALLS and ext_ok and name not in ("getAction",):
                out.append(Origin("external", "data", (step("source", "outside data: " + line_text(t.line)),),
                                  entry=self.component_of(m.cls) is not None))
            elif name in INTENT_OBJECT_CALLS and ext_ok:
                out.append(Origin("external", "intent_obj", (step("source", "Intent taken from extras: "
                                                                   + line_text(t.line)),),
                                  entry=self.component_of(m.cls) is not None))
            elif name in SENSITIVE_CALLS:
                out.append(Origin("sensitive", "data", (step("source", "secret returned by %s(): %s" % (
                    name, line_text(t.line))),)))
            elif name in STORE_READS and c is not None and c.arg_toks and self.secret_key(fi, c):
                out.append(Origin("sensitive", "data", (step("source", "secret read back from storage: "
                                                             + line_text(t.line)),)))
        if c is None:
            return out
        # a call carries the value of its receiver and arguments, unless it is a known reducer
        carried: List[Origin] = []
        for (x, y) in c.arg_toks:
            carried.extend(self.eval_range(fi, x, y, env, m, mname, summary_mode, ext_ok, is_comp,
                                           calls, line_text))
        if k >= 2 and fi.toks[k - 1].val == ".":
            carried.extend(self.eval_receiver(fi, c, env))
        callees = self.ix.resolve(m, c)
        if callees:
            tainted_returns: List[Origin] = []
            for cal in callees:
                s = self.summaries.get(cal.key)
                if s is None:
                    continue
                tainted_returns.extend(s.returns)
                for j in s.param_returns:
                    if j < len(c.arg_toks):
                        x, y = c.arg_toks[j]
                        tainted_returns.extend(self.eval_range(fi, x, y, env, m, mname, summary_mode, ext_ok,
                                                               is_comp, calls, line_text))
            carried = tainted_returns if any(self.summaries.get(cal.key) for cal in callees) else carried
        if name in KILL_SENSITIVE:
            carried = [o for o in carried if o.kind != "sensitive"]
        if name in INTENT_OBJECT_CALLS:
            carried = [replace(o, tag="intent_obj") for o in carried if o.kind != "sensitive"]
        elif name in PASS_THROUGH_OBJECT or not callees:
            carried = [replace(o, tag="data") if o.tag == "intent_obj" and name not in INTENT_OBJECT_CALLS
                       else o for o in carried]
        out.extend(carried)
        return out

    @staticmethod
    def secret_key(fi, c) -> bool:
        """Is the first argument a string literal that names a secret ("token", "password", ...)?"""
        x, y = c.arg_toks[0]
        if x != y or fi.toks[x].kind != "str":
            return False
        key = fi.toks[x].val.strip('"')
        return bool(SENS_KEY.search(key)) and not SENS_ID_NOT.search(key)

    def eval_receiver(self, fi, c, env) -> List[Origin]:
        toks = fi.toks
        j = c.tok - 2
        if j >= 0 and toks[j].kind == "id" and toks[j].val in env and (j == 0 or toks[j - 1].val != "."):
            return list(env[toks[j].val])
        return []

    def eval_range(self, fi, x, y, env, m, mname, summary_mode, ext_ok, is_comp, calls, line_text):
        """Origins of the tokens x..y, with the same rules as a whole expression: reducers (length, equals,
        parseInt, ...) end the value, and encrypting or hashing ends a secret."""
        out: List[Origin] = []
        toks = fi.toks
        dead, sens_dead = [], []
        for c in calls:
            if not (x <= c.tok <= y):
                continue
            span = (self.expr_start(fi, c, x), c.close)
            if c.name in KILL or (c.kind == "call" and c.qual.split(".")[-1] in KILL_QUAL):
                dead.append(span)
            elif c.name in KILL_SENSITIVE:
                sens_dead.append(span)
        for k in range(x, y + 1):
            if any(s <= k <= e for s, e in dead):
                continue
            t = toks[k]
            if t.kind != "id":
                continue
            in_sens_dead = any(s <= k <= e for s, e in sens_dead)
            is_call = k + 1 < len(toks) and toks[k + 1].val == "(" and toks[k + 1].kind == "p"
            prev = toks[k - 1].val if k > x else ""
            if is_call:
                if t.val in SOURCE_NAMES:
                    got = self.call_origins(t, k, fi, m, mname, summary_mode, ext_ok, is_comp, env, calls,
                                            line_text)[:1]
                    out.extend(o for o in got if not (o.kind == "sensitive" and in_sens_dead))
            elif prev != "." or (k - 2 >= x and toks[k - 2].val == "this"):
                out.extend(o for o in env.get(t.val, []) if not (o.kind == "sensitive" and in_sens_dead))
                if t.val not in env and not summary_mode and SENS_ID.match(t.val) and \
                        not SENS_ID_NOT.search(t.val) and t.val[:1].islower() and not in_sens_dead:
                    out.append(Origin("sensitive", "data", (Step(fi.path, t.line, mname, "source",
                                                                  "secret value %s: %s" % (
                                                                      t.val, line_text(t.line))),)))
        return dedupe(out)

    def statement(self, fi, m, mname, sa, sb, env, eval_expr, summary, calls, hits, summary_mode,
                  line_text, guard_text, final):
        toks = fi.toks
        first = toks[sa]
        stmt_calls = calls.between(sa, sb) if isinstance(calls, _SortedCalls) else [c for c in calls if sa <= c.tok <= sb]
        # return
        if first.kind == "id" and first.val == "return":
            origins = eval_expr(sa + 1, sb)
            for o in origins:
                if o.kind == "param":
                    summary.param_returns.add(o.param)
                else:
                    summary.returns.append(o)
        # for (X x : expr)
        elif first.kind == "id" and first.val == "for":
            colon = next((k for k in range(sa, sb + 1) if toks[k].val == ":" and toks[k].kind == "p"), -1)
            if colon > 0 and toks[colon - 1].kind == "id":
                origins = eval_expr(colon + 1, sb)
                if origins:
                    env[toks[colon - 1].val] = origins
        else:
            eq = self.find_assign(fi, sa, sb)
            if eq is not None:
                lhs_i = eq - 1
                compound = toks[lhs_i].val in "+-*/&|^%" and toks[lhs_i].kind == "p"
                if compound:
                    lhs_i -= 1
                while lhs_i >= sa and toks[lhs_i].kind != "id":
                    lhs_i -= 1
                if lhs_i >= sa:
                    name = toks[lhs_i].val
                    origins = eval_expr(eq + 1, sb)
                    rhs_line = toks[eq].line
                    if not origins and not summary_mode and SENS_ID.match(name) \
                            and not SENS_ID_NOT.search(name) and any(
                                c.kind == "call" and eq < c.tok <= sb for c in stmt_calls):
                        # a variable named token or password that is filled from a call holds a secret
                        origins = [Origin("sensitive", "data", (Step(fi.path, toks[eq].line, mname, "source",
                                                                      "variable %s holds a secret" % name),))]
                    if origins:
                        stepped = [o.with_step(Step(fi.path, rhs_line, mname, "assign",
                                                    line_text(rhs_line))) for o in origins]
                        env[name] = dedupe(stepped + (env.get(name, []) if compound else []))
                        if not summary_mode and lhs_i > sa and toks[lhs_i - 1].val == "." and \
                                lhs_i - 2 >= sa and toks[lhs_i - 2].val == "this":
                            self.field_taint[(m.cls.qname, name)] = dedupe(
                                self.field_taint.get((m.cls.qname, name), []) + stepped)
                        elif not summary_mode and name in {f.name for f in m.cls.fields}:
                            self.field_taint[(m.cls.qname, name)] = dedupe(
                                self.field_taint.get((m.cls.qname, name), []) + stepped)
                    elif not compound:
                        env.pop(name, None)
        # side effects of calls: x.put(tainted) taints x
        for c in stmt_calls:
            if c.name in ADD_METHODS and c.kind == "call" and c.qual and "." not in c.qual:
                origins: List[Origin] = []
                for (x, y) in c.arg_toks:
                    origins.extend(eval_expr(x, y))
                if origins:
                    env[c.qual] = dedupe(env.get(c.qual, []) + [
                        replace(o, tag="data") for o in origins])
        if final or True:
            for c in stmt_calls:
                self.check_sinks(fi, m, mname, c, env, eval_expr, hits, guard_text, line_text,
                                 summary_mode)

    @staticmethod
    def find_assign(fi: FileInfo, a: int, b: int) -> Optional[int]:
        toks, depth = fi.toks, 0
        for k in range(a, b + 1):
            t = toks[k]
            if t.kind != "p":
                continue
            if t.val in "([":
                depth += 1
            elif t.val in ")]":
                depth -= 1
            elif t.val == "=" and depth == 0:
                nxt = toks[k + 1].val if k + 1 <= b else ""
                prv = toks[k - 1].val if k > a else ""
                if nxt == "=" or prv in ("=", "!", "<", ">"):
                    continue
                return k
        return None

    def check_sinks(self, fi, m, mname, c, env, eval_expr, hits, guard_text, line_text, summary_mode):
        for spec in SPECS:
            if c.name not in spec.names:
                continue
            if spec.new != (c.kind == "new"):
                continue
            if spec.qual is not None:
                q = c.qual.split(".")[-1] if c.qual else c.recv_call
                if q not in spec.qual and c.qual.split(".")[-1:] != [list(spec.qual)[0]]:
                    if q not in spec.qual:
                        continue
            idxs = range(len(c.arg_toks)) if spec.args is None else [i for i in spec.args
                                                                     if i < len(c.arg_toks)]
            if spec.kind == "file" and c.kind == "new" and c.name == "File":
                idxs = [len(c.arg_toks) - 1] if c.arg_toks else []
            for i in idxs:
                x, y = c.arg_toks[i]
                for o in eval_expr(x, y):
                    if o.kind == "param":
                        pass
                    elif o.kind != spec.origin:
                        continue
                    if spec.tags is not None and o.tag not in spec.tags and o.kind != "param":
                        continue
                    if spec.kind == "broadcast" and not self.implicit_intent(m, c, i):
                        continue
                    step = Step(fi.path, c.line, mname, "sink", line_text(c.line))
                    guarded = bool(GUARDS.get(spec.kind) and GUARDS[spec.kind].search(guard_text))
                    hit = SinkHit(spec.kind, fi.path, c.line, c.name, o, o.steps + (step,),
                                  (mname,), guarded, mname)
                    key = (spec.kind, c.tok, id(fi))
                    if key not in hits or hit.length < hits[key].length:
                        hits[key] = hit
            # across methods: the call hands a tainted value to a method whose parameter reaches a sink
        for cal in self.ix.resolve(m, c):
            s = self.summaries.get(cal.key)
            if not s or not s.param_sinks:
                continue
            for j, sinks in s.param_sinks.items():
                if j >= len(c.arg_toks):
                    continue
                x, y = c.arg_toks[j]
                for o in eval_expr(x, y):
                    for sh in sinks:
                        spec_origin = "sensitive" if sh.kind in ("log", "clipboard", "prefs", "broadcast",
                                                                 "url") else "external"
                        if o.kind != "param" and o.kind != spec_origin:
                            continue
                        call_step = Step(fi.path, c.line, mname, "call", line_text(c.line))
                        steps = (o.steps + (call_step,) + sh.steps[1:])[:MAX_STEPS + 3]
                        guarded = sh.guarded or bool(GUARDS.get(sh.kind) and GUARDS[sh.kind].search(guard_text))
                        hit = SinkHit(sh.kind, sh.path, sh.line, sh.call, o, steps,
                                      (mname,) + sh.methods, guarded, sh.sink_method)
                        key = (sh.kind, id(cal), c.tok, id(fi), sh.line, sh.path)
                        if key not in hits or hit.length < hits[key].length:
                            hits[key] = hit

    def implicit_intent(self, m: Method, c: Call, i: int) -> bool:
        body = self.ix.body_text(m)
        var = c.args[i].strip() if i < len(c.args) else ""
        if not re.fullmatch(r"\w+", var):
            return False
        if not re.search(r'Intent\s+%s\s*=\s*new Intent\(\s*"[^"]*"\s*\)' % re.escape(var), body):
            return False
        return not re.search(r"\b%s\.(setPackage|setComponent)\(" % re.escape(var), body)

    # ---- whole app
    def run(self) -> List[SinkHit]:
        ix = self.ix
        direct = [m for m in ix.methods if self.interesting(m)]
        queue = list(direct)
        rounds: Dict[str, int] = {}
        while queue:
            m = queue.pop()
            if rounds.get(m.key, 0) >= MAX_ROUNDS:
                continue
            rounds[m.key] = rounds.get(m.key, 0) + 1
            before = self.summaries.get(m.key)
            _, s = self.run_method(m, True)
            if before is None or before.key() != s.key():
                self.summaries[m.key] = s
                for caller, _call in ix.callers_of(m):
                    queue.append(caller)
        # fields written with outside data in one method are read by name in the others
        self.field_taint = {}
        for _ in range(2):
            for m in ix.methods:
                if self.reporting_candidate(m):
                    _, s = self.run_method(m, False)
                    if s.returns:
                        have = self.summaries.setdefault(m.key, Summary())
                        have.returns = dedupe(have.returns + s.returns)
        out: Dict[Tuple, SinkHit] = {}
        for m in ix.methods:
            if not self.reporting_candidate(m):
                continue
            hits, _ = self.run_method(m, False)
            for h in hits:
                if h.origin.kind == "param":
                    continue
                key = (h.kind, h.path, h.line)
                better = key not in out or (h.origin.entry and not out[key].origin.entry) or (
                    h.origin.entry == out[key].origin.entry and h.length < out[key].length)
                if better:
                    out[key] = h
        self.hits = list(out.values())
        return self.hits

    def interesting(self, m: Method) -> bool:
        if m.name.startswith("<") and not m.name.startswith("<field"):
            return False
        return any(c.name in SINK_NAMES or c.name in SOURCE_NAMES for c in self.ix.calls(m)) or \
            any(c.name in KILL for c in self.ix.calls(m)) and False

    def reporting_candidate(self, m: Method) -> bool:
        if m.name.startswith("<init-block") or m.name.startswith("<field"):
            return False
        calls = self.ix.calls(m)
        if self.entry_params(m) or any(SENS_ID.match(p) for p in self.ix_params(m)):
            return True
        for c in calls:
            if c.name in SOURCE_NAMES or c.name in SINK_NAMES:
                return True
            for cal in self.ix.resolve(m, c):
                if self.summaries.get(cal.key) and self.summaries[cal.key].param_sinks:
                    return True
        return False


def dedupe(origins: Iterable[Origin]) -> List[Origin]:
    seen, out = set(), []
    for o in origins:
        key = (o.kind, o.tag, o.param, o.steps[:1])
        if key in seen:
            continue
        seen.add(key)
        out.append(o)
    return out[:4]


def analyze_flows(ix: Index, policy: Optional[Policy] = None) -> List[SinkHit]:
    """Every flow from a source to a sink the analysis can see, guarded ones included (marked)."""
    return Analysis(ix, policy).run()
