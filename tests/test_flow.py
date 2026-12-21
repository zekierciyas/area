import json
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
sys.path.insert(0, os.path.dirname(__file__))

from area.chains import build_chains  # noqa: E402
from area.code.flow import Policy, analyze_flows  # noqa: E402
from area.code.index import Index  # noqa: E402
from area.code.rules import analyze  # noqa: E402
from area.native_flow import analyze_pseudocode  # noqa: E402
from area.rea_import import _validate, import_rea  # noqa: E402
from test_code import cls  # noqa: E402


def flows(sources, policy=None):
    if isinstance(sources, str):
        sources = {"p/Foo.java": sources}
    return analyze_flows(Index.from_sources(sources), policy)


def kinds(sources, policy=None, guarded=False):
    return sorted({h.kind for h in flows(sources, policy) if h.guarded == guarded})


class IntraMethodFlowTests(unittest.TestCase):
    def test_deep_link_to_webview_through_variables_and_string_building(self):
        src = cls('''
            void onCreate(Bundle b) {
                Uri data = getIntent().getData();
                String u = "https://x/" + data.getQueryParameter("p");
                WebView w = new WebView(this);
                w.loadUrl(u);
            }''', extends="Activity")
        h = flows(src)[0]
        self.assertEqual(h.kind, "webview")
        self.assertEqual(h.steps[0].role, "source")
        self.assertEqual(h.steps[-1].role, "sink")
        self.assertIn("assign", [s.role for s in h.steps])
        self.assertTrue(h.origin.entry)

    def test_a_constant_url_is_not_a_flow(self):
        self.assertEqual(kinds(cls('void f(WebView w) { w.loadUrl("https://a.com"); }', extends="Activity")), [])

    def test_reassignment_with_a_constant_clears_the_taint(self):
        src = cls('''void f(WebView w) { String u = getIntent().getDataString(); u = "https://a.com"; w.loadUrl(u); }''',
                  extends="Activity")
        self.assertEqual(kinds(src), [])

    def test_kill_functions_do_not_carry_the_value(self):
        src = cls('''void f(WebView w) { String u = getIntent().getDataString(); int n = u.length();
                     boolean b = u.equals("x"); w.loadUrl("https://a.com/" + n); }''', extends="Activity")
        self.assertEqual(kinds(src), [])
        src = cls('''void f(SQLiteDatabase d) { String u = getIntent().getStringExtra("id"); int n = Integer.parseInt(u);
                     d.rawQuery("select * from t where id=" + n, null); }''', extends="Activity")
        self.assertEqual(kinds(src), [])

    def test_sql_text_is_a_sink_but_bind_arguments_are_not(self):
        bad = cls('''void f(SQLiteDatabase d) { String id = getIntent().getStringExtra("id");
                    d.rawQuery("select * from t where id=" + id, null); }''', extends="Activity")
        good = cls('''void f(SQLiteDatabase d) { String id = getIntent().getStringExtra("id");
                     d.rawQuery("select * from t where id=?", new String[]{id}); }''', extends="Activity")
        self.assertEqual(kinds(bad), ["sql"])
        self.assertEqual(kinds(good), [])

    def test_sanitizers_mark_the_flow_guarded(self):
        guarded = cls('''void f(WebView w) { Uri u = getIntent().getData();
                       if ("a.com".equals(u.getHost())) { w.loadUrl(u.toString()); } }''', extends="Activity")
        self.assertEqual(kinds(guarded), [])
        self.assertEqual(kinds(guarded, guarded=True), ["webview"])
        path = cls('''void f(String name, File base) throws Exception { File f = new File(base, name);
                     if (!f.getCanonicalPath().startsWith(base.getCanonicalPath())) { throw new Exception(); }
                     new FileOutputStream(f); }''', extends="ContentProvider")
        self.assertEqual(kinds(path), [])

    def test_collections_carry_taint_into_the_object(self):
        src = cls('''void f(Context c) { Intent i = new Intent("a"); i.putExtra("k", getIntent().getStringExtra("x"));
                     c.sendBroadcast(i); }''', extends="Activity")
        self.assertEqual(kinds(src), [])  # outside data in an extra is not a secret, and not an Intent object
        src = cls('''void f(Context c, String token) { Intent i = new Intent("a.b"); i.putExtra("k", token);
                     c.sendBroadcast(i); }''')
        self.assertEqual(kinds(src), ["broadcast"])

    def test_intent_object_versus_data(self):
        redirect = cls('''void f(Context c, Intent in) { Intent n = (Intent) in.getParcelableExtra("next");
                        c.startActivity(n); }''', extends="Activity")
        harmless = cls('''void f(Context c) { Intent n = new Intent(c, Next.class);
                        n.putExtra("id", getIntent().getStringExtra("id")); c.startActivity(n); }''',
                       extends="Activity")
        self.assertEqual(kinds(redirect), ["intent"])
        self.assertEqual(kinds(harmless), [])

    def test_secrets_to_log_and_not_when_reduced(self):
        self.assertEqual(kinds(cls('void f(String token) { Log.d("t", "x " + token); }')), ["log"])
        self.assertEqual(kinds(cls('void f(String token) { Log.d("t", "len " + token.length()); }')), [])
        self.assertEqual(kinds(cls('void f(String token) { Log.d("t", "x " + hash(token.getBytes())); }')), [])
        self.assertEqual(kinds(cls('void f(String token) { Log.d("t", "x " + token.toUpperCase()); }')), ["log"])
        self.assertEqual(kinds(cls('void f(String token, Cipher c) throws Exception { Log.d("t", new String(c.doFinal(token.getBytes()))); }')), [])

    def test_a_field_carries_outside_data_between_methods(self):
        src = cls('''
            private String target;
            void onCreate(Bundle b) { this.target = getIntent().getStringExtra("t"); }
            void onResume() { webView.loadUrl(target); }''', extends="Activity")
        self.assertEqual(kinds(src), ["webview"])


class InterMethodFlowTests(unittest.TestCase):
    SRC = {
        "p/Entry.java": cls("void onCreate(Bundle b) { Helper.open(this, getIntent().getData()); }",
                            name="Entry", extends="Activity"),
        "p/Helper.java": cls('''static void open(Context c, Uri u) { show(c, u.toString()); }
                              static void show(Context c, String s) { WebView w = new WebView(c); w.loadUrl(s); }''',
                             name="Helper"),
    }

    def test_value_travels_through_two_calls_and_the_path_lists_every_hop(self):
        h = flows(self.SRC)[0]
        self.assertEqual(h.kind, "webview")
        methods = [s.method for s in h.steps]
        self.assertEqual(methods[0], "Entry.onCreate")
        self.assertIn("Helper.open", methods)
        self.assertEqual(methods[-1], "Helper.show")
        self.assertEqual(h.steps[-1].role, "sink")

    def test_return_values_carry_taint(self):
        src = {"p/A.java": cls('void onCreate(Bundle b) { webView.loadUrl(read()); }\n'
                               'String read() { return getIntent().getDataString(); }', name="A", extends="Activity")}
        self.assertEqual(kinds(src), ["webview"])

    def test_a_guard_in_the_caller_stops_the_flow(self):
        src = dict(self.SRC)
        src["p/Entry.java"] = cls('''void onCreate(Bundle b) { Uri u = getIntent().getData();
            if ("a.com".equals(u.getHost())) { Helper.open(this, u); } }''', name="Entry", extends="Activity")
        self.assertEqual(kinds(src), [])

    def test_calls_with_the_wrong_number_of_arguments_do_not_link(self):
        src = {"p/Entry.java": cls("void onCreate(Bundle b) { Helper.open(getIntent().getData()); }",
                                   name="Entry", extends="Activity"),
               "p/Helper.java": self.SRC["p/Helper.java"]}
        self.assertEqual(kinds(src), [])

    def test_recursion_terminates(self):
        src = cls('''void a(String s) { b(s); } void b(String s) { a(s); webView.loadUrl(s); }
                    void onCreate(Bundle x) { a(getIntent().getDataString()); }''', extends="Activity")
        self.assertEqual(kinds(src), ["webview"])

    def test_non_exported_component_input_is_not_outside_data(self):
        src = cls("void onCreate(Bundle b) { webView.loadUrl(getIntent().getDataString()); }",
                  name="Inner", extends="Activity")
        self.assertEqual(kinds(src, Policy(exported={"Other"}, components={"Other", "Inner"})), [])
        self.assertEqual(kinds(src, Policy(exported={"Inner"}, components={"Inner"})), ["webview"])
        self.assertEqual(kinds(src, Policy()), ["webview"])  # no manifest facts: assume reachable

    def test_provider_arguments_are_entry_points(self):
        src = cls("ParcelFileDescriptor openFile(Uri u, String m) throws Exception { "
                  "return ParcelFileDescriptor.open(new File(dir, u.getPath()), 1); }", extends="ContentProvider")
        self.assertEqual(kinds(src), ["file"])
        self.assertEqual(kinds(src, Policy(exported=set(), components={"Foo"})), [])

    def test_javascript_interface_arguments_are_entry_points(self):
        src = cls('@JavascriptInterface void run(String cmd) throws Exception { Runtime.getRuntime().exec(cmd); }')
        self.assertEqual(kinds(src), ["exec"])


class FlowFindingTests(unittest.TestCase):
    def test_finding_has_steps_and_replaces_the_one_method_rule(self):
        src = {"p/L.java": cls("void onCreate(Bundle b) { Web.open(getIntent().getData()); }", name="L",
                               extends="Activity"),
               "p/Web.java": cls("static void open(Uri u) { new WebView(null).loadUrl(u.toString()); }", name="Web")}
        out = analyze(Index.from_sources(src))
        by = {f["id"]: f for f in out}
        self.assertIn("REA-FLOW-001", by)
        self.assertNotIn("REA-WEB-003", by)
        f = by["REA-FLOW-001"]
        self.assertGreaterEqual(len(f["flow"]), 3)
        self.assertEqual(f["flow"][-1]["role"], "sink")
        self.assertIn("Flow of", f["evidence"]["snippet"])
        v = _validate(f)
        self.assertEqual(len(v.flow), len(f["flow"]))

    def test_validation_rejects_bad_flows(self):
        base = analyze(Index.from_sources({"p/Foo.java": cls("void f(String token) { Log.d(\"a\", token); }")}))[0]
        for bad in ([{"file": "x", "line": "1", "role": "sink"}], [{"file": "x", "line": 1, "role": "weird"}],
                    "no", [{"file": "x", "line": 1, "role": "note"}] * 20):
            d = dict(base, flow=bad)
            with self.assertRaises(ValueError):
                _validate(d)

    def test_flow_code_is_masked_on_import(self):
        d = analyze(Index.from_sources({"p/Foo.java": cls("void f(String token) { Log.d(\"a\", token); }")}))[0]
        d["flow"] = [{"file": "x.java", "line": 1, "method": "m", "role": "note",
                      "code": "key AKIAABCDEFGHIJKLMNOP end"}]
        self.assertNotIn("AKIAABCDEFGHIJKLMNOP", _validate(d).flow[0]["code"])

    def test_analysis_is_repeatable(self):
        src = InterMethodFlowTests.SRC
        a = [f["evidence"]["snippet"] for f in analyze(Index.from_sources(src))]
        b = [f["evidence"]["snippet"] for f in analyze(Index.from_sources(src))]
        self.assertEqual(a, b)


class CheckBehaviourTests(unittest.TestCase):
    def ids(self, src):
        return {f["id"] for f in analyze(Index.from_sources({"p/Foo.java": src}))}

    def test_protection_result_dropped_logged_or_acted_on(self):
        dropped = cls("void f() { RootCheck.isDeviceRooted(); }")
        logged = cls('void f() { boolean r = RootCheck.isDeviceRooted(); Log.d("x", "rooted " + r); }')
        only_log = cls('void f() { if (RootCheck.isDeviceRooted()) { Log.w("x", "rooted"); } }')
        acted = cls("void f() { if (RootCheck.isDeviceRooted()) { System.exit(1); } }")
        stored = cls("boolean f() { boolean r = RootCheck.isDeviceRooted(); return r; }")
        passed = cls("void f(Api a) { boolean r = RootCheck.isDeviceRooted(); a.report(r); }")
        for src in (dropped, logged, only_log):
            self.assertIn("REA-LOGIC-001", self.ids(src))
        for src in (acted, stored, passed):
            self.assertNotIn("REA-LOGIC-001", self.ids(src))

    def test_the_definition_of_a_check_is_not_a_finding(self):
        self.assertNotIn("REA-LOGIC-001", self.ids(cls("boolean isDeviceRooted() { return false; }")))

    def test_fail_open_catch(self):
        bad = cls('boolean isValid(String t) { try { verify(t); return true; } catch (Exception e) { return true; } }')
        bad2 = cls("boolean isRooted() { try { check(); return true; } catch (Exception e) { return false; } }")
        good = cls("boolean isValid(String t) { try { verify(t); return true; } catch (Exception e) { return false; } }")
        self.assertIn("REA-LOGIC-002", self.ids(bad))
        self.assertIn("REA-LOGIC-002", self.ids(bad2))
        self.assertNotIn("REA-LOGIC-002", self.ids(good))

    def test_decompile_gaps_are_reported_as_info(self):
        src = "package p;\n/* JADX ERROR: Method generation error */\npublic class Foo { void f() { } }\n"
        f = [x for x in analyze(Index.from_sources({"p/Foo.java": src})) if x["id"] == "REA-COV-001"]
        self.assertEqual(f[0]["severity"], "info")
        self.assertIn("1 of 1 classes", f[0]["evidence"]["limitations"])


def fnd(ident, sev="high", file="a.java", line=1, snippet="", conf=0.8, title="t"):
    return {"id": ident, "title": title, "category": "exposure", "severity": sev, "confidence": conf,
            "evidence": {"file": file, "line": line, "snippet": snippet}}


class ChainTests(unittest.TestCase):
    def test_debuggable_and_backup(self):
        out = build_chains([fnd("AREA-MANIFEST-001", "critical"), fnd("AREA-MANIFEST-002", "medium")])
        self.assertEqual([c["id"] for c in out], ["REA-CHAIN-001"])
        self.assertEqual(out[0]["chain"], ["AREA-MANIFEST-001", "AREA-MANIFEST-002"])
        self.assertTrue(all(s["role"] == "note" for s in out[0]["flow"]))

    def test_one_member_alone_is_not_a_chain(self):
        self.assertEqual(build_chains([fnd("AREA-MANIFEST-001", "critical")]), [])

    def test_provider_chain_needs_the_same_class(self):
        provider = fnd("AREA-MANIFEST-004", "medium", "AndroidManifest.xml", snippet="provider: dev.x.NotesProvider")
        right = fnd("REA-FLOW-003", "high", "jadx:dev/x/NotesProvider.java")
        wrong = fnd("REA-FLOW-003", "high", "jadx:dev/x/Other.java")
        self.assertEqual([c["id"] for c in build_chains([provider, right])], ["REA-CHAIN-002"])
        self.assertEqual(build_chains([provider, wrong]), [])

    def test_optional_member_raises_the_severity(self):
        base = [fnd("AREA-MANIFEST-003", "high"), fnd("AREA-NET-001", "medium")]
        plain = build_chains(base)[0]
        more = build_chains(base + [fnd("REA-NET-005", "medium")])[0]
        self.assertEqual(plain["severity"], "high")
        self.assertEqual(more["severity"], "critical")

    def test_chains_are_valid_findings_and_not_scored_twice(self):
        from area.scan import run_scan
        from test_android import BAD_MANIFEST, PLAIN_NAMES, build_axml, dex_like, make_apk

        d = tempfile.mkdtemp()
        apk = os.path.join(d, "a.apk")
        make_apk(apk, build_axml(BAD_MANIFEST), dex_like(PLAIN_NAMES))
        scan = run_scan(apk, authorized=True).to_dict()
        merged, rep = import_rea(scan, {"findings": []})
        chains = [f for f in merged["findings"] if f["chain"]]
        self.assertTrue(chains)
        self.assertTrue(rep.chains)
        no_chain = dict(merged, findings=[f for f in merged["findings"] if not f["chain"]])
        from area.models import ScanResult
        from area.scoring import score
        self.assertEqual(score(ScanResult.from_dict(merged))["overall"],
                         score(ScanResult.from_dict(no_chain))["overall"])
        again, _ = import_rea(merged, {"findings": []})  # idempotent
        self.assertEqual(sorted(f["id"] for f in again["findings"]), sorted(f["id"] for f in merged["findings"]))

    def test_accepting_a_member_in_a_baseline_removes_the_chain(self):
        from area.baseline import apply_baseline, create_baseline
        from area.scan import run_scan
        from test_android import BAD_MANIFEST, PLAIN_NAMES, build_axml, dex_like, make_apk

        d = tempfile.mkdtemp()
        apk = os.path.join(d, "a.apk")
        make_apk(apk, build_axml(BAD_MANIFEST), dex_like(PLAIN_NAMES))
        merged, _ = import_rea(run_scan(apk, authorized=True).to_dict(), {"findings": []})
        self.assertTrue(any(f["id"] == "REA-CHAIN-001" for f in merged["findings"]))
        out, notes = apply_baseline(merged, create_baseline(merged, "known", ids=["AREA-MANIFEST-001"]))
        self.assertFalse(any(f["id"] == "REA-CHAIN-001" for f in out["findings"]))
        self.assertTrue(any("REA-CHAIN-001" in n for n in notes))


PSEUDO = {
    "lib:unsafe": 'void copy(char *src) {\n  char buf[16];\n  strcpy(buf, src);\n  system(cmd);\n}\n',
    "lib:safe": 'void copy(char *src) {\n  char buf[16];\n  strlcpy(buf, src, 16);\n  strcpy(buf, "literal");\n}\n',
    "lib:key": 'int enc(void) {\n  CCCrypt(0, 0, 1, "0123456789abcdef", 16, iv, in, 16, out, 32, &n);\n}\n',
    "lib:tls": 'void init(void *ctx) {\n  SSL_CTX_set_verify(ctx, SSL_VERIFY_NONE, 0);\n  curl_easy_setopt(h, CURLOPT_SSL_VERIFYPEER, 0);\n}\n',
    "lib:weak": 'void h(void) { CC_MD5(d, n, out); }\n',
    "lib:dbg": 'int check(void) {\n  int mib[4]; struct kinfo_proc info;\n  sysctl(mib, 4, &info, &size, 0, 0);\n  return info.kp_proc.p_flag & P_TRACED;\n}\n',
    "lib:dbg_ok": 'int check(void) {\n  sysctl(mib, 4, &info, &size, 0, 0);\n  if (info.kp_proc.p_flag & P_TRACED) { exit(1); }\n  return 0;\n}\n',
    "lib:fmt": 'void log(char *msg) {\n  printf(msg);\n  printf("%s", msg);\n}\n',
}


class NativePseudoCodeTests(unittest.TestCase):
    def test_rules_on_pseudo_code(self):
        out = {f["id"]: f for f in analyze_pseudocode(PSEUDO)}
        self.assertEqual(sorted(out), ["REA-NATIVE-001", "REA-NATIVE-002", "REA-NATIVE-003", "REA-NATIVE-004",
                                       "REA-NATIVE-005", "REA-NATIVE-006", "REA-NATIVE-007"])
        self.assertEqual(out["REA-NATIVE-001"]["evidence"]["file"], "native:lib:unsafe")
        self.assertIn("strcpy(buf, src)", out["REA-NATIVE-001"]["evidence"]["snippet"])
        self.assertEqual(out["REA-NATIVE-007"]["evidence"]["file"], "native:lib:dbg")  # the enforced one is quiet
        for f in out.values():
            _validate(f)

    def test_literal_arguments_and_enforced_checks_are_quiet(self):
        quiet = {k: PSEUDO[k] for k in ("lib:safe", "lib:dbg_ok")}
        self.assertEqual(analyze_pseudocode(quiet), [])

    def test_empty_input(self):
        self.assertEqual(analyze_pseudocode({}), [])
        self.assertEqual(analyze_pseudocode({"x": ""}), [])


FAKE_NATIVE_REA = """#!/usr/bin/env python3
import json, os, sys
if "--mcp" not in sys.argv:
    sys.exit(3)
MODE = os.environ.get("FAKE_NATIVE_MODE", "ok")
DOC = {"evidence_id": "ev_x", "normalized_result": {"images": [{"status": "parsed", "architecture": "arm64", "rows": []}]}}
for line in sys.stdin:
    m = json.loads(line)
    if "id" not in m:
        continue
    r = {}
    if m["method"] == "initialize":
        r = {"protocolVersion": "2024-11-05", "capabilities": {}, "serverInfo": {"name": "rea", "version": "9"}}
    elif m["method"] == "tools/call":
        name, a = m["params"]["name"], m["params"]["arguments"]
        if name == "open_binary" and MODE == "nodecompiler":
            print(json.dumps({"jsonrpc": "2.0", "id": m["id"], "error": {"code": -1,
                  "message": "capability_unavailable: no decompiler provider"}}), flush=True)
            continue
        if name == "decompile_all" and MODE == "provider":
            r = {"isError": True, "content": [{"type": "text", "text": json.dumps({"error": {
                 "code": "provider_unavailable", "message": "Provider selection failed local readiness checks."}})}]}
            print(json.dumps({"jsonrpc": "2.0", "id": m["id"], "result": r}), flush=True)
            continue
        if name == "decompile_all":
            # like the real tool: an existing output folder is refused
            if os.path.exists(a["output_directory"]):
                r = {"isError": True, "content": [{"type": "text", "text": json.dumps({"error": {
                     "code": "invalid_request", "message": "Output directory already exists. Pass resume."}})}]}
                print(json.dumps({"jsonrpc": "2.0", "id": m["id"], "result": r}), flush=True)
                continue
            os.makedirs(a["output_directory"])
            with open(os.path.join(a["output_directory"], "FUN_001.c"), "w") as f:
                f.write("void f(char *s) {\\n  strcpy(buf, s);\\n}\\n")
            with open(os.path.join(a["output_directory"], "manifest.md"), "w") as f:
                f.write("index")
        r = {"content": [], "structuredContent": DOC}
    print(json.dumps({"jsonrpc": "2.0", "id": m["id"], "result": r}), flush=True)
"""


class NativeStepTests(unittest.TestCase):
    def setUp(self):
        import stat
        from unittest import mock
        from area import deep
        from test_android import BAD_MANIFEST, PLAIN_NAMES, build_axml, dex_like
        from test_native import ELF, zip_with

        self.deep = deep
        self.tools = tempfile.mkdtemp()
        os.makedirs(os.path.join(self.tools, "bin"))
        os.makedirs(os.path.join(self.tools, "jadx", "bin"))
        for rel, text in (("bin/rea", FAKE_NATIVE_REA), ("jadx/bin/jadx", "#!/bin/sh\nmkdir -p \"$3/sources\"\n")):
            p = os.path.join(self.tools, *rel.split("/"))
            with open(p, "w") as f:
                f.write(text)
            os.chmod(p, os.stat(p).st_mode | stat.S_IXUSR)
        env = mock.patch.dict(os.environ, {"AREA_TOOLS": self.tools, "AREA_REA": "", "AREA_ALLOW_REA_VERSION": "1"})
        env.start()
        self.addCleanup(env.stop)
        os.environ.pop("REA_JADX_MCP_JAR", None)
        self.d = tempfile.mkdtemp()
        self.apk = zip_with(os.path.join(self.d, "a.apk"), {
            "AndroidManifest.xml": build_axml(BAD_MANIFEST), "classes.dex": dex_like(PLAIN_NAMES),
            "lib/arm64-v8a/libdemo.so": ELF})

    def test_pseudo_code_from_rea_becomes_native_findings(self):
        lines = []
        payload = self.deep.run_deep(self.apk, os.path.join(self.d, "o"), lines.append)
        step = [s for s in payload["steps"] if s["step"] == "native-code"][0]
        self.assertTrue(step["ok"] and not step.get("skipped"))
        self.assertIn("REA-NATIVE-001", [f["id"] for f in payload["findings"]])

    def test_a_second_run_in_the_same_folder_starts_the_export_clean(self):
        out = os.path.join(self.d, "o")
        self.deep.run_deep(self.apk, out, lambda s: None)
        payload = self.deep.run_deep(self.apk, out, lambda s: None)
        step = [s for s in payload["steps"] if s["step"] == "native-code"][0]
        self.assertTrue(step["ok"] and not step.get("skipped"), step["note"])

    def test_provider_unavailable_says_what_to_install(self):
        from unittest import mock
        with mock.patch.dict(os.environ, {"FAKE_NATIVE_MODE": "provider"}):
            payload = self.deep.run_deep(self.apk, os.path.join(self.d, "o"), lambda s: None)
        step = [s for s in payload["steps"] if s["step"] == "native-code"][0]
        self.assertFalse(step["ok"])               # setup installs the engine: a missing one is a failure
        self.assertNotIn("skipped", step)
        self.assertIn("GHIDRA_INSTALL_DIR", step["note"])
        self.assertIn("rea setup", step["note"])

    def test_explain_rea_error(self):
        from area.native import explain_rea_error
        self.assertIn("GHIDRA_INSTALL_DIR", explain_rea_error('x: {"error":{"code":"provider_unavailable"}}'))
        self.assertIn("already exists", explain_rea_error(
            'x: {"error":{"code":"invalid_request","message":"Output directory already exists."}}'))
        self.assertIn("boom", explain_rea_error('x: {"error":{"code":"other","message":"boom"}}'))

    def test_doctor_lists_the_native_decompiler(self):
        from unittest import mock
        from area import doctor, native
        with mock.patch.dict(os.environ, {"GHIDRA_INSTALL_DIR": self.d}):
            self.assertEqual(native.decompiler_engines(), ["Ghidra (%s)" % self.d])
        with mock.patch("area.native.decompiler_engines", return_value=[]), \
                mock.patch("area.toolchain.ghidra_decompiler", return_value=None):
            row = [r for r in doctor.run_checks() if r["name"] == "native decompiler"][0]
        self.assertEqual(row["status"], "missing")
        self.assertIn("area setup", row["fix"])

    def test_no_decompiler_provider_is_a_skipped_step(self):
        from unittest import mock
        with mock.patch.dict(os.environ, {"FAKE_NATIVE_MODE": "nodecompiler"}):
            payload = self.deep.run_deep(self.apk, os.path.join(self.d, "o"), lambda s: None)
        step = [s for s in payload["steps"] if s["step"] == "native-code"][0]
        self.assertTrue(step["skipped"] and step["ok"])
        self.assertIn("cannot decompile", step["note"])
        self.assertNotIn("REA-NATIVE-001", [f["id"] for f in payload["findings"]])


if __name__ == "__main__":
    unittest.main()
