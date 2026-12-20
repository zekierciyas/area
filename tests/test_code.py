import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from area.code.index import Index  # noqa: E402
from area.code.java import blank_comments, calls_in, parse_file  # noqa: E402
from area.code.rules import ALL_RULES, analyze  # noqa: E402
from area.rea_import import _validate  # noqa: E402


def cls(body, name="Foo", extends="", imports=""):
    return "package p;\n%s\npublic class %s%s {\n%s\n}\n" % (
        imports, name, " extends " + extends if extends else "", body)


def findings(src, library=False):
    srcs = src if isinstance(src, dict) else {"p/Foo.java": src}
    return analyze(Index.from_sources(srcs), library=library)


def ids(src, **kw):
    return {f["id"] for f in findings(src, **kw)}


class ParserTests(unittest.TestCase):
    def test_comments_are_blanked_and_lines_stay(self):
        text = blank_comments('a // x "y"\n/* b\n c */ d "// not a comment"\n')
        self.assertEqual(text.count("\n"), 3)
        self.assertNotIn("x", text.replace('"y"', ""))
        self.assertIn('"// not a comment"', text)

    def test_classes_methods_fields_and_calls(self):
        fi = parse_file("Foo.java", cls('''
            private static final String K = "a" + "b";
            @Override public int run(int a, String b) throws Exception {
                Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
                c.init(1, key(), new GCMParameterSpec(128, new byte[12]));
                return a;
            }
            static { init(); }
        '''))
        c = fi.classes[0]
        self.assertEqual((c.name, c.qname), ("Foo", "p.Foo"))
        self.assertEqual([f.name for f in c.fields], ["K"])
        names = [m.name for m in c.methods]
        self.assertIn("run", names)
        run = [m for m in c.methods if m.name == "run"][0]
        self.assertEqual(run.annotations, ["Override"])
        self.assertEqual(run.params, "int a, String b")
        calls = calls_in(fi, *run.body)
        gi = [x for x in calls if x.name == "getInstance"][0]
        self.assertEqual((gi.qual, gi.args), ("Cipher", ['"AES/GCM/NoPadding"']))
        new = [x for x in calls if x.kind == "new"][0]
        self.assertEqual((new.name, new.args), ("GCMParameterSpec", ["128", "new byte[12]"]))

    def test_anonymous_inner_and_local_classes_have_methods(self):
        fi = parse_file("Foo.java", cls('''
            void a() {
                Object t = new X509TrustManager() {
                    public void checkServerTrusted(X509Certificate[] c, String s) { }
                };
            }
            static class Inner extends Base { void go() { x(); } }
        '''))
        by = {c.qname: c for c in fi.classes}
        self.assertIn("p.Foo.Inner", by)
        self.assertEqual(by["p.Foo.Inner"].extends, ["Base"])
        anon = [c for c in fi.classes if c.kind == "anonymous"][0]
        self.assertEqual(anon.implements, ["X509TrustManager"])
        self.assertEqual([m.name for m in anon.methods], ["checkServerTrusted"])

    def test_tolerates_garbage(self):
        for junk in ("", "}}}", "class {", "public class X { void a( { }", 'class A { String s = "unterminated; }'):
            parse_file("X.java", junk)  # must not raise


class IndexTests(unittest.TestCase):
    def setUp(self):
        self.ix = Index.from_sources({
            "p/A.java": cls("void go() { B.work(); helper(); }\nvoid helper() { }", "A"),
            "p/B.java": cls("static void work() { C.deep(); }", "B"),
            "p/C.java": cls("static void deep() { }", "C"),
            "p/P.java": cls("", "P", extends="ContentProvider"),
            "p/Q.java": cls("", "Q", extends="P")})

    def test_subclass_through_a_chain(self):
        q = self.ix.by_name["Q"][0]
        self.assertTrue(self.ix.is_subclass_of(q, "ContentProvider"))
        self.assertFalse(self.ix.is_subclass_of(q, "Activity"))

    def test_a_very_long_or_cyclic_hierarchy_does_not_overflow(self):
        # obfuscated apps reuse short names; a real AAB went past Python's recursion limit here
        files = {"p/K%d.java" % i: cls("", "K%d" % i, extends="K%d" % (i + 1)) for i in range(3000)}
        files["p/K3000.java"] = cls("", "K3000", extends="K0")        # a cycle at the end
        ix = Index.from_sources(files)
        self.assertFalse(ix.is_subclass_of(ix.by_name["K0"][0], "Activity"))
        files["p/K3000.java"] = cls("", "K3000", extends="Activity")
        ix = Index.from_sources(files)
        self.assertTrue(ix.is_subclass_of(ix.by_name["K0"][0], "Activity"))

    def test_call_graph(self):
        go = self.ix.methods_of(self.ix.by_name["A"][0], "go")[0]
        names = sorted(m.name for m in self.ix.callees_of(go))
        self.assertEqual(names, ["helper", "work"])
        deep = self.ix.methods_of(self.ix.by_name["C"][0], "deep")[0]
        self.assertEqual([m.name for m, _ in self.ix.callers_of(deep)], ["work"])
        reach = self.ix.reachable_from([go])
        self.assertTrue(any(k.endswith("C.deep@%d" % deep.line) or ".deep@" in k for k in reach))

    def test_library_paths(self):
        self.assertTrue(Index.is_library("androidx/core/X.java"))
        self.assertFalse(Index.is_library("dev/area/demo/X.java"))


# rule id -> (a positive source, a negative source). The shapes differ from the demo apps on purpose.
CASES = {
    "REA-CRY-004": (cls('void f(SecretKey k) throws Exception { Cipher c = Cipher.getInstance("AES/GCM/NoPadding");'
                        ' byte[] iv = new byte[12]; c.init(1, k, new GCMParameterSpec(128, iv)); }'),
                    cls('void f(SecretKey k) throws Exception { byte[] iv = new byte[12]; new SecureRandom().nextBytes(iv);'
                        ' Cipher c = Cipher.getInstance("AES/GCM/NoPadding"); c.init(1, k, new GCMParameterSpec(128, iv)); }')),
    "REA-CRY-005": (cls('byte[] f(Context c) throws Exception { String id = Settings.Secure.getString(c.getContentResolver(),'
                        ' "android_id"); return MessageDigest.getInstance("SHA-256").digest(id.getBytes()); }'),
                    cls('byte[] f(String s) throws Exception { return MessageDigest.getInstance("SHA-256").digest(s.getBytes()); }')),
    "REA-CRY-006": (cls("int otpCode() { return new Random().nextInt(999999); }"),
                    cls("int shuffleX() { return new Random().nextInt(10); }")),
    "REA-CRY-007": (cls("boolean ok(Mac mac, byte[] sig) { return Arrays.equals(mac.doFinal(sig), sig); }"),
                    cls("boolean ok(byte[] a, byte[] b) { return MessageDigest.isEqual(a, b); }")),
    "REA-CRY-008": (cls("void f() { SecureRandom r = new SecureRandom(); r.setSeed(12345L); }"),
                    cls("void f(byte[] extra) { SecureRandom r = new SecureRandom(); r.setSeed(extra); }")),
    "REA-CRY-009": (cls('void f() throws Exception { Cipher.getInstance("RSA"); }'),
                    cls('void f() throws Exception { Cipher.getInstance("RSA/ECB/OAEPWithSHA-256AndMGF1Padding"); }')),
    "REA-CRY-010": (cls("void f(char[] p, byte[] s) { new PBEKeySpec(p, s, 1000, 256); }"),
                    cls("void f(char[] p, byte[] s) { new PBEKeySpec(p, s, 210000, 256); }")),
    "REA-CRY-011": (cls('void f() throws Exception { Cipher.getInstance("DES/CBC/PKCS5Padding"); }'),
                    cls('void f() throws Exception { Cipher.getInstance("AES/GCM/NoPadding"); }')),
    "REA-CRY-003": (cls('private static final byte[] K = {1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16};\n'
                        'void f() { new SecretKeySpec(K, "AES"); }'),
                    cls('void f(byte[] k) { new SecretKeySpec(k, "AES"); }')),
    "REA-CRY-012": (cls('private static final byte[] D = {30,31,23,21,119,2,21,8};\n'
                        'String f() { byte[] o = new byte[D.length]; for (int i = 0; i < D.length; i++) { o[i] = (byte) (D[i] ^ 90); }'
                        ' return new String(o); }'),
                    cls("int f(int a, int b) { return a ^ b; }")),
    "REA-SEC-001": (cls('static final String A = "ghp_abcdefghijklmnopqrstuvwxyz0123456789";\n'
                        'static final String B = "ABCDEF";\nString f() { return A + B; }'),
                    cls('static final String A = "hello";\nstatic final String B = "world";\nString f() { return A + B; }')),
    "REA-NET-004": (cls('void f() throws Exception { SSLContext.getInstance("TLSv1"); }'),
                    cls('void f() throws Exception { SSLContext.getInstance("TLSv1.2"); }')),
    "REA-NET-005": (cls('String f() { return "https://api.example.com/v1?api_key=abc"; }'),
                    cls('String f() { return "https://api.example.com/v1?page=2"; }')),
    "REA-NET-006": (cls("void f() throws Exception { new ServerSocket(8080); }"),
                    cls("void f() throws Exception { new ServerSocket(0, 50, InetAddress.getLoopbackAddress()); }")),
    "REA-WEB-002": (cls("void f(WebView w, Object o) { w.addJavascriptInterface(o, \"App\"); }"),
                    cls("void f(WebView w) { w.getSettings(); }")),
    "REA-WEB-003": (cls("void f(WebView w, String url) { w.loadUrl(url); }"),
                    cls('void f(WebView w, String url) { if (Uri.parse(url).getHost().equals("a.com")) { w.loadUrl(url); } }')),
    "REA-WEB-004": (cls("void f(WebView w) { w.getSettings().setMixedContentMode(0); }"),
                    cls("void f(WebView w) { w.getSettings().setMixedContentMode(1); }")),
    "REA-WEB-005": (cls("void f() { WebView.setWebContentsDebuggingEnabled(true); }"),
                    cls("void f() { WebView.setWebContentsDebuggingEnabled(false); }")),
    "REA-STO-001": (cls('void f(Context c, String t) { c.getSharedPreferences("a", 0).edit().putString("auth_token", t).apply(); }'),
                    cls('void f(Context c, String t) { c.getSharedPreferences("a", 0).edit().putString("theme", t).apply(); }')),
    "REA-STO-002": (cls('void f(Context c) { c.getSharedPreferences("a", 1); }'),
                    cls('void f(Context c) { c.getSharedPreferences("a", 0); }')),
    "REA-STO-003": (cls('void f(String data) throws Exception { new FileOutputStream(new File(Environment.getExternalStorageDirectory(), "x")).write(data.getBytes()); }'),
                    cls('void f(Context c, String d) throws Exception { new FileOutputStream(new File(c.getFilesDir(), "x")).write(d.getBytes()); }')),
    "REA-STO-004": (cls('void f(Context c, String token) { ((ClipboardManager) c.getSystemService("clipboard")).setPrimaryClip(ClipData.newPlainText("t", token)); }'),
                    cls('void f(Context c, String text) { ((ClipboardManager) c.getSystemService("clipboard")).setPrimaryClip(ClipData.newPlainText("t", text)); }')),
    "REA-STO-005": (cls("void f(EditText e) { e.setInputType(129); }"),
                    cls("void f(Activity a, EditText e) { e.setInputType(129); a.getWindow().setFlags(8192, 8192); }")),
    "REA-STO-006": (cls("void f(EditText e) { e.setInputType(129); }"),
                    cls("void f(EditText e) { e.setInputType(524417); }")),
    "REA-IPC-001": (cls("PendingIntent f(Context c) { return PendingIntent.getActivity(c, 0, new Intent(), 0); }"),
                    cls("PendingIntent f(Context c) { return PendingIntent.getActivity(c, 0, new Intent(c, X.class), 67108864); }")),
    "REA-IPC-002": (cls("void f(Context c, Intent i) { Intent n = (Intent) i.getParcelableExtra(\"next\"); c.startActivity(n); }"),
                    cls("void f(Context c, Intent i) { Intent n = (Intent) i.getParcelableExtra(\"next\");"
                        " if (n.getComponent() != null && n.getComponent().getPackageName().equals(c.getPackageName())) { c.startActivity(n); } }")),
    "REA-IPC-003": (cls('void f(Context c, String t) { Intent i = new Intent("a.b.C"); i.putExtra("token", t); c.sendBroadcast(i); }'),
                    cls('void f(Context c, String t) { Intent i = new Intent("a.b.C"); i.setPackage(c.getPackageName()); i.putExtra("token", t); c.sendBroadcast(i); }')),
    "REA-IPC-004": (cls("ParcelFileDescriptor openFile(Uri u, String m) throws Exception { return ParcelFileDescriptor.open(new File(dir, u.getLastPathSegment()), 1); }",
                        extends="ContentProvider"),
                    cls("ParcelFileDescriptor openFile(Uri u, String m) throws Exception { File f = new File(dir, u.getLastPathSegment()).getCanonicalFile();"
                        " if (!f.getPath().startsWith(dir.getCanonicalPath())) { throw new SecurityException(); } return ParcelFileDescriptor.open(f, 1); }",
                        extends="ContentProvider")),
    "REA-IPC-005": (cls("void f(ZipInputStream z, File d) throws Exception { ZipEntry e = z.getNextEntry(); new FileOutputStream(new File(d, e.getName())); }"),
                    cls("void f(ZipInputStream z, File d) throws Exception { ZipEntry e = z.getNextEntry(); File o = new File(d, e.getName());"
                        " if (!o.getCanonicalPath().startsWith(d.getCanonicalPath())) { throw new SecurityException(); } }")),
    "REA-AUTH-001": (cls('String f(String u, String p) { if ("admin".equals(u) && "admin".equals(p)) { return "ok"; } return null; }'),
                     cls('String f(String u, String p) { if (u.equals(p)) { return "ok"; } return null; }')),
    "REA-AUTH-002": (cls('boolean f(String h) { return h.contains("\\"alg\\":\\"none\\""); }'),
                     cls('boolean f(String h) { if (h.contains("\\"alg\\":\\"none\\"")) { throw new SecurityException(); } return true; }')),
    "REA-AUTH-003": (cls('boolean check(String x) { return "4321".equals(x); }', name="PinGate"),
                     cls('int attempts; boolean check(String x) { attempts++; return MessageDigest.isEqual(h, x.getBytes()); }', name="PinGate")),
    "REA-AUTH-005": (cls('static boolean a(String x) { return "4321".equals(x); }'),
                     cls('static boolean a(String x) { return MessageDigest.isEqual(h, x.getBytes()); }')),
    "REA-AUTH-004": (cls("boolean verifyOtp(String x) { return x.equals(stored); }", name="OtpCheck"),
                     cls("boolean verifyOtp(String x) { return Backend.check(x); }", name="OtpCheck")),
    "REA-BIZ-001": (cls('boolean isPremium(Context c) { return c.getSharedPreferences("l", 0).getBoolean("premium", false); }'),
                    cls("boolean isPremium(Context c) { return Backend.entitled(c); }")),
    "REA-REF-001": (cls('Object f() throws Exception { return Class.forName("com.acme.Secret").newInstance(); }'),
                    cls('Object f() throws Exception { return Class.forName("java.lang.String"); }')),
}


COVER = {"REA-IPC-002": "REA-FLOW-002", "REA-IPC-004": "REA-FLOW-003", "REA-IPC-005": "REA-FLOW-003",
         "REA-STO-004": "REA-FLOW-008", "REA-STO-001": "REA-FLOW-007", "REA-IPC-003": "REA-FLOW-009",
         "REA-WEB-003": "REA-FLOW-001"}


class RuleTests(unittest.TestCase):
    def test_every_rule_has_a_case(self):
        flow_or_gap = {r.id for r in ALL_RULES if r.id.startswith(("REA-FLOW-", "REA-COV-"))}
        have = set(CASES) | {r for r in ()} | flow_or_gap | {"REA-LOGIC-001", "REA-LOGIC-002"}
        self.assertEqual(sorted(set(r.id for r in ALL_RULES) - have), [])

    def test_positive_and_negative_fixtures(self):
        for rid, (pos, neg) in sorted(CASES.items()):
            with self.subTest(rule=rid):
                found = ids(pos)
                # a proven flow replaces the one-method rule at the same line
                self.assertTrue(rid in found or COVER.get(rid) in found, "should report %s" % rid)
                self.assertNotIn(rid, ids(neg), "should not report %s" % rid)
                self.assertNotIn(COVER.get(rid), ids(neg))

    def test_every_finding_is_valid_for_import_and_masked(self):
        for rid, (pos, _) in sorted(CASES.items()):
            for f in findings(pos):
                if f["id"] == rid:
                    _validate(f)
                    self.assertTrue(f["evidence"]["snippet"].strip())
                    self.assertIsInstance(f["evidence"]["line"], int)

    def test_hit_names_the_method_it_is_in(self):
        f = [x for x in findings(CASES["REA-IPC-004"][0]) if x["id"] == "REA-FLOW-003"][0]
        self.assertIn("openFile", f["evidence"]["snippet"])
        h = [x for x in findings(CASES["REA-WEB-004"][0]) if x["id"] == "REA-WEB-004"][0]
        self.assertIn("void f(WebView w)", h["evidence"]["snippet"])

    def test_library_code_is_rated_one_step_lower(self):
        src = {"androidx/x/Foo.java": cls("void f(WebView w) { w.getSettings().setMixedContentMode(0); }")}
        f = findings(src)[0]
        self.assertEqual((f["id"], f["severity"]), ("REA-WEB-004", "low"))
        self.assertLessEqual(f["confidence"], 0.5)
        self.assertIn("library code", f["evidence"]["limitations"])

    def test_app_level_absence_rule_is_off_for_libraries(self):
        src = cls("void f(EditText e) { e.setInputType(129); }")
        self.assertIn("REA-STO-005", ids(src))
        self.assertNotIn("REA-STO-005", ids(src, library=True))

    def test_the_worst_hit_is_the_evidence_and_others_are_listed(self):
        src = {"p/A.java": cls("void f(Context c) { c.getSharedPreferences(\"a\", 1); }", name="A"),
               "androidx/B.java": cls("void g(Context c) { c.getSharedPreferences(\"b\", 1); }", name="B")}
        f = [x for x in findings(src) if x["id"] == "REA-STO-002"][0]
        self.assertTrue(f["evidence"]["file"].endswith("p/A.java"))
        self.assertIn("also: androidx/B.java", f["evidence"]["snippet"])

    def test_a_crashing_rule_does_not_stop_the_others(self):
        from area.code.engine import Ctx, Rule, run_rules

        def boom(ix, ctx):
            raise ValueError("x")

        good = [r for r in ALL_RULES if r.id == "REA-WEB-004"]
        bad = Rule("REA-X-001", "t", "low", "exposure", "MASVS-CODE-4", "i", "f", 0.5, "S", boom)
        ix = Index.from_sources({"p/Foo.java": CASES["REA-WEB-004"][0]})
        self.assertEqual([f["id"] for f in run_rules(ix, [bad] + good, Ctx())], ["REA-WEB-004"])

    def test_no_rule_fires_on_plain_code(self):
        plain = cls("int add(int a, int b) { return a + b; }\nString name() { return \"hello\"; }")
        self.assertEqual(findings(plain), [])


if __name__ == "__main__":
    unittest.main()


class CodeBudgetTests(unittest.TestCase):
    def test_rules_stop_at_the_deadline_and_are_listed(self):
        import time as _t
        from area.code.engine import Ctx, run_rules
        from area.code.rules import ALL_RULES

        skipped = []
        ctx = Ctx(deadline=_t.monotonic() - 1, skipped=skipped)
        self.assertEqual(run_rules(None, ALL_RULES, ctx), [])
        self.assertEqual(skipped, [r.id for r in ALL_RULES])

    def test_no_deadline_skips_nothing(self):
        from area.code.engine import Ctx, run_rules

        skipped = []
        self.assertEqual(run_rules(None, [], Ctx(skipped=skipped)), [])
        self.assertEqual(skipped, [])
