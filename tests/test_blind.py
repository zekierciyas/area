"""Unreadable names: the rules that read names are blind, the score says so, a mapping restores them."""
import copy
import os
import sys
import tempfile
import unittest
import zipfile

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "src"))
sys.path.insert(0, HERE)

from area import deep  # noqa: E402
from area.code.index import Index  # noqa: E402
from area.code.rules import NAME_RULES, name_readability  # noqa: E402
from area.models import ScanResult  # noqa: E402
from area.rea_import import import_rea  # noqa: E402
from area.report import RENDERERS  # noqa: E402
from area.report.model import blind_text  # noqa: E402
from test_code import cls  # noqa: E402
from test_full_report import _scan  # noqa: E402


def readable():
    body = "\n".join("void handleRequest%d() {}" % i for i in range(30))
    return Index.from_sources({"p/Foo.java": cls(body, name="RequestHandler")})


class ReadabilityTests(unittest.TestCase):
    def test_short_names_are_unreadable(self):
        names = {"p/a.java": cls("\n".join("void %s() {}" % chr(97 + i) for i in range(25)), name="a")}
        info = name_readability(Index.from_sources(names))
        self.assertIsNotNone(info)
        self.assertEqual(info["blind_rules"], list(NAME_RULES))
        self.assertLess(info["readable"], 0.5)

    def test_readable_code_is_not_blind(self):
        self.assertIsNone(name_readability(readable()))

    def test_too_few_names_say_nothing(self):
        self.assertIsNone(name_readability(Index.from_sources({"p/a.java": cls("void a() {}", name="a")})))

    def test_library_code_is_not_counted(self):
        src = {"androidx/core/a.java": "package androidx.core;\n" + cls(
            "\n".join("void a%d() {}" % i for i in range(30)), name="a").split("\n", 1)[1]}
        self.assertIsNone(name_readability(Index.from_sources(src)))


def with_blind(scan, **kw):
    scan = copy.deepcopy(scan)
    scan["findings"] = []
    r = ScanResult.from_dict(scan)
    r.method = dict(r.method, blind=dict({"readable": 0.1, "names": 200, "rules_total": 50,
                                          "blind_rules": list(NAME_RULES),
                                          "partly_blind_rules": ["REA-STO-001"]}, **kw))
    return r.to_dict()


class ScoreTests(unittest.TestCase):
    def test_a_clean_result_on_unreadable_names_cannot_be_an_a(self):
        s = with_blind(_scan())["score"]
        self.assertEqual((s["overall"], s["grade"]), (89, "B"))
        b = s["blind"]
        self.assertTrue(b["applied"])
        self.assertEqual(b["cap"], 89)
        self.assertEqual(b["rule_coverage"], 90)
        self.assertEqual(b["rules"], list(NAME_RULES))

    def test_a_low_score_is_left_alone_but_still_names_the_blind_rules(self):
        scan = _scan()
        r = ScanResult.from_dict(scan)
        r.method = dict(r.method, blind={"readable": 0.1, "names": 200, "rules_total": 50,
                                         "blind_rules": list(NAME_RULES)})
        s = r.to_dict()["score"]
        self.assertLess(s["overall"], 89)
        self.assertFalse(s["blind"]["applied"])

    def test_no_blind_info_means_no_cap(self):
        r = ScanResult.from_dict(dict(_scan(), findings=[]))
        self.assertNotIn("blind", r.to_dict()["score"])
        self.assertEqual(r.to_dict()["score"]["overall"], 100)

    def test_import_keeps_the_blind_facts_and_validates_them(self):
        payload = {"findings": [], "names": {"readable": 7, "names": 50, "rules_total": 50,
                                             "blind_rules": ["REA-AUTH-003", "not an id", 5]}}
        merged, _ = import_rea(dict(_scan(), findings=[]), payload)
        b = merged["method"]["blind"]
        self.assertEqual(b["blind_rules"], ["REA-AUTH-003"])
        self.assertEqual(b["readable"], 1.0)         # clamped


class ReportTests(unittest.TestCase):
    def test_every_report_says_it_and_never_calls_it_clean(self):
        scan = with_blind(_scan())
        text = blind_text(scan["score"]["blind"])
        for needle in ("Names are unreadable", "10% of class and method names", "capped at 89", "--mapping"):
            self.assertIn(needle, text)
        for fmt, aud in (("md", "developer"), ("md", "reviewer"), ("html", "developer")):
            self.assertIn("Names are unreadable", RENDERERS[fmt](scan, aud), (fmt, aud))
        self.assertTrue(RENDERERS["pdf"](scan, "developer").startswith(b"%PDF"))
        self.assertTrue(RENDERERS["pdf"](scan, "reviewer").startswith(b"%PDF"))


class MappingArgsTests(unittest.TestCase):
    def apk(self, map_id=None):
        p = os.path.join(tempfile.mkdtemp(), "a.apk")
        with zipfile.ZipFile(p, "w") as z:
            z.writestr("classes.dex", b"dex\n035 r8-map-id-%s" % (map_id or "abc123").encode())
        return p

    def mapping(self, map_id="abc123"):
        p = os.path.join(tempfile.mkdtemp(), "mapping.txt")
        with open(p, "w") as f:
            f.write("# compiler: R8\n# pg_map_id: %s\nfoo.Bar -> a:\n" % map_id)
        return p

    def test_no_mapping_no_arguments(self):
        self.assertEqual(deep.mapping_args(None, self.apk(), lambda s: None), [])

    def test_arguments_for_jadx(self):
        lines = []
        args = deep.mapping_args(self.mapping(), self.apk(), lines.append)
        self.assertEqual(args[0], "--mappings-path")
        self.assertIn("-Prename-mappings.format=PROGUARD_FILE", args)
        self.assertIn("-Prename-mappings.invert=yes", args)
        self.assertTrue(any("names restored" in x for x in lines))
        self.assertFalse(any("warning" in x for x in lines))

    def test_a_mapping_of_another_build_is_called_out(self):
        lines = []
        deep.mapping_args(self.mapping("ffff"), self.apk("abc123"), lines.append)
        self.assertTrue(any("another build" in x for x in lines))

    def test_a_missing_file_is_an_error(self):
        with self.assertRaises(deep.DeepError):
            deep.mapping_args("/no/such/mapping.txt", self.apk(), lambda s: None)


if __name__ == "__main__":
    unittest.main()


class MethodNameRestoreTests(unittest.TestCase):
    MAP = """# compiler: R8
foo.License -> t:
    1:22:java.lang.String demo(android.content.Context,foo.Backend):14:14 -> a
    1:14:boolean isPremium(android.content.Context):10:10 -> b
foo.Util -> u:
    boolean check(java.lang.String) -> a
    boolean check(java.lang.String,int) -> a
    int count(java.util.List<java.lang.String>) -> b
"""

    def tree(self, files):
        d = tempfile.mkdtemp()
        for path, text in files.items():
            os.makedirs(os.path.dirname(os.path.join(d, path)), exist_ok=True)
            with open(os.path.join(d, path), "w") as f:
                f.write(text)
        return d

    def test_mapping_parser(self):
        from area.code.mapping import parse_mapping
        m = parse_mapping(self.MAP)
        self.assertEqual(m["foo.License"]["obf"], "t")
        self.assertIn(("isPremium", ("Context",), "b"), m["foo.License"]["methods"])
        self.assertIn(("count", ("List",), "b"), m["foo.Util"]["methods"])

    def test_declarations_and_clear_calls_are_renamed(self):
        from area.code.mapping import restore_method_names
        d = self.tree({
            "foo/License.java": "package foo;\npublic class License {\n  public static String a(Context c, Backend b) "
                                "{ return \"x\" + b(c); }\n  public static boolean b(Context c) { return c.getBoolean(); }\n}\n",
            "foo/Other.java": "package foo;\npublic class Other {\n  boolean f(Context c) { return License.b(c); }\n}\n"})
        counts = restore_method_names(d, self.MAP)
        self.assertEqual(counts["declarations"], 2)
        a = open(os.path.join(d, "foo/License.java")).read()
        self.assertIn("boolean isPremium(Context c)", a)
        self.assertIn("String demo(Context c, Backend b)", a)
        self.assertIn('"x" + isPremium(c)', a)
        self.assertIn("License.isPremium(c)", open(os.path.join(d, "foo/Other.java")).read())

    def test_overloads_are_told_apart_by_their_parameters(self):
        from area.code.mapping import restore_method_names
        d = self.tree({"foo/Util.java": "package foo;\npublic class Util {\n  boolean a(String s) { return true; }\n"
                                        "  boolean a(String s, int n) { return false; }\n}\n"})
        restore_method_names(d, self.MAP)
        text = open(os.path.join(d, "foo/Util.java")).read()
        self.assertIn("boolean check(String s) {", text)
        self.assertIn("boolean check(String s, int n) {", text)

    def test_nothing_else_changes(self):
        from area.code.mapping import restore_method_names
        src = "package foo;\npublic class Util {\n  // a comment with b(\n  int zzz() { return 1; }\n}\n"
        d = self.tree({"foo/Util.java": src})
        restore_method_names(d, self.MAP)
        self.assertEqual(open(os.path.join(d, "foo/Util.java")).read(), src)
