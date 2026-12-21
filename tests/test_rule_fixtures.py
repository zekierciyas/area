"""Positive and negative fixtures for rules that had none. The coverage gate counts this file."""
import os
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "src"))
sys.path.insert(0, HERE)

from area.chains import build_chains  # noqa: E402
from test_code import cls, ids  # noqa: E402


class RuleFixtures(unittest.TestCase):
    def test_flow_rules_without_a_test_before(self):
        self.assertIn("REA-FLOW-004", ids(cls(
            'void f(SQLiteDatabase db) { db.rawQuery("SELECT * FROM t WHERE a=" + '
            'getIntent().getStringExtra("q"), null); }', extends="Activity")))
        self.assertIn("REA-FLOW-005", ids(cls(
            'void f() throws Exception { Class.forName(getIntent().getStringExtra("c")); }',
            extends="Activity")))
        self.assertIn("REA-FLOW-010", ids(cls(
            'void f() throws Exception { String token = getToken(); '
            'URL u = new URL("https://a/x?t=" + token); }', imports="import java.net.URL;")))

    def test_negative_for_the_same_rules(self):
        self.assertNotIn("REA-FLOW-004", ids(cls(
            'void f(SQLiteDatabase db) { db.rawQuery("SELECT * FROM t WHERE a=?", '
            'new String[]{getIntent().getStringExtra("q")}); }', extends="Activity")))
        self.assertNotIn("REA-FLOW-005", ids(cls(
            'void f() throws Exception { Class.forName("p.Known"); }', extends="Activity")))
        self.assertNotIn("REA-FLOW-010", ids(cls(
            'void f() throws Exception { String token = getToken(); '
            'URL u = new URL("https://a/x"); u.openConnection().setRequestProperty("Authorization", token); }',
            imports="import java.net.URL;")))

    def test_a_check_named_signature_matches_is_a_validity_check(self):
        closed = cls('''boolean signatureMatches() { try { return verify(); } catch (Exception e) { return false; } }
            boolean verify() { return true; }''')
        opened = cls('''boolean signatureMatches() { try { return verify(); } catch (Exception e) { return true; } }
            boolean verify() { return true; }''')
        self.assertNotIn("REA-LOGIC-002", ids(closed))
        self.assertIn("REA-LOGIC-002", ids(opened))

    def test_a_sealed_value_is_not_a_plain_secret_in_preferences(self):
        sealed = cls('''void f(Context c, byte[] data) throws Exception {
            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            byte[] ct = cipher.doFinal(data);
            c.getSharedPreferences("a", 0).edit().putString("token", Base64.encodeToString(ct, 0)).apply(); }''')
        plain = cls('''void f(Context c, String t) {
            c.getSharedPreferences("a", 0).edit().putString("token", t).apply(); }''')
        self.assertNotIn("REA-STO-001", ids(sealed))
        self.assertIn("REA-STO-001", ids(plain))

    def test_a_numeric_constant_check_is_found_without_names(self):
        self.assertIn("REA-AUTH-005", ids(cls('static boolean a(String s) { return "1234".equals(s); }')))
        self.assertIn("REA-AUTH-005", ids(cls('boolean x(String s) { return s.equals("483920"); }')))
        # not a PIN check: other shapes
        for src in ('boolean a(String s) { return "2024".equals(s); }',          # a year
                    'boolean a(String s) { String t = foo(); return "1234".equals(t); }',   # not the argument
                    'void a(String s) { "1234".equals(s); }',                    # not a boolean method
                    'boolean a(String s) { return "abcd".equals(s); }'):         # not digits
            self.assertNotIn("REA-AUTH-005", ids(cls(src)), src)
        # the rules that read names own this case
        self.assertNotIn("REA-AUTH-005", ids(cls('static boolean check(String s) { return "1234".equals(s); }',
                                                 name="PinGate")))

    def test_chains(self):
        def f(i, sev="medium", file="x", snippet="s"):
            return {"id": i, "title": i, "category": "exposure", "severity": sev, "confidence": 0.9,
                    "evidence": {"file": file, "line": 1, "snippet": snippet}}
        got = {c["id"]: c for c in build_chains([
            f("AREA-MANIFEST-005", "low", "AndroidManifest.xml", "activity: p.Link"),
            f("REA-FLOW-001", "high"), f("REA-WEB-002"),
            f("AREA-MANIFEST-003", "high"), f("AREA-NET-001"), f("REA-NET-005"),
            f("REA-SIG-001"), f("AREA-TAMPER-001"), f("AREA-OBF-001"),
            f("REA-FLOW-002", "high")])}
        for cid in ("REA-CHAIN-003", "REA-CHAIN-004", "REA-CHAIN-005", "REA-CHAIN-006"):
            self.assertIn(cid, got)
        self.assertIn("REA-WEB-002", got["REA-CHAIN-003"]["chain"])       # the optional member joins
        self.assertEqual(got["REA-CHAIN-004"]["chain"][:2], ["AREA-MANIFEST-003", "AREA-NET-001"])
        # a chain needs every required member
        self.assertNotIn("REA-CHAIN-004", {c["id"] for c in build_chains([f("AREA-MANIFEST-003", "high")])})



if __name__ == "__main__":
    unittest.main()
