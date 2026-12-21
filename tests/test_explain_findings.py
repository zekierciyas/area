import io
import json
import os
import sys
import tempfile
import unittest
from contextlib import redirect_stdout

ROOT = os.path.join(os.path.dirname(__file__), "..")
sys.path.insert(0, os.path.join(ROOT, "src"))
sys.path.insert(0, os.path.dirname(__file__))

from area import catalog, explain, findings, ui  # noqa: E402
from area.cli import main  # noqa: E402
from area.commands_help import BY_NAME, COMMANDS, GROUPS  # noqa: E402
from area.compliance import RULE_CONTROLS  # noqa: E402
from area.jadx_checks import RULES  # noqa: E402
from area.scan import run_scan  # noqa: E402
from test_android import AWS_KEY, BAD_MANIFEST, PLAIN_NAMES, build_axml, dex_like, make_apk  # noqa: E402

UNMAPPED = {"AREA-MANIFEST-000", "AREA-OBF-000", "IOS-000", "IOS-008", "IOS-009", "IOS-011", "IOS-016",
            "AREA-JS-000", "AREA-ELEC-009", "AREA-DOTNET-006"}


def term():
    s = io.StringIO()
    return ui.Term(s, mode="lines", unicode_ok=True), s


class CatalogTests(unittest.TestCase):
    def test_every_rule_is_explained(self):
        ids = set(RULE_CONTROLS) | UNMAPPED | {r[0] for r in RULES} | {"REA-SDK-001", "REA-SDK-002",
                                                                       "REA-DEP-001"}
        self.assertEqual(sorted(i for i in ids if i not in catalog.CATALOG), [])

    def test_entries_are_complete_and_short(self):
        for rid, e in catalog.CATALOG.items():
            self.assertEqual(set(e), set(catalog.F), rid)
            for k, v in e.items():
                self.assertTrue(v.strip(), "%s.%s is empty" % (rid, k))
                if k in ("why", "attack", "fix", "how"):
                    self.assertLess(len(v), 420, "%s.%s is too long" % (rid, k))
            self.assertIn(e["category"].split(" ")[0], ("obfuscation", "anti_tamper", "anti_debug", "secrets",
                                                        "network", "storage", "exposure", "third_party",
                                                        "several"), rid)

    def test_lookup_is_case_insensitive_and_knows_families(self):
        self.assertIs(catalog.lookup("area-obf-001"), catalog.CATALOG["AREA-OBF-001"])
        self.assertIn("vulnerabilities", catalog.lookup("REA-VULN-007")["title"])
        self.assertIn("exposure", catalog.lookup("REA-EXP-002")["title"])
        self.assertIsNone(catalog.lookup("NOPE-001"))

    def test_english_ascii(self):
        text = json.dumps(catalog.CATALOG)
        self.assertTrue(text.isascii())


class ExplainTests(unittest.TestCase):
    def test_rule_card(self):
        t, s = term()
        self.assertEqual(explain.explain("AREA-OBF-001", t), 0)
        out = s.getvalue()
        for needle in ("AREA-OBF-001", "Class names are not, or only partly, obfuscated", "MASVS: RESILIENCE-3",
                       "Why it matters", "How an attacker uses it", "How to fix it", "How area finds it",
                       "area fix <scan.json> AREA-OBF-001"):
            self.assertIn(needle, out)

    def test_command_card_shows_modes_and_examples(self):
        t, s = term()
        self.assertEqual(explain.explain("scan", t), 0)
        out = s.getvalue()
        for needle in ("area scan", "Usage", "Modes", "quick", "standard", "deep", "--osv", "Examples"):
            self.assertIn(needle, out)

    def test_unknown_word_gets_suggestions_and_exit_2(self):
        t, s = term()
        self.assertEqual(explain.explain("AREA-OBF-0001", t), 2)
        self.assertIn("Did you mean: AREA-OBF-001", s.getvalue())
        t, s = term()
        self.assertEqual(explain.explain("scna", t), 2)
        self.assertIn("scan", s.getvalue())

    def test_index(self):
        t, s = term()
        self.assertEqual(explain.explain("", t), 0)
        self.assertIn("families:", s.getvalue())
        self.assertIn("scan", s.getvalue())

    def test_cli(self):
        out = io.StringIO()
        with redirect_stdout(out):
            self.assertEqual(main(["explain", "IOS-005"]), 0)
            self.assertEqual(main(["explain", "nope"]), 2)
        self.assertIn("position independent", out.getvalue())


class RegistryTests(unittest.TestCase):
    def test_every_entry_is_complete(self):
        groups = {g for g, _ in GROUPS}
        names = [c["name"] for c in COMMANDS]
        self.assertEqual(len(names), len(set(names)))
        for c in COMMANDS:
            self.assertIn(c["group"], groups, c["name"])
            self.assertTrue(c["summary"] and c["usage"].startswith("area "), c["name"])
            self.assertTrue(c["examples"], c["name"])
            self.assertLess(len(c["summary"]), 80, c["name"])
        self.assertEqual(set(BY_NAME), set(names))

    def test_scan_levels_are_documented(self):
        modes = {m[0] for m in BY_NAME["scan"]["modes"]}
        self.assertTrue({"quick", "standard", "deep", "--osv"} <= modes)


def make_scan():
    d = tempfile.mkdtemp()
    apk = os.path.join(d, "a.apk")
    make_apk(apk, build_axml(BAD_MANIFEST), dex_like(PLAIN_NAMES), {"assets/c": AWS_KEY})
    return run_scan(apk, authorized=True).to_dict()


class FindingsTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.scan = make_scan()

    def test_minimum_severity(self):
        rows = findings.select(self.scan["findings"], severity="high")
        self.assertTrue(rows)
        self.assertTrue(all(f["severity"] in ("critical", "high") for f in rows))
        low = findings.select(self.scan["findings"], severity="low")
        self.assertGreater(len(low), len(rows))

    def test_info_and_inconclusive_are_hidden_unless_all(self):
        scan = json.loads(json.dumps(self.scan))
        extra = dict(scan["findings"][0], id="X-INFO", severity="info")
        inc = dict(scan["findings"][0], id="X-INC", inconclusive=True)
        scan["findings"] += [extra, inc]
        ids = {f["id"] for f in findings.select(scan["findings"])}
        self.assertNotIn("X-INFO", ids)
        self.assertNotIn("X-INC", ids)
        ids = {f["id"] for f in findings.select(scan["findings"], show_all=True)}
        self.assertTrue({"X-INFO", "X-INC"} <= ids)

    def test_filters(self):
        net = findings.select(self.scan["findings"], category="network")
        self.assertTrue(net and all(f["category"] == "network" for f in net))
        res = findings.select(self.scan["findings"], masvs="resilience-4")
        self.assertTrue(res and all("MASVS-RESILIENCE-4" in
                                    __import__("area.compliance", fromlist=["x"]).controls_for(f)
                                    for f in res))
        self.assertEqual(findings.select(self.scan["findings"], source="rea"), [])

    def test_sorting(self):
        fs = self.scan["findings"]
        by_sev = findings.sort_findings(fs, "severity")
        self.assertEqual(by_sev[0]["severity"], "critical")
        by_effort = findings.sort_findings(fs, "effort")
        efforts = [f["effort"] for f in by_effort]
        self.assertEqual(efforts, sorted(efforts, key="SML".index))
        self.assertEqual([f["id"] for f in findings.sort_findings(fs, "id")],
                         sorted(f["id"] for f in fs))
        conf = [f["confidence"] for f in findings.sort_findings(fs, "confidence")]
        self.assertEqual(conf, sorted(conf, reverse=True))

    def test_render(self):
        t, s = term()
        rows = findings.sort_findings(findings.select(self.scan["findings"]), "severity")
        findings.render(rows, len(self.scan["findings"]), t, width=100)
        out = s.getvalue()
        self.assertIn("SEV", out)
        self.assertIn("AREA-MANIFEST-001", out)
        self.assertIn("CRITICAL", out)
        self.assertIn("finding(s) shown", out)
        self.assertTrue(all(len(l) <= 104 for l in out.splitlines()))
        t, s = term()
        findings.render([], 5, t)
        self.assertIn("No findings match", s.getvalue())

    def test_cli(self):
        d = tempfile.mkdtemp()
        sp = os.path.join(d, "s.json")
        with open(sp, "w") as f:
            json.dump(self.scan, f)
        out = io.StringIO()
        with redirect_stdout(out):
            self.assertEqual(main(["findings", sp, "--severity", "high", "--limit", "2", "--json"]), 0)
        rows = json.loads(out.getvalue())
        self.assertEqual(len(rows), 2)
        out = io.StringIO()
        with redirect_stdout(out):
            self.assertEqual(main(["findings", sp, "--category", "secrets"]), 0)
        self.assertIn("AREA-SECRET-001", out.getvalue())
        err = io.StringIO()
        with redirect_stdout(io.StringIO()):
            import contextlib
            with contextlib.redirect_stderr(err):
                self.assertEqual(main(["findings", "/no/such.json"]), 2)
        self.assertIn("cannot read", err.getvalue())


if __name__ == "__main__":
    unittest.main()
