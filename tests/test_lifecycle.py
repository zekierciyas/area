import copy
import datetime as dt
import json
import os
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from io import StringIO

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
sys.path.insert(0, os.path.dirname(__file__))

from area.baseline import apply_baseline, create_baseline  # noqa: E402
from area.cli import main  # noqa: E402
from area.compare import compare  # noqa: E402
from area.lifecycle import fix_text, verify  # noqa: E402
from area.report import render_markdown  # noqa: E402
from area.scan import run_scan  # noqa: E402
from test_android import (AWS_KEY, BAD_MANIFEST, PLAIN_NAMES, SHORT_NAMES, build_axml,  # noqa: E402
                          dex_like, make_apk)

TODAY = dt.date(2026, 11, 25)
HARD_MANIFEST = ("manifest", {}, [("application", {"allowBackup": "false"}, [])])
HARD_CODE = b"isDebuggerConnected frida GET_SIGNING_CERTIFICATES CertificatePinner"
# debuggable fixed and key removed, but cleartext traffic and plain names remain
HALF_MANIFEST = ("manifest", {}, [("application", {"allowBackup": "false",
                                                    "usesCleartextTraffic": "true"}, [])])


class Base(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()

    def apk(self, name, manifest, names, extra=None, files=None):
        p = os.path.join(self.d, name)
        make_apk(p, build_axml(manifest), dex_like(names, extra or b""), files)
        return p

    def scan(self, path):
        return run_scan(path, authorized=True).to_dict()

    def old_new(self):
        old = self.scan(self.apk("old.apk", BAD_MANIFEST, PLAIN_NAMES,
                                 files={"assets/c.json": AWS_KEY}))
        new = self.scan(self.apk("new.apk", HARD_MANIFEST, SHORT_NAMES, HARD_CODE))
        return old, new

    def cli(self, *argv):
        out, err = StringIO(), StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = main(list(argv))
        return code, out.getvalue(), err.getvalue()

    def write(self, name, data):
        p = os.path.join(self.d, name)
        with open(p, "w") as f:
            json.dump(data, f)
        return p


class DiffTests(Base):
    def test_improvement(self):
        old, new = self.old_new()
        d = compare(old, new)
        self.assertGreater(d["score"]["delta"], 0)
        self.assertFalse(d["regression"])
        self.assertIn("AREA-MANIFEST-001", {f["id"] for f in d["fixed"]})
        self.assertEqual(d["new"], [])
        self.assertEqual(d["persisting"], [])

    def test_regression(self):
        old, new = self.old_new()
        d = compare(new, old)
        self.assertTrue(d["regression"])
        self.assertLess(d["score"]["delta"], 0)
        self.assertTrue(any(f["severity"] == "critical" for f in d["new"]))

    def test_caveats(self):
        old, _ = self.old_new()
        d = compare(old, copy.deepcopy(old))
        self.assertIn("byte-identical", d["caveats"][0])
        other = copy.deepcopy(old)
        other["score"]["scoring_version"] = 99
        self.assertTrue(any("Scoring versions" in c for c in compare(old, other)["caveats"]))

    def test_cli_diff_and_exit_code(self):
        old, new = self.old_new()
        o, n = self.write("o.json", old), self.write("n.json", new)
        code, out, _ = self.cli("diff", o, n, "--fail-on-regression")
        self.assertEqual(code, 0)
        self.assertIn("no regression", out)
        code, out, _ = self.cli("diff", n, o, "--fail-on-regression")
        self.assertEqual(code, 1)
        self.assertIn("Result: regression", out)
        code, out, _ = self.cli("diff", n, o, "--json")
        self.assertEqual(code, 0)
        self.assertTrue(json.loads(out)["regression"])

    def test_cli_diff_targets_need_authorization(self):
        a = self.apk("a.apk", BAD_MANIFEST, PLAIN_NAMES)
        b = self.apk("b.apk", HARD_MANIFEST, SHORT_NAMES, HARD_CODE)
        self.assertEqual(self.cli("diff", a, b)[0], 2)
        self.assertEqual(self.cli("diff", a, b, "--authorized")[0], 0)


class VerifyTests(Base):
    def test_all_closed(self):
        old, new = self.old_new()
        v = verify(old, new)
        self.assertTrue(v["ok"])
        self.assertTrue(v["closed"])
        self.assertEqual(v["open"], [])

    def test_partial_fix_is_not_ok(self):
        old = self.scan(self.apk("old.apk", BAD_MANIFEST, PLAIN_NAMES,
                                 files={"assets/c.json": AWS_KEY}))
        half = self.scan(self.apk("half.apk", HALF_MANIFEST, PLAIN_NAMES))
        v = verify(old, half)
        self.assertFalse(v["ok"])
        open_ids = {f["id"] for f in v["open"]}
        self.assertIn("AREA-MANIFEST-003", open_ids)
        closed_ids = {f["id"] for f in v["closed"]}
        self.assertIn("AREA-MANIFEST-001", closed_ids)
        self.assertIn("AREA-SECRET-001", closed_ids)
        # restricting to fixed findings passes
        self.assertTrue(verify(old, half, ["AREA-MANIFEST-001", "AREA-SECRET-001"])["ok"])

    def test_unknown_id(self):
        old, new = self.old_new()
        with self.assertRaises(ValueError):
            verify(old, new, ["AREA-NOPE-001"])

    def test_rea_findings_are_not_verifiable(self):
        old, new = self.old_new()
        old = copy.deepcopy(old)
        f = copy.deepcopy(old["findings"][0])
        f.update(id="REA-SDK-001", source="rea")
        old["findings"].append(f)
        v = verify(old, new)
        self.assertEqual([x["id"] for x in v["unverifiable"]], ["REA-SDK-001"])
        self.assertTrue(v["ok"])

    def test_cli_verify_target(self):
        old = self.scan(self.apk("old.apk", BAD_MANIFEST, PLAIN_NAMES))
        o = self.write("o.json", old)
        good = self.apk("good.apk", HARD_MANIFEST, SHORT_NAMES, HARD_CODE)
        code, out, _ = self.cli("verify", o, good, "--authorized", "-o",
                                os.path.join(self.d, "new.json"))
        self.assertEqual(code, 0)
        self.assertIn("Result: all checked findings are closed", out)
        self.assertTrue(os.path.isfile(os.path.join(self.d, "new.json")))
        bad = self.apk("bad.apk", BAD_MANIFEST, PLAIN_NAMES)
        self.assertEqual(self.cli("verify", o, bad, "--authorized")[0], 1)
        self.assertEqual(self.cli("verify", o, good)[0], 2)  # needs --authorized
        self.assertEqual(self.cli("verify", o, good, "--authorized", "--ids", "NOPE")[0], 2)


class FixTests(Base):
    def test_fix_text(self):
        old, _ = self.old_new()
        t = fix_text(old, "AREA-MANIFEST-001")
        for needle in ("# Fix AREA-MANIFEST-001", "## What was found", "## Fix", "## Verify",
                       "area verify", "isDebuggable = false"):
            self.assertIn(needle, t)
        with self.assertRaises(ValueError) as cm:
            fix_text(old, "AREA-NOPE-001")
        self.assertIn("AREA-MANIFEST-001", str(cm.exception))

    def test_cli_fix(self):
        old, _ = self.old_new()
        p = self.write("s.json", old)
        code, out, _ = self.cli("fix", p)
        self.assertEqual(code, 0)
        self.assertIn("AREA-MANIFEST-001", out)
        self.assertLess(out.index("AREA-MANIFEST-001"), out.index("AREA-OBF-001"))
        self.assertEqual(self.cli("fix", p, "AREA-MANIFEST-001")[0], 0)
        self.assertEqual(self.cli("fix", p, "AREA-NOPE-001")[0], 2)

    def test_rea_finding_fix_mentions_recheck(self):
        old, _ = self.old_new()
        f = copy.deepcopy(old["findings"][0])
        f.update(id="REA-SDK-001", source="rea")
        old["findings"].append(f)
        self.assertIn("REA", fix_text(old, "REA-SDK-001").split("## Verify")[1])


class BaselineTests(Base):
    def test_create_rules(self):
        old, _ = self.old_new()
        with self.assertRaises(ValueError):
            create_baseline(old, "  ", today=TODAY)
        with self.assertRaises(ValueError):
            create_baseline(old, "x" * 501, today=TODAY)
        with self.assertRaises(ValueError):
            create_baseline(old, "ok", ids=["AREA-NOPE-001"], today=TODAY)
        with self.assertRaises(ValueError):
            create_baseline(old, "ok", expires="2026-11-25", today=TODAY)
        with self.assertRaises(ValueError):
            create_baseline(old, "ok", expires="soon", today=TODAY)
        b = create_baseline(old, "known", ids=["AREA-OBF-001"], expires="2027-01-01", today=TODAY)
        self.assertEqual([e["id"] for e in b["entries"]], ["AREA-OBF-001"])
        # merging does not duplicate
        b2 = create_baseline(old, "again", ids=["AREA-OBF-001", "AREA-MANIFEST-002"],
                             today=TODAY, existing=b)
        self.assertEqual(sorted(e["id"] for e in b2["entries"]),
                         ["AREA-MANIFEST-002", "AREA-OBF-001"])

    def test_apply_moves_findings_out_of_score(self):
        old, _ = self.old_new()
        b = create_baseline(old, "legacy module", ids=["AREA-MANIFEST-001"], today=TODAY)
        merged, notes = apply_baseline(old, b, today=TODAY)
        self.assertEqual(notes, [])
        self.assertNotIn("AREA-MANIFEST-001", {f["id"] for f in merged["findings"]})
        self.assertEqual(merged["accepted"][0]["reason"], "legacy module")
        self.assertGreater(merged["score"]["overall"], old["score"]["overall"])
        md = render_markdown(merged)
        self.assertIn("## Accepted risks", md)
        self.assertIn("legacy module", md)
        self.assertIn("1 accepted risk(s) are excluded", md)

    def test_accepting_is_not_fixing(self):
        old, _ = self.old_new()
        b = create_baseline(old, "known", ids=["AREA-MANIFEST-001"], today=TODAY)
        merged, _ = apply_baseline(old, b, today=TODAY)
        d = compare(old, merged)
        self.assertNotIn("AREA-MANIFEST-001", {f["id"] for f in d["fixed"]})
        self.assertIn("AREA-MANIFEST-001", {f["id"] for f in d["persisting"]})
        v = verify(old, merged, ["AREA-MANIFEST-001"])
        self.assertEqual([f["id"] for f in v["accepted"]], ["AREA-MANIFEST-001"])
        self.assertEqual(v["closed"], [])

    def test_expired_entries_apply_again(self):
        old, _ = self.old_new()
        b = create_baseline(old, "temp", ids=["AREA-MANIFEST-001"], expires="2026-12-01",
                            today=TODAY)
        merged, notes = apply_baseline(old, b, today=dt.date(2026, 12, 2))
        self.assertIn("AREA-MANIFEST-001", {f["id"] for f in merged["findings"]})
        self.assertNotIn("accepted", merged)
        self.assertTrue(any("expired" in n for n in notes))

    def test_stale_entry_is_reported(self):
        _, new = self.old_new()
        b = {"version": 1, "entries": [{"id": "AREA-GONE-001", "category": "secrets",
                                        "reason": "x", "accepted_on": "2026-11-01"}]}
        _, notes = apply_baseline(new, b, today=TODAY)
        self.assertTrue(any("matches no finding" in n for n in notes))

    def test_invalid_baseline_files(self):
        old, _ = self.old_new()
        for bad in ({}, {"version": 2, "entries": []}, {"version": 1, "entries": [{"id": "x"}]},
                    {"version": 1, "entries": [{"id": "x", "reason": "r",
                                                "accepted_on": "yesterday"}]}):
            with self.assertRaises(ValueError):
                apply_baseline(old, bad)

    def test_cli_flow(self):
        apk = self.apk("a.apk", BAD_MANIFEST, PLAIN_NAMES)
        scan_p = os.path.join(self.d, "s.json")
        bl_p = os.path.join(self.d, "b.json")
        self.assertEqual(self.cli("scan", apk, "--authorized", "-o", scan_p)[0], 0)
        self.assertEqual(self.cli("baseline", "create", scan_p, "--reason", "legacy",
                                  "--ids", "AREA-OBF-001", "-o", bl_p)[0], 0)
        with self.assertRaises(SystemExit):  # argparse refuses a missing --reason
            self.cli("baseline", "create", scan_p, "-o", bl_p)
        self.assertEqual(self.cli("baseline", "create", scan_p, "--reason", " ", "-o", bl_p)[0], 2)
        # scan --baseline applies it
        sb = os.path.join(self.d, "sb.json")
        self.assertEqual(self.cli("scan", apk, "--authorized", "--baseline", bl_p, "-o", sb)[0], 0)
        self.assertEqual(json.load(open(sb))["accepted"][0]["id"], "AREA-OBF-001")
        # report --baseline applies it
        md = os.path.join(self.d, "r.md")
        self.assertEqual(self.cli("report", scan_p, "--baseline", bl_p, "-o", md)[0], 0)
        self.assertIn("## Accepted risks", open(md, encoding="utf-8").read())
        # baseline apply writes in place by default
        self.assertEqual(self.cli("baseline", "apply", scan_p, bl_p)[0], 0)
        self.assertIn("accepted", json.load(open(scan_p)))
        self.assertEqual(self.cli("baseline", "apply", scan_p, "/no/such.json")[0], 2)

    def test_html_and_docx_show_accepted(self):
        from area.report import render_docx, render_html
        old, _ = self.old_new()
        merged, _ = apply_baseline(old, create_baseline(old, "<b>why</b>", today=TODAY),
                                   today=TODAY)
        self.assertIn("&lt;b&gt;why&lt;/b&gt;", render_html(merged))
        self.assertTrue(render_docx(merged).startswith(b"PK"))


if __name__ == "__main__":
    unittest.main()
