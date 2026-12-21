import contextlib
import io
import json
import os
import sys
import tempfile
import unittest
from unittest import mock

ROOT = os.path.join(os.path.dirname(__file__), "..")
sys.path.insert(0, os.path.join(ROOT, "src"))
sys.path.insert(0, os.path.dirname(__file__))

from area import scan_cmd, ui  # noqa: E402
from area.cli import main  # noqa: E402
from test_android import BAD_MANIFEST, PLAIN_NAMES, build_axml, dex_like, make_apk  # noqa: E402

PAYLOAD = {"findings": [], "verdicts": [], "coverage": [], "steps": []}


def run(argv, interactive=False, answers=(), choice=1, rea="/x/rea", problems=()):
    """Run the CLI. Returns (exit code, stdout, stderr)."""
    out, err = io.StringIO(), io.StringIO()
    answers = iter(answers)
    patches = [
        mock.patch("area.scan_cmd.rea_command", return_value=rea),
        mock.patch("area.setup.toolchain_problems", return_value=list(problems)),
        mock.patch.object(ui.Term, "interactive", lambda self, stdin=None: interactive),
        mock.patch.object(ui.Term, "confirm", lambda self, q, default=False, ask=None: next(answers)),
        mock.patch.object(ui.Term, "choose", lambda self, q, o, default=0, ask=None: choice),
    ]
    from area import deep

    if not isinstance(deep.run_deep, mock.Mock):  # a test that patched it keeps its own
        patches.append(mock.patch("area.deep.run_deep", return_value=PAYLOAD))
    with contextlib.ExitStack() as st:
        for p in patches:
            st.enter_context(p)
        st.enter_context(contextlib.redirect_stdout(out))
        st.enter_context(contextlib.redirect_stderr(err))
        code = main(argv)
    return code, out.getvalue(), err.getvalue()


class ScanLevelTests(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.apk = os.path.join(self.d, "a.apk")
        make_apk(self.apk, build_axml(BAD_MANIFEST), dex_like(PLAIN_NAMES))
        self.out = os.path.join(self.d, "s.json")

    def scan(self, *extra, **kw):
        return run(["scan", self.apk, "-o", self.out, *extra], **kw)

    def checks(self):
        with open(self.out) as f:
            return json.load(f)["provenance"]["enabled_checks"]

    def test_default_level_without_a_terminal_is_standard(self):
        code, out, err = self.scan("--authorized")
        self.assertEqual(code, 0)
        self.assertIn("level standard", err)
        self.assertEqual(self.checks(), ["manifest", "obfuscation", "pinning", "resilience", "secrets",
                                         "rea"])

    def test_quick_runs_fewer_checks_than_standard(self):
        self.assertEqual(self.scan("--authorized", "--level", "quick")[0], 0)
        quick = self.checks()
        self.assertEqual(quick, ["manifest", "obfuscation", "secrets"])
        code, _, err = run(["quick", self.apk, "-o", self.out, "--authorized"])
        self.assertEqual(code, 0)
        self.assertEqual(self.checks(), quick)
        self.assertIn("level quick", err)

    def test_summary_names_both_scores_and_the_next_steps(self):
        code, out, err = self.scan("--authorized", "--level", "quick")
        for needle in ("RE resistance", "Dependency risk", "finding(s)", "Saved", "area findings", "area report",
                       "area fix", "not a comprehensive audit", "--level deep"):
            self.assertIn(needle, err)

    def test_standard_runs_rea_in_the_background_and_quick_never_does(self):
        with mock.patch("area.deep.run_deep", return_value=PAYLOAD) as rd:
            self.assertEqual(self.scan("--authorized", "--level", "quick")[0], 0)
            rd.assert_not_called()
            code, _, err = self.scan("--authorized", "--level", "standard")
        self.assertEqual(code, 0)
        self.assertEqual(rd.call_args[1]["level"], "standard")
        self.assertTrue(rd.call_args[0][1].endswith(".rea"))
        self.assertIn("REA started in the background", err)
        self.assertNotIn("not a comprehensive audit", err)
        with open(self.out) as f:
            self.assertEqual(json.load(f)["provenance"]["analysis_mode"], "hybrid")

    def test_standard_without_rea_installs_the_toolchain_and_never_falls_back_to_built_in(self):
        with mock.patch("area.setup.run_setup", return_value=0) as rs:
            code, _, err = self.scan("--authorized", "--level", "standard", rea=None, problems=["REA"])
        self.assertEqual(code, 0)
        rs.assert_called_once()
        self.assertIn("not complete", err)
        self.assertNotIn("built-in only", err)

    def test_a_failed_install_means_no_scan_above_quick(self):
        from area.setup import SetupError
        with mock.patch("area.setup.run_setup", side_effect=SetupError("offline")):
            code, _, err = self.scan("--authorized", "--level", "standard", rea=None, problems=["REA"])
        self.assertEqual(code, 2)
        self.assertIn("setup did not finish: offline", err)
        self.assertFalse(os.path.exists(self.out))

    def test_a_rea_failure_is_an_error_not_a_built_in_result(self):
        with mock.patch("area.deep.run_deep", side_effect=RuntimeError("boom")):
            code, _, err = self.scan("--authorized", "--level", "standard")
        self.assertEqual(code, 2)
        self.assertIn("REA did not finish", err)
        self.assertIn("needs REA", err)

    def test_failed_rea_steps_make_the_exit_code_3(self):
        payload = dict(PAYLOAD, steps=[{"step": "audit", "ok": True, "note": "fine"},
                                       {"step": "native-code", "ok": False, "note": "no engine"}])
        with mock.patch("area.deep.run_deep", return_value=payload):
            code, _, err = self.scan("--authorized", "--level", "deep")
        self.assertEqual(code, 3)
        self.assertIn("INCOMPLETE", err)
        self.assertIn("native-code", err)
        self.assertTrue(os.path.exists(self.out))      # the result is still written

    def test_without_authorization_nothing_runs(self):
        code, out, err = self.scan()
        self.assertEqual(code, 2)
        self.assertIn("--authorized", err)
        self.assertFalse(os.path.exists(self.out))
        code, _, err = self.scan("--yes")  # --yes never stands in for ownership
        self.assertEqual(code, 2)

    def test_missing_target(self):
        code, _, err = run(["scan", "/no/such", "--authorized"])
        self.assertEqual(code, 2)
        self.assertIn("target not found", err)

    def test_stdout_json_in_a_pipe_when_no_output_file(self):
        code, out, _ = run(["scan", self.apk, "--authorized"])
        self.assertEqual(code, 0)
        self.assertEqual(json.loads(out)["schema_version"], 3)

    def test_osv_needs_deep(self):
        code, _, err = self.scan("--authorized", "--osv")
        self.assertEqual(code, 2)
        self.assertIn("--osv needs --level deep", err)
        code, _, err = self.scan("--authorized", "--osv", "--level", "standard")
        self.assertEqual(code, 2)

    def test_deep_without_rea_fails_loudly_in_a_script(self):
        from area.setup import SetupError
        with mock.patch("area.setup.run_setup", side_effect=SetupError("offline")):
            code, _, err = self.scan("--authorized", "--level", "deep", rea=None, problems=["REA"])
        self.assertEqual(code, 2)
        self.assertIn("setup did not finish", err)

    def test_deep_merges_the_rea_result(self):
        finding = {"id": "REA-NET-003", "title": "Trust manager accepts every certificate",
                   "category": "network", "severity": "high",
                   "evidence": {"file": "jadx:a/B.java", "snippet": "x"}, "impact": "i", "fix": {"summary": "f"},
                   "confidence": 0.85}
        payload = dict(PAYLOAD, findings=[finding])
        with mock.patch("area.deep.run_deep", return_value=payload) as rd:
            code, _, err = self.scan("--authorized", "--level", "deep")
        self.assertEqual(code, 0)
        with open(self.out) as f:
            merged = json.load(f)
        self.assertEqual(merged["provenance"]["analysis_mode"], "hybrid")
        self.assertIn("REA-NET-003", [x["id"] for x in merged["findings"]])
        self.assertNotIn("not a comprehensive audit", err)  # deep ran, so the note is gone
        self.assertTrue(rd.call_args[0][1].endswith(".deep"))
        self.assertFalse(rd.call_args[1]["osv"])

    def test_osv_is_passed_to_deep(self):
        with mock.patch("area.deep.run_deep", return_value=PAYLOAD) as rd:
            self.assertEqual(self.scan("--authorized", "--level", "deep", "--osv")[0], 0)
        self.assertTrue(rd.call_args[1]["osv"])

    def test_baseline_is_applied(self):
        bl = os.path.join(self.d, "b.json")
        with open(bl, "w") as f:
            json.dump({"version": 1, "entries": [{"id": "AREA-MANIFEST-001", "category": "anti_debug",
                                                  "reason": "known", "accepted_on": "2026-11-01"}]}, f)
        self.assertEqual(self.scan("--authorized", "--baseline", bl)[0], 0)
        with open(self.out) as f:
            self.assertEqual(json.load(f)["accepted"][0]["id"], "AREA-MANIFEST-001")
        code, _, err = self.scan("--authorized", "--baseline", "/no/such.json")
        self.assertEqual(code, 2)
        self.assertIn("cannot apply baseline", err)

    def test_unreadable_target(self):
        bad = os.path.join(self.d, "bad.apk")
        with open(bad, "wb") as f:
            f.write(b"not a zip")
        code, _, err = run(["scan", bad, "--authorized"])
        self.assertEqual(code, 2)
        self.assertIn("cannot read target", err)

    def test_json_progress_mode(self):
        code, out, err = self.scan("--authorized", "--progress", "json")
        self.assertEqual(code, 0)
        events = [json.loads(l) for l in err.splitlines() if l.startswith("{")]
        self.assertEqual(events[-1]["event"], "summary")
        self.assertEqual(events[-1]["level"], "standard")


class InteractiveTests(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.apk = os.path.join(self.d, "a.apk")
        make_apk(self.apk, build_axml(BAD_MANIFEST), dex_like(PLAIN_NAMES))
        self.out = os.path.join(self.d, "s.json")

    def go(self, answers, choice, extra=(), rea="/x/rea", problems=()):
        return run(["scan", self.apk, "-o", self.out, *extra], interactive=True, answers=answers,
                   choice=choice, rea=rea, problems=problems)

    def test_declining_ownership_stops(self):
        code, _, err = self.go([False], 1)
        self.assertEqual(code, 2)
        self.assertIn("Ownership or written test permission", err)
        self.assertFalse(os.path.exists(self.out))

    def test_the_menu_picks_the_level(self):
        for choice, level in ((0, "quick"), (1, "standard")):
            code, _, err = self.go([True], choice)
            self.assertEqual(code, 0)
            self.assertIn("level " + level, err)

    def test_the_menu_is_skipped_when_a_level_is_given(self):
        with mock.patch.object(scan_cmd, "_ask_level", side_effect=AssertionError("asked")):
            self.assertEqual(self.go([True], 1, ["--level", "quick"])[0], 0)

    def test_yes_skips_the_menu_but_not_ownership(self):
        code, _, _ = run(["scan", self.apk, "-o", self.out, "--yes"], interactive=True, answers=[True])
        self.assertEqual(code, 2)
        code, _, err = run(["scan", self.apk, "-o", self.out, "--yes", "--authorized"], interactive=True)
        self.assertEqual(code, 0)
        self.assertIn("level standard", err)

    def test_deep_without_rea_can_install_it(self):
        with mock.patch("area.setup.run_setup", return_value=0) as rs, \
                mock.patch("area.deep.run_deep", return_value=PAYLOAD):
            code, _, err = self.go([True, True], 2, rea=None, problems=["REA"])
        self.assertEqual(code, 0)
        rs.assert_called_once()
        self.assertIn("level deep", err)

    def test_declining_the_install_stops_instead_of_scanning_with_less(self):
        code, _, err = self.go([True, False], 2, rea=None, problems=["REA"])
        self.assertEqual(code, 2)
        self.assertIn("need REA", err)
        self.assertFalse(os.path.exists(self.out))

    def test_a_failed_setup_stops(self):
        from area.setup import SetupError
        with mock.patch("area.setup.run_setup", side_effect=SetupError("disk full")):
            code, _, err = self.go([True, True], 2, rea=None, problems=["REA"])
        self.assertEqual(code, 2)
        self.assertIn("setup did not finish", err)

    def test_osv_without_a_level_means_deep(self):
        with mock.patch("area.deep.run_deep", return_value=PAYLOAD) as rd:
            code, _, err = self.go([True], 1, ["--osv"])
        self.assertEqual(code, 0)
        self.assertTrue(rd.call_args[1]["osv"])

    def test_osv_question_only_when_a_pom_is_next_to_the_target(self):
        with open(os.path.join(self.d, "a.pom"), "w") as f:
            f.write("<project/>")
        with mock.patch("area.deep.run_deep", return_value=PAYLOAD) as rd:
            code, _, _ = self.go([True, True], 2)  # ownership yes, osv yes
        self.assertEqual(code, 0)
        self.assertTrue(rd.call_args[1]["osv"])


class HelpTests(unittest.TestCase):
    def test_bare_area_prints_the_grouped_help(self):
        code, out, _ = run([])
        self.assertEqual(code, 0)
        for needle in ("Scan a target", "Read the results", "Fix and compare", "Set up", "Advanced",
                       "area doctor", "explain"):
            self.assertIn(needle, out)

    def test_tools_routes_to_the_hidden_commands(self):
        code, out, _ = run(["tools"])
        self.assertEqual(code, 0)
        self.assertIn("playbook", out)
        # A file with a 64-bit Mach-O header and no extension, so detection goes by the magic bytes.
        # (Not a system binary: /bin/ls is Mach-O on macOS but ELF on Linux.)
        with tempfile.TemporaryDirectory() as d:
            macho = os.path.join(d, "libsample")
            with open(macho, "wb") as f:
                f.write(b"\xcf\xfa\xed\xfe" + b"\x00" * 28)
            code, out, _ = run(["tools", "detect", macho])
        self.assertEqual(code, 0)
        self.assertEqual(out.strip(), "ios_dylib")
        code, out, _ = run(["tools", "nonsense"])
        self.assertEqual(code, 2)

    def test_default_output_path(self):
        self.assertEqual(scan_cmd._default_output("/x/y/app.apk"), os.path.join("out", "app.apk.area.json"))


if __name__ == "__main__":
    unittest.main()


class ImplicitScanTests(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.apk = os.path.join(self.d, "a.apk")
        make_apk(self.apk, build_axml(BAD_MANIFEST), dex_like(PLAIN_NAMES))
        self.out = os.path.join(self.d, "s.json")

    def test_a_path_alone_means_scan(self):
        code, _, err = run([self.apk, "--authorized", "--level", "quick", "-o", self.out])
        self.assertEqual(code, 0)
        self.assertIn("level quick", err)
        self.assertTrue(os.path.exists(self.out))

    def test_a_command_name_wins_over_a_file_with_the_same_name(self):
        cwd = os.getcwd()
        os.chdir(self.d)
        try:
            open("findings", "w").close()
            code, _, err = run(["findings", self.out])
        finally:
            os.chdir(cwd)
        self.assertNotIn("level", err)  # not a scan

    def test_unknown_word_is_still_an_error(self):
        with self.assertRaises(SystemExit):
            with contextlib.redirect_stderr(io.StringIO()):
                run(["no-such-thing"])
