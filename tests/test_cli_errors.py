import contextlib
import io
import os
import tempfile
import unittest

from area import cli


def run(*argv):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        try:
            code = cli.main(list(argv))
        except SystemExit as e:
            code = e.code
    return code, out.getvalue(), err.getvalue()


class MissingInputTests(unittest.TestCase):
    def test_target_commands_reject_a_missing_target(self):
        for cmd in ("detect", "status", "playbook"):
            code, _, err = run(cmd, "nosuch.apk")
            self.assertEqual(code, 2, cmd)
            self.assertIn("target not found", err)

    def test_diff_names_a_missing_scan_file(self):
        code, _, err = run("diff", "nosuch.json", "also-missing.json")
        self.assertEqual(code, 2)
        self.assertIn("scan file not found", err)

    def test_missing_mapping_stops_before_any_work(self):
        d = tempfile.mkdtemp()
        apk = os.path.join(d, "a.apk")
        open(apk, "wb").close()
        for argv in (("scan", apk, "--level", "deep", "--authorized"),
                     ("deep", apk, "--authorized")):
            code, _, err = run(*argv, "--mapping", os.path.join(d, "none.txt"))
            self.assertEqual(code, 2)
            self.assertIn("mapping file not found", err)

    def test_subcommand_help_shows_its_own_options(self):
        _, out, _ = run("baseline", "create", "--help")
        self.assertIn("--reason", out)
        _, out, _ = run("baseline", "apply", "--help")
        self.assertIn("baseline_json", out)
