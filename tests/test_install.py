import importlib.util
import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from unittest import mock

ROOT = os.path.join(os.path.dirname(__file__), "..")
sys.path.insert(0, os.path.join(ROOT, "src"))

from area import doctor, skill, ui  # noqa: E402
from area.cli import main as cli_main  # noqa: E402


def load_installer():
    spec = importlib.util.spec_from_file_location("area_install", os.path.join(ROOT, "install.py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class SkillTests(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()

    def test_source_is_this_repository(self):
        self.assertTrue(os.path.isfile(os.path.join(skill.source_dir(), "SKILL.md")))

    def test_install_status_remove(self):
        self.assertEqual(skill.status(self.d)["state"], "missing")
        self.assertIn("linked", skill.install(self.d))
        self.assertEqual(skill.status(self.d)["state"], "linked")
        self.assertIn("already linked", skill.install(self.d))
        self.assertIn("removed", skill.remove(self.d))
        self.assertEqual(skill.status(self.d)["state"], "missing")
        self.assertIn("nothing to remove", skill.remove(self.d))

    def test_a_real_folder_is_never_touched(self):
        os.makedirs(os.path.join(self.d, "area"))
        with self.assertRaises(ValueError):
            skill.install(self.d)
        with self.assertRaises(ValueError):
            skill.remove(self.d)
        self.assertTrue(os.path.isdir(os.path.join(self.d, "area")))

    def test_a_link_to_another_folder_needs_force(self):
        other = tempfile.mkdtemp()
        os.symlink(other, os.path.join(self.d, "area"))
        self.assertEqual(skill.status(self.d)["state"], "other")
        with self.assertRaises(ValueError):
            skill.install(self.d)
        self.assertIn("linked", skill.install(self.d, force=True))
        self.assertEqual(skill.status(self.d)["state"], "linked")

    def test_no_skill_file_means_a_clear_error(self):
        with mock.patch("area.skill.source_dir", return_value=None):
            with self.assertRaises(ValueError) as cm:
                skill.install(self.d)
        self.assertIn("clone", str(cm.exception))

    def test_cli(self):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), mock.patch("sys.stderr", err):
            self.assertEqual(cli_main(["skill", "status", "--dir", self.d]), 1)
            self.assertEqual(cli_main(["skill", "install", "--dir", self.d]), 0)
            self.assertEqual(cli_main(["skill", "status", "--dir", self.d]), 0)
            self.assertEqual(cli_main(["skill", "remove", "--dir", self.d]), 0)
        os.makedirs(os.path.join(self.d, "area"))
        with redirect_stdout(io.StringIO()), mock.patch("sys.stderr", err):
            self.assertEqual(cli_main(["skill", "install", "--dir", self.d]), 2)


class DoctorTests(unittest.TestCase):
    def test_rows_and_features(self):
        rows = doctor.run_checks()
        names = [r["name"] for r in rows]
        for n in ("python", "area", "area command", "Claude skill", "REA", "node", "Android SDK"):
            self.assertIn(n, names)
        for r in rows:
            self.assertIn(r["status"], ("ok", "warn", "missing"))
            if r["status"] != "ok":
                self.assertTrue(r["fix"] or r["status"] == "warn", r["name"])
        self.assertTrue(doctor.features(rows)["quick and standard scans"])

    def test_features_need_their_parts(self):
        rows = [{"name": n, "status": s} for n, s in (("python", "ok"), ("REA", "ok"), ("node", "ok"),
                                                      ("jdk", "warn"), ("jadx", "ok"), ("Android SDK", "ok"))]
        f = doctor.features(rows)
        self.assertTrue(f["deep scans (REA)"])
        self.assertFalse(f["deep scans of Android targets"])
        self.assertFalse(f["demo apps"])
        self.assertFalse(doctor.features([{"name": "python", "status": "missing"}])["quick and standard scans"])

    def test_missing_tools_are_reported_with_a_fix(self):
        with mock.patch("area.doctor.rea_command", return_value=None), \
                mock.patch("area.doctor.shutil.which", return_value=None), \
                mock.patch("area.doctor.sdk_found", return_value=""):
            rows = {r["name"]: r for r in doctor.run_checks()}
        self.assertEqual(rows["REA"]["status"], "warn")
        self.assertEqual(rows["REA"]["fix"], "area setup")
        self.assertEqual(rows["area command"]["fix"], "python3 install.py")
        self.assertEqual(rows["Android SDK"]["status"], "warn")

    def test_cli_json(self):
        out = io.StringIO()
        with redirect_stdout(out):
            self.assertEqual(cli_main(["doctor", "--json"]), 0)
        data = json.loads(out.getvalue())
        self.assertIn("checks", data)
        self.assertIn("features", data)

    def test_cli_text(self):
        out = io.StringIO()
        with redirect_stdout(out):
            code = cli_main(["doctor"])
        self.assertIn(code, (0, 1))
        self.assertIn("What you can do now", out.getvalue())
        self.assertIn("python", out.getvalue())


class InstallerTests(unittest.TestCase):
    def setUp(self):
        self.inst = load_installer()
        self.home = tempfile.mkdtemp()
        self.prefix = os.path.join(self.home, "bin")
        self.skills = os.path.join(self.home, "skills")
        self.buf = io.StringIO()
        self.term = ui.Term(self.buf, mode="lines", unicode_ok=True)

    def run_install(self, *extra):
        return self.inst.main(["--prefix", self.prefix, "--skills-dir", self.skills, "--no-anim", *extra],
                              term=self.term)

    def test_installs_a_working_launcher(self):
        self.assertEqual(self.run_install("--no-skill"), 0)
        path = os.path.join(self.prefix, "area")
        self.assertTrue(os.access(path, os.X_OK))
        r = subprocess.run([path, "--version"], capture_output=True, text=True, timeout=60)
        self.assertEqual(r.returncode, 0)
        self.assertIn("area", r.stdout)
        out = self.buf.getvalue()
        for needle in ("✔ Checking Python", "✔ Installing the area command", "✔ Checking the install",
                       "✔ AREA is ready", "area doctor", "skipped the Claude skill"):
            self.assertIn(needle, out)
        self.assertFalse(os.path.exists(os.path.join(self.skills, "area")))

    def test_path_hint_when_the_folder_is_not_on_path(self):
        self.run_install("--no-skill")
        self.assertIn("Add %s to your PATH" % self.prefix, self.buf.getvalue())
        buf2 = io.StringIO()
        with mock.patch.dict(os.environ, {"PATH": self.prefix + os.pathsep + os.environ.get("PATH", "")}):
            self.inst.main(["--prefix", self.prefix, "--skills-dir", self.skills, "--no-skill", "--no-anim"],
                           term=ui.Term(buf2, mode="lines"))
        self.assertNotIn("to your PATH", buf2.getvalue())

    def test_links_the_skill_when_asked(self):
        self.assertEqual(self.run_install("--skill"), 0)
        self.assertEqual(skill.status(self.skills)["state"], "linked")
        self.assertIn("✔ Linking the Claude skill", self.buf.getvalue())

    def test_yes_links_the_skill_without_asking(self):
        self.assertEqual(self.run_install("--yes"), 0)
        self.assertEqual(skill.status(self.skills)["state"], "linked")

    def test_a_skill_problem_does_not_fail_the_install(self):
        os.makedirs(os.path.join(self.skills, "area"))
        self.assertEqual(self.run_install("--skill"), 0)
        self.assertIn("✘ Linking the Claude skill", self.buf.getvalue())
        self.assertIn("✔ AREA is ready", self.buf.getvalue())

    def test_installing_twice_is_fine(self):
        self.assertEqual(self.run_install("--yes"), 0)
        self.assertEqual(self.run_install("--yes"), 0)
        self.assertIn("already linked", self.buf.getvalue())

    def test_uninstall(self):
        self.run_install("--yes")
        buf = io.StringIO()
        self.assertEqual(self.inst.main(["--prefix", self.prefix, "--skills-dir", self.skills, "--uninstall"],
                                        term=ui.Term(buf, mode="lines", unicode_ok=True)), 0)
        self.assertFalse(os.path.exists(os.path.join(self.prefix, "area")))
        self.assertEqual(skill.status(self.skills)["state"], "missing")
        self.assertIn("removed", buf.getvalue())

    def test_uninstall_never_deletes_a_file_it_did_not_write(self):
        os.makedirs(self.prefix)
        other = os.path.join(self.prefix, "area")
        with open(other, "w") as f:
            f.write("#!/bin/sh\necho mine\n")
        buf = io.StringIO()
        self.inst.main(["--prefix", self.prefix, "--skills-dir", self.skills, "--uninstall"],
                       term=ui.Term(buf, mode="lines", unicode_ok=True))
        self.assertTrue(os.path.isfile(other))
        self.assertIn("was not written by area", buf.getvalue())

    def test_unwritable_prefix_is_a_clear_failure(self):
        blocker = os.path.join(self.home, "file")
        open(blocker, "w").close()
        code = self.inst.main(["--prefix", os.path.join(blocker, "bin"), "--skills-dir", self.skills,
                               "--no-anim"], term=self.term)
        self.assertEqual(code, 1)
        self.assertIn("cannot write to", self.buf.getvalue())

    def test_the_launcher_text_names_the_repository(self):
        self.run_install("--no-skill")
        with open(os.path.join(self.prefix, "area")) as f:
            text = f.read()
        self.assertIn(os.path.abspath(ROOT), text.replace("/tests/..", ""))
        self.assertIn("PYTHONPATH=", text)


if __name__ == "__main__":
    unittest.main()
