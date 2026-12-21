"""Release management: one version everywhere, notes from CHANGELOG.md, and a release workflow that checks both."""
import importlib.util
import json
import os
import re
import unittest

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
spec = importlib.util.spec_from_file_location("rn", os.path.join(ROOT, "scripts", "release_notes.py"))
rn = importlib.util.module_from_spec(spec)
spec.loader.exec_module(rn)


def read(path):
    with open(os.path.join(ROOT, path), encoding="utf-8") as f:
        return f.read()


class VersionTests(unittest.TestCase):
    def test_the_package_and_the_app_share_one_version(self):
        want = re.search(r'^version = "([^"]+)"', read("pyproject.toml"), re.M).group(1)
        found = {
            "src/area/__init__.py": re.search(r'__version__ = "([^"]+)"', read("src/area/__init__.py")).group(1),
            "app/package.json": json.loads(read("app/package.json"))["version"],
            "app/package-lock.json": json.loads(read("app/package-lock.json"))["version"],
            "app/package-lock.json (root package)": json.loads(read("app/package-lock.json"))["packages"][""]["version"],
            "app/src-tauri/tauri.conf.json": json.loads(read("app/src-tauri/tauri.conf.json"))["version"],
            "app/src-tauri/Cargo.toml": re.search(r'^version = "([^"]+)"', read("app/src-tauri/Cargo.toml"), re.M).group(1),
            "app/src-tauri/Cargo.lock": re.search(r'name = "area-app"\nversion = "([^"]+)"',
                                                  read("app/src-tauri/Cargo.lock")).group(1),
        }
        for path, version in found.items():
            self.assertEqual(version, want, "%s says %s, pyproject.toml says %s" % (path, version, want))


class NotesTests(unittest.TestCase):
    LOG = "# Changelog\n\n## Unreleased\n\n- next\n\n## 0.3.0 - 2027-01-10\n\n- three\n- more\n\n## v0.2.0\n\n- two\n"

    def test_a_version_section_is_found_with_or_without_v_or_a_date(self):
        self.assertEqual(rn.section(self.LOG, "0.3.0"), "- three\n- more")
        self.assertEqual(rn.section(self.LOG, "0.2.0"), "- two")

    def test_a_missing_or_partial_match_gives_nothing(self):
        self.assertIsNone(rn.section(self.LOG, "0.4.0"))
        self.assertIsNone(rn.section(self.LOG, "0.3"))
        self.assertIsNone(rn.section("## 0.5.0\n\n## 0.4.0\n- x\n", "0.5.0"))

    def test_the_cli_fails_without_a_section(self):
        self.assertEqual(rn.main(["v9.9.9"]), 1)


class WorkflowTests(unittest.TestCase):
    def test_the_release_checks_the_tag_and_takes_notes_from_the_changelog(self):
        wf = read(".github/workflows/release.yml")
        for needle in ("tags: [\"v*\"]", "merge-base --is-ancestor", "scripts/release_notes.py", "--draft",
                       "--verify-tag", "--generate-notes", "--notes-file"):
            self.assertIn(needle, wf)


if __name__ == "__main__":
    unittest.main()
