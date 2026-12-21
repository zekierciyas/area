import copy
import importlib.util
import json
import os
import subprocess
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
spec = importlib.util.spec_from_file_location("rc", os.path.join(HERE, "..", "scripts", "release_check.py"))
rc = importlib.util.module_from_spec(spec)
spec.loader.exec_module(rc)

with open(os.path.join(HERE, "..", "demo", "expected.json"), encoding="utf-8") as f:
    EXPECTED = json.load(f)


class RatchetTests(unittest.TestCase):
    def test_the_current_file_holds_against_itself(self):
        self.assertEqual(rc.ratchet_problems(EXPECTED, EXPECTED), [])

    def test_a_lost_detection_breaks_it(self):
        new = copy.deepcopy(EXPECTED)
        item = next(i for i in new["items"] if i["detected"] and i["class"] != "decoy")
        item["detected"] = False
        self.assertEqual(len(rc.ratchet_problems(EXPECTED, new)), 1)

    def test_a_new_detection_is_fine(self):
        old = copy.deepcopy(EXPECTED)
        item = next(i for i in old["items"] if not i["detected"] and i["class"] != "decoy" and i["implemented"])
        self.assertEqual(rc.ratchet_problems(old, EXPECTED), [])
        self.assertTrue(item)

    def test_a_reported_decoy_a_removed_item_and_weaker_scores_break_it(self):
        new = copy.deepcopy(EXPECTED)
        decoy = next(i for i in new["items"] if i["class"] == "decoy" and i["implemented"])
        decoy["detected"] = True
        gone = new["items"].pop()
        new["scores"]["hardened"]["min_overall"] -= 5
        new["scores"]["vulnerable"]["max_overall"] += 5
        text = "\n".join(rc.ratchet_problems(EXPECTED, new))
        for needle in (decoy["id"], gone["id"], "hardened minimum", "vulnerable maximum"):
            self.assertIn(needle, text)


class BaseTests(unittest.TestCase):
    def test_a_base_without_the_answer_key_is_skipped(self):
        # main started with one commit and no demo/expected.json: the first PR into it must not fail.
        root = rc.git_show("HEAD", "demo/expected.json")
        self.assertIsNotNone(root)
        first = subprocess.run(["git", "rev-list", "--max-parents=0", "HEAD"], cwd=rc.ROOT,
                               capture_output=True, text=True).stdout.split()
        for sha in first:
            if subprocess.run(["git", "cat-file", "-e", sha + ":demo/expected.json"], cwd=rc.ROOT,
                              capture_output=True).returncode:
                self.assertIsNone(rc.git_show(sha, "demo/expected.json"))

    def test_a_base_that_does_not_exist_is_an_error(self):
        with self.assertRaises(SystemExit):
            rc.git_show("no-such-branch-xyz", "demo/expected.json")


if __name__ == "__main__":
    unittest.main()
