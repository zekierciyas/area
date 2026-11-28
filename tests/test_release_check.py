import copy
import importlib.util
import json
import os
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


if __name__ == "__main__":
    unittest.main()
