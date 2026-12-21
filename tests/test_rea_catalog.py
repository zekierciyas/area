"""Every tool of the pinned REA is classified, so a REA update cannot add one unnoticed."""
import glob
import json
import os
import re
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, os.path.join(ROOT, "src"))

from area import rea_catalog  # noqa: E402
from area.toolchain import REA_VERSION  # noqa: E402


def snapshot():
    with open(os.path.join(HERE, "fixtures", "rea", "tools-%s.json" % REA_VERSION), encoding="utf-8") as f:
        return json.load(f)


class CatalogTests(unittest.TestCase):
    def test_the_snapshot_is_for_the_pinned_version(self):
        self.assertEqual(snapshot()["rea"], REA_VERSION)
        self.assertGreater(len(snapshot()["tools"]), 250)

    def test_every_tool_is_classified(self):
        unknown = [n for n in snapshot()["tools"] if rea_catalog.classify(n) == "unclassified"]
        self.assertEqual(unknown, [], "classify these in src/area/rea_catalog.py before moving the pin")

    def test_used_tools_exist_and_are_really_called(self):
        names = set(snapshot()["tools"])
        self.assertEqual(sorted(rea_catalog.USED - names), [])
        src = ""
        for fp in glob.glob(os.path.join(ROOT, "src", "area", "*.py")):
            if not fp.endswith("rea_catalog.py"):
                with open(fp, encoding="utf-8") as f:
                    src += f.read()
        called = {m.replace("-", "_") for m in re.findall(r'"([a-z]+(?:[-_][a-z0-9]+)+)"', src)}
        for tool in rea_catalog.USED:
            self.assertIn(tool, called, "%s is listed as used but no code calls it" % tool)

    def test_planned_tools_exist_and_are_not_dynamic(self):
        names = set(snapshot()["tools"])
        self.assertEqual(sorted(rea_catalog.PLANNED - names), [])
        for tool in rea_catalog.PLANNED:
            self.assertFalse(rea_catalog.DYNAMIC.search(tool), tool)

    def test_nothing_that_runs_a_target_is_used_or_planned(self):
        for tool in snapshot()["tools"]:
            if rea_catalog.DYNAMIC.search(tool) and tool not in rea_catalog.USED:
                self.assertEqual(rea_catalog.classify(tool), "dynamic", tool)

    def test_live_tool_list_matches_the_snapshot_when_rea_is_installed(self):
        from area.rea_bridge import rea_command
        from area.rea_mcp import McpSession
        from area.setup import installed_rea_version
        from area.rea_bridge import tools_dir

        if not rea_command() or installed_rea_version(tools_dir()) != REA_VERSION:
            self.skipTest("the pinned REA is not installed here")
        with McpSession(rea_command()) as s:
            live = sorted(s.tools())
        self.assertEqual(live, sorted(snapshot()["tools"]))


if __name__ == "__main__":
    unittest.main()
