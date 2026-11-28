"""Findings from REA evidence that area did not read before. The fixtures are real REA output
(only local paths were replaced)."""
import copy
import json
import os
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "src"))

from area import deep  # noqa: E402
from area.native import electron_binary  # noqa: E402
from area.native_checks import fuse_findings, jni_findings  # noqa: E402
from area.rea_import import _validate  # noqa: E402


def load(name):
    with open(os.path.join(HERE, "fixtures", "rea", name), encoding="utf-8") as f:
        return json.load(f)


class JniEvidenceTests(unittest.TestCase):
    def test_export_name_match_is_a_low_obfuscation_finding(self):
        found = jni_findings(load("jni-bindings-demo.json"))
        self.assertEqual([f["id"] for f in found], ["REA-JNI-001"])
        f = found[0]
        self.assertEqual((f["severity"], f["category"]), ("low", "obfuscation"))
        self.assertIn("dev.area.demo.NativeKey.key", f["evidence"]["snippet"])
        self.assertIn("Java_dev_area_demo_NativeKey_key", f["evidence"]["snippet"])
        self.assertEqual(f["evidence"]["file"], "lib/arm64-v8a/libdemo.so")
        _validate(f)    # passes the import validator

    def test_registered_at_run_time_is_not_a_finding(self):
        d = copy.deepcopy(load("jni-bindings-demo.json"))
        n = d["normalized_result"]
        n["candidates"] = [dict(c, basis="registernatives-table") for c in n["candidates"]]
        self.assertEqual(jni_findings(d), [])

    def test_unmatched_is_info_only_without_jni_onload(self):
        d = copy.deepcopy(load("jni-bindings-demo.json"))
        n = d["normalized_result"]
        n["bindings"][0]["status"] = "unmatched"
        n["bindings"][0]["candidate_ids"] = []
        found = jni_findings(d)
        self.assertEqual([(f["id"], f["severity"]) for f in found], [("REA-JNI-002", "info")])
        n["libraries"][0]["jni_on_load"] = True
        self.assertEqual(jni_findings(d), [])

    def test_unknown_shape_gives_nothing(self):
        self.assertEqual(jni_findings({}), [])
        self.assertEqual(jni_findings({"normalized_result": {"bindings": [{"status": "matched"}]}}), [])


class FuseEvidenceTests(unittest.TestCase):
    def test_file_protocol_privileges_fuse(self):
        found = fuse_findings(load("electron-fuses-example.json"), "Electron Framework")
        self.assertEqual([f["id"] for f in found], ["REA-FUSE-001"])
        _validate(found[0])

    def test_disabled_fuse_and_missing_sentinel_give_nothing(self):
        d = copy.deepcopy(load("electron-fuses-example.json"))
        for sl in d["normalized_result"]["slices"]:
            for sen in sl["sentinels"]:
                for fu in sen["fuses"]:
                    if fu["name"] == "GrantFileProtocolExtraPrivileges":
                        fu["state"] = "disabled"
        self.assertEqual(fuse_findings(d, "x"), [])
        self.assertEqual(fuse_findings({"normalized_result": {"slices": []}}, "x"), [])

    def test_electron_binary_lookup(self):
        d = tempfile.mkdtemp()
        self.assertIsNone(electron_binary(os.path.join(d, "a.asar")))
        os.makedirs(os.path.join(d, "App", "resources"))
        self.assertIsNone(electron_binary(os.path.join(d, "App")))
        open(os.path.join(d, "App", "electron"), "wb").write(b"x")
        self.assertEqual(electron_binary(os.path.join(d, "App")), os.path.join(d, "App", "electron"))
        os.makedirs(os.path.join(d, "Mac", "Example.app"))
        self.assertEqual(electron_binary(os.path.join(d, "Mac", "Example.app")), os.path.join(d, "Mac", "Example.app"))


class StepFlagTests(unittest.TestCase):
    def test_every_step_says_whether_its_evidence_is_read(self):
        self.assertNotIn("flutter", deep.INTERPRETED)
        self.assertNotIn("javascript", deep.INTERPRETED)
        for s in ("jni", "fuses", "native-code", "il2cpp", "decompile"):
            self.assertIn(s, deep.INTERPRETED)

    def test_javascript_tool_gets_input_path(self):
        self.assertEqual(deep.PATH_ARG["analyze-javascript-application"], "input_path")
        self.assertEqual(deep.MCP_ARGS["inspect-android-jni-bindings"]["detail"], "complete")


if __name__ == "__main__":
    unittest.main()
