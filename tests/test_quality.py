"""Quality gates: the same input gives the same output, every level stays inside its time budget,
REA failures never crash a scan, and the reports match their golden files.

Set UPDATE_GOLDEN=1 to rewrite tests/golden after a change you reviewed.
"""
import json
import os
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, os.path.join(ROOT, "src"))
sys.path.insert(0, os.path.join(ROOT, "demo"))
sys.path.insert(0, HERE)

from area import deep  # noqa: E402
from area.scan import run_scan  # noqa: E402
from test_deep import FAKE_JADX, DeepRunTests, EXPOSURE  # noqa: E402
from test_full_report import _scan  # noqa: E402
import samples  # noqa: E402

GOLDEN = os.path.join(HERE, "golden")


def run_py(code, seed):
    env = dict(os.environ, PYTHONHASHSEED=str(seed), PYTHONPATH=os.path.join(ROOT, "src"))
    r = subprocess.run([sys.executable, "-c", code], cwd=ROOT, env=env, capture_output=True, text=True)
    if r.returncode:
        raise AssertionError(r.stderr[-600:])
    return r.stdout


SCAN_CODE = """
import json, sys
from area.scan import run_scan
d = run_scan(sys.argv[1] if len(sys.argv) > 1 else %r, authorized=True).to_dict()
d["provenance"].pop("scan_timestamp")
print(json.dumps(d, sort_keys=True))
"""

CODE_CODE = """
import json, shutil, tempfile
from area.code.index import Index
from area.code.rules import analyze
d = tempfile.mkdtemp()
for sub in ("common", "vulnerable"):
    shutil.copytree("demo/app/%s/java" % sub, d, dirs_exist_ok=True)
print(json.dumps(analyze(Index.load(d), False, None, None), sort_keys=True))
"""


class DeterminismTests(unittest.TestCase):
    """Order, ids, scores and text do not depend on the hash seed or on the run."""

    @classmethod
    def setUpClass(cls):
        cls.samples = samples.build(tempfile.mkdtemp())

    def test_scan_output_is_the_same_under_different_hash_seeds(self):
        for path in cls_paths(self.samples):
            outs = {run_py(SCAN_CODE % path, seed) for seed in (0, 1, 12345)}
            self.assertEqual(len(outs), 1, os.path.basename(path))

    def test_code_analysis_is_the_same_under_different_hash_seeds(self):
        outs = {run_py(CODE_CODE, seed) for seed in (0, 1, 12345)}
        self.assertEqual(len(outs), 1)
        self.assertGreater(len(json.loads(outs.pop())), 20)

    def test_reports_do_not_change_between_renders(self):
        from area.report import RENDERERS
        for fmt in ("md", "html", "sarif"):
            self.assertEqual(RENDERERS[fmt](_scan(), "reviewer"), RENDERERS[fmt](_scan(), "reviewer"))
        self.assertEqual(RENDERERS["pdf"](_scan(), "reviewer"), RENDERERS["pdf"](_scan(), "reviewer"))


def cls_paths(paths):
    return [p for p in paths if "weak" in p or "hardened" in p][:4]


class TimeBudgetTests(unittest.TestCase):
    def test_quick_scan_takes_seconds(self):
        paths = samples.build(tempfile.mkdtemp())
        t = time.time()
        for p in paths:
            run_scan(p, authorized=True, quick=True)
        self.assertLess(time.time() - t, 10)

    def test_code_analysis_of_the_demo_sources_is_fast(self):
        t = time.time()
        run_py(CODE_CODE, 0)
        self.assertLess(time.time() - t, 30)

    def test_every_planned_step_has_its_own_budget_and_progress(self):
        from area.models import TargetKind
        for kind in (TargetKind.ANDROID_APK, TargetKind.ANDROID_AAR, TargetKind.IOS_IPA,
                     TargetKind.ELECTRON):
            for level in ("standard", "deep"):
                feats = {"jni": True, "native": True, "il2cpp": True, "flutter": True, "fuses": True,
                         "javascript": True}
                for step in deep.plan(kind, True, level, feats):
                    self.assertIn(step, deep.BUDGET, "%s has no explicit time budget" % step)

    def test_standard_budget_is_bounded(self):
        from area.models import TargetKind
        steps = deep.plan(TargetKind.ANDROID_APK, False, "standard", {})
        self.assertLessEqual(sum(deep.BUDGET[s] for s in steps), 900)


def fake_server(mode):
    """A fake `rea --mcp` that answers the audit, or fails the way the mode says."""
    return """#!/usr/bin/env python3
import json, sys, time
MODE = %r
if "--mcp" not in sys.argv:
    sys.exit(3)
DOC = json.loads(%r)
for line in sys.stdin:
    m = json.loads(line)
    if "id" not in m:
        continue
    if m["method"] == "initialize":
        r = {"protocolVersion": "2024-11-05", "capabilities": {}, "serverInfo": {"name": "rea", "version": "9"}}
    elif m["method"] == "tools/call":
        if MODE == "hang":
            time.sleep(60)
        if MODE == "crash":
            sys.exit(1)
        if MODE == "error":
            r = {"isError": True, "content": [{"type": "text", "text": "internal failure"}]}
        elif MODE == "garbage":
            print("not json at all", flush=True)
            print(json.dumps({"jsonrpc": "2.0", "id": 9999, "result": {}}), flush=True)
            r = {"content": [], "structuredContent": DOC}
        elif MODE == "empty":
            r = {"content": []}
        else:
            r = {"content": [], "structuredContent": DOC}
    else:
        r = {}
    print(json.dumps({"jsonrpc": "2.0", "id": m["id"], "result": r}), flush=True)
""" % (mode, json.dumps(EXPOSURE))


class RunStreamedTimeoutTests(unittest.TestCase):
    def test_a_command_that_runs_too_long_is_killed(self):
        from area import setup
        t = time.time()
        code = setup.run_streamed([sys.executable, "-c", "import time; print('x', flush=True); time.sleep(30)"],
                                  lambda s: None, "t: ", dict(os.environ), timeout=2)
        self.assertEqual(code, 124)
        self.assertLess(time.time() - t, 15)


class FakeMcpFailureTests(unittest.TestCase):
    """REA through MCP: success, tool error, timeout, crash and noise. A scan never crashes."""
    install = DeepRunTests.install

    def setUp(self):
        DeepRunTests.setUp(self)

    def run_mode(self, mode, **budget):
        self.install("bin/rea", fake_server(mode))
        lines = []
        with mock.patch.dict(deep.BUDGET, budget):
            payload = deep.run_deep(self.aar, os.path.join(self.d, "o"), lines.append, level="standard")
        self.assertTrue(os.path.exists(os.path.join(self.d, "o", "rea-findings.json")))
        return payload, "\n".join(lines)

    def test_success(self):
        payload, text = self.run_mode("ok")
        self.assertTrue(payload["steps"][0]["ok"])
        self.assertEqual(payload["rea"]["via"], "mcp")
        self.assertEqual(payload["rea"]["version"], "9")

    def test_noise_on_the_wire_is_ignored(self):
        payload, _ = self.run_mode("garbage")
        self.assertTrue(payload["steps"][0]["ok"])

    def test_tool_error_is_a_failed_step_with_the_reason(self):
        payload, text = self.run_mode("error")
        self.assertFalse(payload["steps"][0]["ok"])
        self.assertIn("MCP call failed", text)
        self.assertIn("internal failure", text)

    def test_no_evidence_is_a_failed_step(self):
        payload, text = self.run_mode("empty")
        self.assertFalse(payload["steps"][0]["ok"])

    def test_crash_is_a_failed_step_not_an_exception(self):
        payload, text = self.run_mode("crash")
        self.assertFalse(payload["steps"][0]["ok"])
        self.assertIn("MCP call failed", text)

    def test_timeout_cancels_and_skips_the_step(self):
        t = time.time()
        payload, text = self.run_mode("hang", audit=2)
        st = payload["steps"][0]
        self.assertTrue(st["skipped"])
        self.assertIn("budget", st["note"])
        self.assertLess(time.time() - t, 30)

    def test_a_failed_step_leaves_a_valid_payload_for_import(self):
        from area.rea_import import import_rea
        payload, _ = self.run_mode("crash")
        merged, rep = import_rea(_scan(), payload)
        self.assertEqual(rep.rejected, [])
        failed = [s for s in merged["method"]["steps"] if not s["ok"]]
        self.assertEqual(len(failed), 1)


class GoldenTests(unittest.TestCase):
    def check(self, name, text):
        path = os.path.join(GOLDEN, name)
        if os.environ.get("UPDATE_GOLDEN"):
            os.makedirs(GOLDEN, exist_ok=True)
            with open(path, "w", encoding="utf-8") as f:
                f.write(text)
        with open(path, encoding="utf-8") as f:
            self.assertEqual(f.read(), text, "%s differs from the golden file. Review the change, then "
                             "run with UPDATE_GOLDEN=1." % name)

    def test_markdown_review(self):
        from area.report import RENDERERS
        self.check("review.md", RENDERERS["md"](_scan(), "reviewer"))

    def test_markdown_developer(self):
        from area.report import RENDERERS
        self.check("developer.md", RENDERERS["md"](_scan(), "developer"))

    def test_sarif(self):
        from area.report import RENDERERS
        self.check("review.sarif", RENDERERS["sarif"](_scan(), "reviewer"))


if __name__ == "__main__":
    unittest.main()
