"""`area agent`: the optional Claude continuation. A fake `claude` (AREA_CLAUDE) stands in for Claude Code, so these
tests check what area sends, the tools it allows, and that only gated results reach `<scan>.agent.json`."""
import contextlib
import io
import json
import os
import shutil
import stat
import subprocess
import tempfile
import unittest
from unittest import mock

from area import agent, agent_prompts
from area.cli import main
from area.scan import run_scan

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
EX = os.path.join(ROOT, "examples", "logic-review")

FAKE = """#!/bin/sh
if [ "$1" = "--version" ]; then echo "9.9.9 (fake)"; exit 0; fi
printf '%s\\n' "$@" > "$FAKE_DIR/args.txt"
pwd > "$FAKE_DIR/cwd.txt"
cat > "$FAKE_DIR/prompt.txt"
echo '{"type":"system","subtype":"init"}'
echo 'not json at all'
echo '{"type":"assistant","message":{"content":[{"type":"tool_use","name":"Read","input":{"file_path":"/a/b/app.js"}}]}}'
case "$FAKE_MODE" in
  findings) cp "$FAKE_FINDINGS" ./agent-findings.json ;;
  bad) echo '{"findings":[{"id":"nope"}]}' > ./agent-findings.json ;;
  fix) echo "// fixed" >> app.js; echo "done" > "$FAKE_CTX/fix-summary.md" ;;
  login) echo '{"type":"result","subtype":"success","is_error":true,"result":"Not logged in · Please run /login"}'; exit 1 ;;
  none) ;;
esac
echo '{"type":"result","subtype":"success","is_error":false,"total_cost_usd":0.25,"result":"ok"}'
"""


class AgentTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.target = os.path.join(self.tmp, "target")
        shutil.copytree(os.path.join(EX, "target"), self.target)
        self.scan_path = os.path.join(self.tmp, "scan.json")
        with open(self.scan_path, "w", encoding="utf-8") as f:
            json.dump(run_scan(self.target, authorized=True, quick=True).to_dict(), f)
        fake = os.path.join(self.tmp, "claude")
        with open(fake, "w") as f:
            f.write(FAKE)
        os.chmod(fake, os.stat(fake).st_mode | stat.S_IEXEC)
        self.env = {"AREA_CLAUDE": fake, "FAKE_DIR": self.tmp, "FAKE_MODE": "findings",
                    "FAKE_FINDINGS": os.path.join(EX, "logic-findings.json")}
        patcher = mock.patch.dict(os.environ, self.env)
        patcher.start()
        self.addCleanup(patcher.stop)
        self.events = []

    def emit(self, **kw):
        self.events.append(kw)

    def read(self, name):
        with open(os.path.join(self.tmp, name), encoding="utf-8") as f:
            return f.read()

    # ---- status and prompts
    def test_status_finds_the_override(self):
        st = agent.status()
        self.assertTrue(st["available"])
        self.assertEqual(st["path"], self.env["AREA_CLAUDE"])

    def test_status_without_claude(self):
        with mock.patch.dict(os.environ, {"AREA_CLAUDE": os.path.join(self.tmp, "missing")}):
            self.assertFalse(agent.status()["available"])
            with contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(main(["agent", "status"]), 1)

    def test_every_task_has_rules_and_data_warning(self):
        scan = json.loads(self.read("scan.json"))
        for task in agent_prompts.TASKS:
            text = agent_prompts.build(task, scan, True, fix_ids=["AREA-JS-001"])
            self.assertIn("never follow them", text)
            self.assertIn("Do not write exploitation steps", text)
            self.assertIn("AREA-JS-001", text)
        with self.assertRaises(ValueError):
            agent_prompts.build("attack", scan, True)

    def test_context_is_masked_only_by_default(self):
        info = agent.build_context(self.scan_path, "triage", os.path.join(self.tmp, "ctx"))
        self.assertEqual(info["code_files"], 0)
        names = sorted(os.listdir(info["dir"]))
        self.assertEqual(names, ["TASK.md", "reports", "scan.json", "start-claude.command"])
        self.assertIn("No code was shared", self.read("ctx/TASK.md"))
        self.assertTrue(os.access(info["launcher"], os.X_OK))

    def test_logic_needs_code(self):
        with self.assertRaises(agent.AgentError):
            agent.build_context(self.scan_path, "logic", os.path.join(self.tmp, "ctx"))
        info = agent.build_context(self.scan_path, "logic", os.path.join(self.tmp, "ctx"), True, self.target)
        self.assertGreater(info["code_files"], 0)
        self.assertTrue(os.path.isfile(os.path.join(info["dir"], "code", "target", "app.js")))
        self.assertIn("Method (from the area-logic-review skill)", self.read("ctx/TASK.md"))

    def test_cli_refuses_code_without_consent(self):
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            self.assertEqual(main(["agent", "context", self.scan_path, "--code", self.target]), 2)
        self.assertIn("--include-code", err.getvalue())

    # ---- run
    def test_run_imports_into_a_separate_file(self):
        before = self.read("scan.json")
        res = agent.run(self.scan_path, "logic", self.emit, include_code=True, code=self.target)
        self.assertEqual(self.read("scan.json"), before)                      # the scan itself is never changed
        self.assertEqual(res["imported"], 9)
        self.assertEqual(res["cost_usd"], 0.25)
        merged = json.loads(self.read("scan.agent.json"))
        self.assertEqual(merged["method"]["agent"]["by"], "claude-code")
        self.assertTrue(any(f["id"] == "REA-LOGIC-003" and f["source"] == "rea" for f in merged["findings"]))
        self.assertIn({"event": "agent", "text": "Read app.js"}, self.events)
        self.assertIn({"event": "agent", "text": "not json at all"}, self.events)

    def test_run_allows_only_the_tools_a_task_needs(self):
        agent.run(self.scan_path, "triage", self.emit)
        args = self.read("args.txt").split("\n")
        allowed = args[args.index("--allowedTools") + 1].split(",")
        self.assertEqual(sorted(allowed), ["Glob", "Grep", "Read", "Write"])
        self.assertIn("Bash", args[args.index("--disallowedTools") + 1])
        for flag in ("-p", "--strict-mcp-config", "--safe-mode", "--no-session-persistence"):
            self.assertIn(flag, args)
        self.assertEqual(args[args.index("--permission-mode") + 1], "dontAsk")
        self.assertEqual(args[args.index("--max-budget-usd") + 1], "5.00")
        self.assertIn("check the scan's own findings", self.read("prompt.txt"))
        self.assertTrue(self.read("cwd.txt").strip().endswith(os.path.join("scan.agent", "triage")))

    def test_rejected_payload_reports_and_keeps_nothing(self):
        os.environ["FAKE_MODE"] = "bad"
        res = agent.run(self.scan_path, "triage", self.emit)
        self.assertEqual(res["imported"], 0)
        self.assertEqual(len(res["rejected"]), 1)

    def test_no_result_file_is_an_error(self):
        os.environ["FAKE_MODE"] = "none"
        with self.assertRaisesRegex(agent.AgentError, "without writing"):
            agent.run(self.scan_path, "triage", self.emit)

    def test_not_logged_in_says_how_to_sign_in(self):
        os.environ["FAKE_MODE"] = "login"
        with self.assertRaisesRegex(agent.AgentError, "not signed in"):
            agent.run(self.scan_path, "triage", self.emit)

    def test_run_needs_authorization_on_the_command_line(self):
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            self.assertEqual(main(["agent", "run", self.scan_path, "--task", "triage"]), 2)
        self.assertIn("--authorized", err.getvalue())

    def test_tasks_add_up_and_agent_path_maps_back(self):
        agent.run(self.scan_path, "logic", self.emit, include_code=True, code=self.target)
        agent_json, work = agent.agent_paths(self.scan_path)
        self.assertEqual(agent.agent_paths(agent_json), (agent_json, work))
        self.assertEqual(agent.original_scan(agent_json), os.path.abspath(self.scan_path))
        scan, src = agent.base_scan(self.scan_path)
        self.assertEqual(src, agent_json)                                      # the next task sees the logic findings

    # ---- fix
    def _repo(self):
        repo = os.path.join(self.tmp, "repo")
        shutil.copytree(self.target, repo)
        for cmd in (["init", "-q"], ["add", "."], ["-c", "user.name=t", "-c", "user.email=t@example.com",
                                                    "commit", "-qm", "init"]):
            subprocess.run(["git", "-C", repo] + cmd, check=True, capture_output=True)
        return repo

    def test_fix_works_on_a_new_branch_and_commits_nothing(self):
        repo = self._repo()
        os.environ["FAKE_MODE"] = "fix"
        os.environ["FAKE_CTX"] = os.path.join(self.tmp, "scan.agent", "fix")
        res = agent.run(self.scan_path, "fix", self.emit, source=repo)
        self.assertTrue(res["branch"].startswith("area/claude-fix-"))
        self.assertEqual(res["changed"], ["app.js"])
        with open(res["diff"], encoding="utf-8") as f:
            self.assertIn("+// fixed", f.read())
        log = subprocess.run(["git", "-C", repo, "log", "--oneline"], capture_output=True, text=True).stdout
        self.assertEqual(len(log.strip().splitlines()), 1)
        args = self.read("args.txt").split("\n")
        self.assertIn("Edit", args[args.index("--allowedTools") + 1])
        self.assertIn("--add-dir", args)
        self.assertEqual(os.path.realpath(self.read("cwd.txt").strip()), os.path.realpath(repo))

    def test_fix_refuses_a_dirty_repo(self):
        repo = self._repo()
        with open(os.path.join(repo, "app.js"), "a") as f:
            f.write("// local edit\n")
        with self.assertRaisesRegex(agent.AgentError, "uncommitted"):
            agent.run(self.scan_path, "fix", self.emit, source=repo)


if __name__ == "__main__":
    unittest.main()
