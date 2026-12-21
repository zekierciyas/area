"""Agents other than Claude Code and local models: fake Codex, Gemini and custom CLIs, and a local HTTP server that
answers like Ollama and like an OpenAI-compatible server. Checks the flags area passes, that replies become import
files, and that local model calls never go to a public address."""
import contextlib
import http.server
import io
import json
import os
import shutil
import stat
import tempfile
import threading
import unittest
from unittest import mock

from area import agent, agent_providers as providers
from area.cli import main
from area.scan import run_scan

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
EX = os.path.join(ROOT, "examples", "logic-review")
with open(os.path.join(EX, "logic-findings.json"), encoding="utf-8") as _f:
    FINDINGS = json.load(_f)

CODEX = """#!/bin/sh
if [ "$1" = "--version" ]; then echo "codex 0.0-fake"; exit 0; fi
printf '%s\\n' "$@" > "$FAKE_DIR/codex-args.txt"
cat > "$FAKE_DIR/codex-prompt.txt"
last=""
while [ $# -gt 0 ]; do [ "$1" = "--output-last-message" ] && last="$2"; shift; done
echo "thinking..."
cp "$FAKE_FINDINGS" "$last"
"""
GEMINI = """#!/bin/sh
if [ "$1" = "--version" ]; then echo "0.0-fake"; exit 0; fi
printf '%s\\n' "$@" > "$FAKE_DIR/gemini-args.txt"
cat > /dev/null
cat "$FAKE_DIR/gemini-out.json"
"""
CUSTOM = """#!/bin/sh
printf '%s\\n' "$@" > "$FAKE_DIR/custom-args.txt"
cat "$FAKE_FINDINGS"
"""


class Fake(http.server.BaseHTTPRequestHandler):
    reply = json.dumps(FINDINGS)
    seen = []

    def _send(self, obj):
        data = json.dumps(obj).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if self.path == "/api/tags":
            self._send({"models": [{"name": "qwen-test:7b"}]})
        elif self.path == "/v1/models":
            self._send({"data": [{"id": "local-model"}]})
        else:
            self.send_error(404)

    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        Fake.seen.append((self.path, body))
        if self.path == "/api/chat":
            self._send({"message": {"role": "assistant", "content": Fake.reply}})
        elif self.path == "/v1/chat/completions":
            self._send({"choices": [{"message": {"role": "assistant", "content": "```json\n%s\n```" % Fake.reply}}]})
        else:
            self.send_error(404)

    def log_message(self, *a):
        pass


class ProviderTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = http.server.HTTPServer(("127.0.0.1", 0), Fake)
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()
        cls.base = "http://127.0.0.1:%d" % cls.server.server_port

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.target = os.path.join(self.tmp, "target")
        shutil.copytree(os.path.join(EX, "target"), self.target)
        self.scan_path = os.path.join(self.tmp, "scan.json")
        with open(self.scan_path, "w", encoding="utf-8") as f:
            json.dump(run_scan(self.target, authorized=True, quick=True).to_dict(), f)
        env = {"FAKE_DIR": self.tmp, "FAKE_FINDINGS": os.path.join(EX, "logic-findings.json"),
               "AREA_AGENTS": os.path.join(self.tmp, "agents.json")}
        for name, body in (("codex", CODEX), ("gemini", GEMINI), ("custom-agent", CUSTOM)):
            p = os.path.join(self.tmp, name)
            with open(p, "w") as f:
                f.write(body)
            os.chmod(p, os.stat(p).st_mode | stat.S_IEXEC)
            env["AREA_" + name.upper().replace("-", "_")] = p
        patcher = mock.patch.dict(os.environ, env)
        patcher.start()
        self.addCleanup(patcher.stop)
        Fake.seen = []
        with open(os.path.join(self.tmp, "gemini-out.json"), "w") as f:      # headless JSON envelope, reply fenced
            json.dump({"response": "Here it is:\n```json\n%s\n```" % json.dumps(FINDINGS), "stats": {}}, f)

    def run_task(self, ident, task="logic", **kw):
        events = []
        res = agent.run(self.scan_path, task, lambda **e: events.append(e), include_code=True, code=self.target,
                        agent=ident, **kw)
        return res, events

    def lines(self, name):
        with open(os.path.join(self.tmp, name), encoding="utf-8") as f:
            return f.read().split("\n")

    # ---- CLIs
    def test_codex_runs_read_only_and_its_last_message_is_imported(self):
        res, _ = self.run_task("codex")
        args = self.lines("codex-args.txt")
        self.assertEqual(args[0], "exec")
        self.assertEqual(args[args.index("--sandbox") + 1], "read-only")
        self.assertEqual(args[-2], "-")                                        # prompt from stdin
        self.assertIn("Reply with exactly one JSON object", "\n".join(self.lines("codex-prompt.txt")))
        self.assertEqual(res["imported"], 9)
        self.assertEqual(res["agent"], "codex")
        self.assertTrue(os.path.isdir(os.path.join(res["context"], ".git")))

    def test_gemini_reply_inside_the_json_envelope_is_imported(self):
        res, _ = self.run_task("gemini", "triage")
        args = self.lines("gemini-args.txt")
        self.assertEqual(args[0], "-p")
        self.assertEqual(args[args.index("--output-format") + 1], "json")
        self.assertEqual(res["imported"], 9)

    def test_gemini_cannot_edit(self):
        with self.assertRaisesRegex(agent.AgentError, "cannot do the fix task"):
            agent.run(self.scan_path, "fix", lambda **e: None, agent="gemini", source=self.target)

    def test_custom_agent_from_agents_json(self):
        with open(os.environ["AREA_AGENTS"], "w") as f:
            json.dump({"agents": [{"id": "custom-agent", "name": "My agent",
                                   "command": ["custom-agent", "--prompt-file", "{prompt_file}", "--model", "{model}"],
                                   "output": "stdout"}]}, f)
        res, events = self.run_task("custom-agent", model="m1")
        args = self.lines("custom-args.txt")
        self.assertTrue(args[1].endswith("TASK.md"))
        self.assertEqual(args[3], "m1")
        self.assertEqual(res["imported"], 9)
        self.assertTrue(any("cannot limit" in e.get("text", "") for e in events))

    def test_bad_agents_json_entries_are_reported(self):
        with open(os.environ["AREA_AGENTS"], "w") as f:
            json.dump({"agents": [{"id": "claude", "command": ["x"]}, {"id": "ok-one", "command": "not a list"}]}, f)
        agents, problems = providers.custom_agents()
        self.assertEqual(agents, [])
        self.assertEqual(len(problems), 2)

    def test_detect_lists_known_agents_without_a_profile(self):
        bindir = os.path.join(self.tmp, "bin")
        os.makedirs(bindir)
        p = os.path.join(bindir, "cursor-agent")
        with open(p, "w") as f:
            f.write("#!/bin/sh\n")
        os.chmod(p, 0o755)
        with mock.patch.dict(os.environ, {"AREA_CURSOR_AGENT": p}):
            rows = {r["id"]: r for r in providers.detect(probe_local=False)}
        self.assertTrue(rows["codex"]["usable"])
        self.assertFalse(rows["cursor-agent"]["usable"])
        self.assertIn("agents.json", rows["cursor-agent"]["setup"])
        with self.assertRaisesRegex(providers.ProviderError, "no checked headless profile"):
            providers.resolve("cursor-agent")

    # ---- local models
    def test_ollama_gets_one_prompt_with_numbered_code_and_no_tools(self):
        res, events = self.run_task("ollama", endpoint=self.base)
        path, body = Fake.seen[-1]
        self.assertEqual(path, "/api/chat")
        self.assertEqual(body["model"], "qwen-test:7b")                      # the first model listed
        self.assertEqual(body["format"], "json")
        self.assertNotIn("tools", body)
        user = body["messages"][1]["content"]
        self.assertIn("=== DATA: scan.json (masked) ===", user)
        self.assertRegex(user, r"=== DATA: code/.*app\.js")
        self.assertRegex(user, r"\n\s+62\| ")                                 # numbered lines to cite
        self.assertEqual(res["imported"], 9)
        self.assertEqual(res["model"], "qwen-test:7b")
        self.assertTrue(any("no tools" in e.get("text", "") for e in events))

    def test_openai_compatible_server_and_fenced_reply(self):
        res, _ = self.run_task("local", "triage", endpoint=self.base + "/v1", model="local-model")
        path, body = Fake.seen[-1]
        self.assertEqual(path, "/v1/chat/completions")
        self.assertEqual(body["temperature"], 0)
        self.assertEqual(res["imported"], 9)

    def test_report_summary_from_a_reply(self):
        Fake.reply = json.dumps({"summary_md": "# Summary\nFix the login first.", "reviewer_notes": []})
        try:
            res, _ = self.run_task("ollama", "report", endpoint=self.base)
        finally:
            Fake.reply = json.dumps(FINDINGS)
        with open(res["summary_md"], encoding="utf-8") as f:
            self.assertIn("Fix the login first", f.read())

    def test_list_with_an_endpoint_finds_the_server_and_its_api(self):
        with mock.patch.object(providers, "LOCAL", {}):
            rows = {r["id"]: r for r in providers.detect(endpoint=self.base)}
        self.assertTrue(rows["local"]["usable"])
        self.assertEqual(rows["local"]["api"], "ollama")              # no /v1, answers /api/tags
        self.assertEqual(rows["local"]["models"], ["qwen-test:7b"])
        self.assertEqual(providers.resolve("local", self.base)["api"], "ollama")
        self.assertEqual(providers.resolve("local", self.base + "/v1")["api"], "openai")
        bad = {r["id"]: r for r in providers.detect(probe_local=False, endpoint="http://8.8.8.8:11434")}
        self.assertFalse(bad["local"]["usable"])
        self.assertIn("local network", bad["local"]["setup"])
        with self.assertRaisesRegex(providers.ProviderError, "needs --endpoint"):
            providers.resolve("local")

    def test_agents_that_are_not_ready_say_what_they_need(self):
        with mock.patch.dict(os.environ, {"AREA_CODEX": os.path.join(self.tmp, "missing")}):
            rows = {r["id"]: r for r in providers.detect(probe_local=False)}
        self.assertFalse(rows["codex"]["usable"])
        self.assertIn("codex login", rows["codex"]["setup"])
        self.assertIn("ollama pull", rows["ollama"]["setup"])
        self.assertEqual(rows["gemini"]["setup"], "")                 # the fake gemini is there

    def test_public_endpoints_are_refused(self):
        for url in ("http://8.8.8.8:11434", "https://1.1.1.1/v1", "ftp://localhost/"):
            with self.subTest(url=url), self.assertRaises(providers.ProviderError):
                providers.check_endpoint(url)
        self.assertEqual(providers.check_endpoint("http://127.0.0.1:11434/"), "http://127.0.0.1:11434")
        self.assertEqual(providers.check_endpoint("http://192.168.1.20:1234/v1"), "http://192.168.1.20:1234/v1")

    def test_local_models_cannot_fix(self):
        with self.assertRaisesRegex(agent.AgentError, "cannot do the fix task"):
            agent.run(self.scan_path, "fix", lambda **e: None, agent="ollama", endpoint=self.base, source=self.target)

    def test_context_budget_is_respected(self):
        info = agent.build_context(self.scan_path, "logic", os.path.join(self.tmp, "ctx"), True, self.target,
                                   reply=True, inline=True)
        self.assertLessEqual(len(agent.inline_data(info["dir"], "logic", 3000)), 3200)
        self.assertIn("Data, given below this task", open(info["prompt"]).read())

    def test_reply_parsing(self):
        self.assertEqual(providers.extract_json('noise {"a": 1} tail'), {"a": 1})
        self.assertEqual(providers.extract_json('```json\n{"b": 2}\n```'), {"b": 2})
        with self.assertRaises(providers.ProviderError):
            providers.extract_json("no json here")

    def test_cli_list_json(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out), mock.patch.object(providers, "list_models", return_value=[]):
            self.assertEqual(main(["agent", "list", "--json"]), 0)
        ids = [r["id"] for r in json.loads(out.getvalue())]
        for i in ("claude", "codex", "gemini", "ollama", "lmstudio", "llamacpp"):
            self.assertIn(i, ids)


if __name__ == "__main__":
    unittest.main()
