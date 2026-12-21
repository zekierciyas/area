# Using area from Claude Code, Codex, other agents and local models

## Claude Code: the `/area` skill

```bash
area skill install
```

Then type `/area` and say what to audit. The skill:

1. Asks its questions as choices: do you own the target, which scan level, report format, language,
   audience, evidence bundle.
2. Runs `area doctor`, then the scan at the level you chose. For `deep` it runs `area setup` first if REA
   is missing.
3. Shows each step in the chat as it happens, and keeps the task list up to date.
4. Builds the report in your format and tells you where it is.

## What you see while it runs

A chat shows text, not a terminal that redraws itself, so an agent chat cannot show the spinner or the
radar animation. What it does show:

- One line per step, as it starts and when it finishes, with the time it took.
- A line for every check with its finding count.
- While a step is quiet, a heartbeat line with a turning glyph every ten seconds:
  `◜ still running (30s): decompiling`.
- In Claude Code, the skill also mirrors the steps into the task list, which does update live.

```
● Running 5 checks
  manifest: 5 finding(s)
  obfuscation: 1 finding(s)
  ...
✔ Running 5 checks (0.4s) 13 finding(s)
```

In a real terminal (`area scan app.apk` in your own shell) you get the animated spinner, the colors and
the radar finish.

## Business logic review: `/area-logic-review`

`area skill install` also links a second skill. After a scan, `/area-logic-review` reads area's raw output
(scan.json, a pack from `area pack`, the website copy or the decompiled code) as data, walks each business
flow and writes logic findings with numbered flow steps, verdicts and reviewer notes. It merges them with
`area import`, so the reviewer report, SARIF `codeFlows`, `verify` and `diff` carry them. The flow is in
[logic-review.md](logic-review.md); a worked example is in
[examples/logic-review](../examples/logic-review/README.md).

## Without a chat: `area agent` (optional)

For people who scan in a terminal or in the desktop app and want an agent or a local model to take the next step.
A scan never needs it.

| Task | What the agent does | Writes | Needs |
|---|---|---|---|
| `triage` | opens the file each finding cites and confirms, refutes or adds context | verdicts, notes | nothing; code makes it better |
| `logic` | follows the business flows (the `/area-logic-review` method) | `REA-LOGIC-*` findings with flow steps | `--include-code` |
| `report` | a one-page summary for decision makers (`--lang en` or `tr`) and reviewer notes | `summary.md`, notes | nothing |
| `fix` | edits the source to close the chosen findings | a new git branch, `fix.diff`, `fix-summary.md` | `--source <git repo>`, clean tree, an agent that can edit |

### Which agents

`area agent list` (or Setup in the desktop app) shows every agent area knows, whether it is ready, and what to
install or start for the ones that are not. `area agent list --endpoint URL` also checks a server at another address. `--agent` picks one; the default is
`claude`.

| `--agent` | What area runs | Tasks | Limits area sets |
|---|---|---|---|
| `claude` | `claude -p` (Claude Code) | all four | Read, Grep, Glob, Write for the result file, Edit for `fix`; no shell, web or MCP; safe mode; `--max-budget-usd` (default 5) |
| `codex` | `codex exec` (OpenAI Codex CLI), prompt on stdin | all four | `--sandbox read-only`, `workspace-write` for `fix`; the answer is read from its last message |
| `gemini` | `gemini -p ... --output-format json` | triage, logic, report | none: area cannot make it read-only, so it runs in a folder that holds only the task data |
| `ollama`, `lmstudio`, `llamacpp` | one chat request to the local server | triage, logic, report | no tools at all; loopback or private network addresses only |
| `local` + `--endpoint URL` | the same, to any Ollama or OpenAI-compatible server you name | triage, logic, report | as above |
| your id | a CLI from `agents.json` (below) | what you declare | none: area cannot limit its access |

Cursor's agent, opencode, Aider, Goose and others are listed when found, but area has no checked headless profile
for them: add them through `agents.json`. Each CLI uses its own sign-in; `AREA_<ID>` (for example `AREA_CODEX`) sets
its path.

```bash
area agent list                                              # what is installed and what each may do
area agent run scan.json --task triage --authorized          # Claude Code, masked scan and reports only
area agent run scan.json --task logic --include-code --code ./web --agent codex --authorized
area agent run scan.json --task triage --agent ollama --model qwen2.5-coder:14b --authorized
area agent run scan.json --task report --agent local --endpoint http://192.168.1.20:1234/v1 --authorized
area agent run scan.json --task fix --source ~/src/app --authorized
area agent context scan.json --task report -o task/          # the same folder and prompt, to run yourself
area agent import scan.json --findings task/agent-findings.json
```

### Local models

A local model has no tools, so area puts the data into the prompt: the masked scan, then numbered excerpts of the
files each finding cites, then (for `logic`) whole files, until `--max-context-chars` (default 120000). Pick a model
with a context window that large, or lower the limit. The reply must be the JSON object the prompt asks for; area
reads it even inside a code fence. `AREA_LLM_TIMEOUT` (seconds, default 900) and `AREA_LLM_API_KEY` (sent as a
Bearer token, for servers that want one) are optional. `area agent prompt ... --agent ollama` prints the exact text.

### Your own agent: `agents.json`

`~/.config/area/agents.json` (or the file `AREA_AGENTS` names) adds any CLI that can work headless:

```json
{"agents": [{
  "id": "my-agent", "name": "My agent",
  "command": ["my-agent", "--non-interactive", "--prompt-file", "{prompt_file}", "--model", "{model}"],
  "prompt": "arg", "output": "stdout", "tasks": ["triage", "logic", "report"]
}]}
```

- `command`: the program and its arguments. `{prompt_file}` is TASK.md, `{prompt}` its text, `{dir}` the task
  folder, `{model}` the `--model` value. The program runs in the task folder.
- `prompt`: `stdin` (default) sends the prompt on standard input; `arg` sends nothing there.
- `output`: `stdout` (default) means the reply is the JSON answer; `file` means the agent writes
  `agent-findings.json` into the task folder itself.
- `tasks`: what it may do (default: triage, logic, report). Add `fix` only for a tool that edits files on purpose.

Use the flags your tool documents for non-interactive runs. area cannot see what a custom command can reach, and
`area agent list` says so.

### How it is kept safe and repeatable

- **What is sent.** The masked `scan.json` and the developer and reviewer reports. Decompiled code, pseudo code, the
  website copy and a `--code` folder are added only with `--include-code`; they are not masked. Agent CLIs send it
  to their provider; local models keep it on your machine or network.
- **Nothing is overwritten.** Answers pass the `area import` check (evidence, ids, masking, confidence cap) into
  `<scan>.agent.json`, which records which agent wrote them. The scan file and its score stay as they were. The next
  task starts from the agent result, so tasks add up. `fix` refuses a repository with uncommitted changes, works on
  `area/claude-fix-<time>` and commits nothing: review `fix.diff`, build, then `area verify`.
- **The target's text is data.** Every prompt says so, and the import check drops what lacks evidence.
- **Sign-in stays with you.** area never asks for keys. If Claude Code says it is not signed in, run `claude` once in
  a terminal and use `/login`; other CLIs have their own login command.

The desktop app offers the same: Setup lists every agent and local model found, and every result has a "Continue
with an agent" card with an agent and model picker, Run, Open in Claude Code, Copy prompt and Save task folder.

## Codex and other agents

Anything that can run a shell command can use the CLI. It chooses plain line output on its own when it
is not attached to a terminal.

```bash
area scan app.apk --level standard --authorized -o scan.json   # no questions in a script
area findings scan.json --severity high --json                  # machine-readable
area explain AREA-OBF-001                                       # why it matters
```

For programs, `AREA_PROGRESS=json` writes one JSON object per event to stderr:

```json
{"event": "start", "step": "Running 5 checks"}
{"event": "done", "note": "13 finding(s)", "seconds": 0.4, "step": "Running 5 checks"}
{"event": "summary", "level": "standard", "overall": 59, "grade": "F", "findings": 13, "saved": "scan.json"}
```

## Rules for agents

- Ask the user whether they own the target or may test it, and pass `--authorized` only after a yes.
  `--yes` skips menus. It never stands in for ownership.
- Do not present a built-in-only result as a finished audit. Offer `--level deep`.
- Never print a full secret. Reports are masked, and `area audit-masking` checks files.
- `area setup` and `--osv` change the machine or send data. Say so and get a yes first.
