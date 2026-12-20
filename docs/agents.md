# Using area from Claude Code, Codex and other agents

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

For people who scan in a terminal or in the desktop app and want their own Claude Code to take the next step. A scan
never needs it.

| Task | What Claude does | Writes | Needs |
|---|---|---|---|
| `triage` | opens the file each finding cites and confirms, refutes or adds context | verdicts, notes | nothing; code makes it better |
| `logic` | follows the business flows (the `/area-logic-review` method) | `REA-LOGIC-*` findings with flow steps | `--include-code` |
| `report` | a one-page summary for decision makers (`--lang en` or `tr`) and reviewer notes | `summary.md`, notes | nothing |
| `fix` | edits the source to close the chosen findings | a new git branch, `fix.diff`, `fix-summary.md` | `--source <git repo>`, clean tree |

```bash
area agent status                                            # is Claude Code installed?
area agent run scan.json --task triage --authorized          # masked scan and reports only
area agent run scan.json --task logic --include-code --code ./web --authorized
area agent run scan.json --task fix --source ~/src/app --authorized
area agent context scan.json --task report -o task/          # the same folder and prompt, to run yourself
area agent import scan.json --findings task/agent-findings.json
```

How it is kept safe and repeatable:

- **Your Claude Code, your sign-in.** area runs `claude -p` (override the path with `AREA_CLAUDE`). If it says it is
  not signed in, run `claude` once in a terminal and use `/login`.
- **Least tools.** Read, Grep and Glob, plus Write for the result file; `fix` adds Edit. Bash, web and MCP servers
  are blocked, safe mode skips hooks and plugins, permission mode `dontAsk` denies anything else, and
  `--max-budget-usd` (default 5) caps the cost.
- **What is sent.** The masked `scan.json` and the developer and reviewer reports. Decompiled code, pseudo code, the
  website copy and a `--code` folder are added only with `--include-code`; they are not masked.
- **Nothing is overwritten.** Results pass the `area import` check (evidence, ids, masking, confidence cap) into
  `<scan>.agent.json`. The scan file and its score stay as they were. The next task starts from the agent result, so
  tasks add up. `fix` refuses a repository with uncommitted changes, works on `area/claude-fix-<time>` and commits
  nothing: review `fix.diff`, build, then `area verify`.
- **The target's text is data.** Every prompt says so, and the import check drops what lacks evidence.

The desktop app offers the same under Setup → Claude (off by default): "Continue with Claude after the scan" on the
scan screen, and a "Continue with Claude" card on every result with Run, Open in Claude Code (Terminal, asks before
each tool use) and Copy prompt.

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
