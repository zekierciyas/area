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
