# Progress events (`--progress json`)

A program (the desktop app) runs `area scan <target> --level <level> --authorized --progress json -o <scan.json>`
and reads **stderr**, one JSON object per line. Every line has an `event` field. Unknown events and fields must
be ignored, so new ones can be added without a version change.

| event | fields | meaning |
|---|---|---|
| `info` | `text` | progress note: target, each built-in check and its finding count, REA step results |
| `rea` | `text` | a line of REA/JADX progress while the background analysis runs (steps, timings, heartbeats) |
| `warn` | `text` | something the user must know, for example `INCOMPLETE: 1 REA step(s) failed` |
| `error` | `text` | the command stopped; the exit code says why |
| `agent` | `text` | `area agent run`: one step of Claude Code (a tool it used, a line it wrote) |
| `agent-done` | `task`, `imported`, `notes`, `cost_usd`, ... | `area agent run` finished; same fields as its `--json` output |
| `summary` | `level`, `overall`, `grade`, `dependencies`, `findings`, `saved` | last event of a finished scan. `overall` and `dependencies` can be `null` (not scored) |

**stdout** carries one line, `wrote <path>`, or the scan JSON itself when `-o` is missing and stdout is not a
terminal. The scan JSON file follows `schemas/scan.schema.json`.

## Exit codes

| code | meaning |
|---|---|
| 0 | finished |
| 1 | a gate failed (`ci --fail-on`, `verify` found open findings, `diff --fail-on-regression`) |
| 2 | the command did not run: missing target, no authorization, unreadable target, REA did not finish |
| 3 | the scan wrote a result, but a REA step failed; the result does not cover what that step checks |

`ci` and `scan` always need `--authorized`. A UI must show its own ownership confirmation and then pass the flag.
