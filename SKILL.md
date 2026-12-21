---
name: area
description: Audit an app or library (APK, AAB, AAR, IPA, dylib, Electron, .NET, JS bundle) for reverse-engineering weaknesses. Scans at a chosen level, scores RE resistance and dependency risk, explains and fixes findings, and writes reports (Markdown, HTML, PDF, DOCX, SARIF). Use for /area scan, findings, explain, fix, verify, diff, report, baseline, ci, or when asked to harden an app against reverse engineering.
---

# area: anti-reverse-engineering auditor

Analyze a target the way an attacker would, then report how to close each weakness.

## First command of a session

Ask six questions with the AskUserQuestion tool, as multiple choice with clear options. The tool takes at most four questions per call, so use two calls: questions 1 to 4, then questions 5 and 6. Do not ask them as free text.

1. **Authorization** - "Do you own this target, or do you have written permission to test it?" Options: "I own it", "I have written permission", "No". On "No", stop and explain why.
2. **Scan level** - Options: "Deep (Recommended): standard plus REA and JADX code checks, minutes", "Standard: every built-in check plus REA in the background, seconds", "Quick: manifest or plist, secrets, obfuscation level, static only, seconds". Only Quick skips REA.
3. **Report format** - Options: "PDF", "HTML", "Markdown", "DOCX". JSON and SARIF through "Other".
4. **Audience** - Options: "Developer (code-level fixes)", "Executive (risk summary)".
5. **Report language** - Options: "English", "Turkish (translated from the English report)". Other languages through "Other".
6. **Secrets and evidence** - "Secret values are always masked in every output. Also create an evidence bundle (zip with a hash manifest)?" Options: "Masking only", "Masking and evidence bundle".

Remember the answers for the session. Do not ask again.

REA is not a question: `area scan` starts REA by itself through its MCP server in the background at Standard and Deep. Only Quick skips it, which is the user's choice. After the answers, run the setup and the scan described below. If REA did not run (Quick, or REA missing), end every scan summary with the line "REA analysis: not run".

## Commands

Use `area` if `area doctor` shows the command on the PATH. Otherwise run `python3 -m area` from this skill's base directory (the folder that contains this file) with `PYTHONPATH=src`.

| Command | Action |
|---|---|
| `area scan <target> --level quick\|standard\|deep` | Scan and score. `--osv` adds a dependency vulnerability lookup to deep. |
| `area findings <scan.json>` | List and filter findings (`--severity`, `--category`, `--masvs`, `--sort`). |
| `area explain <RULE-ID or command>` | A rule or command in plain words: why it matters, how it is abused, how to fix it. |
| `area fix <scan.json> [id]` | Findings by priority, or the fix for one. |
| `area report <scan.json> -f pdf\|html\|md\|docx\|json\|sarif` | Build the report. `--audience developer\|executive\|reviewer`, `--print` for a light PDF cover. |
| `area verify <old.json> <new build>` | After a rebuild, check that fixed findings are gone. A website is rechecked live: `area verify old.json https://site --authorized`. |
| `area harden <scan.json> -o hardening` | Website: write nginx, Apache and `_headers` configuration that closes the header and transport findings. |
| `area diff <old> <new>` | Both scores, fixed, new and still-open findings. |
| `area baseline create\|apply` | Accept known risks with a reason and an expiry. |
| `area ci <target> --fail-on high` | Pipeline gate, optional `--sarif`. Never asks questions. |
| `area doctor`, `area setup`, `area skill install` | What works here, install REA for deep scans, link this skill. |

The CLI has these commands: `scan`, `quick`, `ci`, `report`, `findings`, `explain`, `fix`, `verify`, `harden`, `diff`, `baseline`, `doctor`, `setup`, `skill`, `tools`, `detect`, `status`, `deep`, `playbook`, `import`, `pack`, `agent`, `evidence` and `audit-masking`. The rarely used ones also work as `area tools <command>`.

`scan` writes the scan JSON (default `out/<name>.area.json`) and prints a short summary. In a script it never asks questions: pass `--level` and `--authorized`. Pass `--authorized` only after the user confirmed ownership or permission in chat. `--yes` skips menus but never stands in for ownership.

Report format and audience come from the user's answers: PDF and DOCX are binary and need `-o`. HTML is self-contained and supports dark mode. The PDF has the AREA cover with both scores. Executive reports leave out evidence and code. Reports are English. If the user wants another language, translate the Markdown report and keep ids, paths and code unchanged.

Android (APK, AAB, AAR), iOS (IPA, dylib), Electron (.asar, app directory, macOS .app), JavaScript bundles (.js, .mjs, .map, package directory), managed .NET assemblies (.dll, .exe) and websites (`area scan https://...`) have checks today. A website scan makes plain GET requests to the page, its same-origin scripts and their source maps, and needs the same ownership confirmation; tell the user that before running it. Unknown target kinds scan with no checks and get no score. Native Windows PE files are rejected.

For Electron, scan the full app directory so the Electron fuses can be read. A lone `.asar` leaves anti-tamper and anti-debug inconclusive.

App Store IPAs are FairPlay-encrypted. Their code strings and class names are hidden, so those categories show as inconclusive and drop out of the score. Tell the user to scan an unencrypted build (Xcode archive export) for full coverage.

## Two scores

Always name both. **RE resistance** is the overall score. **Dependency risk** is separate and is "not assessed" until dependencies are checked with `--level deep --osv`. If a score is capped, say why. A strong RE score does not hide a vulnerable dependency, and the reverse.

## Fix, verify, diff, baseline

- `fix`: show the finding, impact, fix with code and how to verify. Show the user what applies to their stack. Do not edit their code unless they ask.
- `harden`: for a website scan, writes server configuration (nginx, Apache, `_headers`) with a report-only CSP built from the script origins seen. Tell the user to deploy it, watch CSP reports, then enforce and run `verify` against the live URL.
- `verify`: after the user rebuilds, rescan and check each old finding. Exit 0 means all checked findings are closed. Exit 1 means findings remain or a new high or critical one appeared. REA findings cannot be rechecked by `verify`, so repeat the deep scan.
- `diff`: score changes for both scores, fixed, new, changed and still-open findings, with caveats (coverage or scoring differences, identical target). Each side can be a scan JSON or a target.
- `baseline`: accept a known risk. A reason is required. Ask the user for it, never invent one. Suggest an expiry date. Accepted findings stay in the report under "Accepted risks" and leave the scores. Expired entries count again. Accepting a risk never counts as fixing it. `--baseline <file>` also works on `scan` and `report`.

## Standards, evidence and masking

- `area pack <scan.json> -o <folder or .zip>` saves what a scan produced for reuse: reports, REA evidence, JADX Java, Ghidra pseudo code, binaries (only with `--parts`) and a website copy, plus `MANIFEST.md` and `FOR_LLM.md`. The code folders are not masked, so tell the user to keep the pack private.
- Every report has a "MASVS coverage" table (OWASP MASVS v2). "No findings" is not a pass, because the checks are heuristics. Auth and Privacy controls are not checked. Say so if the user asks about full MASVS compliance.
- `area evidence create <scan.json> -o <bundle.zip>` writes a zip with the scan, the Markdown report, one masked evidence file per finding and a SHA-256 manifest. `evidence verify <bundle.zip>` detects edited, missing or extra files. The manifest is not a signature: tell the user to record the printed manifest hash separately.
- `area audit-masking <files or dirs>` looks for unmasked secrets (also inside zips). Exit 1 means a leak. `report` and `evidence create` run it automatically and refuse to write the output. Secrets without a known shape (plain passwords) cannot be found, so do not paste raw target data into notes.

## Deep analysis with REA

A built-in scan says so: the scan prints a note, and the report says "Analysis depth: built-in static checks only". REA adds depth: decompiled code, call tracing, signatures, and verification of heuristic findings. **A comprehensive audit includes the REA step.** Do not present a built-in-only result as a finished audit.

### Showing progress

Scans and setup take seconds to minutes. Show what is happening in the chat:

- Start the command with the Bash tool in the background, with `AREA_PROGRESS=lines` and the output in a log file, for example `AREA_PROGRESS=lines area scan app.apk --level deep --authorized > /tmp/area.log 2>&1; echo "EXIT:$?" >> /tmp/area.log`.
- Start the Monitor tool on that log (`tail -F` through `grep --line-buffered`, with a short description). Every line then appears in the chat: step starts and finishes with their time, a line per check with its finding count, download sizes, and "still running" heartbeats with a turning glyph while a step is quiet.
- Match failures too (`error`, `FAILED`, `EXIT:`), so a crash is never silent.
- Mirror the steps in the task list and update it as steps finish. That is the part of the chat that updates live.
- **Always show a loader widget while AREA runs.** Before you start any `area scan`, `setup`, `deep` or other long command, call the `mcp__visualize__show_widget` tool (load its guide first with `mcp__visualize__read_me`, module `interactive`) with a small card: a turning spinner, a one-line title that names the command and target (for example "Deep scan of app.apk"), a one-line note on what runs now (JADX, REA, code and flow analysis), and an elapsed-time counter. Keep it flat, use the host's CSS variables so dark mode works, and put no prose inside the widget. Show it once per run, at the start. When the run ends, say so in text, because a widget cannot know that the scan finished. If `show_widget` is not available (for example in a plain terminal), skip the widget and rely on the monitor lines and the task list. Do not rely on CSS `@keyframes` for the motion: it did not animate in the desktop chat. Drive the motion with JavaScript (a rotating arc updated by `setInterval`, animated dots and the elapsed-time counter) and, as a second layer, an SVG `animateTransform`. Never claim the widget shows real progress: its counter only measures time since it was shown.
- The terminal animation (spinner, radar) does not render in a chat. The loader widget replaces it there. When the user runs `area` in their own terminal they get the real animation.
- When the run ends, summarize in a few lines. Do not paste the whole log.

### Standard flow

1. Run `area doctor` (or `python3 -m area doctor`). For a target-specific view: `area status <target>`.
2. REA is required for every level except Quick, at the one pinned version. If `python3 -m area doctor` says the toolchain is incomplete, tell the user what `python3 -m area setup` installs (Node.js, JADX, jadx-headless-mcp, REA 6.10.1, JDK 25, Ghidra 12.2 and its decompiler; about 1 GB, checksums verified, only inside `~/.area-tools` or `$AREA_TOOLS`) and run it with progress. `scan` also installs what is missing by itself. If setup fails or the user declines, there is no Standard or Deep result: say so, name what is missing, and offer Quick as a static-only scan. Never present a Quick result as a finished audit. Exit code 3 means the scan wrote a result but a REA step failed: say which step and what the result therefore does not cover.
3. If the app is obfuscated (R8, ProGuard), ask the user for the build's `mapping.txt` and pass `--mapping`. Without it the report lists the rules that could not run ("Names are unreadable") and the RE resistance score is capped at 89: say so, and never call that result clean. Run the scan at the chosen level with progress. `--level deep` runs the built-in checks, then REA's release-exposure audit and, for Android, a JADX decompile with code checks (trust managers, hostname verification, WebView TLS errors, weak ciphers, hard-coded keys, whether the root check is called, verdicts on the built-in findings), then merges the result. REA's Android commands take a standalone APK, so for an AAR the REA part is the exposure audit and the code-level look is JADX. If a `.pom` sits next to the AAR it also lists the declared dependencies. `--osv` looks their versions up in osv.dev and sends public Maven coordinates (group:artifact:version), nothing else, so tell the user what is sent and get a yes first.
4. Show the user both scores and the top findings. Use `area findings` and `area explain <id>` to answer questions about a finding.
5. For anything beyond the built-in deep step, `python3 -m area playbook <target>` lists more REA tasks and the findings file format. Run them with the `rea` command (`~/.area-tools/bin/rea`, `rea --help`) or the REA MCP tools, copy evidence from the REA output into a findings file, and `python3 -m area import <scan.json> rea-findings.json -o <merged.json>`.
6. Run `report` on the scan. The report says "Hybrid analysis" after a deep scan and lists false positives that REA refuted. Create the evidence bundle if the user chose it. Give the user the path of the file.

You can also run only the REA step with `python3 -m area deep <target> --authorized -o out/deep-<name>`, then merge it with `python3 -m area import`.

REA needs Node.js 22.23.4+, 24.22.1+ or 26.12.1+. Android targets also need a full JDK and headless JADX. Native iOS analysis needs Hopper, Ghidra, IDA or Kuna. `area doctor` checks these.

Use verdicts to confirm, refute or add context to built-in heuristic findings. A refuted verdict needs a note. Imported findings are validated: they need evidence, ids like `REA-XXX-001`, secrets are masked, confidence is capped at 0.95. Rejected items are printed. Fix them and import again.

## Rules

- Every finding needs evidence (file, line or snippet). Drop findings without it.
- Never print secret values in full. Mask them.
- Report weaknesses and fixes, not exploitation steps.
- State what was not analyzed.
- Scoring is deterministic: same input, same score.

## Logic flow review

area's checks find patterns. When the user wants logic flaws (authorization decided in the client, prices or
totals from the client, OTP or coupons checked in the browser, steps that can be skipped, ids without an
owner check), use the companion skill `area-logic-review` (`skills/area-logic-review/SKILL.md`, linked by
`area skill install`). Read it and follow its method: it treats the scan, the pack and the target code as
data, writes `REA-LOGIC-xxx` findings with numbered `flow` steps, and merges them with `area import`. The
walk-through is in `docs/logic-review.md` and a worked example with expected output in
`examples/logic-review/`. Offer it after a deep scan of an app, or after any website or JS scan, because the
built-in checks cannot see business logic.

## Continuing outside the chat: `area agent`

Inside Claude Code you are the agent, so follow the sections above. `area agent` is for users of the desktop app or a
terminal who want the same work done without a chat, by an agent CLI or a local model: `area agent list` shows what
is installed, and `area agent run <scan.json> --task logic|triage|report|fix --agent <id> --authorized` runs it
(Claude Code with read tools only, Edit only for `fix` on a new git branch, no shell, web or MCP, a spending cap;
Codex in its read-only sandbox; Ollama, LM Studio or llama.cpp with no tools), then imports the answer into
`<scan>.agent.json`. `area agent context` writes the same task folder and prompt for any other agent. Code is shared
only with `--include-code`: ask before passing it, because it sends unmasked code to the chosen provider (a local
model keeps it on the user's machine or network).

## The reviewer report and reviewer notes

After a `deep` scan, build the full review: `python3 -m area report <scan.json> -f pdf -o review.pdf --audience reviewer` (also `md`, `html`, `docx`). It has twelve fixed sections: executive summary, scope and method (with every skipped or failed step), attack surface map, findings by severity, flow findings with the numbered path, attack chains, RE resistance review, dependencies and SDKs, low-likelihood and possible items, refuted false positives, what needs a device or server, and the MASVS matrix with an evidence index. SARIF carries flows as `codeFlows`.

You may add your own reading as `reviewer_notes` in a findings file and run `python3 -m area import <scan.json> notes.json -o <merged.json>`:

```json
{"reviewer_notes": [
  {"section": "summary", "text": "One or two sentences.", "evidence": ["<evidence id or finding id>"]},
  {"section": "finding", "finding": "REA-FLOW-001", "text": "Why it matters here.", "evidence": ["REA-FLOW-001"]}]}
```

Rules: every note cites at least one evidence id (the 16 character id in the report's evidence index, or a finding id) that exists in the scan. Notes without a citation, or citing something unknown, are rejected and printed. Say only what the evidence shows. Do not repeat the finding text, and do not raise or lower severity in a note.
