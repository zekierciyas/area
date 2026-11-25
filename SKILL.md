---
name: area
description: Audit an app or library (APK, AAB, AAR, IPA, dylib, Electron, .NET, JS bundle) for reverse-engineering weaknesses using REA-style attacker analysis. Produces a scored report with grouped findings and fixes. Use for /area scan, quick, report, fix, verify, diff, baseline, or when asked to harden an app against reverse engineering.
---

# area: anti-reverse-engineering auditor

Analyze a target the way an attacker would, then report how to close each weakness.

## First command of a session

Ask five questions with the AskUserQuestion tool, as multiple choice with clear options. The tool takes at most four questions per call, so use two calls: questions 1 to 4, then question 5. Do not ask them as free text.

1. **Authorization** - "Do you own this target, or do you have written permission to test it?" Options: "I own it", "I have written permission", "No". On "No", stop and explain why.
2. **Report format** - Options: "Markdown", "HTML", "PDF", "DOCX". JSON is available through "Other".
3. **Report language** - Options: "English", "Turkish (translated from the English report)". Other languages through "Other".
4. **Audience** - Options: "Developer (code-level fixes)", "Executive (risk summary)".
5. **Secrets and evidence** - "Secret values are always masked in every output. Also create an evidence bundle (zip with a hash manifest)?" Options: "Masking only", "Masking and evidence bundle".

Remember the answers for the session. Do not ask again.

REA deep analysis is not a question: it is mandatory. After the answers, run the REA setup and the REA analysis described below. If the user wants to skip it, they must say so in their own words. Then say plainly that the report is built-in only and not comprehensive. If REA did not run, end every scan summary with the line "REA deep analysis: not run".

## Commands

| Command | Action |
|---|---|
| `/area scan <target>` | Full analysis |
| `/area quick <target>` | Fast pass: manifest/plist, secrets, obfuscation level |
| `/area report` | Build the report in the chosen format |
| `/area fix <finding-id>` | Show a concrete fix and how to verify it |
| `/area verify` | Rescan after fixes and confirm findings closed |
| `/area diff <old> <new>` | Score and finding changes between two builds |
| `/area baseline` | Record accepted risks so later reports separate them |

The CLI has `scan`, `quick`, `detect`, `status`, `setup`, `deep`, `playbook`, `import`, `report`, `fix`, `verify`, `diff`, `baseline`, `evidence` and `audit-masking`. `report` writes Markdown, HTML, PDF, DOCX or JSON.

Pick the report format and audience from the user's first-command answers: `report <scan.json> -f md|html|pdf|docx|json --audience developer|executive -o <file>`. PDF and DOCX are binary and need `-o`. HTML is self-contained, supports dark mode and prints well. The PDF is a plain layout; offer HTML if the user wants visuals. Executive reports leave out evidence and code. Reports are English. If the user wants another language, translate the Markdown report and keep ids, paths and code unchanged.

Android (APK, AAB, AAR), iOS (IPA, dylib), Electron (.asar, app directory, macOS .app), JavaScript bundles (.js, .mjs, .map, package directory) and managed .NET assemblies (.dll, .exe) have checks today. Unknown target kinds scan with no checks and get no score. Native Windows PE files are rejected.

For Electron, scan the full app directory so the Electron fuses can be read. A lone `.asar` leaves anti-tamper and anti-debug inconclusive.

App Store IPAs are FairPlay-encrypted. Their code strings and class names are hidden, so those categories show as inconclusive and drop out of the score. Tell the user to scan an unencrypted build (Xcode archive export) for full coverage.

## Running

Run from this skill's base directory (the folder that contains this file) with `PYTHONPATH=src`. If the user installed the package with `pip install .`, the `area` command works from anywhere:

```bash
python3 -m area status <target>
python3 -m area detect <target>
python3 -m area scan <target> --authorized -o out/<name>.area.json
python3 -m area report out/<name>.area.json -f html --audience developer -o out/<name>.html
```

Pass `--authorized` only after the user confirmed ownership or permission in chat.

## Fix, verify, diff, baseline

```bash
python3 -m area fix <scan.json> [<finding-id>]          # list by priority, or steps for one finding
python3 -m area verify <old-scan.json> <new-target> --authorized [--ids A,B] [-o new.json]
python3 -m area diff <old> <new> [--json] [--fail-on-regression] [--authorized]
python3 -m area baseline create <scan.json> --reason "<why>" [--ids A,B] [--expires YYYY-MM-DD] [-o area-baseline.json]
python3 -m area baseline apply <scan.json> <baseline.json> [-o out.json]
```

- `fix`: show the finding, impact, fix with code and how to verify. Without an id it lists findings by priority. Show the user what applies to their stack. Do not edit their code unless they ask.
- `verify`: after the user rebuilds, rescan and check each old finding. Exit code 0 means all checked findings are closed. 1 means findings remain or a new high or critical one appeared. REA findings cannot be rechecked by `verify`, so repeat the playbook task.
- `diff`: score change, fixed, new, changed and still-open findings, with caveats (coverage or scoring differences, identical target). `old` and `new` can be scan JSON files or targets.
- `baseline`: accept a known risk. A reason is required. Ask the user for it, never invent one. Suggest an expiry date. Accepted findings stay in the report under "Accepted risks" and leave the score. Expired entries count again. Accepting a risk never counts as fixing it. `--baseline <file>` also works on `scan` and `report`.

## Standards, evidence and masking

- Every report has a "MASVS coverage" table (OWASP MASVS v2). "No findings" is not a pass, because the checks are heuristics. Auth and Privacy controls are not checked. Say so if the user asks about full MASVS compliance.
- `python3 -m area evidence create <scan.json> -o <bundle.zip>` writes a zip with the scan, the Markdown report, one masked evidence file per finding and a SHA-256 manifest. `evidence verify <bundle.zip>` detects edited, missing or extra files. The manifest is not a signature: tell the user to record the printed manifest hash separately (ticket, commit message).
- `python3 -m area audit-masking <files or dirs>` looks for unmasked secrets (also inside zips). Exit 1 means a leak. `report` and `evidence create` run it automatically and refuse to write the output. Secrets without a known shape (plain passwords) cannot be found, so do not paste raw target data into notes.

## Deep analysis with REA

A scan is always built-in (`scan_mode: builtin`). The scan prints a note about it, and the report says "Analysis depth: built-in static checks only". REA adds depth: decompiled code, call tracing, signatures, and verification of heuristic findings. **A comprehensive audit includes the REA step.** Do not present a built-in-only result as a finished audit.

### Showing progress

REA setup and REA analysis take minutes. Run them so the user sees what is happening:

- Start the command with the Bash tool in the background and write its output to a log file, for example `python3 -m area setup > /tmp/area-setup.log 2>&1`.
- Start the Monitor tool on that log (`tail -F` through `grep --line-buffered`, with a short description). Every progress line then appears in the chat: step numbers, download sizes and percentages, installer output, and "still running (Ns)" heartbeats.
- Match failures too (`error`, `Error`, `EXIT:`), so a crash is never silent. Append `echo "EXIT:$?"` to the command so the end is visible.
- When the run ends, summarize what happened in a few lines. Do not paste the whole log.

### Standard flow

1. Run `python3 -m area status <target>`. It shows `rea_available` and the prerequisites for this target kind.
2. Run `scan`. Show the user the scores and top findings. There are two: the overall score is RE resistance, and dependency risk is separate (not assessed until dependencies are checked with `deep --osv`). Always name both, and explain a cap if the report states one.
3. Set up REA. Run `python3 -m area setup` with progress as described above. It installs Node.js, JADX and REA into `~/.area-tools` (or `$AREA_TOOLS`) and changes nothing outside that folder. It downloads from nodejs.org and github.com only and checks checksums where it can. Tell the user before it starts what will be downloaded and how big it is. If a JDK is missing, setup cannot install it: tell the user how to install one, and stop at that step until it exists.
4. Run `python3 -m area status <target>` again. Every prerequisite must be `[ok]`. If one is missing, report which and why, and say plainly that the report stays built-in only.
5. Run the deep analysis: `python3 -m area deep <target> --authorized -o out/deep-<name>` with progress as described above. It runs REA's release-exposure audit, and for Android also decompiles with JADX (the decompiler REA's Android workflow is built on) and checks the sources: trust managers, hostname verification, WebView TLS errors, weak ciphers, hard-coded keys, whether the root check is actually called, and verdicts on the built-in heuristic findings. REA's Android commands take a standalone APK, so for an AAR the REA part is the exposure audit and the code-level look is JADX. JSON output goes to files in the results folder. The progress shows each step, tool output lines, counts of hidden JADX warnings, and a heartbeat. If a `.pom` sits next to the AAR, it also lists the declared dependencies. Add `--osv` to look their versions up in OSV (osv.dev). That sends public Maven coordinates (group:artifact:version) to api.osv.dev, nothing else, so tell the user what is sent and get a yes first.
6. For anything beyond that, `python3 -m area playbook <target>` lists more REA tasks and the findings file format. Run them with the `rea` command (`~/.area-tools/bin/rea`, `rea --help` lists commands) or the REA MCP tools, with progress as described above, and copy evidence from the REA output into the findings file.
7. Run `python3 -m area import <scan.json> out/deep-<name>/rea-findings.json -o <merged.json>`.
8. Run `report` on the merged file. The report says "Hybrid analysis" and lists false positives that REA refuted. Create the evidence bundle if the user chose it.

REA needs Node.js 22.23.4+, 24.22.1+ or 26.12.1+. Android targets also need a full JDK and headless JADX. Native iOS analysis needs Hopper, Ghidra, IDA or Kuna. `status` checks these.

Use verdicts to confirm, refute or add context to built-in heuristic findings. A refuted verdict needs a note. Imported findings are validated: they need evidence, ids like `REA-XXX-001`, secrets are masked, confidence is capped at 0.95. Rejected items are printed. Fix them and import again.

## Rules

- Every finding needs evidence (file, line or snippet). Drop findings without it.
- Never print secret values in full. Mask them.
- Report weaknesses and fixes, not exploitation steps.
- State what was not analyzed.
- Scoring is deterministic: same input, same score.
