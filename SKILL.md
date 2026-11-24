---
name: area
description: Audit an app or library (APK, AAB, AAR, IPA, dylib, Electron, .NET, JS bundle) for reverse-engineering weaknesses using REA-style attacker analysis. Produces a scored report with grouped findings and fixes. Use for /area scan, quick, report, fix, verify, diff, baseline, or when asked to harden an app against reverse engineering.
---

# area: anti-reverse-engineering auditor

Analyze a target the way an attacker would, then report how to close each weakness.

## First command of a session

Before any analysis, ask the user in chat, in one message:

1. Do you own this target, or do you have written permission to test it? Stop if no.
2. Report format: PDF, DOCX, Markdown, HTML, or JSON.
3. Report language.
4. Audience: developer (code-level fixes) or executive (risk summary).
5. Mask secrets in the report? Default yes.

Remember the answers for the session. Do not ask again.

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

The CLI has `scan`, `quick`, `detect`, `status`, `playbook`, `import`, `report`, `fix`, `verify`, `diff`, `baseline`, `evidence` and `audit-masking`. `report` writes Markdown, HTML, PDF, DOCX or JSON.

Pick the report format and audience from the user's first-command answers: `report <scan.json> -f md|html|pdf|docx|json --audience developer|executive -o <file>`. PDF and DOCX are binary and need `-o`. HTML is self-contained, supports dark mode and prints well. The PDF is a plain layout; offer HTML if the user wants visuals. Executive reports leave out evidence and code. Reports are English. If the user wants another language, translate the Markdown report and keep ids, paths and code unchanged.

Android (APK, AAB, AAR), iOS (IPA, dylib), Electron (.asar, app directory, macOS .app), JavaScript bundles (.js, .mjs, .map, package directory) and managed .NET assemblies (.dll, .exe) have checks today. Unknown target kinds scan with no checks and get no score. Native Windows PE files are rejected.

For Electron, scan the full app directory so the Electron fuses can be read. A lone `.asar` leaves anti-tamper and anti-debug inconclusive.

App Store IPAs are FairPlay-encrypted. Their code strings and class names are hidden, so those categories show as inconclusive and drop out of the score. Tell the user to scan an unencrypted build (Xcode archive export) for full coverage.

## Running

Run from this skill's base directory (the folder that contains this file) with `PYTHONPATH=src`. If the user installed the package with `pip install .`, the `area` command works from anywhere:

```bash
python3 -m area status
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

A scan is always built-in (`scan_mode: builtin`). REA adds depth: decompiled code, call tracing, signatures. `python3 -m area status` prints `rea_available: yes|no`.

1. Run `scan`. Show the user the score and top findings.
2. If REA is available and the user wants depth, ask once: "Run REA deep analysis? It reads the target with REA and adds verified findings." Do not run it without a yes.
3. Run `python3 -m area playbook <target>`. It lists the REA tasks for this target kind and the findings file format.
4. Do the tasks with the REA MCP tools or the `rea` CLI. Check `rea --help` for exact command names. Copy evidence from REA output.
5. Write `rea-findings.json`, then run `python3 -m area import <scan.json> rea-findings.json -o <merged.json>`.
6. Run `report` on the merged file. The report says "Hybrid analysis" and lists false positives that REA refuted.

Use verdicts to confirm, refute or add context to built-in heuristic findings. A refuted verdict needs a note. Imported findings are validated: they need evidence, ids like `REA-XXX-001`, secrets are masked, confidence is capped at 0.95. Rejected items are printed. Fix them and import again.

If REA is missing and the user wants depth, tell them to run `npx rea-agents setup`, then restart the agent. Without REA the report states that only built-in static checks ran.

## Rules

- Every finding needs evidence (file, line or snippet). Drop findings without it.
- Never print secret values in full. Mask them.
- Report weaknesses and fixes, not exploitation steps.
- State what was not analyzed.
- Scoring is deterministic: same input, same score.
