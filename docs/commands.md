# Commands

Generated from the command registry by `scripts/render_docs.py`. Do not edit by hand.

Every command has `--help`. `area explain <command>` prints the same text as this page.

Output goes to the screen. Progress goes to stderr, so JSON on stdout stays clean. Exit codes: 0 success, 1 a finding or check failed (`ci`, `verify`, `diff`), 2 bad input or an error.

## Scan a target

### area scan

Scan an app, library or package and score it.

```
area scan <target> [--level quick|standard|deep] [-o scan.json] [--osv] [--authorized]
```

Detects the target type (APK, AAB, AAR, IPA, dylib, Electron, JS, .NET) and runs the checks.
A target that starts with http:// or https:// is a website: area downloads the page, its same-origin scripts and their source maps with plain GET requests (no crawling, no guessing paths), records one TLS handshake (version, certificate validity and expiry) and whether the http:// address redirects to https, then runs the JavaScript checks and the website checks on that copy.
The website checks (AREA-WEB-001 to 015) report what a browser enforces: an enforced, report-only or <meta> Content-Security-Policy and its gaps, HSTS and its max-age, framing, nosniff, cookie flags (session cookies recognized by name), CORS, mixed content, forms that post over http and client libraries with published advisories. Readable front-end code is info for a website, not a weakness. To close the findings, use area harden, then area verify against the live address.
Without --level, a terminal asks which level you want. In scripts the default is standard.
Writes the result as JSON (to -o, or to stdout) and prints a short summary on screen.
You must own the target or have written permission. A terminal asks you to confirm; scripts pass --authorized.

| Mode | What it does |
|---|---|
| `quick` | seconds. Manifest or plist, secrets, obfuscation level. Needs nothing. |
| `standard` | seconds. Every built-in check plus REA's audit, signature, package and native hardening steps. The default. Needs the REA toolchain (installed once). |
| `deep` | minutes. Standard plus REA's other steps, JADX code checks and native decompilation. |
| `--osv` | adds a dependency vulnerability lookup to deep. Sends public Maven coordinates to osv.dev. |
| `REA is required` | standard and deep need the pinned REA toolchain. If it is missing, area scan installs it first (about 1 GB, checksums verified); if that fails there is no result. Only quick runs without REA. |
| `--mapping` | R8 or ProGuard mapping.txt of the build. Restores class and method names so the rules that read names can run on an obfuscated app. Without it a clean result on obfuscated code is capped at 89 and the report lists the rules that could not run. |
| `exit 3` | the scan finished and wrote its result, but a REA step failed, so the result does not cover what that step checks. |

Examples:

```bash
area scan app.apk
area scan app.apk --level deep -o out/app.json
area scan lib.aar --level deep --osv
area scan https://example.com --authorized
```

### area ci

Scan in a pipeline: fail on a severity, write SARIF.

```
area ci <target> --fail-on critical|high|medium|low [--sarif out.sarif] [--level standard|deep]
```

Runs a scan without questions. Exits 1 if a finding at or above the threshold exists (accepted risks and inconclusive findings do not count).
The SARIF file shows up in GitHub code scanning.

Examples:

```bash
area ci app.apk --fail-on high --sarif area.sarif --authorized
```

## Read the results

### area report

Turn a scan into a report (Markdown, HTML, PDF, DOCX, JSON, SARIF).

```
area report <scan.json> [-f md|html|pdf|docx|json|sarif] [--audience developer|executive] [-o file]
```

developer: every finding with evidence and fix code. executive: summary, top risks, quick wins.
PDF and DOCX are binary and need -o. The PDF has a designed cover; --print gives a light cover.
Secrets are masked, and a report that would contain one is not written.

Examples:

```bash
area report scan.json -f pdf -o report.pdf
area report scan.json -f html --audience executive -o r.html
```

### area findings

List and filter the findings of a scan.

```
area findings <scan.json> [--severity high] [--category secrets] [--masvs RESILIENCE-3] [--sort effort]
```

--severity high shows high and worse. Info and inconclusive findings are hidden unless --all.
A quick look without opening a report.

Examples:

```bash
area findings scan.json --severity medium --sort effort
area findings scan.json --category network --json
```

### area explain

Explain a rule id or a command in plain words.

```
area explain <RULE-ID | command>
```

For a rule: why it matters, how an attacker uses it, how to fix it, how area finds it, and what that can miss.
For a command: what it does, its modes, and examples.

Examples:

```bash
area explain AREA-OBF-001
area explain scan
```

## Fix and compare

### area fix

Show how to fix a finding, or list findings by priority.

```
area fix <scan.json> [<finding-id>]
```

Without an id: findings by severity, quick fixes first. With an id: the evidence, the fix with code, and how to check it.

Examples:

```bash
area fix scan.json
area fix scan.json AREA-MANIFEST-001
```

### area verify

After a rebuild, check that fixed findings are gone.

```
area verify <old-scan.json> <new-target> [--ids A,B] [--authorized]
```

Rescans the new build (a website address is fetched again) and checks each old finding. Exit 0: all checked findings are closed. Exit 1: something remains or a new high finding appeared.

Examples:

```bash
area verify scan.json app-v2.apk --authorized
area verify site.json https://example.com --authorized
```

### area harden

Website scans: server configuration that closes header and transport findings.

```
area harden <scan.json> [-o hardening]
```

Writes nginx.conf, apache.htaccess, _headers (Netlify, Cloudflare Pages) and a README that maps each line to the finding it closes and lists what needs an application change (cookie flags, library upgrades, certificates).
The Content-Security-Policy is built from the script origins the scan saw and starts as Report-Only. Enforce it once the browser reports are clean, then run area verify against the live address.

Examples:

```bash
area harden site.json -o hardening
```

### area diff

Compare two scans or builds.

```
area diff <old> <new> [--fail-on-regression] [--json]
```

Score change for both scores, fixed, new and still-open findings. Each side can be a scan JSON or a target.

Examples:

```bash
area diff old.json new.json --fail-on-regression
```

### area baseline

Accept known risks so they leave the score.

```
area baseline create|apply ...
```

create needs a reason and can set an expiry date. Accepted risks stay in the report. Accepting is not fixing.

Examples:

```bash
area baseline create scan.json --reason "legacy module" --ids AREA-OBF-001 --expires 2027-01-31
```

## Set up

### area doctor

Check what works on this machine and what to fix.

```
area doctor [--json]
```

Lists Python, the area command, the Claude skill, REA, Node, JDK, JADX and the Android SDK, with the one-line fix for anything missing.

Examples:

```bash
area doctor
```

### area setup

Install the pinned REA toolchain.

```
area setup
```

Installs into ~/.area-tools and changes nothing else: Node.js, JADX, jadx-headless-mcp, REA 6.10.1, a JDK 25 for Ghidra, Ghidra 12.2 and its decompiler binary (built from Ghidra's own sources when the release has none for your machine). Every download is checked against a pinned SHA-256. About 1 GB. Run again to repair or to finish.

Examples:

```bash
area setup
```

### area skill

Link area into Claude Code as the /area skill.

```
area skill install|remove|status [--dir DIR] [--force]
```

Creates a link in ~/.claude/skills. Never touches a real folder in the way.

Examples:

```bash
area skill install
```

## Advanced

### area agent

Optional: hand a scan to an agent CLI or a local model.

```
area agent list|status|prompt|context|run|import <scan.json> [--agent id] [--model m] [--endpoint url] [--task logic|triage|report|fix] [--include-code] [--code dir] [--source repo] [--authorized]
```

Not needed for a scan. `list` shows every agent CLI and local model server found on this machine and what each may do.
Agents: claude (Claude Code: read tools plus Write for the result file, Edit for fixes; no shell, web or MCP; safe mode; a spending cap, --max-budget-usd, default 5), codex (`codex exec`, read-only sandbox, workspace-write for fixes), gemini (headless, analysis tasks only), any CLI described in ~/.config/area/agents.json (AREA_AGENTS), and local models: ollama, lmstudio, llamacpp, or local with --endpoint (Ollama or OpenAI-compatible, loopback or private network only, no tools, --max-context-chars).
run: writes a task folder next to the scan (masked scan and reports; the code only with --include-code), hands the task to the agent and imports its answer through the import check into <scan>.agent.json; the scan file is never changed. Each agent uses its own sign-in; AREA_<ID> sets a CLI's path.
Tasks: logic (business logic flows), triage (confirm or refute the scan's findings against the code), report (summary.md and reviewer notes, --lang en|tr), fix (CLI agents that can edit: a git repository on a new branch, commits nothing, writes fix.diff and fix-summary.md).
context and prompt: the same folder and prompt for running an agent yourself (start-claude.command, or TASK.md pasted anywhere); import merges its agent-findings.json.

Examples:

```bash
area agent list
area agent run scan.json --task triage --authorized
area agent run scan.json --task logic --include-code --code ./web --agent codex --authorized
area agent run scan.json --task triage --agent ollama --model qwen2.5-coder:14b --authorized
area agent run scan.json --task fix --source ~/src/app --authorized
area agent context scan.json --task report --lang tr
```

### area tools

Rarely used commands: area tools <command>.

```
area tools deep|import|playbook|evidence|audit-masking|detect|status ...
```

The commands below also work without the `tools` word.

Examples:

```bash
area tools detect app.apk
```

### area pack

Save a scan's reports, evidence, decompiled code and pseudo code.

```
area pack <scan.json> -o <folder or .zip> [--parts report,evidence,sources,pseudocode,binaries,site] [--list]
```

Collects what a scan produced into one folder or zip: scan.json, reviewer and developer reports, REA evidence, the decompiled Java (JADX), the native pseudo code (Ghidra through REA), the native binaries and, for a website scan, the downloaded copy of the site. MANIFEST.md lists every file with its SHA-256 and FOR_LLM.md explains how to hand the pack to an LLM or another tool.
The scan JSON and the reports are masked. The code, pseudo code, binaries and site copy are not: keep a pack private. Binaries are left out unless you ask for them. `--list` shows what a scan can hold.

Examples:

```bash
area pack out/app.apk.area.json -o app-pack.zip
area pack scan.json -o pack --parts report,sources
```

### area deep

Run only the REA and JADX step on a target.

```
area deep <target> [--osv] [-o dir]
```

Writes rea-findings.json. `scan --level deep` runs this for you and merges the result.

Examples:

```bash
area deep lib.aar --osv
```

### area import

Merge REA findings and verdicts into a scan.

```
area import <scan.json> <rea-findings.json> [-o merged.json]
```

Validates every item. Rejected items are printed.

Examples:

```bash
area import scan.json deep/rea-findings.json
```

### area playbook

List the REA tasks for a target.

```
area playbook <target>
```

The tasks and the findings file format, for an agent or a person.

Examples:

```bash
area playbook app.apk
```

### area evidence

Pack or verify an evidence bundle.

```
area evidence create <scan.json> -o bundle.zip | area evidence verify bundle.zip
```

A zip with the scan, a report and masked evidence, with a SHA-256 manifest. Not a signature.

Examples:

```bash
area evidence create scan.json -o bundle.zip
```

### area audit-masking

Look for unmasked secrets in files.

```
area audit-masking <files or folders>
```

Exit 1 if a full secret value is found (also inside zips).

Examples:

```bash
area audit-masking report.md scan.json
```

### area detect

Print the detected target type.

```
area detect <target>
```

Examples:

```bash
area detect app.apk
```

### area status

Show REA availability and prerequisites for a target.

```
area status [target]
```

`area doctor` shows the same and more.

Examples:

```bash
area status app.apk
```

### area quick

Alias of scan --level quick.

```
area quick <target>
```

Examples:

```bash
area quick app.apk
```

## Environment variables

| Variable | Effect |
|---|---|
| `AREA_PROGRESS=rich\|lines\|json` | How progress is shown. Default: `rich` in a terminal, `lines` otherwise. |
| `AREA_NO_ANIM=1` | No animation, plain colored output. |
| `NO_COLOR=1`, `AREA_COLOR=always\|never` | Turn colors off or force them on. |
| `AREA_NO_INPUT=1` | Never ask questions, even in a terminal. |
| `AREA_TOOLS=<dir>` | Where `area setup` installs REA, Node.js and JADX (default `~/.area-tools`). |
| `ANDROID_HOME` | Android SDK, used by the demo build. |
