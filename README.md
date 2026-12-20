# AREA

**Anti-Reverse-Engineering Auditor.** Point it at an app, a library or a package. It looks at it the way
an attacker would, scores how hard it is to reverse engineer, tamper with or abuse, and tells you how
to fix each weakness.

It works on Android (APK, AAB, AAR), iOS (IPA, dylib), Electron, JavaScript bundles, .NET assemblies and websites. Python 3.9+.

> **Use it only on software you own or have written permission to test.** See [SECURITY.md](SECURITY.md).

## Install

Three steps. About a minute. No network needed.

**1. Get the code**

```bash
git clone https://github.com/zekierciyas/area.git
cd area
```

**2. Install the `area` command**

```bash
python3 install.py
```

It shows its progress, writes one small launcher script to `~/.local/bin/area`, and asks if you want
the Claude Code skill linked. Nothing else on your machine is changed. Remove it any time with
`python3 install.py --uninstall`.

**3. Check that it works**

```bash
area doctor
```

It lists what works on your machine and gives the one-line fix for anything missing. Without installing:
`PYTHONPATH=src python3 -m area` in the cloned folder. More options: [docs/install.md](docs/install.md).

## Scan a website

```bash
area scan https://example.com --authorized
```

Plain GET requests for the page, its same-origin scripts and their source maps, then the JavaScript and header
checks. No crawling, no login. Only for sites you own or may test.

## Your first scan

```bash
area scan app.apk
```

It asks you to confirm that you may test the target, then which level you want, then scans and prints
the result:

```
RE resistance  55 / 100  F     Dependency risk  not assessed
13 finding(s): 2 critical  3 high  7 medium  1 low
  CRITICAL AREA-MANIFEST-001  Application is debuggable
  ...
Saved   out/app.apk.area.json
Next    area findings out/app.apk.area.json    area report ...    area fix ...
```

Then look at the findings, read why one matters, fix it, and write a report:

```bash
area findings out/app.apk.area.json --severity high      # what is wrong
area explain AREA-MANIFEST-001                           # why it matters and how it is abused
area fix out/app.apk.area.json AREA-MANIFEST-001         # how to fix it
area report out/app.apk.area.json -f pdf -o report.pdf   # a report to share
```

## Commands

Every command has `--help`, and `area explain <command>` shows its modes and examples.

### Scan a target

| Command | What it does |
|---|---|
| `area scan <target>` | Scans and scores a target. Asks for a level when you do not give one. `area <target>` is a shortcut when the target is an existing path. |
| `area ci <target> --fail-on high` | Scans in a pipeline. Exits 1 if a finding at that severity or worse exists. Can write SARIF. |

### Read the results

| Command | What it does |
|---|---|
| `area report <scan.json>` | Makes a report: Markdown, HTML, PDF, DOCX, JSON or SARIF, for developers or executives. |
| `area findings <scan.json>` | Lists and filters findings by severity, category or MASVS control. |
| `area explain <RULE-ID or command>` | Explains a rule or a command in plain words. |

### Fix and compare

| Command | What it does |
|---|---|
| `area fix <scan.json> [id]` | Lists findings by priority, or shows the fix for one. |
| `area verify <old.json> <new build>` | Checks that fixed findings are gone in a new build, or on the live site for a website scan. |
| `area harden <scan.json>` | Website scans: writes nginx, Apache and `_headers` configuration that closes header and transport findings. |
| `area diff <old> <new>` | Compares two scans or builds. |
| `area baseline create\|apply` | Accepts known risks, with a reason and an expiry date. |

### Set up

| Command | What it does |
|---|---|
| `area doctor` | Shows what works on this machine and what to fix. |
| `area setup` | Installs REA, Node.js and JADX for deep scans, into `~/.area-tools` only. |
| `area skill install` | Links area into Claude Code as the `/area` skill. |

### Advanced

`area tools <command>`, or the plain command: `deep`, `import`, `playbook`, `evidence`,
`audit-masking`, `detect`, `status`, `quick`. See [docs/commands.md](docs/commands.md).

## Scan levels

`area scan` asks for a level. In scripts, pass `--level`.

| Level | Time | What it does | Needs |
|---|---|---|---|
| `quick` | seconds | Manifest or plist, secrets, obfuscation level. Static only, REA never runs | nothing |
| `standard` (default) | seconds | Every built-in check, plus REA's audit, signature, package and native hardening steps through MCP in the background | the pinned REA toolchain (installed on first use) |
| `deep` | minutes | Standard, plus REA's other steps, JADX code checks and native decompilation | the same toolchain |
| `deep` with `--osv` | minutes | Deep, plus a dependency vulnerability lookup | network, sends public library names |

On an obfuscated app (R8) the rules that read names cannot run; the report says which, and the score is capped
at 89 until you pass the build's `--mapping mapping.txt`. REA is required above `quick`, at one pinned version (6.10.1). If the toolchain is missing, `area scan`
installs it first; if that fails there is no result and no silent fallback. A `quick` scan alone is not a
comprehensive audit. Deep reads decompiled code and verifies the
heuristic findings. Details: [docs/rea-hybrid.md](docs/rea-hybrid.md).

## Reports

`area report` writes **Markdown**, **HTML** (single file, dark mode), **PDF** (AREA cover with the
two scores, finding cards, MASVS table; `--print` gives a light cover), **DOCX**, **JSON** and
**SARIF** (GitHub code scanning). Audience `developer` shows every finding with evidence and fix code,
`executive` shows the summary, top risks and quick wins. Secrets are always masked. More:
[docs/reports.md](docs/reports.md).

## Two scores

- **RE resistance**: how hard the target is to reverse engineer or tamper with.
- **Dependency risk**: known vulnerabilities and unpinned versions in what it depends on.

They are kept apart so an old library does not hide a well-protected app, and a high score does not hide
a vulnerable dependency. How they are computed: [docs/scoring.md](docs/scoring.md).

## Use it from Claude Code or Codex

Link the skill (`area skill install`), then use `/area` in Claude Code. The skill asks its questions as
choices, runs the scan, and shows each step in the chat as it happens. Any agent that can run shell
commands can use the CLI directly: see [docs/agents.md](docs/agents.md).
For logic flaws no pattern finds, `/area-logic-review` gives area's raw output to the agent and merges its flow
findings back: [docs/logic-review.md](docs/logic-review.md), example in [examples/logic-review](examples/logic-review/README.md).
Without a chat, `area agent run` and the app's optional Claude card hand a scan to your own Claude Code.

## Safety

area reads targets and never runs them. Scans, reports and fixes make no network requests. Only
`area scan https://...` (plain GET requests to the site you name), `area setup` (downloads tools),
`area scan --level deep --osv` (sends public library names to osv.dev) and the optional `area agent run` (your Claude
Code gets the masked scan, and code only with `--include-code`) do. Details: [SECURITY.md](SECURITY.md).

## Learn more

| | |
|---|---|
| [docs/install.md](docs/install.md) | Install options, uninstall, troubleshooting |
| [docs/commands.md](docs/commands.md) | Every command, its modes and examples |
| [docs/reports.md](docs/reports.md) | Report formats and audiences |
| [docs/scoring.md](docs/scoring.md) | How the two scores work |
| [docs/rules.md](docs/rules.md) | Every rule area can report |
| [docs/rea-hybrid.md](docs/rea-hybrid.md) | Deep analysis with REA |
| [docs/agents.md](docs/agents.md) | Claude Code, Codex and other agents |
| [docs/logic-review.md](docs/logic-review.md) | Business logic review: area's data in an agent |
| [docs/app.md](docs/app.md) | The desktop app (macOS, early) |
| [docs/development.md](docs/development.md) | Code layout, adding a check, tests |
| [demo/README.md](demo/README.md) | Two demo apps with a written answer key |

## Limits

- Checks are heuristics on strings, names and file structure. They miss protections that are packed or
  encrypted, and can flag placeholders. Each finding carries a confidence and a limitation note.
- App Store IPAs are encrypted, so scan an unencrypted build for full coverage.
- Native Windows PE files, AAB manifests (protobuf), 32-bit Mach-O, authentication and privacy controls
  are not covered.
