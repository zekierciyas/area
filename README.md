# AREA

**Anti-Reverse-Engineering Auditor.** Point it at an app, a library, a package or a website. It looks at it the
way an attacker would, scores how hard it is to reverse engineer, tamper with or abuse, explains every weakness in
plain words and shows how to fix it. It never runs the target and never attacks a site.

Android (APK, AAB, AAR) · iOS (IPA, dylib) · Electron · JS bundles · .NET · websites. Python 3.9+, no dependencies, [MIT](LICENSE).

> **Use it only on software you own or have written permission to test.** See [SECURITY.md](SECURITY.md).

```mermaid
flowchart LR
  T["Target<br/>app · library · website"] --> S["area scan<br/>quick · standard · deep"]
  S --> R["Findings + two scores<br/>RE resistance · dependency risk"]
  R --> O1["Read: findings · explain · report<br/>MD · HTML · PDF · DOCX · SARIF"]
  R --> O2["Fix: fix · harden · verify · diff · baseline"]
  R --> O3["Go deeper (optional): agent or local model<br/>logic review · triage · summary · fixes"]
  R --> O4["Gate: area ci in your pipeline"]
```

## Ways to use it

| Where | How | Good for |
|---|---|---|
| Terminal | `area scan app.apk` | Everything; every other way calls this engine |
| Desktop app (macOS) | Drop a file or type a site address | Scans, history, reports and agents without a terminal ([docs/app.md](docs/app.md)) |
| Claude Code skill | `/area` after `area skill install` | Guided scans with questions as choices |
| Logic review skill | `/area-logic-review` | Business logic flaws no pattern finds ([docs/logic-review.md](docs/logic-review.md)) |
| Any agent or local model | `area agent run scan.json --agent ollama` | Claude Code, Codex, Gemini CLI, your own CLI, Ollama, LM Studio, llama.cpp |
| CI pipeline | `area ci app.apk --fail-on high` | Blocking a release, SARIF for GitHub code scanning |
| All of them, drawn | [docs/overview.md](docs/overview.md) | What goes in and what comes out of each path |

## Desktop app

| 1. Drop an app or type a site address, pick a level | 2. Watch every check run |
|---|---|
| ![New scan screen](docs/images/app-scan.png) | ![A scan in progress](docs/images/app-progress.png) |
| **3. Read findings, explain and fix steps, save a report** | **4. Hand the scan to an agent or a local model** |
| ![A result with its findings](docs/images/app-result.png) | ![The agent card after a logic review](docs/images/app-agent.png) |

Shown: the demo shop in [examples/logic-review](examples/logic-review/README.md). Every screen: [docs/app.md](docs/app.md).

## Install

About a minute, no network needed. Get the code, install the `area` command, check it:

```bash
git clone https://github.com/zekierciyas/area.git && cd area
python3 install.py
area doctor
```

`install.py` writes one launcher to `~/.local/bin/area` and asks whether to link the Claude Code skill; nothing
else changes (`python3 install.py --uninstall` removes it). `area doctor` lists what works and the one-line fix for
anything missing. Without installing: `PYTHONPATH=src python3 -m area`. More: [docs/install.md](docs/install.md).

## Your first scan

```bash
area scan app.apk
```

It asks you to confirm that you may test the target, then which level you want, then prints the result:

```
RE resistance  55 / 100  F     Dependency risk  not assessed
13 finding(s): 2 critical  3 high  7 medium  1 low
  CRITICAL AREA-MANIFEST-001  Application is debuggable
Saved   out/app.apk.area.json
```

```bash
area findings out/app.apk.area.json --severity high      # what is wrong
area explain AREA-MANIFEST-001                           # why it matters and how it is abused
area fix out/app.apk.area.json AREA-MANIFEST-001         # how to fix it
area report out/app.apk.area.json -f pdf -o report.pdf   # a report to share
```

A website works the same way: `area scan https://example.com --authorized` makes plain GET requests for the page,
its same-origin scripts and their source maps (no crawling, no login, no payloads), then `area harden` writes
server configuration for the header findings and `area verify` checks the live site again.

## Commands

### Scan a target

| Command | What it does |
|---|---|
| `area scan <target>` | Scans and scores a target. Asks for a level when you do not give one. `area <target>` is a shortcut. |
| `area ci <target> --fail-on high` | Scans in a pipeline. Exits 1 if a finding at that severity or worse exists. Can write SARIF. |

### Read the results

| Command | What it does |
|---|---|
| `area report <scan.json>` | Markdown, HTML, PDF, DOCX, JSON or SARIF, for developers, executives or reviewers. |
| `area findings <scan.json>` | Lists and filters findings by severity, category or MASVS control. |
| `area explain <RULE-ID or command>` | Explains a rule or a command in plain words. |

### Fix and compare

| Command | What it does |
|---|---|
| `area fix <scan.json> [id]` | Lists findings by priority, or shows the fix for one. |
| `area verify <old.json> <new build>` | Checks that fixed findings are gone in a new build, or on the live site. |
| `area harden <scan.json>` | Website scans: nginx, Apache and `_headers` configuration for header and transport findings. |
| `area diff <old> <new>` | Compares two scans or builds. |
| `area baseline create\|apply` | Accepts known risks, with a reason and an expiry date. |

### Set up

| Command | What it does |
|---|---|
| `area doctor` | Shows what works on this machine and what to fix. |
| `area setup` | Installs REA, Node.js and JADX for deep scans, into `~/.area-tools` only. |
| `area skill install` | Links area into Claude Code as the `/area` skill. |

### Advanced

`area agent` (agents and local models, below), `area pack` (reports, evidence and decompiled code in one folder),
and `deep`, `import`, `playbook`, `evidence`, `audit-masking`, `detect`, `status`, `quick`. All of them, with
examples: [docs/commands.md](docs/commands.md). Every command has `--help`; `area explain <command>` shows examples.

## Scan levels

| Level | Time | What it does | Needs |
|---|---|---|---|
| `quick` | seconds | Manifest or plist, secrets, obfuscation. Static only, REA never runs | nothing |
| `standard` (default) | seconds | Every built-in check plus REA's audit, signature, package and native hardening steps | the pinned REA toolchain (installed on first use) |
| `deep` | minutes | Standard plus REA's other steps, JADX code checks and native decompilation | the same toolchain |
| `deep` with `--osv` | minutes | Deep plus a dependency vulnerability lookup | network, sends public library names |

On an R8-obfuscated app the rules that read names cannot run; the report says which, and the score is capped at 89
until you pass `--mapping mapping.txt`. A `quick` scan alone is not a full audit. More: [docs/rea-hybrid.md](docs/rea-hybrid.md).

## Reports

**Markdown**, **HTML** (one file, dark mode), **PDF** (cover with both scores, finding cards, MASVS table; `--print`
for paper), **DOCX**, **JSON** and **SARIF**. Audiences: `developer` (every finding with evidence and fix code),
`executive` (summary, top risks, quick wins), `reviewer` (flows, chains, agent verdicts). Secrets are always masked.
More: [docs/reports.md](docs/reports.md).

## Two scores

**RE resistance** is how hard the target is to reverse engineer or tamper with. **Dependency risk** is known
vulnerabilities and unpinned versions in what it depends on. They stay apart so an old library does not hide a
well-protected app, and a good score does not hide a vulnerable dependency. How: [docs/scoring.md](docs/scoring.md).

## Agents and local models (optional)

```mermaid
flowchart LR
  S["scan.json"] --> F["Task folder<br/>masked scan + reports<br/>code only if you allow"]
  F --> A["Agent CLI<br/>Claude Code · Codex · Gemini · agents.json"]
  F --> L["Local model<br/>Ollama · LM Studio · llama.cpp"]
  A --> G{"Import check"}
  L --> G
  G --> M["scan.agent.json<br/>REA-… findings, verdicts, notes"]
```

`area agent list` shows what is installed; `area agent run scan.json --task logic|triage|report|fix --agent <id>`
hands it one task. The answer passes the same check as `area import` and lands in a separate file, so the scan never
changes; local models keep the data on your machine or network. `agents.json` and more: [docs/agents.md](docs/agents.md).

## Safety

area reads targets and never runs them. Only `area scan https://...` (plain GETs to the site you name), `area setup`, `--osv`
(public library names) and `area agent run` (masked scan; code only with `--include-code`) use the network: [SECURITY.md](SECURITY.md).

## Learn more

| | |
|---|---|
| [docs/overview.md](docs/overview.md) | Every way to use AREA, with diagrams |
| [docs/install.md](docs/install.md) | Install options, uninstall, troubleshooting |
| [docs/commands.md](docs/commands.md) | Every command, its modes and examples |
| [docs/reports.md](docs/reports.md) · [docs/scoring.md](docs/scoring.md) | Report formats and audiences · the two scores |
| [docs/rules.md](docs/rules.md) | Every rule area can report |
| [docs/rea-hybrid.md](docs/rea-hybrid.md) | Deep analysis with REA |
| [docs/agents.md](docs/agents.md) · [docs/logic-review.md](docs/logic-review.md) | Agents and local models · business logic review |
| [CONTRIBUTING.md](CONTRIBUTING.md) · [docs/development.md](docs/development.md) · [LICENSE](LICENSE) | Contributing, code layout, adding a check · MIT license |
| [demo/README.md](demo/README.md) · [examples/logic-review](examples/logic-review/README.md) | Demo apps with an answer key · a worked logic review |

## Limits

- Checks are heuristics on strings, names, code patterns and file structure. They miss protections that are packed
  or encrypted and can flag placeholders. Every finding carries a confidence and a limitation note. Findings from an
  agent or a model are marked as such; a person decides.
- App Store IPAs are encrypted: scan an unencrypted build. Native Windows PE files, AAB manifests (protobuf),
  32-bit Mach-O, authentication and privacy controls are not covered.
