# AREA: Anti-Reverse-Engineering Auditor

## Goal

Use the method of REA (https://github.com/morluto/rea) from an attacker's point of view to measure how well an app, library or package resists reverse engineering. Report each weakness with evidence and explain how to fix it. Delivered as a Claude Code skill.

## Decisions

- Form: Claude Code skill (`SKILL.md`) plus a Python CLI core (`src/area`), standard library only.
- Targets: APK/AAB/AAR, IPA/dylib, Electron/.NET, web/JS bundles.
- REA: a scan is always built-in. When REA is installed, the agent can run a deep analysis with it and import the result (hybrid mode). The report states which mode produced it.
- Safety: only targets the user owns or has written permission to test. The first command asks for confirmation, and `scan` refuses to run without `--authorized`.

## Commands

| Command | Purpose |
|---|---|
| `area scan <target>` | Full analysis. Detects the target type automatically. |
| `area quick <target>` | Fast pass. |
| `area detect <target>` | Print the detected target type. |
| `area status` | Report whether REA is installed. |
| `area playbook <target>` | List the REA deep-analysis tasks for this target and the findings file format. |
| `area import <scan> <rea-findings>` | Validate and merge REA findings and verdicts into a scan. |
| `area report <scan>` | Render the report. |
| `area fix <finding-id>` | Concrete fix and verification steps for one finding. |
| `area verify` | Rescan after fixes and confirm findings are closed. |
| `area diff <old> <new>` | Score and finding changes between two builds. |
| `area baseline` | Record accepted risks so later reports separate them. |

On the first command of a session the skill asks in chat: ownership confirmation, report format (PDF, DOCX, Markdown, HTML, JSON), report language, audience (developer or executive) and secret masking.

## Analysis categories and weights

| Category | Weight |
|---|---|
| Obfuscation strength (names, strings, control flow, native code) | 20 |
| Anti-tamper (signature, integrity, repackaging) | 15 |
| Anti-debug and anti-hook (debugger, Frida, Xposed, root/jailbreak, emulator) | 15 |
| Secret and key exposure | 15 |
| Network security (pinning, cleartext, bypass resistance) | 10 |
| Data storage (Keychain/Keystore, backup, debuggable) | 10 |
| Exposed surface (exported components, deep links, IPC, public API) | 10 |
| Third-party SDKs and libraries | 5 |

## Scoring

- Overall score 0-100 and a letter grade, deterministic for the same input.
- Each finding has a severity (critical, high, medium, low, info), attacker effort (minutes, hours, days), confidence and evidence.
- Penalties per finding: critical 40, high 25, medium 12, low 5, each weighted by confidence.
- A critical finding caps the overall score at 59. A high finding caps it at 79.
- Only assessed categories count. Coverage reports how much of the weight was assessed.
- A category a check could not rate (for example an encrypted binary) is marked inconclusive and left out of the score instead of counting as clean.

## Report structure

1. Summary: overall score, grade, coverage, analysis mode
2. Category table
3. Quick wins: small fixes with medium or higher severity
4. Findings grouped by category: evidence, limitation, impact, fix with code
5. Scope and limitations, including false positives removed after REA verification

Formats: Markdown, HTML (self-contained, dark mode), PDF and DOCX (standard library, no dependencies), JSON. The executive audience keeps the summary, categories, top risks and quick wins, and drops evidence and code.

Secret values are masked everywhere in the report.

## Layout

```
SKILL.md
src/area/
  cli.py            commands
  detect.py         target type detection
  scan.py           orchestration and authorization gate
  registry.py       check registry
  models.py         findings, evidence, categories, weights
  scoring.py        score, caps, coverage
  axml.py asar.py macho.py pe.py     format readers
  checks/           android.py ios.py js.py dotnet.py common.py
  compliance.py     MASVS v2 controls, rule mapping, coverage matrix
  evidence.py       hash-manifested evidence bundles
  audit.py          masking audit and output guard
  compare.py        scan diff
  lifecycle.py      fix guidance and fix verification
  baseline.py       accepted risks
  rea_bridge.py     REA availability
  rea_import.py     validate and merge REA findings and verdicts
  playbook.py       REA tasks per target kind
  report/           model.py (format-neutral blocks), md.py html.py docx.py pdf.py
schemas/            scan and REA findings JSON schemas
tests/
docs/               rules, scoring, REA workflow, development
scripts/            real_world_check.py
```

## Phases

1. Skeleton: SKILL.md, CLI, target detection, models. Done.
2. Android checks, scoring engine, Markdown report. Done.
3. iOS checks (IPA, dylib) and inconclusive scoring. Done.
4. Electron, .NET and web/JS checks. Done.
5. REA bridge: playbook, findings import, verdicts, hybrid mode. Done.
6. Report formats (Markdown, HTML, PDF, DOCX), audience switch, JSON schemas. Done.
7. `fix`, `verify`, `diff`, `baseline`. Done.
8. MASVS mapping and coverage matrix, evidence bundle, masking audit. Done. MASTG test ids are not mapped because they cannot be verified offline.
9. Robustness tests with damaged input, parser checks on real files, documentation, CI. Done. Still open: end-to-end runs on a corpus of real, owned mobile apps.

## Acceptance criteria

- Scanning the same target twice gives the same score.
- Every finding can be reproduced from its evidence.
- `verify` shows a fixed finding as closed.
- No report contains a full secret value.
- Without REA the skill runs in built-in mode without errors and says so.

## Known limits

- String and name heuristics can miss packed or encrypted protections and can flag placeholders. Each finding carries a confidence value and a limitation note.
- App Store IPAs are FairPlay-encrypted. Scan an unencrypted build for full coverage.
- A lone `.asar` file has no Electron binary, so fuses cannot be read.
- AAB manifests (protobuf) are not parsed. Native Windows PE files are not supported.
