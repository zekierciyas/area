# Changelog

## Unreleased

- `area agent`: besides Claude Code, runs tasks with Codex and Gemini CLI, any agent described in
  `~/.config/area/agents.json`, and local models (Ollama, LM Studio, llama.cpp or any OpenAI-compatible server on
  the local network). `area agent list` shows what is installed; the desktop app lists them and lets you pick the
  agent and model.
- New checks for the app's own JavaScript: login tokens kept in localStorage (AREA-JS-005), message listeners
  without an origin check (AREA-JS-006), and page address or message data written into HTML (AREA-JS-007).
- Fix: in the reviewer PDF the content no longer overlaps the cover, and a label stays on the page of its table.
- CI runs on Linux and macOS, builds and installs the package, checks generated docs, the demo ratchet and the
  desktop app; tagged releases draft a GitHub release with the package and the app. Contributing guide, code of
  conduct, issue templates, the MIT License and third-party notices added.

- `area pack`: saves a scan's reports, REA evidence, decompiled Java, Ghidra pseudo code, native binaries and site copy as
  a folder or zip, with a manifest and a guide for LLMs. The desktop app asks where to save reports and packs, and keeps
  the tool output of every scan so a pack can be made from History later.

- Website scans: `area scan https://...` downloads the page, its same-origin scripts and their source maps (plain GET
  requests, no crawling) and runs the JavaScript checks plus new header checks (AREA-WEB-001 to 010).
- Desktop app: new look based on the PDF report, History of earlier scans, first-run install from GitHub.

- Desktop app skeleton in `app/` (Tauri, macOS): scan, live progress, findings with explain and fix steps, report
  export. The engine stays the command line; `--progress json` events are documented in schemas/progress-events.md.
- The code analysis step has a time budget (`AREA_CODE_BUDGET`, 900 s). Rules that did not run are listed and the
  step counts as failed, so the scan exits with code 3 instead of looking complete.

- Fix: a deep rescan into the same folder no longer analyzes the JADX output of an earlier build.
- Fix: `detect`, `status` and `playbook` fail on a missing target; `diff` and `verify` say when a scan file is
  missing; a missing `--mapping` file stops the scan before REA starts; `area <command> --help` shows that
  command's own options.
- Scoring version 4: two scores, RE resistance and dependency risk, each with its own caps. Caps are
  harder for findings with confidence of 80% or more. See docs/scoring.md.
- `area setup` installs Node.js, JADX and REA into `~/.area-tools` with live progress.
- `area deep` runs REA and JADX checks on a target and writes a REA findings file. `--osv` checks
  declared dependencies against osv.dev.
- Verdicts carry a basis (`traced` or `pattern`) that sets how far a confirmation raises confidence.
- Demo apps (vulnerable and hardened) with a mock backend, a no-Gradle build script and a ground
  truth that the tests compare area against. See demo/README.md.
- Class names are read from the dex tables, so classes in the default package (R8 output) are counted.
- A rule matched in several decompiled files reports the worst one and lists the others.
- Skill asks six multiple-choice questions on the first command and treats REA as a required step.

## 0.2.0

First complete version.

- Targets: Android (APK, AAB, AAR), iOS (IPA, dylib), Electron, JavaScript bundles, .NET assemblies.
- Deterministic scoring with severity caps, coverage and inconclusive categories.
- Reports in Markdown, HTML, PDF, DOCX and JSON, for developers or executives.
- REA hybrid mode: playbook, validated findings import, verdicts.
- `fix`, `verify`, `diff` and `baseline` for the fix-and-recheck loop.
- OWASP MASVS v2 mapping and coverage table, evidence bundles with a hash manifest, masking audit.
- Robustness: parsers and scans are tested against damaged input.
