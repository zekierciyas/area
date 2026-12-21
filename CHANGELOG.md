# Changelog

All notable changes to AREA are listed here. Each release has a `## X.Y.Z - YYYY-MM-DD` section, which the release
workflow uses as its release notes. Changes that are not released yet are under Unreleased.

## 0.3.0 - 2026-12-21

### Added

- **Website scans.** `area scan https://...` fetches the page, its same-origin scripts and their source maps with
  plain GET requests (no crawling, no login, no payloads) and runs the JavaScript checks plus header and transport
  checks (AREA-WEB-001 to 015). `area harden` writes nginx, Apache and `_headers` configuration for those findings.
- **Agents and local models (optional).** `area agent` hands a scan to an agent CLI (Claude Code, Codex, Gemini CLI
  or one described in `~/.config/area/agents.json`) or to a local model server (Ollama, LM Studio, llama.cpp or any
  OpenAI-compatible server on the local network) for a logic review, triage, a summary or fixes. Only the masked
  scan is shared unless you allow the code with `--include-code`. Results go to a separate file and are marked as
  coming from an agent. `area agent list` shows what is installed.
- **Business logic review.** The `/area-logic-review` skill follows flows such as login, checkout, coupons and
  roles in a scanned app and reports logic flaws in area's import format. A worked example is in
  `examples/logic-review`.
- **Analysis packs.** `area pack` saves a scan's reports, REA evidence, decompiled Java, Ghidra pseudo code, native
  binaries (off by default) and the website copy as a folder or zip, with a SHA-256 manifest and a guide for LLMs.
- **Desktop app (macOS).** Scan a file, a folder or a website at any level, watch each step, read findings with
  explain and fix steps, save reports and packs, reopen earlier scans from History and continue with an agent or a
  local model. On first start it can install the `area` command.
- **JavaScript checks:** login tokens kept in localStorage or sessionStorage (AREA-JS-005), message listeners
  without an origin check (AREA-JS-006), and page address or message data written into HTML (AREA-JS-007).
- **Toolchain.** `area setup` installs Node.js, JADX and REA into `~/.area-tools`. `area deep` runs the REA and
  JADX checks. `--osv` checks declared dependencies against osv.dev.
- **Demo apps.** A vulnerable and a hardened Android app with an answer key that the tests compare area against.
- **Time budget for code analysis** (`AREA_CODE_BUDGET`, 900 s by default). Rules that did not run are listed and
  the scan exits with code 3 instead of looking complete.
- `--progress json` events for tools built on area, described in `schemas/progress-events.md`.

### Changed

- **Scoring version 4:** two separate scores, RE resistance and dependency risk, each with its own caps. Findings
  with a confidence of 80% or more cap the score harder. See `docs/scoring.md`.
- Verdicts carry a basis (`traced` or `pattern`) that sets how much a confirmation raises confidence.
- A rule that matches in several decompiled files reports the worst match and lists the others.
- The `/area` skill asks its setup questions as choices and treats REA as a required step.
- The desktop app has a terminal-style look. The README and `docs/app.md` walk through it with screenshots.
- The desktop app and the Python package share one version number.

### Fixed

- In the reviewer PDF, content no longer overlaps the cover and a table's label stays on the table's page.
- A deep rescan into the same folder no longer analyzes the JADX output of an earlier build.
- Classes in the default package, common in R8 output, are now counted.
- `detect`, `status` and `playbook` fail on a missing target, `diff` and `verify` say when a scan file is missing,
  a missing `--mapping` file stops the scan before REA starts, and `area <command> --help` shows that command's
  own options.

### Project

- MIT License, third-party notices, a contributing guide, a code of conduct, a security policy, and issue and pull
  request templates.
- Continuous integration on Linux and macOS with Python 3.9 and 3.13: tests, a package build, a generated-docs
  check, the demo answer-key check and a desktop app check. Pushing a version tag drafts a GitHub release with the
  package and the macOS app; see `docs/development.md`.

## 0.2.0

First complete version.

- Targets: Android (APK, AAB, AAR), iOS (IPA, dylib), Electron, JavaScript bundles, .NET assemblies.
- Deterministic scoring with severity caps, coverage and inconclusive categories.
- Reports in Markdown, HTML, PDF, DOCX and JSON, for developers or executives.
- REA hybrid mode: playbook, validated findings import, verdicts.
- `fix`, `verify`, `diff` and `baseline` for the fix-and-recheck loop.
- OWASP MASVS v2 mapping and coverage table, evidence bundles with a hash manifest, masking audit.
- Robustness: parsers and scans are tested against damaged input.
