# Development

## Layout

```
SKILL.md              the skill: questions, commands, progress rules for the agent
install.py            installs the `area` launcher (animated), links the skill
src/area/
  cli.py              argument parsing, grouped help, command dispatch
  commands_help.py    the command registry: help, `area explain`, docs/commands.md
  scan_cmd.py         `scan`: ownership, level menu, progress, deep step, summary
  ci.py               `ci`: severity gate and SARIF
  ui.py               colors, spinner, radar animation, progress modes (rich, lines, json)
  doctor.py skill.py  `doctor`, `skill`
  explain.py catalog.py findings.py     `explain`, rule texts, `findings`
  detect.py scan.py registry.py         target type, check runner, check registry
  models.py scoring.py                  findings, categories, the two scores
  checks/             android.py ios.py js.py dotnet.py common.py
  axml.py asar.py macho.py pe.py dex.py format readers
  compliance.py       MASVS controls, rule mapping, coverage table
  rea_bridge.py setup.py deep.py jadx_checks.py osv.py pom.py    REA, setup, deep checks
  rea_import.py playbook.py                                      merge REA findings
  compare.py lifecycle.py baseline.py   diff, fix, verify, baseline
  evidence.py audit.py                  evidence bundles, masking audit
  report/             model.py (neutral blocks), md.py html.py docx.py pdf.py sarif.py
  agent.py            `agent`: task folders, runs agents and local models, imports their answers
  agent_prompts.py    the task prompts (logic, triage, report, fix; en and tr)
  agent_providers.py  agent CLIs and local model servers: detection, profiles, agents.json, HTTP calls
  pack.py             `pack`: reports, evidence and decompiled code as one folder
app/                  desktop app (Tauri 2): src-tauri/src/lib.rs (Rust), ui/ (HTML, JS, CSS)
skills/               companion skills (area-logic-review)
examples/             worked examples (logic-review)
schemas/              JSON schemas
tests/                unittest
scripts/              render_docs.py, release_check.py, real_world_check.py
demo/                 two demo apps and their answer key
docs/                 user documentation (commands.md is generated)
```

## Rules of the code base

- Standard library only. Python 3.9 compatible (`from __future__ import annotations`).
- Input from a target is untrusted. Parsers raise `ValueError` for bad input and nothing else.
  Checks raise `UnreadableTarget` when a target cannot be read.
- Every finding has evidence. A check that cannot decide returns an info finding with
  `inconclusive=True`, never a clean result.
- Secrets are masked when a finding is created (`scan_secrets`, `mask`).
- Output is deterministic: sorted findings, no wall-clock values except `scan_timestamp`.
- Commits follow Conventional Commits.

## Add a command

1. Add its parser in `cli.py` and its handler.
2. Add an entry to `commands_help.py` (summary, usage, details, modes, examples). `area --help`, `area explain`
   and the docs come from it.
3. Run `PYTHONPATH=src python3 scripts/render_docs.py`, and mention the command in `README.md` and `SKILL.md`.
   Tests fail if the registry, the parser, the docs or the README drift apart.
4. Long work goes through `ui.Term.step`, so every mode (rich, lines, json) shows it.

## Add a check

1. Write the check in `checks/<platform>.py`:

   ```python
   @check("my_check", [TargetKind.ANDROID_APK], [Category.NETWORK])
   def my_check(path: str) -> List[Finding]:
       ...
       return [make_finding("AREA-NET-002", "Title", Category.NETWORK, Severity.MEDIUM,
                            "file", "snippet", "impact", "fix summary", code="...",
                            masvs="MASVS-NETWORK-1", conf=0.8, limits="what it cannot see")]
   ```

   The category list says which categories the check assesses. Return `inconclusive=True` findings
   for categories it could not rate.
2. Map the rule id to MASVS controls in `compliance.RULE_CONTROLS`. If the check looks at a control
   that has no entry in `CONTROL_CHECKS`, add one.
3. Add the rule to [rules.md](rules.md).
4. Add tests with a synthetic fixture. Builders for APK, IPA, Mach-O, ASAR and PE files live in the
   test modules.

Tests fail if a rule id in the source has no MASVS mapping, if a mapping is stale, or if a rule is
missing from `rules.md`.

## Tests

```bash
PYTHONPATH=src python3 -m unittest discover -s tests
```

`tests/test_robustness.py` mutates fixtures (truncation, byte flips) and requires that parsers and
scans only reject, never crash. For a deeper local run:

```bash
AREA_FUZZ_ROUNDS=4000 AREA_FUZZ_SEED=7 PYTHONPATH=src python3 -m unittest tests.test_robustness
```

To try the parsers on real files (parser only, no scan):

```bash
PYTHONPATH=src python3 scripts/real_world_check.py <file or directory> ...
```

## Report formats

`report/model.py` turns a scan into neutral blocks. Each renderer maps blocks to its format, so a new
section is added once in `model.py`. HTML escapes all text and has no scripts. PDF and DOCX are
written by hand and are deterministic.

## Scoring changes

A change to weights, penalties or caps bumps `SCORING_VERSION` in `scoring.py`. `diff` warns when two
scans use different versions.

## Continuous integration

`.github/workflows/ci.yml` runs on every pull request, on every push to `main` and by hand. It runs the tests on
Linux and macOS with Python 3.9 and 3.13, builds and installs the package and scans the example with it, checks
that `docs/commands.md` is current, checks the desktop app (`node --check`, `cargo check --locked`) and, on pull
requests, the demo ratchet against the target branch. The ratchet is skipped when the target branch has no
`demo/expected.json` yet. Dependabot opens monthly updates for the GitHub Actions, the app's npm packages and its
Rust crates; the engine has no dependencies.

## Releasing

A release is only made when you push a `v*` tag, and it is never published on its own: the workflow makes a
draft, and you publish it. Pushes to `main` and merged pull requests never make a release.

1. Set the new version in `pyproject.toml`, `src/area/__init__.py`, `app/package.json`, `app/package-lock.json`,
   `app/src-tauri/tauri.conf.json`, `app/src-tauri/Cargo.toml` and `app/src-tauri/Cargo.lock`.
   `tests/test_release.py` fails until they all agree.
2. In `CHANGELOG.md`, move the items under `## Unreleased` into a new `## 0.3.0 - YYYY-MM-DD` section.
   `python3 scripts/release_notes.py 0.3.0` prints what the release will say.
3. Merge that into `main` and wait for CI to pass.
4. Tag the merge commit on `main` and push the tag: `git tag v0.3.0 && git push origin v0.3.0`.
5. `.github/workflows/release.yml` checks that the tag is on `main`, matches the version and has a CHANGELOG
   section, runs the tests, builds the wheel, the sdist and the macOS app (unsigned, Apple silicon), and drafts
   a release with them. Its notes are the CHANGELOG section, then the pull requests GitHub lists since the last
   release, grouped by `.github/release.yml`.
6. Read the draft under Releases, fix the text if needed, and press Publish.

Nothing is uploaded to PyPI; the package is attached to the GitHub release.
