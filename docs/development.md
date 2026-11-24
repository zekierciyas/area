# Development

## Layout

```
SKILL.md              the skill: commands, workflow, rules for the agent
src/area/
  cli.py              command line
  detect.py           target type detection
  scan.py             runs the registered checks, adds provenance
  registry.py         @check decorator and check registry
  models.py           Finding, Evidence, Category, weights, ScanResult
  scoring.py          score, caps, coverage
  checks/             android.py ios.py js.py dotnet.py common.py
  axml.py asar.py macho.py pe.py     format readers
  compliance.py       MASVS controls, rule mapping, coverage table
  rea_bridge.py rea_import.py playbook.py     REA hybrid mode
  compare.py lifecycle.py baseline.py         diff, fix, verify, baseline
  evidence.py audit.py                         evidence bundles, masking audit
  report/             model.py (neutral blocks), md.py html.py docx.py pdf.py
schemas/              JSON schemas
tests/                unittest
scripts/              real_world_check.py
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
