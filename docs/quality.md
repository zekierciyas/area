# Quality gates

What stops a change from making area worse. All of it runs in `python3 scripts/release_check.py`.

| Gate | Where | What fails |
|---|---|---|
| Same input, same output | `tests/test_quality.py` | A scan or the code analysis differs under another `PYTHONHASHSEED`, or a report differs between two renders |
| Time budgets | `deep.BUDGET`, `tests/test_quality.py` | A REA step or JADX without its own budget (JADX 1200 s, native decompile 1200 s, most steps 120 to 600 s); quick scans of the samples take over 10 s |
| REA failures | fake `rea --mcp` in `tests/test_quality.py` | A tool error, a crash, a hang, noise on the wire or empty evidence crashes the scan or leaves no payload. A hang is cancelled at its budget and the step is skipped with the reason |
| Rule fixtures | `tests/test_rule_coverage.py`, `tests/test_rule_fixtures.py` | A rule no test names (the allow-list `KNOWN_UNCOVERED` can only shrink), or a rule without why, how, fix and attack text |
| Golden reports | `tests/golden/` | Markdown (developer and reviewer) or SARIF output changes. Review the diff, then `UPDATE_GOLDEN=1 python3 -m unittest tests.test_quality` |
| Demo ground truth | `demo/ground_truth.py`, `tests/test_demo.py` | Detection differs from the ratchet in either direction; a decoy is reported; the hardened app is not clean |
| Ratchet only up | `scripts/release_check.py` | Against the base commit: a detected weakness is lost, a decoy is reported, an item disappears, the hardened minimum falls |
| Docs match the CLI | `tests/test_docs.py` | `docs/rules.md`, `docs/commands.md` and `--help` disagree |

## Time per level

`quick` is static only and takes seconds. `standard` runs the audit, signature, package and native
hardening steps (budgets 300, 120, 300 and 120 s, so at most 14 minutes, usually under a minute). `deep`
adds decompile, native code, IL2CPP, Flutter, fuses and JavaScript steps. Every step prints progress and a
heartbeat. A step that runs out of its budget is cancelled and named in the report as not covered.

## Adding a rule

1. The rule, with its catalog entry (`catalog.py`: why, attack, fix, how).
2. A positive and a negative fixture in a test file (not a docs test).
3. `python3 -m area` docs tables regenerated, `demo/ground_truth.py` updated if the demo shows it.
4. `python3 scripts/release_check.py`.
