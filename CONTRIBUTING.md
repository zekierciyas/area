# Contributing to area

Thank you for helping. By contributing you agree that your work is released under the [MIT License](LICENSE). This page is the short version; [docs/development.md](docs/development.md) has the layout
and the rules of the code base.

## Set up

```bash
git clone https://github.com/zekierciyas/area.git && cd area
PYTHONPATH=src python3 -m area --help          # the engine needs only Python 3.9+
PYTHONPATH=src python3 -m unittest discover -s tests
```

The desktop app (`app/`, macOS) needs Node.js 20 and Rust: `cd app && npm ci && npx tauri dev`.

## Before you open a pull request

- `PYTHONPATH=src python3 -m unittest discover -s tests` passes (CI runs it on Linux and macOS, Python 3.9 and 3.13).
- You changed a command or its help: run `PYTHONPATH=src python3 scripts/render_docs.py`. Never edit
  `docs/commands.md` by hand.
- `python3 scripts/release_check.py --skip-tests` passes: no demo weakness may become undetected and no decoy may
  become reported.
- Commit messages follow [Conventional Commits](https://www.conventionalcommits.org/), for example
  `feat(checks): flag tokens kept in localStorage`.

## Adding a check

1. Write it in `src/area/checks/<platform>.py` with `@check(...)`. A check reads the target and never runs it.
2. Give the rule an id, and add its text to `src/area/catalog.py` (why, attack, fix, how area finds it and what
   that misses) and its MASVS control to `src/area/compliance.py`.
3. Add a row to [docs/rules.md](docs/rules.md).
4. Add a test with a positive and, where false positives are likely, a negative sample. The rule coverage gate
   (`tests/test_rule_coverage.py`) fails when a rule has no test.
5. When a check cannot decide, return an info finding marked `inconclusive`, never a clean result.

## What area does not accept

area is a defensive auditor. It stays passive: no attack payloads, no exploit steps, no guessing of hidden paths,
no brute force and no requests beyond the plain GETs described in [SECURITY.md](SECURITY.md). Reports explain
weaknesses and fixes, not how to abuse them. Pull requests that change this are closed.

## Reporting bugs and false positives

Use the issue templates. Never attach real secrets, customer binaries or unmasked scan output: run
`area audit-masking <file>` first.
