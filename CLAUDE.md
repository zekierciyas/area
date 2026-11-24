# Project rules

## Commits

- Every commit message must follow Conventional Commits. Use the `conventional-commits` skill (`.claude/skills/conventional-commits/SKILL.md`) whenever you write, suggest or review a commit message.
- Commit only when the user asks. Giving a commit name alone is allowed.
- Never run `git push` unless the user explicitly asks.

## Layout

- Skill entry: `SKILL.md`. Python core: `src/area`. Tests: `tests`. Plan: `PLAN.md`.
- Run tests with `PYTHONPATH=src python3 -m unittest discover -s tests`.
