---
name: conventional-commits
description: Write every commit message in this project as a Conventional Commit. Use whenever creating, suggesting, amending or reviewing a commit message, or when the user asks for a commit name.
---

# Conventional Commits

Every commit in this project follows Conventional Commits 1.0.0.

## Format

```
<type>(<optional scope>): <description>

<optional body>

<optional footer>
```

## Rules

- Type is one of: `feat`, `fix`, `docs`, `style`, `refactor`, `perf`, `test`, `build`, `ci`, `chore`, `revert`.
- Scope is optional and names the area changed, for example `cli`, `detect`, `scan`, `scoring`, `report`, `skill`.
- Description is lowercase, imperative mood, no trailing period, 72 characters or fewer.
- Body explains why, not what. Wrap at 72 characters.
- A breaking change adds `!` after the type or scope and a `BREAKING CHANGE:` footer.
- One logical change per commit.
- Keep any attribution trailer the harness requires at the end of the footer.

## Examples

```
feat(detect): add Mach-O magic detection for dylib targets
fix(scan): reject scans without the authorization flag
docs: add anti-reverse-engineering scoring section to PLAN
test(cli): cover missing target exit code
chore: ignore generated scan output
```

## Workflow

- Commit only when the user asks. When the user asks only for a commit name, give the message and do not run `git commit`.
- Never run `git push` unless the user explicitly asks.
