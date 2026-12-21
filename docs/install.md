# Install

area needs **Python 3.9 or newer** and nothing else. Deep scans need extra tools, which `area setup`
installs for you.

## Option 1: `install.py` (recommended)

```bash
git clone https://github.com/zekierciyas/area.git
cd area
python3 install.py
```

It does five things and shows each one:

1. Checks your Python version.
2. Writes a launcher script to `~/.local/bin/area` that runs area from this folder.
3. Asks whether to link the Claude Code skill (`~/.claude/skills/area`).
4. Runs the launcher once to check it works.
5. Prints what you can do next.

It needs no network and changes nothing else. Keep the cloned folder where it is.

| Flag | Meaning |
|---|---|
| `--yes` | No questions. Links the skill. |
| `--no-skill` | Install the command only. |
| `--skill` | Link the skill without asking. |
| `--prefix DIR` | Put the `area` command in `DIR` instead of `~/.local/bin`. |
| `--no-anim` | Plain output, no animation. |
| `--uninstall` | Remove the command and the skill link. |

If `~/.local/bin` is not on your `PATH`, the installer tells you the line to add to your shell profile.

## Option 2: pipx or pip

```bash
pipx install git+https://github.com/zekierciyas/area.git
```

This needs pip 21.3 or newer. The `area` command works, but the Claude skill is not part of the
installed package. Use option 1 if you want `/area` in Claude Code.

## Option 3: no install

```bash
cd area
PYTHONPATH=src python3 -m area scan app.apk
```

## Check the install

```bash
area doctor
```

```
✔ python         3.9.6
✔ area           version 0.3.0
✔ area command   /Users/you/.local/bin/area
✔ Claude skill   linked
! REA            not installed
    fix: area setup
```

`doctor` exits 1 only if something required is missing. Optional items show `!` with a fix.

## Deep scans: REA, Node.js and JADX

```bash
area setup
```

Downloads Node.js (nodejs.org, checksum verified), JADX (github.com, checksum pinned) and the REA npm
package into `~/.area-tools`, and changes nothing outside that folder. Each step shows its progress.
Android targets also need a JDK, which `setup` cannot install. Details: [rea-hybrid.md](rea-hybrid.md).

## Claude Code skill

```bash
area skill install     # link
area skill status      # is it linked?
area skill remove      # unlink
```

## Update

```bash
cd area && git pull
```

The launcher runs area from the folder, so there is nothing to reinstall.

## Troubleshooting

| Problem | Fix |
|---|---|
| `area: command not found` | Add `~/.local/bin` to your `PATH`, or run `python3 -m area` from the folder. |
| `python3: command not found` or version older than 3.9 | Install Python 3.9 or newer. |
| The installer cannot write the launcher | Use `--prefix` with a folder you own. |
| `Claude skill` shows `a real folder is in the way` | Move `~/.claude/skills/area` away, then `area skill install`. |
| `/area` is not listed in Claude Code | Run `area skill status`. A new session picks it up. |
| `area scan --level deep` says it needs REA | Run `area setup`. |
| Output looks garbled in a pipe or CI | Use `AREA_PROGRESS=lines`, or `NO_COLOR=1`. |
