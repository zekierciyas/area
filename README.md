# area

An anti-reverse-engineering auditor, delivered as a Claude Code skill with a Python core.

area looks at an app, library or package the way an attacker would, finds the weaknesses that make
reverse engineering easy, scores them, and tells you how to fix each one. It uses the approach of
[REA](https://github.com/morluto/rea) for deep analysis when REA is installed, and works with
built-in static checks when it is not.

The core uses only the Python standard library. Python 3.9 or newer.

## Use only on your own software

area analyzes software. Run it only on targets you own or have written permission to test. The skill
asks you to confirm this first, and `scan` refuses to run without `--authorized`. See
[SECURITY.md](SECURITY.md).

## What it analyzes

| Target | Checks |
|---|---|
| Android: `.apk`, `.aab`, `.aar` | manifest, secrets, obfuscation, debugger/root/integrity checks, pinning |
| iOS: `.ipa`, `.dylib` | Info.plist, entitlements, Mach-O hardening, class names, jailbreak/debugger checks, pinning, secrets |
| Electron: `.asar`, app directory, macOS `.app` | Electron settings and fuses, source exposure, secrets |
| JavaScript: `.js`, `.mjs`, `.map`, package directory | source readability, source maps, secrets |
| .NET: managed `.dll`, `.exe` | name obfuscation, signing, debugger checks, PDB path, secrets |

Every rule is listed in [docs/rules.md](docs/rules.md). Not covered: native Windows PE files, AAB
manifests (protobuf), 32-bit Mach-O, authentication and privacy controls.

## Use as a Claude Code skill

Put this directory where Claude Code loads skills, for example:

```bash
ln -s "$(pwd)" ~/.claude/skills/area
```

Then ask Claude to audit a target, or use the commands below. On the first command the skill asks you
to confirm ownership and to choose the report format, language, audience and secret masking.

| Command | What it does |
|---|---|
| `/area scan <target>` | Full analysis |
| `/area quick <target>` | Fast pass |
| `/area report` | Build the report |
| `/area fix <finding-id>` | Fix steps for one finding |
| `/area verify` | Rescan after fixes and confirm findings are closed |
| `/area diff <old> <new>` | Score and finding changes between two builds |
| `/area baseline` | Accept known risks with a reason and an expiry date |

## Use from the command line

Install with `pip install .` (pip 21.3 or newer) to get the `area` command, or run from the
repository root without installing:

```bash
export PYTHONPATH=src
python3 -m area scan app.apk --authorized -o scan.json   # or: area scan ...
python3 -m area report scan.json -f html --audience developer -o report.html
python3 -m area fix scan.json AREA-MANIFEST-001
```

Other commands: `quick`, `detect`, `status`, `setup`, `deep`, `playbook`, `import`, `verify`, `diff`,
`baseline`, `evidence`, `audit-masking`. Run `python3 -m area <command> --help` for options.

Report formats: Markdown, HTML (self-contained, dark mode), PDF, DOCX, JSON. Audiences: `developer`
(full findings with evidence and code) and `executive` (summary, top risks, quick wins). Reports are
in English.

## How scoring works

Two scores, each 0-100 with a letter grade: **RE resistance** (how hard the target is to reverse
engineer or tamper with) and **dependency risk** (known vulnerabilities and unpinned versions in what
it depends on). They are kept apart so an old dependency does not hide a well-protected target, and a
strong score does not hide a vulnerable dependency. Severity penalties are scaled by confidence, caps
for critical and high findings are harder when the finding is confirmed (confidence 80% or more), and
a coverage figure says how much of the weight was assessed. A category a check could not rate is
marked inconclusive and left out of the scores instead of counting as clean. Details:
[docs/scoring.md](docs/scoring.md).

## Deep analysis with REA

A scan is always built-in. If REA is installed, the agent can run REA tasks from
`area playbook <target>`, then merge validated findings and verdicts with `area import`. The report
then says "Hybrid analysis". Details: [docs/rea-hybrid.md](docs/rea-hybrid.md).

A built-in scan alone is not a comprehensive audit: scans print a note and reports say so.

```bash
python3 -m area status <target>     # what REA needs on this machine
python3 -m area setup               # installs Node.js, JADX and REA into ~/.area-tools, with live progress
python3 -m area deep <target> --authorized -o out/deep-x    # runs REA and JADX checks, writes rea-findings.json
python3 -m area deep <target> --authorized --osv -o out/deep-x   # also checks dependency versions in OSV
```

`setup` changes nothing outside `~/.area-tools` (set `AREA_TOOLS` to move it). Android targets also
need a JDK, which `setup` cannot install.

## Evidence and standards

- Each report maps findings to OWASP MASVS v2 controls and shows a coverage table. "No findings" is
  not a pass.
- `area evidence create` packs the scan, a report and masked evidence files with a SHA-256 manifest.
- Secrets are masked. `area audit-masking` checks files for leaks, and `report` and `evidence create`
  refuse to write output that contains one.

## Demo apps

[demo/](demo/README.md) has two Android apps, one vulnerable on purpose and one hardened, built without
Gradle, with a mock backend and a written-down answer key (72 items, [EXPECTED.md](demo/EXPECTED.md)).
The tests build them, scan them, and compare area's result with the key item by item, so both
improvements and regressions have to be recorded.

## Limits

- Checks are heuristics on strings, names and file structure. They miss protections that are packed
  or encrypted, and can flag placeholders. Every finding carries a confidence value and a limitation
  note.
- App Store IPAs are FairPlay-encrypted. Scan an unencrypted build for full coverage.
- Any Mach-O file is treated as iOS. macOS apps are not a target type.
- A lone `.asar` has no Electron binary, so Electron fuses cannot be read. Scan the app directory.
- Parsers are tested against damaged input and a few thousand real files, but not against a large
  corpus of real mobile apps yet.

## Development

```bash
PYTHONPATH=src python3 -m unittest discover -s tests
```

See [docs/development.md](docs/development.md). Commits follow Conventional Commits.
