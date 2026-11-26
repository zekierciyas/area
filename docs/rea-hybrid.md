# Deep analysis with REA

[REA](https://github.com/morluto/rea) reverse engineers binaries, JavaScript and Electron apps,
.NET assemblies and Android apps, and returns evidence for what it finds. area uses it for the checks
that string and structure heuristics cannot do well: reading decompiled code, tracing whether a
protection is actually enforced, and verifying heuristic findings.

`area scan` starts REA itself at the `standard` and `deep` levels. It launches REA's MCP server (`rea --mcp`)
as a background process, calls its tools over stdio while the built-in checks run, and merges the result.
If the MCP server cannot start, it falls back to the `rea` command. The `quick` level never starts REA.
`standard` runs REA's release-exposure audit and, for an APK, the signature inspection. `deep` runs every step
in the table below.
For extra analysis an agent can still use the `rea` command or REA's MCP tools, and `area playbook`
lists what to look at; `area import` validates what comes back.

## Install

```bash
python3 -m area status <target>    # shows what is missing
python3 -m area setup              # installs it, printing each step
```

`setup` installs Node.js (v26 LTS, checksum verified against nodejs.org), JADX 1.5.7 (checksum
pinned), the `jadx-headless-mcp` 0.7.1 JAR (about 40 MB, checksum pinned, REA's Android package
inspection needs it) and `rea-agents` (via the installed npm) into `~/.area-tools` or `$AREA_TOOLS`. It changes
nothing else: no system Node, no package manager, no agent configuration. It supports macOS and Linux
on x64 or arm64. A JDK is also needed for Android targets and must be installed separately. The `rea`
command it creates is `~/.area-tools/bin/rea`. To also register REA's MCP server with an agent, run
`npx rea-agents setup` yourself and restart the agent.

A comprehensive audit includes the REA step. Without REA every scan stays built-in, the scan prints a
note, and the report says "Analysis depth: built-in static checks only".

## Running REA: `area deep`

```bash
python3 -m area deep app.aar --authorized -o out/deep-app
```

It prints each step as it runs, the tool's own progress lines, hidden-line counts for noisy output
(JADX prints thousands of warnings for obfuscated code), and a heartbeat when a step is quiet. REA's
JSON output is saved in the results folder. The result is `rea-findings.json`.

| Target | Steps |
|---|---|
| APK | REA release-exposure audit, REA APK signature (turned into `REA-SIG-*` findings), REA Android package inspection (evidence saved, not interpreted yet), JADX decompile and code checks |
| APK (note) | `inspect-android-package` needs the jadx-headless-mcp JAR that `area setup` installs. Without it the step is reported as `skipped`, not `failed` |
| AAR, AAB | REA release-exposure audit, JADX decompile and code checks, and the declared dependencies when a `.pom` with the same name sits next to the AAR. REA's Android commands take a standalone APK, so they are skipped |
| Electron, JavaScript | REA release-exposure audit, REA JavaScript application analysis (evidence saved, not interpreted yet) |
| Other | REA release-exposure audit |

The JADX code checks look for: hostname verification that always succeeds, trust managers that accept
every certificate, WebView TLS errors that are ignored, ECB mode, weak hashes, key material in code,
WebView file access, sensitive values in logs. They also give verdicts on built-in findings: whether
certificate pinning exists in the decompiled code, whether the root check is ever called, and whether
a signature or integrity API is referenced. These are pattern checks on decompiled code, so their verdicts have the `pattern` basis.

An AAR does not bundle its dependencies. They are declared in the `.pom` published with the release,
so the dependency step lists them with versions (`REA-SDK-001`, informational, no vulnerability data)
and flags version ranges, `+` and snapshots (`REA-DEP-001`). Without a `.pom`, `deep` says so.

### Known vulnerabilities in dependencies: `--osv`

```bash
python3 -m area deep app.aar --authorized --osv -o out/deep-app
```

This looks up each dependency version in [OSV](https://osv.dev). It is opt-in because it contacts
`api.osv.dev`. Only public Maven coordinates (group:artifact:version) are sent, in one batch. Nothing
about the target, its name or its owner is sent. Dependencies without a concrete version (properties,
ranges, snapshots) are skipped and counted.

Each vulnerable dependency becomes a finding `REA-VULN-NNN` in the third-party category, worst first,
with the advisory ids, severity and the fixed version. The severity is OSV's rating, and a record
without one counts as medium. A match means the version is in a vulnerable range, not that the
vulnerable code is reachable from this library, so the confidence is 0.7. After a successful check the
inventory is no longer inconclusive and the dependency risk score is assessed. If the
lookup fails, the step is marked failed and the category stays inconclusive.

## Workflow

1. Run `area scan`. A scan is always `builtin`.
2. Run `area playbook <target>`. It lists the REA tasks for the target type (decompile and judge
   readability, APK signatures, native libraries, debugger checks, SDK inventory, verification of
   built-in findings) and prints the findings file format.
3. The agent runs the tasks with REA and writes `rea-findings.json`.
4. Run `area import scan.json rea-findings.json -o merged.json`. The result is `hybrid`.
5. Run `area report merged.json`.

## Findings file

```json
{
  "findings": [{
    "id": "REA-OBF-001",
    "title": "Licensing logic is readable after decompilation",
    "category": "obfuscation",
    "severity": "high",
    "evidence": {"file": "classes.dex", "snippet": "exact code or data from REA", "line": 12},
    "impact": "...",
    "fix": {"summary": "...", "code": "..."},
    "masvs": "MASVS-RESILIENCE-3",
    "attacker_effort": "minutes",
    "effort": "M",
    "confidence": 0.8
  }],
  "verdicts": [
    {"id": "AREA-SECRET-005", "status": "refuted", "note": "documented example key"}
  ],
  "coverage": ["third_party"]
}
```

Schema: [schemas/rea-findings.schema.json](../schemas/rea-findings.schema.json).

## Validation rules

- A finding needs evidence with a non-empty file and snippet, a fix summary, a title and an impact.
- The id must match `REA-<TOPIC>-<3 digits>`. Duplicates are rejected.
- Secrets in any text field are masked.
- Confidence is capped at 0.95.
- Rejected items are printed and skipped. The rest is imported.

## Verdicts

A verdict acts on a built-in finding. It may carry a `basis`: `traced` if REA followed the code to
the conclusion, `pattern` (the default) if it rests on a pattern search.

- `confirmed`: confidence is raised to 0.8 for a `pattern` basis and to 0.95 for a `traced` one. It is
  never lowered. The note is added to the finding's limitations.
- `refuted`: the finding is removed from the score and listed in the report under the false positives
  that REA verification removed, with the note. A note is required.
- `context`: the note is added to the finding's limitations.

## Coverage

`coverage` lists categories REA examined even where it found nothing. They count as assessed, which
raises the coverage figure. Categories of imported findings are added automatically.

## Re-checking

`area verify` can recheck built-in findings only. REA findings show up under "Needs a REA recheck":
run the matching playbook task again.
