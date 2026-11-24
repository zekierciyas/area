# Deep analysis with REA

[REA](https://github.com/morluto/rea) reverse engineers binaries, JavaScript and Electron apps,
.NET assemblies and Android apps, and returns evidence for what it finds. area uses it for the checks
that string and structure heuristics cannot do well: reading decompiled code, tracing whether a
protection is actually enforced, and verifying heuristic findings.

REA runs through an agent's MCP connection or its own `rea` command. area never calls REA itself. It
tells the agent what to look at and validates what the agent brings back.

## Install

```bash
npx rea-agents setup
```

Restart the agent after setup. `python3 -m area status` prints `rea_available: yes` when a `rea`
command is on the path. REA is optional: without it every scan stays built-in and the report says so.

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

A verdict acts on a built-in finding:

- `confirmed`: confidence is raised to 0.95.
- `refuted`: the finding is removed from the score and listed in the report under the false positives
  that REA verification removed, with the note. A note is required.
- `context`: the note is added to the finding's limitations.

## Coverage

`coverage` lists categories REA examined even where it found nothing. They count as assessed, which
raises the coverage figure. Categories of imported findings are added automatically.

## Re-checking

`area verify` can recheck built-in findings only. REA findings show up under "Needs a REA recheck":
run the matching playbook task again.
