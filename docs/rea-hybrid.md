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

A comprehensive audit includes the REA step, so REA is required above `quick`. A `standard` or `deep` scan
checks the toolchain first and installs what is missing (once). If REA cannot run, there is no result:
area never turns a failed REA run into a built-in result. Only `quick` is built-in, and the report says
"Analysis depth: built-in static checks only".

## The pinned toolchain

REA is used at one fixed version, because tool arguments and evidence shapes change between releases and
every fixture here was taken from this one. `src/area/toolchain.py` holds every pin:

| Component | Pin | Why |
|---|---|---|
| REA | `rea-agents` 6.10.1 | MCP client checks the server version and refuses another one |
| Node.js | v26.13.1, official SHASUMS | REA runtime |
| JADX | 1.5.7, SHA-256 | Android decompile |
| jadx-headless-mcp | 0.7.1, SHA-256 | REA's Android package and JNI tools |
| JDK | Temurin 25.0.5.1+2, SHA-256 | Ghidra 12.2 needs JDK 25; separate from your own JDK |
| Ghidra | 12.2, SHA-256 | native decompiler REA uses |
| Ghidra decompiler binary | built from Ghidra's sources if the release has none for the machine | the release ships linux and windows x64 only |

`area setup` installs all of it into `~/.area-tools`, verifies each download, and checks with
`rea doctor` that Ghidra is usable. `area doctor` shows what is missing. An environment variable
`AREA_ALLOW_REA_VERSION=1` lets a different REA run for testing; it is never the default.

To update REA: change `REA_VERSION` (and the pins that go with it) in `toolchain.py`, run
`scripts/rea_tools.py` and classify every new tool in `src/area/rea_catalog.py` (the test fails until you
do), refresh the fixtures in `tests/fixtures/rea` from the new version, then run
`scripts/release_check.py`. Dynamic tools (adb, Frida, debuggers, browser and process capture) are
classified as out of scope: area never runs what it audits.

## Running REA: `area deep`

```bash
python3 -m area deep app.aar --authorized -o out/deep-app
```

It prints each step as it runs, the tool's own progress lines, hidden-line counts for noisy output
(JADX prints thousands of warnings for obfuscated code), and a heartbeat when a step is quiet. REA's
JSON output is saved in the results folder. The result is `rea-findings.json`.

| Target | Steps (`standard` runs those marked S, `deep` runs all) |
|---|---|
| APK | S: release-exposure audit, APK signature (`REA-SIG-*`), Android package: SDK levels and permissions (`REA-PKG-*`), native hardening of every `.so` (`REA-NAT-*`). Deep also: JNI bindings (evidence), Unity IL2CPP metadata and Flutter build when present, JADX decompile and code checks |
| AAR, AAB | S: release-exposure audit, native hardening when the library holds `.so` files. Deep also: JADX decompile and code checks, and the declared dependencies when a `.pom` with the same name sits next to the AAR. REA's Android commands take a standalone APK, so they are skipped |
| IPA | S: release-exposure audit, hardening of the main executable, frameworks and dylibs (Mach-O) |
| dylib, .NET | S: release-exposure audit, hardening of the binary itself (Mach-O, PE or ELF) |
| Electron | S: release-exposure audit. Deep also: Electron fuses (evidence), JavaScript application analysis (evidence) |
| JavaScript | S: release-exposure audit. Deep also: JavaScript application analysis (evidence) |

"Evidence" steps save REA's result and do not make findings yet. Every saved result keeps its REA
evidence id, and `rea-findings.json` records the REA version, whether MCP or the command line was used, and
a list `evidence` of (step, tool, evidence id, file), so a finding can be traced to the exact REA call.
Every REA call has a time budget (for example 300 s for the audit, 120 s per binary). A call that runs out
is cancelled and the step is `skipped` with the reason; the scan goes on.

REA offers 263 tools. [rea-tools.md](rea-tools.md) lists them, marks which need only a path and which
area calls today. Regenerate it with `PYTHONPATH=src python3 scripts/rea_tools.py --markdown > docs/rea-tools.md`.

The JADX step runs area's code analysis engine (`src/area/code`, standard library only) on the decompiled Java.
It parses classes, methods, fields and call sites (with file and line), builds a call graph, and runs 35
rules plus the older regex rules. The rules cover:

- crypto: ECB, constant or zero IV and GCM nonce, `java.util.Random` for secrets, constant-seeded
  `SecureRandom`, RSA PKCS#1 v1.5, weak ciphers and KDF iteration counts, MD5 and SHA-1, keys in code
  (also as constant arrays), keys from device ids, XOR-hidden constants, secrets hidden by Base64 or by
  joining constants, non-constant-time MAC compares;
- network: trust-all and hostname verifiers, WebView TLS errors, old TLS, keys in URLs, mixed content,
  local servers on every interface;
- WebView and platform: file access from file URLs, JavaScript bridges, URLs from intents, WebView
  debugging, mutable PendingIntents, intent redirection, implicit broadcasts with secrets, provider path
  traversal, Zip Slip;
- storage: secrets in preferences, world-readable files, external storage, clipboard, missing
  `FLAG_SECURE`, password fields without no-suggestion flags;
- logic: hard-coded test credentials, JWT `alg none`, PINs and one-time codes checked on the device,
  premium flags kept on the device, classes loaded by plain name.

Each finding names the method it is in. Rules say what they judged from. A finding in library code
(androidx, okhttp, ...) is rated one step lower. Rules that read names (OTP, PIN, premium, isRooted) miss
obfuscated code.

### Flow analysis

`REA-FLOW-*` findings come from a taint analysis (`src/area/code/flow.py`). It follows a value from where it
enters the code to where it is used, across assignments, string building, calls and the call graph, and
lists every step with file, line and code (the `flow` field of the finding):

- Sources: intent extras and data, deep links, URI parameters, provider and JavaScript bridge arguments,
  network input; and secrets (a token or password in a variable, or the result of `login()`).
- Sinks for outside data: a WebView load, starting an Intent taken from extras, a file path, SQL text, a
  command or a class load. Sinks for secrets: the log, plain preferences, the clipboard, an implicit
  broadcast, a URL.
- Each method gets a summary (which parameters reach which sinks, what it returns), computed over the call
  graph in a few rounds, so a path through several methods is found.
- A check on the path (a host or scheme check, a canonical path check, an allow-list, a placeholder in SQL)
  removes the flow. Calls that reduce a value to a number or a flag (`length`, `equals`, `parseInt`, ...) and
  calls that encrypt or hash a secret end it.
- When the manifest evidence is known (`standard` and `deep` on an APK), only components that are exported
  without a permission count as entry points. A flow found in a helper that no entry point reaches is rated
  lower. A proven flow replaces the one-method rule that suspects the same line.

Calls are matched by name, argument count and the declared type of the receiver. Obfuscated code reuses short
names everywhere, so a call that cannot be narrowed to a few methods is not followed. Not followed:
reflection, callbacks and lambdas with captured variables. A path shows what the code can do, not that an
attacker can reach it.

`REA-LOGIC-*` findings read how checks behave: a root, debugger or integrity check whose result is dropped or
only logged, and a security check that answers "valid" when an exception happens. `REA-COV-001` lists classes
JADX could not decompile fully, so a missing finding there is not a clean result.

### Attack chains

After every import area builds `REA-CHAIN-*` findings from the whole list: for example debuggable plus
backups, an exported provider plus a path traversal in the same class, a link that opens an attacker page in
a WebView, weak transport plus no pinning, a debug certificate plus no integrity check. A chain lists its
members (the `chain` field) and the gain for an attacker. It adds no evidence and is scored through its
members. A baseline entry for a member removes the chain.

### Native code

At `deep`, for targets with native binaries, area asks REA to decompile the three largest binaries
(`open_binary`, then `decompile_all`, then `close_binary`) and reads the pseudo C with `REA-NATIVE-*` rules:
unbounded string functions, `system()` with a variable, constant keys, weak crypto, disabled TLS checks,
variable format strings, and a debugger or jailbreak check that nothing acts on. REA needs a decompiler
provider (Ghidra, Hopper or another) for this. Without one the step is `skipped` with the reason. The rules
are tested on pseudo code written in the style those tools produce, not on real REA output: no provider is
installed where they were written.

The step also gives verdicts on built-in findings: whether certificate pinning exists in the decompiled
code, whether the root check is ever called, and whether a signature or integrity API is referenced.
These are pattern checks on decompiled code, so their verdicts have the `pattern` basis. The engine
does not follow values across methods yet; that is phase 13 (flow analysis).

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

## Finding model, schema version 3

Every finding carries what a reviewer needs to judge it, filled by `src/area/enrich.py`:

- `basis`: what the claim rests on: `manifest`, `metadata`, `signature` (a known key format), `decompiled`,
  `flow`, `native`, `pattern` or `chain`.
- `confidence`: the rule's value, held down by what one signal of that basis can prove
  (pattern 0.7, native 0.6, decompiled 0.8, flow 0.9, exact reads 1.0), plus 0.1 for each
  independent corroborating finding (up to two). A REA confirmation raises the cap.
- `tier`: `confirmed` (0.8 or more), `likely`, or `possible` (below 0.5, or a low-likelihood pattern
  rated low). `possible` findings are listed and never change the score.
- `cwe`, `likelihood`, `preconditions`, `attacker_scenario`, `dynamic_check`, `needs_manual_verification`.
- `fix.before` and `fix.lang` next to `fix.code` (the after).

Enrichment is deterministic and running it again changes nothing. A REA payload may set `cwe`,
`likelihood`, `preconditions`, `attacker_scenario`, `dynamic_check` and `needs_manual_verification`;
area keeps them and computes the rest.

## Obfuscated apps and the mapping file

R8 renames classes, methods and fields. Rules that decide from names (`isRooted`, a PIN gate, `verifyOtp`,
`isPremium`) cannot run then, and their silence is not a clean result. area measures how many names in the
app's own code are readable. When most are not, the report lists the rules that could not run
(`score.blind`) and the RE resistance score is capped at 89. `REA-AUTH-005` needs no names and still runs.

`--mapping mapping.txt` (the file R8 writes next to the build) fixes this for an app you own. JADX restores
class names from it; `src/area/code/mapping.py` restores method names in declarations and in the calls that
clearly reach them. The map id in the file is compared with the APK's, and a mismatch is reported.

## The reviewer report

`area report <scan.json> -f md|html|pdf|docx|sarif --audience reviewer` builds the full review from a deep
scan (`src/area/report/full.py`). Sections: 1 executive summary, 2 scope and method, 3 attack surface
map, 4 findings by severity, 5 flow findings, 6 attack chains, 7 RE resistance review, 8 dependency and SDK
review, 9 low-likelihood and possible items, 10 refuted false positives, 11 what needs a device or a
server, 12 MASVS coverage and appendices (evidence index, reproduction commands).

The scan JSON carries what the report needs: `method` (level, REA steps with result and note, REA version),
`surface` (`src/area/surface.py`: exported components, deep links, permissions, native libraries, network
hosts, SDKs, WebView and local server use; Android only) and `reviewer_notes`. A skipped or failed step is
named in section 2 as something the result does not cover.

Reviewer notes are validated on import: 10 to 800 characters, masked, at most 40, and each cites an
evidence id or finding id that exists in the scan, or it is rejected. Importing the same notes twice adds
nothing. SARIF output carries flows as `codeFlows` and CWE ids as tags.

