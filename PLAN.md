# AREA: Anti-Reverse-Engineering Auditor

## Goal

Use the method of REA (https://github.com/morluto/rea) from an attacker's point of view to measure how well an app, library or package resists reverse engineering. Report each weakness with evidence and explain how to fix it. Delivered as a Claude Code skill.

## Decisions

- Form: Claude Code skill (`SKILL.md`) plus a Python CLI core (`src/area`), standard library only.
- Targets: APK/AAB/AAR, IPA/dylib, Electron/.NET, web/JS bundles.
- REA: a scan is always built-in. When REA is installed, the agent can run a deep analysis with it and import the result (hybrid mode). The report states which mode produced it.
- Safety: only targets the user owns or has written permission to test. The first command asks for confirmation, and `scan` refuses to run without `--authorized`.

## Commands

| Command | Purpose |
|---|---|
| `area scan <target>` | Full analysis. Detects the target type automatically. |
| `area quick <target>` | Fast pass. |
| `area detect <target>` | Print the detected target type. |
| `area status` | Report whether REA is installed. |
| `area playbook <target>` | List the REA deep-analysis tasks for this target and the findings file format. |
| `area import <scan> <rea-findings>` | Validate and merge REA findings and verdicts into a scan. |
| `area report <scan>` | Render the report. |
| `area fix <finding-id>` | Concrete fix and verification steps for one finding. |
| `area verify` | Rescan after fixes and confirm findings are closed. |
| `area diff <old> <new>` | Score and finding changes between two builds. |
| `area baseline` | Record accepted risks so later reports separate them. |

On the first command of a session the skill asks in chat: ownership confirmation, report format (PDF, DOCX, Markdown, HTML, JSON), report language, audience (developer or executive) and secret masking.

## Analysis categories and weights

| Category | Weight |
|---|---|
| Obfuscation strength (names, strings, control flow, native code) | 20 |
| Anti-tamper (signature, integrity, repackaging) | 15 |
| Anti-debug and anti-hook (debugger, Frida, Xposed, root/jailbreak, emulator) | 15 |
| Secret and key exposure | 15 |
| Network security (pinning, cleartext, bypass resistance) | 10 |
| Data storage (Keychain/Keystore, backup, debuggable) | 10 |
| Exposed surface (exported components, deep links, IPC, public API) | 10 |
| Third-party SDKs and libraries | 5 |

## Scoring

- Overall score 0-100 and a letter grade, deterministic for the same input.
- Each finding has a severity (critical, high, medium, low, info), attacker effort (minutes, hours, days), confidence and evidence.
- Penalties per finding: critical 40, high 25, medium 12, low 5, each weighted by confidence.
- A critical finding caps the overall score at 59. A high finding caps it at 79.
- Only assessed categories count. Coverage reports how much of the weight was assessed.
- A category a check could not rate (for example an encrypted binary) is marked inconclusive and left out of the score instead of counting as clean.

## Report structure

1. Summary: overall score, grade, coverage, analysis mode
2. Category table
3. Quick wins: small fixes with medium or higher severity
4. Findings grouped by category: evidence, limitation, impact, fix with code
5. Scope and limitations, including false positives removed after REA verification

Formats: Markdown, HTML (self-contained, dark mode), PDF and DOCX (standard library, no dependencies), JSON. The executive audience keeps the summary, categories, top risks and quick wins, and drops evidence and code.

Secret values are masked everywhere in the report.

## Layout

```
SKILL.md
src/area/
  cli.py            commands
  detect.py         target type detection
  scan.py           orchestration and authorization gate
  registry.py       check registry
  models.py         findings, evidence, categories, weights
  scoring.py        score, caps, coverage
  axml.py asar.py macho.py pe.py     format readers
  checks/           android.py ios.py js.py dotnet.py common.py
  compliance.py     MASVS v2 controls, rule mapping, coverage matrix
  evidence.py       hash-manifested evidence bundles
  audit.py          masking audit and output guard
  compare.py        scan diff
  lifecycle.py      fix guidance and fix verification
  baseline.py       accepted risks
  rea_bridge.py     REA availability
  rea_import.py     validate and merge REA findings and verdicts
  playbook.py       REA tasks per target kind
  report/           model.py (format-neutral blocks), md.py html.py docx.py pdf.py
schemas/            scan and REA findings JSON schemas
tests/
docs/               rules, scoring, REA workflow, development
scripts/            real_world_check.py
```

## Phases

1. Skeleton: SKILL.md, CLI, target detection, models. Done.
2. Android checks, scoring engine, Markdown report. Done.
3. iOS checks (IPA, dylib) and inconclusive scoring. Done.
4. Electron, .NET and web/JS checks. Done.
5. REA bridge: playbook, findings import, verdicts, hybrid mode. Done.
6. Report formats (Markdown, HTML, PDF, DOCX), audience switch, JSON schemas. Done.
7. `fix`, `verify`, `diff`, `baseline`. Done.
8. MASVS mapping and coverage matrix, evidence bundle, masking audit. Done. MASTG test ids are not mapped because they cannot be verified offline.
9. Robustness tests with damaged input, parser checks on real files, documentation, CI. Done. Still open: end-to-end runs on a corpus of real, owned mobile apps.

## Acceptance criteria

- Scanning the same target twice gives the same score.
- Every finding can be reproduced from its evidence.
- `verify` shows a fixed finding as closed.
- No report contains a full secret value.
- Without REA the skill runs in built-in mode without errors and says so.

## Known limits

- String and name heuristics can miss packed or encrypted protections and can flag placeholders. Each finding carries a confidence value and a limitation note.
- App Store IPAs are FairPlay-encrypted. Scan an unencrypted build for full coverage.
- A lone `.asar` file has no Electron binary, so fuses cannot be read.
- AAB manifests (protobuf) are not parsed. Native Windows PE files are not supported.

## Next: deeper analysis and senior-reviewer reports (phases 10 to 17)

Goal: more correct findings, fewer false alarms, and a `deep` report that reads like the work of a
senior pentester or security reviewer. It must cover single code weaknesses and weaknesses that only
show in the flow of the decompiled code (REA pseudo code, JADX sources). Same safety rules as before:
ownership gate, static analysis only, no weaponized exploits, secrets masked, every claim has evidence.

Where we are (measured on the demo apps): 25 of 65 planted weaknesses found, 1 of 4 decoys wrongly
reported, hardened app clean. Of the 40 misses, 11 need only a new static rule and 29 to 31 need
decompiled code or flow. REA currently adds almost nothing at `standard` (0 exposed on the demo apps).

### Phase 10: fix what is broken now (done)

1. `inspect_android_package` fails on every APK because REA needs the `jadx-headless-mcp` JAR.
   `area setup` downloads it (pinned version and checksum, like JADX). If it is absent, the step is
   `skipped` with a reason, not `failed`, and `deep` no longer reports a failed step.
2. One MCP session per scan, shared by every REA step. Filter REA's JSON log lines on stderr into one
   readable line per call.
3. Turn `inspect_apk_signature` and `inspect_android_package` evidence into findings: v1-only signing,
   debug certificate, SHA-1 or short keys, missing v2 or v3, key rotation lineage, minSdk and
   targetSdk too low, debuggable or backup flags seen by REA, native libraries without hardening.
4. Make the `standard` summary honest: "REA release-exposure audit ran: 0 exposed". Add the
   signature step to `standard`, because it is fast and gives real findings.
5. Run `standard` and `deep` on the two real AARs in `out/` and on one real APK. Record time, step
   results and every finding that looks wrong. Fix what they show.

Done when: `deep` on the demo APKs has no failed steps, and `standard` adds at least the signature
findings.

### Phase 11: use REA much more (done, with open items)

Done: tool inventory (`scripts/rea_tools.py`, `docs/rea-tools.md`, checked by a test); a step plan per
target kind with optional steps chosen from what the target holds (`native.features`); native hardening
for APK, AAB, AAR, IPA, dylib and PE (`REA-NAT-*`); package facts (`REA-PKG-*`); JNI, Flutter, IL2CPP and
Electron fuse evidence; time budget with cancel and `skipped` steps; REA version and evidence ids in
`rea-findings.json`.
Open: IL2CPP, Flutter, fuses, JNI and JavaScript evidence is saved but not turned into findings (the
IL2CPP shape was not seen on a real file, so it only reports when a version is present); decompile-all,
strings and xrefs for native code move to phase 13 where the flow engine uses them; the PE/.NET and iOS
property names were checked on Mach-O only.

1. Inventory REA's 263 MCP tools once (`scripts/rea_tools.py`): name, input schema, which target kind
   it fits, cost. Store the result as `docs/rea-tools.md` and drive the playbook from it.
2. Add REA steps per target kind: `decompile_all` for native code, strings and cross references,
   imports and exports, entitlements, Mach-O and ELF hardening (PIE, RELRO, NX, canary, stripped),
   .NET members, JavaScript application graph, web bundle and source maps.
3. Keep every raw REA result in the results folder with its evidence id, tool name and version, so a
   finding can be traced back to the exact REA call.
4. A REA call has a time budget and a cancel. A slow call never stops the scan: it becomes a
   `skipped` step with the reason.

### Phase 12: code analysis engine (done, with open items)

Done: parser, index and call graph (`src/area/code`), 35 rules (`rules_crypto.py`, `rules_app.py`,
`rules_logic.py`) with positive and negative fixtures (`tests/test_code.py`), built-in manifest and
package rules (task hijacking, user CAs, keystore files, SourceFile kept), findings name their method.
Demo ratchet: 63 of 65 in the test build (was 28), decoys and the hardened app unchanged. On the real AAR
(1312 files) the engine reports one finding, a true one (a `password` key written to SharedPreferences).
Caution: the rules were written after reading the demo code, so the demo number overstates real coverage.
The fixtures use other code shapes, but a corpus of real apps (phase 16) is the real test.
Open: the "how an attacker uses it" text is a placeholder for the new rules (phase 14 adds scenarios);
one-method scope only (phase 13 follows values across methods); Kotlin-specific patterns are not
covered; rules that read names miss obfuscated code.

New package `src/area/code/`, standard library only.

1. Parse JADX Java sources into classes, methods, calls and string constants (a small tokenizer and
   method extractor, not regex over whole files). Keep file and line for every node.
2. Build an app-wide call graph and a class index. Resolve calls across files, including simple
   reflection (`Class.forName("literal")`).
3. Rule packs for the 29 to 31 "needs decompiled code" gaps in `demo/EXPECTED.md`:
   - Crypto: ECB, constant or zero IV and GCM nonce, `java.util.Random` for secrets, constant-seeded
     `SecureRandom`, MD5 and SHA-1, PKCS#1 v1.5, key from `ANDROID_ID`, literal keys, `Arrays.equals`
     on MACs, weak KDF and low iteration counts.
   - Network: trust-all, hostname verifier, WebView TLS errors, TLS 1.0 and 1.1, mixed content,
     API key in URL.
   - WebView: file access from file URLs, JavaScript bridge, untrusted URL loaded, debugging enabled.
   - Storage and leaks: token in preferences, log, external storage, clipboard, FLAG_SECURE missing
     on sensitive screens, password fields without no-suggestion flags.
   - IPC: intent redirection, mutable PendingIntent, implicit broadcast with sensitive extras,
     provider path traversal, Messenger without caller check.
   - Other: Zip Slip, local HTTP server on all interfaces, JWT `alg none`, PIN without lockout,
     client-side OTP or premium checks.
4. Static manifest rules still missing: task hijacking, overlay permission, `dataExtractionRules`,
   deep-link verification, network security config details (user CAs, pin-set, cleartext domains).
5. Each rule has a positive and a negative fixture and states its confidence and its limits.

### Phase 13: flow analysis (the part a senior reviewer adds) (done, with open items)

Done: taint engine with summaries over the call graph (`code/flow.py`), 10 flow rules with step-by-step paths
(`REA-FLOW-*`), a `flow` and a `chain` field on findings (schema, import validation, scoring), checks that
are made but not acted on or fail open (`REA-LOGIC-*`), attack chains (`chains.py`, 6 chains, rebuilt on
import, baseline-aware), decompile gaps (`REA-COV-001`), a native pseudo-code analyzer (`native_flow.py`) and
a deep step that feeds it from REA. Call resolution uses argument count and declared receiver types after a
false positive on a real obfuscated AAR showed that name-only matching links unrelated methods.
Open: the native step was not run against real REA output (no decompiler provider here); components are
trusted from the manifest evidence only for APKs; the "other entry point skips the check" logic flow is not
built; lambdas and callbacks are not followed; Kotlin-specific shapes are untested.

1. Source to sink tracking on decompiled code: sources are intent extras, deep-link data, user input,
   provider URIs, preferences, network responses and clipboard. Sinks are `loadUrl`, `startActivity`,
   file and path APIs, SQL, `Runtime.exec`, logging, external storage, broadcasts and crypto key
   arguments. Start inside one method, then follow calls through the call graph with a depth limit.
2. A flow finding carries its path: each step has file, line and the exact snippet, plus the
   sanitizers it passed or did not pass. No path, no flow finding.
3. Logic flow checks: a protection that exists but is not enforced (root check never called, result
   ignored), a security decision made on the client (premium boolean, OTP, PIN), a check that can be
   skipped through another entry point, a fallback that disables the control on error.
4. Native and iOS: use REA's decompiled pseudo code per function. Check anti-debug and root or
   jailbreak checks for real use (`ptrace`, `sysctl`, `dlopen` probes), crypto constants, hard-coded
   keys, unsafe string functions, and whether results of checks reach a decision.
5. Attack chains: combine findings that make each other worse (debuggable plus backup, exported
   provider plus path traversal, deep link plus WebView file access). A chain lists its parts and
   the combined impact. The score counts a chain once.
6. Verdicts from REA and from the flow engine confirm, refute or lower a finding. A refuted finding
   stays in the report as a listed false positive with its reason.

### Phase 14: richer findings (done, with open items)

1. Schema version 3, with a migration from version 2. New fields: `basis` (manifest, pattern,
   decompiled, flow, native), `flow` (steps), `chain` (member ids), `attacker_scenario`,
   `preconditions`, `likelihood`, `cwe`, `needs_manual_verification` and `dynamic_check` (what a
   tester should try on a device).
2. Confidence is computed from the basis and from corroboration (two independent signals raise it, a
   single heuristic caps it). `possible` findings (low likelihood, condition stated) are reported but
   never change the score.
3. Fix text gets a before and after code example per language and a verification step that `verify`
   can run when the check is static.

Done: `src/area/enrich.py`, schema version 3 (`schemas/scan.schema.json`), version 2 files upgraded when
read (`cli._upgrade`). Open items: the `verify` command does not yet run the static verification step
from the fix text; fix examples exist for 30 rules (Java and XML only, no Kotlin or Swift); likelihood and
preconditions are set per rule, not per finding, so a flow from an exported entry point and one from a
private one read the same; `possible` fires on low confidence only (library code stays at 0.5, so
it is still scored).

### Phase 15: the maximum report (`deep`, optional `--osv`) (done, with open items)

The deepest level produces the full review. Sections, in order:

1. Executive summary: verdict, both scores, the three things to fix first, in plain words.
2. Scope and method: target, hashes, tool versions (area, REA, JADX), which steps ran and which were
   skipped or failed, and what the result therefore does not cover.
3. Attack surface map: exported components, deep links, permissions, WebViews, native libraries,
   network endpoints, third-party SDKs, local servers.
4. Findings by severity, each with evidence, impact, attacker steps and effort, preconditions, fix
   with code, and a verification step.
5. Flow findings with the numbered path through the code.
6. Attack chains with the combined impact.
7. Reverse-engineering resistance review: obfuscation quality (names, string encryption, control
   flow), what an attacker recovers in minutes, anti-debug and anti-tamper quality (presence and
   enforcement), native hardening.
8. Dependency and SDK review: inventory, OSV result, SDK permissions and data flows.
9. Low-likelihood and "possible" items: dynamic code loading, reflection, assets that contain DEX or
   keys, staging hosts and debug endpoints in strings, feature flags, analytics and data sharing,
   screenshots and keyboard cache, backup and device transfer, emulator and root bypass ease.
10. Refuted false positives and the reason each was refuted.
11. What needs a device or a server to confirm (dynamic checks list) and what was out of scope.
12. MASVS coverage matrix, then appendices: evidence bundle index, reproduction commands.

Formats: Markdown, HTML, PDF, DOCX, SARIF (flows become SARIF `codeFlows`). The skill then reads
the structured result as a reviewer: it may add a `reviewer_notes` file (validated like REA
findings: every statement cites an evidence id) that `area import` merges into section 1 and 4.

Done: `--audience reviewer` for md, html, pdf, docx and sarif (`report/full.py`), `method`, `surface` and
`reviewer_notes` in the scan JSON, flows as SARIF `codeFlows`. Open items: the PDF reviewer layout
is plain (no severity strips or charts) and was not checked by eye; the surface map is Android only and
reads URLs from the code, not from resources; section 8 shows OSV results only when `--osv` ran; the
"possible" topic checklist says "no finding (not proof)" for areas no rule covers yet (feature flags);
`native-code` was skipped on the demo (REA could not decompile), so section 2 lists it as a gap.

### Phase 16: ground truth and real apps (done, with open items)

1. Raise the ratchet in `demo/ground_truth.py` step by step. Targets: at least 58 of 65 on the
   vulnerable app, 0 of 4 decoys reported, hardened app grade A with 0 findings above info.
2. Add version 2 of the demo apps with planted flows (deep link to WebView, intent to file write,
   preference to log, client-side OTP) and matching decoys with a sanitizer in the path.
3. Add native cases (a small `.so` with and without hardening) and an iOS and an Electron sample.
4. `scripts/real_world_check.py` runs the owned real apps and writes a stable summary. Review the
   findings by hand once, then keep the confirmed ones as regression fixtures.

Done: 68 first-version and version 2 items, 67 found with the NDK (63 without it), 0 of 7 decoys
reported, hardened A with nothing above info; `demo/samples.py` (iOS and Electron); `scripts/real_world_check.py`.
Open items: no real-app fixtures are saved yet, because that needs you to review the findings of your own
apps once; several flows under one rule are still one finding with `also:` lines (each flow should be its
own finding; scoring would change); the numbers are for demo apps written next to the rules, so
they overstate real coverage; V01 to V03 were planted after the rules, but the engine had to be
extended (secrets named by a preference key, guarded flows suppress the single-method rules) to find them.

### Phase 17: quality gates (done, with open items)

- Same target gives the same output (order, ids, score). Time budget per level: `quick` seconds,
  `standard` under a minute, `deep` minutes, with progress.
- Every rule: positive fixture, negative fixture, documented confidence and limits (`docs/rules.md`).
- A fake MCP server covers REA success, tool error, timeout and crash. Golden report tests for
  Markdown and SARIF.
- Release check: the demo ratchet may only move up, tests pass, docs match `--help`.

Done: `tests/test_quality.py` (determinism across hash seeds, time budgets, fake MCP ok, noise, tool error, empty,
crash and hang, golden Markdown and SARIF), `tests/test_rule_coverage.py` and `test_rule_fixtures.py`,
`scripts/release_check.py` (ratchet only up), `docs/quality.md`. JADX had no time limit; it now has a
1200 s budget and partial output is analyzed. Open items: 9 rules still have no test (listed in
`KNOWN_UNCOVERED`); the negative fixture is only required by convention, not by the gate; the time
budgets are upper bounds, there is no measured "standard under a minute" test with a real REA; the PDF
and DOCX have no golden files (binary); the release check compares with a commit, not with a tag.

### Phase 18: the native-code step (small, first) (done)

The step is skipped on the demo ("Output directory ...") and was never run against real REA output.

1. Reproduce through MCP on `libdemo.so` and read the tool's `inputSchema` (`tools/list`). Fix the arguments.
2. If no decompiler provider is installed (Ghidra, Hopper), the step is skipped with the exact reason and the
   install hint, shown by `area doctor` and in report section 2.
3. If a provider can be installed (ask the user first: size), take real pseudo code from `libdemo.so`, save it
   as fixtures and re-test `native_flow` rules against it.

Done when the step either runs with fixtures taken from real output, or is skipped with a precise, actionable
reason.

Result: the cause was area's own bug, not REA. area created the output folder, and `decompile_all` refuses a
folder that exists (it would resume). area now removes any old folder and lets REA create it. After that the
real error shows: `provider_unavailable`, no decompiler engine. The step is now skipped with that reason
(`explain_rea_error`), `area doctor` has a "native decompiler" row, and the fake REA in the tests refuses an
existing folder like the real tool. Step 3 is open: Ghidra 12.2 was downloaded to `~/.area-tools/ghidra`
(SHA-256 checked) but REA reports it unusable here: it needs JDK 25 (this machine has 21) and the release has
no macOS arm64 decompiler binary (it must be built with Gradle). Real pseudo code fixtures are still missing.
Options: JDK 25 plus a native build, Hopper through `rea setup`, or a Linux machine.

Step 3 done: setup now installs JDK 25 and Ghidra 12.2 and builds Ghidra's decompiler for machines the
release does not cover (this Mac, arm64). `native-code` ran against real pseudo code; `native_flow` now
skips import stubs (`<EXTERNAL>::system`), reads the function name from REA's header and drops the header
comments. Real function files are fixtures (`tests/fixtures/rea/native-*.c`). Hopper output was never run.

### Phase 22: pinned toolchain, REA required (done)

`src/area/toolchain.py` holds every pin (REA 6.10.1, Node, JADX, jadx-headless-mcp, JDK 25.0.5.1, Ghidra
12.2). The MCP client refuses another REA version (`AREA_ALLOW_REA_VERSION=1` overrides, for testing only).
`standard` and `deep` install a missing or broken toolchain first and give no result when REA cannot run;
only `quick` is static. Failed REA steps give exit code 3 with the result written. `area doctor` shows the
toolchain. `src/area/rea_catalog.py` puts all 263 tools in a class and `tests/test_rea_catalog.py` fails
when the pinned version has an unclassified tool, so a REA update is reviewed tool by tool. Dynamic tools
(adb, Frida, debuggers, browser and process capture: 88) are out of scope on purpose: area never runs what
it audits. 67 static tools fit the targets and are marked `planned`; they need a real sample each before
they get a rule. Tested from an empty folder: full setup, deep scan of the demo apps and the AAR.
Open items: only macOS arm64 was run end to end (Linux paths are written, not run); Windows is not
supported; the setup output prints the failed first compile attempt on macOS before its retry.

### Phase 19: evidence that never becomes a finding (done for steps 1 to 3)

Steps jni, il2cpp, flutter, fuses and javascript save evidence that no rule reads.

1. Report section 2 gets a column "interpreted": which step output turns into findings and which is only saved.
2. JNI (the demo has evidence): unmatched native declarations, exported JNI functions.
3. JavaScript and fuses (the Electron samples): interpret them.
4. IL2CPP and Flutter wait for a real Unity or Flutter app. No rule is written without a real sample.

Done when every deep step produces findings or is listed as "not interpreted".

Result: three steps were broken against the real REA, not only uninterpreted. `javascript` sent `path` but the
tool wants `input_path`; `fuses` sent the whole target, but the tool only takes the Electron executable or an
app bundle (an asar or folder gave `unsupported_target`); `jni` read the summary view, which has no rows.
All three are fixed. `jni` now gives `REA-JNI-001` (found by exported name, low) and `REA-JNI-002` (no
implementation, info, only without JNI_OnLoad); `fuses` gives `REA-FUSE-001` for the one fuse area's own
Electron check does not read. Fixtures are real REA output (`tests/fixtures/rea`). Every step now carries
`interpreted`, and report section 2 shows it and lists unread steps as gaps. The hardened demo library now
registers natives in JNI_OnLoad. Open items: `javascript` is still not read, and on a real app it ran out of
REA's memory allowance (`resource_constraint`); `flutter` and `il2cpp` have no real sample; the REA fuses
evidence was taken from one installed Electron app, so only one real shape is tested.

### Phase 20: name-based rules on obfuscated code (done)

OTP, PIN, premium and root-check rules read names. R8 removes them.

1. `--mapping mapping.txt`: translate names back before the code analysis (owned apps have the file).
2. API based root and debugger detection (su paths, `test-keys`, `Debug.isDebuggerConnected`) so it does not need names.
3. Say which rules were blind: report section 2 counts the name-based rules that could not work.

Done when the R8 build of the demo, given its mapping, gives the same name-based findings as the plain build,
and without the mapping the report says what was missed.

Result: `--mapping mapping.txt` restores names through JADX (`--mappings-path`, ProGuard format, inverted);
the map id in the mapping is checked against the APK. Without it, `name_readability` finds that most names are
unreadable, the five name-based rules (`NAME_RULES`) are recorded as blind, the report says so
(`blind_text`), and the RE resistance score is capped at 89 (scoring version 5, `score.blind`). This came from
a real flaw: the hardened demo scored 100/A on R8 code because the rules that would have flagged it could not
run, and "coverage 100%" hid it. With the mapping the demo is checked in full. Fixes found on the way: a
placeholder in the hardened demo's signature pin made the check always pass (now the build writes the real
certificate hash), `REA-STO-001` flagged an encrypted value, `REA-LOGIC-002` read `signatureMatches` the wrong
way round. Later: JADX restores class names from the mapping but not method names, so area does it itself
(`code/mapping.py`: declarations, and calls that clearly reach them), which made `REA-BIZ-001` work on the
release demo. `REA-AUTH-005` (a boolean method compares its argument with a 4 to 8 digit constant) needs no
names and finds the PIN even without the mapping. Open: field names and local variable names are not
restored (a mapping has no locals), so rules on them stay partly blind; calls through a variable of unknown
type are not renamed.

### Phase 21: measured accuracy on real apps (needs the user)

1. Three to five owned targets, mixed (R8 and plain, APK and AAR).
2. `real_world_check.py --review`: one sheet per target, each finding with evidence, flow path and an empty
   verdict (true, false, unclear). The user marks it.
3. Precision per rule family from the marks. Every false positive becomes a decoy and a fix. A rule under 50 %
   precision moves to `possible`.
4. Measure again after phase 20, with and without the mapping, and report the difference.

Done when high and critical findings reach 80 % precision on the marked set, and each false positive is a
regression fixture.

Prepared (not run on real apps): `scripts/real_world_check.py --review DIR` writes one sheet per target (each
finding with evidence, flow path and an empty `Verdict:` line); `--precision DIR` reads the marked sheets and
prints precision for high and critical findings and per rule family, flags families under 50 % and counts
unclear and unmarked entries (`tests/test_real_world_check.py`). Still needed from the user: which targets
are owned (candidates seen on this Mac: `~/Downloads/app-release.aab`, the AARs in `out/` and in the Maven
cache) and the marks. Not built yet: `--mapping` per target in the script (step 4, with and without mapping).
Note: AAB manifests are protobuf and not parsed, so an AAB gives less coverage than an APK.
Found by the first real AAB (9895 JADX files, 58,726 methods, obfuscated): the code analysis ran out of Python's
recursion limit and, once that was fixed, did not finish in 7 hours. Causes: the class hierarchy walk
(`is_subclass_of`) repeated for every call and followed short names shared by thousands of classes; `FileInfo.lines`
split the whole file for each call site; method candidates and call slices were rescanned per statement. Now cached
(`_ancestor_names`, `AMBIGUOUS_NAME`, `_candidates`, `_SortedCalls`); the analysis takes about 6 minutes there and the
deep scan of the AAB finished with 24 findings (79 C). Still open: a time budget for the code analysis step, so a
slow target gives a `skipped` step instead of a scan that never ends (memory peaked near 4 GB); the review sheet
`out/review/app-release.review.md` waits for the user's marks.

Order: 18, 19 (steps 1 to 3), 20, 21. Phase 21 comes last so the measurement is not done twice.

### Phase 23: demo targets for every platform (done, not committed)

Goal: one vulnerable and one hardened build per platform, the expected result written before the scan, so a
scan result shows a gap in area directly. The work is in `demo/platforms.py` (builders, `EXPECT`, `evaluate`,
CLI `build` and `check`), `demo/{dotnet,ios,js,electron}/` (sources) and `tests/test_platforms.py`.

State when this was written (568 tests, 1 failing, nothing of this phase committed):

| Platform | Vulnerable | Hardened | Notes |
|---|---|---|---|
| AAR | 47/47, 51 F | 89 B without mapping (capped, blind), 100 A with `--mapping` | built from the Android demo classes, R8 `--classfile` for the hardened one, POM next to it |
| .NET | 12/12, 59 F | 97 A | `dotnet build`; hardened is renamed by `_obfuscate_dotnet`; Authenticode and strong name cannot be made here, so DOTNET-003/004 are allowed |
| iOS | 14/14, 59 F | 100 A | Objective-C built for macOS, relabelled iOS with `vtool`, PIE cleared by editing the header, ad-hoc signed with entitlements; no iPhone SDK here |
| JS bundle | 6/6, 61 D | 100 A | directory with bundle, map, `.env` |
| Electron | 19/19, 62 D | 100 A | folder with a stand-in `electron` Mach-O that carries the fuse wire; NOT real Electron (downloading it was declined) |

Gaps this found and fixed in area: secrets inside `classes.jar` of an AAR were not scanned (now nested jars
are); .NET had no code rules (added `AREA-DOTNET-007` to `011` from metadata names and strings); `#US` and
`#Blob` heaps were decoded at the wrong offsets and `const string` secrets live in `#Blob` (new
`pe._heap_entries`); .NET obfuscation was rated over every referenced name (now over names the assembly
declares, read from the metadata tables, `pe._defined_names`); Electron had no IPC or `openExternal` rules
(`AREA-ELEC-015/016`); the fuse reader ignored small executables and `appendSwitch("remote-debugging-port")`;
JS obfuscation needed 100 markers, so small obfuscated apps were called readable (density rule added).

**Status:** steps 1 to 4 done (569 tests pass, `release_check` ratchet held, `demo/README.md` has the platform section). Step 5 done: `python3 demo/platforms.py check` now covers `apk` too (judged by `ground_truth.py`; R08, R10 to R12 accepted when the NDK built the library). Only step 6 (commit) is open.

**To do, in order**
1. Fix the one failing test: `tests/test_rule_coverage.py` wants a fixture that names `AREA-ELEC-015` and
   `AREA-ELEC-016` (add a test that builds a small Electron tree, or move the regex tests so the ids appear).
2. Run the whole suite (about 3 minutes; `tests/test_platforms.py` builds and deep-scans all targets), then
   `python3 scripts/release_check.py --skip-tests`.
3. Regenerate what the new rules touch: `PYTHONPATH=src python3 scripts/render_docs.py`, golden files
   (`UPDATE_GOLDEN=1 PYTHONPATH=src python3 -m unittest tests.test_quality.GoldenTests`) and check
   `docs/rules.md`, `catalog.py`, `compliance.py` for the new ids (done for DOTNET-007..011, ELEC-015/016).
4. Document: `demo/README.md` (a section for the platform demos and the commands `python3 demo/platforms.py
   build|check`), the limits above, and mark this phase done in PLAN.md.
5. Add the Android APK demos to the same matrix (`platforms.py` has no `apk` builder; the APK ground truth is
   still `demo/ground_truth.py`) so one command prints every platform.
6. Commit in two parts if possible: area fixes (`checks/*`, `pe.py`, `catalog.py`, `compliance.py`, `deep.py`,
   `docs/rules.md`, tests) and the demos (`demo/*`). Conventional Commits; never push.

**Still open after that**
- Real Electron: the fuse stand-in is a plain Mach-O. REA's `inspect_electron_fuses` accepted it, but a real
  Electron build (about 115 MB, `electron-v45.5.0-darwin-arm64.zip`, SHA-256 `00d345b0...82245`) would test
  the real layout. Ask before downloading; the disk had about 3.9 GB free.
- Flutter, Unity, native Windows PE and Swift or UIKit iOS apps cannot be built here.
- .NET has no code-level analysis beyond metadata names and strings; REA's managed tools
  (`inspect_managed_members` and others) are `planned` in `rea_catalog.py`.
- iOS checks are string and header based; no real IPA from Xcode was ever scanned.
- Gaps recorded earlier still stand: flows are one finding per rule with `also:` lines, no measured accuracy on
  real apps, `javascript` step output is not read, 9 rules have no test (`KNOWN_UNCOVERED`).

Disk note: `~/.area-tools` holds about 1.2 GB (Node, JADX, JDK 25, Ghidra, REA). `out/` holds demo builds and
`/tmp` holds scan outputs; clean `out/demo/*/work` and `/tmp` scan files if space runs low.

### Order and risks

Order: 10, 11, 12, 14 (schema first, because 12 and 13 write to it), 13, 15, 16, 17. Phases 12 and 13
carry the most value and the most risk.

- Taint tracking on decompiled, obfuscated code can produce false alarms. Mitigation: a flow needs
  a complete path, carries a confidence cap, and the hardened app and decoys gate every change.
- JADX fails on some methods. Mitigation: report which classes failed and treat them as not covered.
- REA tools depend on extra downloads and on platform tools (Ghidra, Hopper). Mitigation: each is a
  separate step that is skipped with a reason, never a silent gap.
- A very long report is hard to use. Mitigation: the executive summary and the top findings come
  first, the rest is reference material with a table of contents.

Not in scope: dynamic analysis on a device, exploit code, network attacks on a server, bypassing
protections of software the user does not own.


### Phase 24: desktop app with Tauri (started, macOS first)

**Status:** engine contract written (`schemas/progress-events.md`, `tests/test_progress_json.py`). The app is in `app/`
(Tauri 2, plain HTML and JS, no bundler). Screens: start (drop, file and folder picker through `osascript`, level,
mapping, ownership box), running (live events, cancel), result (both scores, filter and search, finding detail with
explain and fix steps, report export to Downloads in every format and audience, doctor). `cargo check`,
`tauri dev` and `tauri build --bundles app` (AREA.app, 11 MB) work. The front end was run in a browser against a
mock of the Tauri bridge with a real event stream and scan file. The built window could not be driven here (no
window was visible to the screen tools), so the Rust commands were not exercised through the window: run
`cd app && npm run dev` and scan once by hand. Also done: a time budget for the code analysis step
(`AREA_CODE_BUDGET`, default 900 s; rules that did not run are listed and the step fails, exit code 3).
Later in the same phase: new look (navy sidebar, teal accent, score rings, severity colors of the PDF), History
(scans saved under Application Support), Setup screen with a GitHub install (`git clone` of a fixed address, then
`install.py`) and a way to point at an existing `area` command, website scans from the address box (`area scan
https://...`, `src/area/web.py`, `checks/web.py`, rules AREA-WEB-001 to 010). Not done: compare screen, baseline
from the app, toolchain (REA) install screen, Windows and Linux, signing
and notarization, update channel, the model layer.

Engine contract (first, before any UI):
1. `--progress json` already writes one JSON object per event (`ui.py`). Write down its events and the exit
   codes (0 ok, 1 gate or verify failed, 2 error, 3 a REA step failed) in `schemas/` and version it.
2. Every UI action maps to one existing command: scan, findings, explain, fix, report, verify, diff, baseline,
   evidence, doctor, setup. The scan JSON is the only data the UI reads.

Steps:
1. Prerequisites: Rust toolchain, Tauri CLI, Xcode command line tools (not installed on this Mac; about 3 GB
   free disk is needed, and the disk is full now).
2. Skeleton: start screen (drop target, level, ownership box that cannot be skipped, optional mapping.txt),
   scan screen with live steps from the JSON events, result screen with both scores and the "capped because"
   note. Quick and Standard only.
3. Findings (filter, evidence, flow path, explain, fix, baseline with a required reason), compare, report
   export (all formats, audience, masking audit result shown), settings with `doctor` output.
4. Toolchain install on first run (`area setup`: size and sources shown, about 1.8 GB), Python sidecar
   packaging, signing and notarization (needs an Apple developer account).
5. Later: Windows and Linux, auto update, then the optional model layer (local OpenAI-compatible endpoint or
   API key in the Keychain; explanation only, never findings or scores; send preview and masking audit first;
   scanned content is data, the model gets no tools). Account sign-in only if the providers' terms allow it.

Done when: a user scans an owned APK from the app at all levels the engine offers, exports a PDF, and the
scores match the command line byte for byte.

Risks: sidecar size, notarization, only macOS arm64 verified end to end, Windows paths for REA and JADX
untested.

## Claude integration phases

Optional and off by default: a scan never needs Claude, and the deterministic scan file is never changed. Claude
works on a copy (`<scan>.agent.json`) through the user's own Claude Code sign-in (`claude -p`), with only the
tools a task needs (no Bash, no web, no MCP servers, safe mode, a spending cap). Its output enters through the
`area import` gate (evidence, ids, masking), so it is listed as agent findings (`source: rea`), never mixed into
the built-in checks. Supersedes the earlier "explanation only, no tools" note for the model layer: findings are
allowed, but only as imported, separately marked items in a separate file.

Phases (resume from the first unchecked item):

- [x] 0. Design and this checklist.
- [x] 1. Engine: `area agent status|prompt|context|run`, prompt templates per task (logic, triage, report, fix),
      context folder (masked scan and reports by default, code only with `--include-code`), `start-claude.command`.
- [x] 2. Engine: `agent run` drives `claude -p` (stream-json to progress events, cancel, budget), validates and
      imports into `<scan>.agent.json`; fix task works on a new git branch of a clean source repo and leaves a diff.
- [x] 3. App: Settings switch "Use Claude" (off by default), status of the claude command; result screen card
      "Continue with Claude": task, send-code consent, budget, Run / Open in Claude Code / Copy prompt.
- [x] 4. App: live agent log, cancel, result: imported counts, open the agent result, fix diff and branch,
      summary text for the report task.
- [x] 5. Docs (commands, agents, app, progress events), tests with a fake claude, rebuild and install AREA.app.
