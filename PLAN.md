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
