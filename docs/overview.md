# AREA at a glance

What AREA is for, every way to use it, and what goes in and comes out of each. Commands are in
[commands.md](commands.md); rules in [rules.md](rules.md).

## What problem it solves

Anyone can download your app or open your website and read what ships to them: the code, the keys, the
configuration, the debug switches. AREA reads the same thing an attacker would read, without running it, and tells
you three things:

1. **What can be read or changed** (findings, each with evidence, confidence and a limitation note).
2. **How hard it is overall** (two scores: RE resistance and dependency risk, see [scoring.md](scoring.md)).
3. **What to do about it** (a fix for every finding, configuration for website headers, and a way to prove the fix).

It is defensive and passive: no attack payloads, no exploit steps, no guessing of hidden paths.

## The life of a scan

```mermaid
flowchart TD
  A["Target<br/>APK · AAB · AAR · IPA · dylib · Electron · JS · .NET · https://"] --> B{"area scan<br/>--level"}
  B -->|quick, seconds| C["Built-in static checks<br/>manifest, secrets, obfuscation"]
  B -->|standard, seconds| D["+ every built-in check<br/>+ REA audit, signature, native hardening"]
  B -->|deep, minutes| E["+ JADX code checks, native decompilation<br/>+ optional --osv dependency lookup"]
  C --> F[("scan.json<br/>findings · scores · coverage")]
  D --> F
  E --> F
  F --> G["findings · explain"]
  F --> H["report<br/>developer · executive · reviewer"]
  F --> I["fix · harden"]
  I --> J["new build or deployed site"]
  J --> K["verify · diff"]
  K -->|still open| I
  F --> L["baseline<br/>accept a risk with a reason and expiry"]
```

Everything starts from one file, `scan.json`. Every other command reads it; none changes it.

## Ways to use it

### 1. The terminal

```bash
area scan app.apk                       # asks: permission, level
area findings out/app.apk.area.json     # the list
area fix out/app.apk.area.json          # what to do first
area report out/app.apk.area.json -f pdf --audience executive -o summary.pdf
```

The engine. Every other way below calls these commands.

### 2. A website

```mermaid
flowchart LR
  U["https://your-site"] -->|plain GET: page, same-origin scripts, source maps| S["area scan"]
  S --> R["Header, TLS, cookie, CORS, mixed content,<br/>library and JavaScript findings"]
  R --> H["area harden<br/>nginx · Apache · _headers"]
  H --> D["deploy"]
  D --> V["area verify<br/>checks the live site again"]
```

No crawling, no forms, no login, no payloads, at most 150 files. Only sites you own or may test.

### 3. The desktop app (macOS)

Drop a file or type an address, pick a level, watch the progress, read findings with explain and fix, export
reports, reopen earlier scans in History, and hand a result to an agent or a local model. Details: [app.md](app.md).

### 4. Claude Code: `/area` and `/area-logic-review`

`area skill install` links the skill. `/area` asks its questions as choices and runs the commands for you.
`/area-logic-review` gives AREA's raw output (scan, pack, site copy, decompiled code) to the agent as data; it
follows business flows (login, checkout, coupons, roles) and finds logic flaws a pattern scan cannot see. See
[logic-review.md](logic-review.md) and the worked [example](../examples/logic-review/README.md).

### 5. Any agent CLI or a local model

```mermaid
sequenceDiagram
  participant U as You (CLI or app)
  participant A as area
  participant X as Agent or local model
  U->>A: area agent run scan.json --task triage --agent <id>
  A->>A: task folder: masked scan + reports (+ code only with --include-code)
  A->>X: one task prompt (tools limited per agent; none for local models)
  X-->>A: findings JSON (or a fix on a new git branch)
  A->>A: import check: evidence, ids, masking, confidence cap
  A-->>U: scan.agent.json (the original scan is unchanged)
```

| Task | Result |
|---|---|
| `triage` | each finding confirmed, refuted or given context, with the file and line it rests on |
| `logic` | business logic findings with numbered flow steps |
| `report` | a plain-language summary (English or Turkish) and reviewer notes |
| `fix` | edits on a new git branch, nothing committed, plus `fix.diff` |

`area agent list` shows what is installed: Claude Code, Codex, Gemini CLI, CLIs you add in `agents.json`, and
Ollama, LM Studio or llama.cpp servers. Details: [agents.md](agents.md).

### 6. CI

```mermaid
flowchart LR
  P["push / pull request"] --> B["build the app"]
  B --> C["area ci app.apk --fail-on high --sarif area.sarif"]
  C -->|exit 0| OK["merge"]
  C -->|exit 1| NO["blocked: a finding at or above the gate"]
  C --> S["SARIF to GitHub code scanning"]
```

`area ci` accepts a baseline, so known and accepted risks do not block every build. `area diff old new
--fail-on-regression` blocks only what got worse.

### 7. Packs and evidence

`area pack` saves a scan's reports, evidence, decompiled code and site copy as one folder or zip with a guide for
LLMs, for an audit trail or an offline review. `area evidence` and `area audit-masking` make and check shareable
bundles.

## What it checks

| Target | Examples of what is checked |
|---|---|
| Android | debuggable and backup flags, cleartext traffic, exported components, task hijacking, user CAs, name obfuscation, debugger, root and integrity checks, pinning, shipped keystores; deep: weak crypto, WebView settings, storage, intents, PendingIntents, Zip Slip |
| iOS | ATS, get-task-allow, file sharing, URL schemes, PIE, stack protector, symbols, class name obfuscation, jailbreak and debugger detection, integrity, pinning, Keychain accessibility |
| Electron | node integration, context isolation, sandbox, fuses, IPC handlers that run commands, `shell.openExternal` |
| JavaScript | source maps, readable code, cleartext endpoints, shipped key files, tokens in localStorage, message listeners without an origin check, page data written into HTML |
| .NET | obfuscation, Authenticode and strong-name signing, PDB path leaks, debugger detection, weak crypto, disabled certificate checks, SQL built from strings, unsafe deserializers |
| Secrets (all) | AWS, Google, GitHub and Slack keys, private keys, JWTs, all masked in every output |
| Websites | CSP, HSTS, framing, cookies, CORS, mixed content, TLS version and certificate, outdated libraries, forms over http |

The full list with severities and MASVS controls: [rules.md](rules.md).

## What it does not do

- It does not run the target, log in, send payloads or exploit anything.
- It does not prove a weakness is exploitable; it shows the evidence and how sure it is.
- A clean `quick` scan is not a full audit; the report says what was and was not covered.
- Agents and models suggest; their findings are marked, kept apart and checked before import.
