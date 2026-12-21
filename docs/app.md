# Desktop app (macOS, early)

`app/` holds a Tauri app that runs the same engine as the command line. It has no analysis logic.

```bash
cd app && npm install && npm run dev      # development window
cd app && npx tauri build --bundles app   # AREA.app in src-tauri/target/release/bundle/macos
```

It needs Rust to build and the `area` command to run. On first start, if `area` is missing, the app asks for
a folder and installs it from GitHub with `git clone` and `python3 install.py`.

The first screen is Setup when `area` is missing. The download address is fixed in the app
(`https://github.com/zekierciyas/area.git`); it fails while the repository is private, and you can then point the app
to an `area` command you installed yourself. Scans are saved in
`~/Library/Application Support/dev.area.app/scans` and listed under History.

What it does: scan a file, a folder or a website address at any level, watch the steps, read the findings with
explain and fix steps, export a report, and open earlier reports. Event format: `schemas/progress-events.md`.

## Walkthrough

The screens below show a standard scan of the demo shop in
[examples/logic-review](../examples/logic-review/README.md), followed by a logic review from an agent.

**1. New scan.** Drop a file or folder, choose one, or type a website address. Pick a level: quick (static only),
standard (built-in checks and REA) or deep (adds decompiled code checks). Tick "Continue with an agent" to hand
the result to an agent when the scan ends. Confirm that you may test the target, then Start scan.

![New scan screen](images/app-scan.png)

**2. Scanning.** Every step and check is printed as it runs; warnings are shown in amber. Cancel stops the scan.

![A scan in progress](images/app-progress.png)

**3. Result.** The two scores, a count per severity and the findings. Click a finding for where it is, the
evidence, why it matters and the fix; "explain" and "fix steps" show more. The banner switches between the plain
scan and the scan with an agent's findings (marked `REA-...`).

![A result with its findings](images/app-result.png)

**4. Continue with an agent.** Pick the agent or local model, the task and whether the code may be shared. The card
says what is sent and where before anything is. Run shows the agent's steps live; its findings land in a separate
result. Below it, save a report (format and audience) or an analysis pack.

![The agent card after a logic review](images/app-agent.png)

**5. Setup.** Every agent CLI and local model server area knows, whether it is ready, what it may do and how to
make it ready. Connect a local model server on another port or another machine of your local network.

![Setup screen](images/app-setup.png)

History lists every saved scan with its grade; open one to read it again or export a new report.

## Agents and local models (optional)

Setup lists every agent CLI (Claude Code, Codex, Gemini CLI, ones added in `agents.json`) and local model server
(Ollama, LM Studio, llama.cpp) area knows, whether each is ready, what it may do and, when it is not ready, what to
install or start; "Look again" refreshes it. Under "Local model server", enter the address of a server on another
port or another machine of your local network and press Connect; it then appears in the agent list.
Every result has a "Continue with an agent" card: pick the agent and the model (agents that are not ready are listed
too, with what they need), the task (check the findings, logic
review, summary, fixes), whether the code may be shared and a source repository for fixes, then Run (live log,
Cancel), Open in Claude Code (a Terminal session that asks before each tool use), Copy prompt or Save task folder.
The card says what is sent and where before anything is: to the agent's provider, or only to the local model.
Tasks an agent cannot do are greyed out. Its findings are kept in a separate result; the banner switches between
the plain scan and the scan with the agent's findings. "Continue with an agent after the scan" on the scan screen
starts the chosen agent when the scan ends. How it works: [agents.md](agents.md).

## Saving reports and analysis packs

Both buttons open a save dialog, so you choose where the file goes. The analysis pack is a zip or a folder made by
`area pack`: the scan, developer and reviewer reports, REA evidence, the decompiled Java from JADX, the pseudo code
from Ghidra, the native binaries (off by default) and the downloaded copy of a scanned website. `MANIFEST.md` lists
every file with its SHA-256 and `FOR_LLM.md` tells an LLM how to use the pack. The scan and reports are masked; the
code, pseudo code, binaries and site copy are not, so keep a pack private. The app keeps each scan's tool output
next to the saved scan, so a pack can also be made from History.
