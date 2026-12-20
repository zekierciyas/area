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

## Claude (optional)

Off by default. Turn it on under Setup → Claude; it needs Claude Code installed and signed in on this Mac. Then the
scan screen offers "Continue with Claude after the scan" (check the findings, logic review or summary), and every
result has a "Continue with Claude" card: choose the task, whether the code may be shared, a source repository for
fixes, then Run (live log, Cancel), Open in Claude Code (a Terminal session that asks before each tool use) or Copy
prompt. The card says what is sent before anything is. Claude's findings are kept in a separate result; the banner
switches between the plain scan and the scan with Claude's findings. How it works: [agents.md](agents.md).

## Saving reports and analysis packs

Both buttons open a save dialog, so you choose where the file goes. The analysis pack is a zip or a folder made by
`area pack`: the scan, developer and reviewer reports, REA evidence, the decompiled Java from JADX, the pseudo code
from Ghidra, the native binaries (off by default) and the downloaded copy of a scanned website. `MANIFEST.md` lists
every file with its SHA-256 and `FOR_LLM.md` tells an LLM how to use the pack. The scan and reports are masked; the
code, pseudo code, binaries and site copy are not, so keep a pack private. The app keeps each scan's tool output
next to the saved scan, so a pack can also be made from History.
