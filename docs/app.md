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
