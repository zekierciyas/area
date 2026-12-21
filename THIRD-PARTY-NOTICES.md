# Third-party notices

area's own code is under the [MIT License](LICENSE). This page lists what area uses from others and under which
terms. None of it changes the license of area's own code.

## The Python engine (`src/area`)

Standard library only: no third-party code is included or installed. Optional extras, installed only if you ask
(`pip install area[android]` and so on): androguard (Apache-2.0), WeasyPrint (BSD-3-Clause), python-docx (MIT).

## Tools `area setup` downloads

They are downloaded from their official sources onto your machine and run as separate programs. area does not
include or redistribute them.

| Tool | License |
|---|---|
| Node.js | MIT (with notices for bundled parts) |
| rea-agents (REA) | MIT |
| JADX | Apache-2.0 |
| jadx-headless-mcp | see its repository |
| Ghidra | Apache-2.0 (some bundled parts under other licenses, listed in its `licenses` folder) |
| Eclipse Temurin JDK | GPL-2.0 with the Classpath Exception |

## The desktop app (`app/`)

The app is built from Tauri and about 380 Rust crates (see `app/src-tauri/Cargo.lock`) plus the Tauri CLI at build
time. Their licenses are permissive: MIT, Apache-2.0, BSD, ISC, Zlib, Unlicense, CC0 and Unicode-3.0 (the ICU
crates), with these exceptions:

- **MPL-2.0**: `cssparser`, `cssparser-macros`, `selectors`, `dtoa-short`, `option-ext`. MPL-2.0 is file-level: it
  covers only those crates' own files. area uses them unmodified; their source is on crates.io.
- `r-efi` is offered under MIT, Apache-2.0 or LGPL-2.1-or-later; area uses it under MIT.

A built AREA.app contains these crates. Whoever distributes the app should ship their license texts with it. To list
them with full texts, run `cargo about generate` (from the `cargo-about` tool) in `app/src-tauri`.

## Other

- OWASP MASVS control ids (for example `MASVS-STORAGE-1`) are referenced by name only.
- The demo apps, examples, icons and report layout are area's own work.
