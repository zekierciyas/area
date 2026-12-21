#!/usr/bin/env python3
"""Release notes for one version, taken from CHANGELOG.md.

    python3 scripts/release_notes.py 0.3.0 > notes.md

Prints the section whose heading starts with `## 0.3.0` (or `## v0.3.0`), then a note about the unsigned
macOS app. Exits 1 when CHANGELOG.md has no such section, so a release cannot go out without its notes.
The release workflow puts this text above the notes GitHub generates from merged pull requests.
"""
from __future__ import annotations

import os
import re
import sys
from typing import List, Optional

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
APP_NOTE = "The macOS app is not signed: right-click AREA.app and choose Open the first time."


def section(changelog: str, version: str) -> Optional[str]:
    """The body of the `## <version>` section, or None when there is none or it is empty."""
    head = re.compile(r"^## v?%s(\s|$)" % re.escape(version))
    lines: List[str] = []
    inside = False
    for line in changelog.splitlines():
        if line.startswith("## "):
            if inside:
                break
            inside = bool(head.match(line))
            continue
        if inside:
            lines.append(line)
    body = "\n".join(lines).strip()
    return body or None


def main(argv: List[str]) -> int:
    if len(argv) != 1:
        print(__doc__.strip(), file=sys.stderr)
        return 2
    version = argv[0][1:] if argv[0].startswith("v") else argv[0]
    with open(os.path.join(ROOT, "CHANGELOG.md"), encoding="utf-8") as f:
        body = section(f.read(), version)
    if body is None:
        print("CHANGELOG.md has no '## %s' section with notes: move the Unreleased items under it" % version,
              file=sys.stderr)
        return 1
    print(body + "\n\n" + APP_NOTE)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
