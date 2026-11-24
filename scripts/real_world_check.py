#!/usr/bin/env python3
"""Run area's file-format parsers over real files and report anything that is not a clean
parse or a clean rejection. Parser only: nothing is scanned, so no authorization is involved.

Usage: PYTHONPATH=src python3 scripts/real_world_check.py <file or directory> ...
Exit code 1 if any parser raised something other than ValueError.
"""
import os
import sys
import zipfile
from collections import Counter

from area.asar import Asar
from area.axml import parse_manifest
from area.macho import is_macho, parse_macho
from area.pe import parse_dotnet

MAX_BYTES = 200 * 1024 * 1024


def check_file(path: str) -> str:
    ext = os.path.splitext(path)[1].lower()
    if ext == ".asar":
        a = Asar(path)
        for name in a.names()[:5000]:
            a.read(name)
        return "asar"
    with open(path, "rb") as f:
        data = f.read(MAX_BYTES)
    if ext in (".dll", ".exe") and data[:2] == b"MZ":
        parse_dotnet(data)
        return "dotnet"
    if is_macho(data):
        parse_macho(data)
        return "macho"
    if ext in (".apk", ".aar", ".zip", ".jar", ".ipa") and data[:2] == b"PK":
        with zipfile.ZipFile(path) as z:
            if "AndroidManifest.xml" in z.namelist():
                parse_manifest(z.read("AndroidManifest.xml"))
                return "manifest"
        return "zip"
    return "skipped"


def main(paths):
    files = []
    for p in paths:
        if os.path.isdir(p):
            files += [os.path.join(b, f) for b, _, fs in os.walk(p) for f in sorted(fs)]
        else:
            files.append(p)
    counts, bad = Counter(), []
    for fp in files:
        try:
            counts[check_file(fp)] += 1
        except ValueError:
            counts["rejected"] += 1
        except (OSError, zipfile.BadZipFile):
            counts["unreadable"] += 1
        except Exception as e:  # noqa: BLE001
            bad.append((fp, type(e).__name__, str(e)))
    print(dict(counts))
    for fp, kind, msg in bad:
        print("UNEXPECTED %s: %s: %s" % (fp, kind, msg))
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]) if len(sys.argv) > 1 else print(__doc__) or 2)
