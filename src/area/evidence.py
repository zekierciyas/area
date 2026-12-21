"""Evidence bundles: a zip with the scan, a report and one file per finding, plus a hash manifest.

The bundle holds masked evidence only, never files from the target. The manifest makes later
edits visible, but it is not a signature. Record the manifest hash somewhere separate (a ticket,
a commit message) to protect against replacement of the whole bundle.
"""
from __future__ import annotations

import hashlib
import io
import json
import re
import zipfile
from typing import Any, Dict, List, Tuple

from . import __version__
from .audit import assert_clean
from .report import render_markdown

BUNDLE_VERSION = 1
MANIFEST = "MANIFEST.json"
MAX_MEMBER = 50 * 1024 * 1024
MAX_MEMBERS = 5000

README = """\
area evidence bundle

scan.json      full scan result
report.md      the report as Markdown
evidence/      one file per finding: the masked evidence and its identifiers
MANIFEST.json  SHA-256 of every other file, plus target identity

Verify with: python3 -m area evidence verify <bundle.zip>
The manifest detects edits to single files. It is not a signature.
"""


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _safe(text: str) -> str:
    return re.sub(r"[^A-Za-z0-9_.-]", "_", text)[:80]


def _evidence_files(scan: Dict[str, Any]) -> Dict[str, bytes]:
    out: Dict[str, bytes] = {}
    for f in scan["findings"]:
        ev = f["evidence"]
        base = "evidence/%s/%s-%s" % (_safe(f["id"]), _safe(f["category"]), _safe(ev["id"]))
        path, n = base + ".json", 1
        while path in out:
            n += 1
            path = "%s-%d.json" % (base, n)
        doc = {"finding_id": f["id"], "title": f["title"], "category": f["category"],
               "severity": f["severity"], "source": f.get("source", "area"),
               "confidence": f["confidence"], "inconclusive": f.get("inconclusive", False),
               "evidence": ev}
        out[path] = (json.dumps(doc, indent=2, ensure_ascii=False, sort_keys=True) + "\n").encode()
    return out


def create_bundle(scan: Dict[str, Any]) -> Tuple[bytes, str]:
    """Return (zip bytes, manifest sha256). Raises MaskingError if a secret would be written."""
    files: Dict[str, bytes] = {
        "scan.json": (json.dumps(scan, indent=2, ensure_ascii=False) + "\n").encode(),
        "report.md": render_markdown(scan).encode(),
        "README.txt": README.encode(),
    }
    files.update(_evidence_files(scan))
    for name, data in files.items():
        assert_clean(name, data)
    prov = scan["provenance"]
    manifest = {
        "bundle_version": BUNDLE_VERSION,
        "tool": "area %s" % __version__,
        "artifact": {"name": prov["artifact_name"], "sha256": prov["artifact_sha256"],
                     "kind": prov["kind"]},
        "scan_timestamp": prov["scan_timestamp"],
        "findings": len(scan["findings"]),
        "files": [{"path": p, "sha256": _sha(d), "bytes": len(d)} for p, d in sorted(files.items())],
    }
    mbytes = (json.dumps(manifest, indent=2, sort_keys=True) + "\n").encode()
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        for name, data in sorted(files.items()) + [(MANIFEST, mbytes)]:
            info = zipfile.ZipInfo(name, date_time=(1980, 1, 1, 0, 0, 0))
            info.compress_type = zipfile.ZIP_DEFLATED
            z.writestr(info, data)
    return buf.getvalue(), _sha(mbytes)


def verify_bundle(data: bytes) -> Tuple[List[str], str]:
    """Return (problems, manifest sha256). No problems means the bundle is consistent."""
    problems: List[str] = []
    try:
        z = zipfile.ZipFile(io.BytesIO(data))
    except zipfile.BadZipFile:
        return ["not a zip file"], ""
    with z:
        infos = z.infolist()
        if len(infos) > MAX_MEMBERS:
            return ["too many files"], ""
        names = [i.filename for i in infos]
        if len(set(names)) != len(names):
            problems.append("duplicate file names in the archive")
        for n in names:
            if n.startswith("/") or ".." in n.split("/") or "\\" in n:
                problems.append("unsafe path: %s" % n)
        if MANIFEST not in names:
            return problems + ["MANIFEST.json is missing"], ""
        if any(i.file_size > MAX_MEMBER for i in infos):
            return problems + ["a file is too large"], ""
        mbytes = z.read(MANIFEST)
        try:
            manifest = json.loads(mbytes)
            listed = {e["path"]: e for e in manifest["files"]}
        except (ValueError, KeyError, TypeError):
            return problems + ["MANIFEST.json is not valid"], _sha(mbytes)
        if manifest.get("bundle_version") != BUNDLE_VERSION:
            problems.append("unsupported bundle version")
        for path, e in sorted(listed.items()):
            if path not in names:
                problems.append("missing: %s" % path)
                continue
            body = z.read(path)
            if _sha(body) != e.get("sha256") or len(body) != e.get("bytes"):
                problems.append("modified: %s" % path)
        for n in names:
            if n != MANIFEST and n not in listed:
                problems.append("not in manifest: %s" % n)
        if "scan.json" in names and not problems:
            try:
                scan = json.loads(z.read("scan.json"))
                if scan["provenance"]["artifact_sha256"] != manifest["artifact"]["sha256"]:
                    problems.append("manifest target hash differs from scan.json")
                if len(scan["findings"]) != manifest.get("findings"):
                    problems.append("finding count differs from the manifest")
                ev = [n for n in names if n.startswith("evidence/")]
                if len(ev) != len(scan["findings"]):
                    problems.append("evidence files do not match the findings")
            except (ValueError, KeyError, TypeError):
                problems.append("scan.json is not valid")
    return problems, _sha(mbytes)
