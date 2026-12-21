"""Helpers shared by platform checks."""
from __future__ import annotations

import re
import zipfile
import zlib
from typing import Callable, Dict, Iterable, List, Optional, Tuple

from ..models import Category, Evidence, Finding, Fix, Severity, UnreadableTarget

MAX_ENTRY = 50 * 1024 * 1024
ZIP_READ_ERRORS = (zipfile.BadZipFile, zlib.error, EOFError, RuntimeError, NotImplementedError,
                   OSError)


def open_zip(path: str) -> zipfile.ZipFile:
    try:
        return zipfile.ZipFile(path)
    except ZIP_READ_ERRORS + (ValueError,) as e:
        raise UnreadableTarget("not a readable zip archive: %s" % e)


def read_zip_entry(z: zipfile.ZipFile, name: str) -> bytes:
    """Read one entry. A damaged, encrypted or unsupported entry makes the target unreadable,
    because a scan that silently skipped it could report a clean result."""
    info = z.getinfo(name)
    if info.file_size > MAX_ENTRY:
        return b""
    try:
        return z.read(info)
    except ZIP_READ_ERRORS as e:
        raise UnreadableTarget("entry %r is damaged or unsupported (%s)" % (name, type(e).__name__))


def make_finding(rule: str, title: str, cat: Category, sev: Severity, file: str, snippet: str,
                 impact: str, fix: str, code: str = "", masvs: Optional[str] = None,
                 effort: str = "M", attacker: str = "hours", conf: float = 0.9,
                 limits: str = "", inconclusive: bool = False) -> Finding:
    return Finding(id=rule, title=title, category=cat, severity=sev,
                   evidence=Evidence(file=file, snippet=snippet, limitations=limits),
                   impact=impact, fix=Fix(summary=fix, code=code), masvs=masvs,
                   effort=effort, attacker_effort=attacker, confidence=conf,
                   inconclusive=inconclusive)


def list_lines(items: Iterable[str], limit: int = 8) -> str:
    items = list(items)
    out = "\n".join(items[:limit])
    return out + ("\n+%d more" % (len(items) - limit) if len(items) > limit else "")


def present(blobs: List[Tuple[str, bytes]], markers: List[bytes]) -> List[str]:
    """Markers found in any blob, sorted."""
    found = set()
    for _, blob in blobs:
        for m in markers:
            if m in blob:
                found.add(m.decode("ascii"))
    return sorted(found)


SECRET_RULES = [
    ("AREA-SECRET-001", "AWS access key ID", rb"AKIA[0-9A-Z]{16}", Severity.HIGH),
    ("AREA-SECRET-002", "Private key material",
     rb"-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----", Severity.CRITICAL),
    ("AREA-SECRET-003", "Slack token", rb"xox[baprs]-[0-9A-Za-z-]{10,}", Severity.HIGH),
    ("AREA-SECRET-004", "GitHub token", rb"gh[pousr]_[A-Za-z0-9]{36,}", Severity.HIGH),
    ("AREA-SECRET-005", "Google API key", rb"AIza[0-9A-Za-z_\-]{35}", Severity.MEDIUM),
    ("AREA-SECRET-006", "JSON Web Token",
     rb"eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}", Severity.MEDIUM),
]

_BINARY_EXT = (".png", ".jpg", ".jpeg", ".webp", ".ttf", ".otf", ".mp3", ".mp4", ".car")


def looks_obfuscated(name: str) -> bool:
    """Name-shape heuristic: very short, non-ASCII, digit-heavy or vowel-poor names."""
    if len(name) <= 2 or any(ord(c) < 32 or ord(c) > 126 for c in name):
        return True
    letters = [c for c in name if c.isalpha()]
    if len(letters) < 3:
        return True
    vowels = sum(1 for c in letters if c.lower() in "aeiou")
    digits = sum(1 for c in name if c.isdigit())
    return not re.search(r"[a-z]{3,}", name) or vowels / len(letters) < 0.2 or digits >= 3


def mask(value: str) -> str:
    """Keep a short prefix so the finding is recognizable. Never the full value."""
    if value.startswith("-----"):
        return value
    return value[:4] + "..." + "*" * 4 + " (%d chars)" % len(value)


def scan_secrets(entries: Iterable[Tuple[str, Callable[[], bytes]]]) -> List[Finding]:
    """entries: (name, lazy reader). Returns one finding per secret rule."""
    hits: Dict[str, List[str]] = {r[0]: [] for r in SECRET_RULES}
    for name, read in entries:
        if name.lower().endswith(_BINARY_EXT):
            continue
        data = read()
        for rule_id, _, pat, _ in SECRET_RULES:
            m = re.search(pat, data)
            if m:
                hits[rule_id].append("%s: %s" % (name, mask(m.group(0).decode("latin-1"))))
    out: List[Finding] = []
    for rule_id, title, _, sev in SECRET_RULES:
        if not hits[rule_id]:
            continue
        out.append(make_finding(
            rule_id, "Hardcoded secret: %s" % title, Category.SECRETS, sev,
            hits[rule_id][0].split(": ", 1)[0], list_lines(hits[rule_id], 5),
            "Anyone who unpacks the app can read this value and reuse it.",
            "Remove the value from the app. Issue short-lived credentials from a backend, "
            "rotate the exposed one, and restrict it by package name and signature.",
            masvs="MASVS-CRYPTO-2", effort="M", attacker="minutes", conf=0.8,
            limits="Pattern match only. The value may be a placeholder or a restricted key."))
    return out
