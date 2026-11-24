"""Masking audit: find unmasked secrets in reports, scans and bundles.

It reuses the secret patterns of the checks. A masked value (AKIA...**** (20 chars)) does not
match them, a full value does. Secrets without a known shape cannot be found this way.
"""
from __future__ import annotations

import io
import os
import re
import zipfile
from dataclasses import dataclass
from typing import Iterable, List

from .checks.common import SECRET_RULES, mask

MAX_MEMBER = 50 * 1024 * 1024
MAX_MEMBERS = 5000
MAX_DEPTH = 2
PER_RULE = 3

# Private key findings quote the BEGIN line on purpose. Only key bodies count as a leak.
_KEY_BODY = rb"-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----\s*[A-Za-z0-9+/=\r\n]{40,}"
RULES = [(rid, title, _KEY_BODY if rid == "AREA-SECRET-002" else pat)
         for rid, title, pat, _ in SECRET_RULES]


@dataclass
class Leak:
    where: str
    rule_id: str
    title: str
    masked: str

    def __str__(self) -> str:
        return "%s: %s (%s) %s" % (self.where, self.title, self.rule_id, self.masked)


class MaskingError(Exception):
    def __init__(self, leaks: List[Leak]):
        super().__init__("unmasked secret found: " + "; ".join(str(x) for x in leaks[:3]))
        self.leaks = leaks


def audit_bytes(name: str, data: bytes, depth: int = 0) -> List[Leak]:
    leaks: List[Leak] = []
    if data[:2] == b"PK" and depth < MAX_DEPTH:
        try:
            with zipfile.ZipFile(io.BytesIO(data)) as z:
                infos = z.infolist()[:MAX_MEMBERS]
                for info in infos:
                    if info.is_dir() or info.file_size > MAX_MEMBER:
                        continue
                    leaks.extend(audit_bytes("%s!%s" % (name, info.filename), z.read(info),
                                             depth + 1))
            return leaks
        except zipfile.BadZipFile:
            pass
    for rid, title, pat in RULES:
        for i, m in enumerate(re.finditer(pat, data)):
            if i >= PER_RULE:
                break
            leaks.append(Leak(name, rid, title, mask(m.group(0).decode("latin-1")[:80])))
    return leaks


def audit_paths(paths: Iterable[str]) -> List[Leak]:
    leaks: List[Leak] = []
    for p in paths:
        if os.path.isdir(p):
            files = [os.path.join(b, f) for b, _, fs in os.walk(p) for f in sorted(fs)]
        else:
            files = [p]
        for fp in files:
            with open(fp, "rb") as f:
                leaks.extend(audit_bytes(fp, f.read(MAX_MEMBER)))
    return leaks


def assert_clean(name: str, data: bytes) -> None:
    leaks = audit_bytes(name, data)
    if leaks:
        raise MaskingError(leaks)
