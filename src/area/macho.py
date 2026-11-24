"""Minimal Mach-O reader (64-bit little-endian slices, fat binaries) for hardening checks."""
from __future__ import annotations

import plistlib
import re
import struct
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

MH_MAGIC_64 = 0xFEEDFACF
FAT_MAGIC = 0xCAFEBABE
CPU_TYPE_ARM64 = 0x0100000C
MH_PIE = 0x200000
MH_EXECUTE, MH_DYLIB = 2, 6

LC_SYMTAB = 0x2
LC_DYSYMTAB = 0xB
LC_SEGMENT_64 = 0x19
LC_ENCRYPTION_INFO = 0x21
LC_ENCRYPTION_INFO_64 = 0x2C
MAX_LOAD_COMMANDS = 4096


@dataclass
class MachO:
    data: bytes  # the selected slice
    filetype: int = 0
    flags: int = 0
    cryptid: Optional[int] = None
    nsyms: int = 0
    nlocalsym: Optional[int] = None
    class_names: List[str] = field(default_factory=list)
    _classname_loc: Optional[tuple] = None

    @property
    def pie(self) -> bool:
        return bool(self.flags & MH_PIE)

    @property
    def encrypted(self) -> bool:
        return self.cryptid == 1

    def has(self, marker: bytes) -> bool:
        return marker in self.data

    def entitlements(self) -> Dict[str, Any]:
        """Entitlements from embedded XML plists (code signature blob)."""
        for m in re.finditer(rb"<\?xml.{0,100000}?</plist>", self.data, re.DOTALL):
            if b"<key>" not in m.group(0) or b"<!ENTITY" in m.group(0):
                continue
            try:
                d = plistlib.loads(m.group(0))
            except Exception:
                continue
            if isinstance(d, dict):
                return d
        return {}


def is_macho(data: bytes) -> bool:
    if len(data) < 8:
        return False
    magic = struct.unpack_from("<I", data, 0)[0]
    return magic == MH_MAGIC_64 or struct.unpack_from(">I", data, 0)[0] == FAT_MAGIC


def _select_slice(data: bytes) -> bytes:
    if struct.unpack_from(">I", data, 0)[0] != FAT_MAGIC:
        return data
    n = struct.unpack_from(">I", data, 4)[0]
    best = None
    for i in range(min(n, 8)):
        cputype, _, off, size, _ = struct.unpack_from(">IIIII", data, 8 + 20 * i)
        if best is None or cputype == CPU_TYPE_ARM64:
            best = (off, size)
        if cputype == CPU_TYPE_ARM64:
            break
    if best is None:
        raise ValueError("empty fat binary")
    return data[best[0]:best[0] + best[1]]


def parse_macho(data: bytes) -> MachO:
    try:
        return _parse_macho(data)
    except struct.error as e:
        raise ValueError("malformed Mach-O: %s" % e)


def _parse_macho(data: bytes) -> MachO:
    sl = _select_slice(data)
    if len(sl) < 32 or struct.unpack_from("<I", sl, 0)[0] != MH_MAGIC_64:
        raise ValueError("not a 64-bit Mach-O slice")
    _, _, _, filetype, ncmds, _, flags, _ = struct.unpack_from("<8I", sl, 0)
    m = MachO(data=sl, filetype=filetype, flags=flags)
    off = 32
    try:
        for _ in range(min(ncmds, MAX_LOAD_COMMANDS)):
            cmd, size = struct.unpack_from("<II", sl, off)
            if size < 8 or off + size > len(sl):
                break
            if cmd in (LC_ENCRYPTION_INFO, LC_ENCRYPTION_INFO_64):
                m.cryptid = struct.unpack_from("<I", sl, off + 16)[0]
            elif cmd == LC_SYMTAB:
                m.nsyms = struct.unpack_from("<I", sl, off + 12)[0]
            elif cmd == LC_DYSYMTAB:
                m.nlocalsym = struct.unpack_from("<I", sl, off + 12)[0]
            elif cmd == LC_SEGMENT_64:
                _read_segment(sl, off, m)
            off += size
    except struct.error as e:
        raise ValueError("malformed Mach-O: %s" % e)
    if m._classname_loc and not m.encrypted:
        o, n = m._classname_loc
        blob = sl[o:o + min(n, 8 * 1024 * 1024)]
        m.class_names = [c.decode("ascii", "replace") for c in blob.split(b"\0") if c]
    return m


def _read_segment(sl: bytes, off: int, m: MachO) -> None:
    nsects = struct.unpack_from("<I", sl, off + 64)[0]
    for i in range(min(nsects, 256)):
        s = off + 72 + 80 * i
        sectname = sl[s:s + 16].split(b"\0", 1)[0]
        segname = sl[s + 16:s + 32].split(b"\0", 1)[0]
        size = struct.unpack_from("<Q", sl, s + 40)[0]
        offset = struct.unpack_from("<I", sl, s + 48)[0]
        if sectname == b"__objc_classname" and segname == b"__TEXT":
            m._classname_loc = (offset, size)
