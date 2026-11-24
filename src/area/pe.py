"""Minimal PE and .NET metadata reader. Only what the checks need."""
from __future__ import annotations

import struct
from dataclasses import dataclass, field
from typing import Dict, List, Optional

COMIMAGE_FLAGS_ILONLY = 0x1
COMIMAGE_FLAGS_STRONGNAMESIGNED = 0x8
DIR_SECURITY = 4
DIR_CLR = 14


@dataclass
class DotNetImage:
    data: bytes
    ilonly: bool = False
    strong_name_signed: bool = False
    authenticode: bool = False
    names: List[str] = field(default_factory=list)  # #Strings heap
    user_strings: str = ""  # #US heap decoded
    version: str = ""

    def has(self, marker: bytes) -> bool:
        return marker in self.data


def _rva_to_off(sections: List[tuple], rva: int) -> Optional[int]:
    for vaddr, vsize, rawptr, rawsize in sections:
        if vaddr <= rva < vaddr + max(vsize, rawsize):
            return rawptr + (rva - vaddr)
    return None


def parse_dotnet(data: bytes) -> DotNetImage:
    """Parse a managed PE. Raises ValueError for native or malformed files."""
    try:
        if data[:2] != b"MZ":
            raise ValueError("not a PE file")
        pe = struct.unpack_from("<I", data, 0x3C)[0]
        if data[pe:pe + 4] != b"PE\0\0":
            raise ValueError("bad PE signature")
        nsec, = struct.unpack_from("<H", data, pe + 6)
        optsize, = struct.unpack_from("<H", data, pe + 20)
        opt = pe + 24
        magic, = struct.unpack_from("<H", data, opt)
        dirs = opt + (96 if magic == 0x10B else 112 if magic == 0x20B else -1)
        if dirs < opt:
            raise ValueError("unknown optional header")
        sec_off = opt + optsize
        sections = []
        for i in range(min(nsec, 96)):
            o = sec_off + 40 * i
            vsize, vaddr, rawsize, rawptr = struct.unpack_from("<IIII", data, o + 8)
            sections.append((vaddr, vsize, rawptr, rawsize))
        sec_rva, sec_size = struct.unpack_from("<II", data, dirs + 8 * DIR_SECURITY)
        clr_rva, clr_size = struct.unpack_from("<II", data, dirs + 8 * DIR_CLR)
        if not clr_rva:
            raise ValueError("native PE: no CLR header (managed .NET assemblies only)")
        img = DotNetImage(data=data, authenticode=bool(sec_rva and sec_size))
        clr = _rva_to_off(sections, clr_rva)
        if clr is None:
            raise ValueError("bad CLR header rva")
        md_rva, md_size, flags = struct.unpack_from("<III", data, clr + 8)
        sn_rva, sn_size = struct.unpack_from("<II", data, clr + 32)
        img.ilonly = bool(flags & COMIMAGE_FLAGS_ILONLY)
        img.strong_name_signed = bool(flags & COMIMAGE_FLAGS_STRONGNAMESIGNED) and bool(sn_size)
        md = _rva_to_off(sections, md_rva)
        if md is None or struct.unpack_from("<I", data, md)[0] != 0x424A5342:
            raise ValueError("bad metadata root")
        vlen, = struct.unpack_from("<I", data, md + 12)
        img.version = data[md + 16:md + 16 + vlen].split(b"\0", 1)[0].decode("ascii", "replace")
        p = md + 16 + vlen
        nstreams, = struct.unpack_from("<H", data, p + 2)
        p += 4
        heaps: Dict[str, bytes] = {}
        for _ in range(min(nstreams, 16)):
            off, size = struct.unpack_from("<II", data, p)
            end = data.index(b"\0", p + 8)
            name = data[p + 8:end].decode("ascii", "replace")
            p = (end + 1 + 3) & ~3
            heaps[name] = data[md + off:md + off + min(size, 64 * 1024 * 1024)]
        strings = heaps.get("#Strings", b"")
        img.names = [s.decode("utf-8", "replace") for s in strings.split(b"\0") if s]
        us = heaps.get("#US", b"")
        # Entries have arbitrary byte alignment, so decode both phases.
        img.user_strings = (us.decode("utf-16-le", "ignore") + "\n"
                            + us[1:].decode("utf-16-le", "ignore"))
        return img
    except (struct.error, IndexError) as e:
        raise ValueError("malformed PE: %s" % e)
