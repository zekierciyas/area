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
    blob_strings: str = ""  # #Blob heap decoded: field constants (`const string X = "..."`) live here
    defined_names: List[str] = field(default_factory=list)  # names the assembly itself declares (not references)
    version: str = ""

    def has(self, marker: bytes) -> bool:
        return marker in self.data


def _heap_entries(heap: bytes, drop: int) -> List[str]:
    """Entries of a #US or #Blob heap. Each starts with a compressed length; the text is UTF-16 and `drop`
    trailing bytes (the #US flag byte) are not part of it. Entries sit at arbitrary byte offsets, so the
    length prefixes have to be followed, not guessed."""
    out: List[str] = []
    p = 1
    while 0 < p < len(heap):
        b = heap[p]
        if b < 0x80:
            n, size = b, 1
        elif b < 0xC0 and p + 1 < len(heap):
            n, size = ((b & 0x3F) << 8) | heap[p + 1], 2
        elif p + 3 < len(heap):
            n, size = ((b & 0x1F) << 24) | (heap[p + 1] << 16) | (heap[p + 2] << 8) | heap[p + 3], 4
        else:
            break
        body = heap[p + size: p + size + n - drop if n >= drop else p + size]
        if body:
            out.append(body.decode("utf-16-le", "ignore"))
        p += size + n
        if n == 0:
            continue
    return out


def _coded(counts: List[int], tables: tuple, bits: int) -> int:
    """Size in bytes of a coded index: 2, or 4 when a target table is too big for the free bits."""
    return 4 if max((counts[t] for t in tables), default=0) >= (1 << (16 - bits)) else 2


def _defined_names(heaps: Dict[str, bytes]) -> List[str]:
    """Names of the types, fields, methods and parameters the assembly declares, read from the metadata
    tables. The #Strings heap also holds the names of everything the assembly only references (System.*),
    which stay readable in an obfuscated assembly, so the heap alone says little about obfuscation. Returns
    an empty list when the tables cannot be read."""
    try:
        t = heaps.get("#~") or heaps.get("#-") or b""
        strings = heaps.get("#Strings", b"")
        if len(t) < 24:
            return []
        heapsizes = t[6]
        valid, = struct.unpack_from("<Q", t, 8)
        p = 24
        counts = [0] * 64
        for i in range(64):
            if valid >> i & 1:
                counts[i], = struct.unpack_from("<I", t, p)
                p += 4
        s = 4 if heapsizes & 1 else 2      # #Strings index
        g = 4 if heapsizes & 2 else 2      # #GUID index
        b = 4 if heapsizes & 4 else 2      # #Blob index

        def idx(table: int) -> int:
            return 4 if counts[table] >= 65536 else 2
        res_scope = _coded(counts, (0x00, 0x1A, 0x23, 0x01), 2)       # Module, ModuleRef, AssemblyRef, TypeRef
        type_def_or_ref = _coded(counts, (0x02, 0x01, 0x1B), 2)
        sizes = {
            0x00: 2 + s + g * 3,                                         # Module
            0x01: res_scope + s + s,                                     # TypeRef
            0x02: 4 + s + s + type_def_or_ref + idx(0x04) + idx(0x06),   # TypeDef
            0x03: idx(0x04),                                             # FieldPtr
            0x04: 2 + s + b,                                             # Field
            0x05: idx(0x06),                                             # MethodPtr
            0x06: 4 + 2 + 2 + s + b + idx(0x08),                         # MethodDef
            0x07: idx(0x08),                                             # ParamPtr
            0x08: 2 + 2 + s,                                             # Param
        }
        offsets, off = {}, p
        for table in range(0x09):
            offsets[table] = off
            off += sizes[table] * counts[table]
        names_at = {0x02: 4, 0x04: 2, 0x06: 8, 0x08: 4}                  # byte offset of the Name column
        out: List[str] = []
        for table, col in names_at.items():
            for row in range(counts[table]):
                o = offsets[table] + row * sizes[table] + col
                ref, = struct.unpack_from("<I" if s == 4 else "<H", t, o)
                end = strings.find(b"\0", ref)
                name = strings[ref:end if end >= 0 else None].decode("utf-8", "replace")
                if name and name not in (".ctor", ".cctor", "<Module>") and not name.startswith("<"):
                    out.append(name)
        return out
    except (struct.error, IndexError, KeyError):
        return []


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
        img.user_strings = "\n".join(_heap_entries(heaps.get("#US", b""), 1))
        img.defined_names = _defined_names(heaps)
        img.blob_strings = "\n".join(_heap_entries(heaps.get("#Blob", b""), 0))
        return img
    except (struct.error, IndexError) as e:
        raise ValueError("malformed PE: %s" % e)
