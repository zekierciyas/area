"""Minimal DEX reader: the classes a dex file defines.

String matching over dex bytes misses classes in the default package (R8's repackageclasses
turns "Lcom/app/Foo;" into "La;"), so the class list comes from the dex tables instead.
"""
from __future__ import annotations

import struct
from typing import List

MAX_CLASSES = 300000
MAX_STRING = 4096


def _uleb(data: bytes, off: int):
    result, shift = 0, 0
    while True:
        b = data[off]
        off += 1
        result |= (b & 0x7F) << shift
        if not b & 0x80:
            return result, off
        shift += 7
        if shift > 35:
            raise ValueError("bad uleb128")


def is_dex(data: bytes) -> bool:
    return data[:4] == b"dex\n" and data[7:8] == b"\0" and len(data) >= 0x70


def _string_at(data: bytes, str_off: int, str_size: int, idx: int) -> str:
    if idx >= str_size:
        raise ValueError("bad string index")
    data_off, = struct.unpack_from("<I", data, str_off + 4 * idx)
    _, pos = _uleb(data, data_off)
    end = data.index(b"\0", pos, pos + MAX_STRING)
    return data[pos:end].decode("utf-8", "replace")


def source_file_ratio(data: bytes):
    """(classes that keep a real SourceFile name, classes) of a dex file. R8 replaces the name with the
    constant "SourceFile" when it strips the attribute, so that does not count. Raises ValueError."""
    if not is_dex(data):
        raise ValueError("not a dex file")
    try:
        str_size, str_off = struct.unpack_from("<2I", data, 0x38)
        defs_size, defs_off = struct.unpack_from("<2I", data, 0x60)
        if defs_size > MAX_CLASSES or str_size > MAX_CLASSES * 8:
            raise ValueError("dex tables are too large")
        kept, cache = 0, {}
        for i in range(defs_size):
            idx, = struct.unpack_from("<I", data, defs_off + 32 * i + 16)
            if idx == 0xFFFFFFFF:
                continue
            if idx not in cache:
                cache[idx] = _string_at(data, str_off, str_size, idx)
            name = cache[idx]
            if name != "SourceFile" and name.endswith((".java", ".kt")):
                kept += 1
        return kept, defs_size
    except (struct.error, IndexError) as e:
        raise ValueError("malformed dex: %s" % e)


def class_descriptors(data: bytes) -> List[str]:
    """Descriptors such as 'Lcom/a/B;' of the classes defined in the dex. Raises ValueError."""
    if not is_dex(data):
        raise ValueError("not a dex file")
    try:
        str_size, str_off, type_size, type_off, _, _, _, _ = struct.unpack_from("<8I", data, 0x38)
        defs_size, defs_off = struct.unpack_from("<2I", data, 0x60)
        if defs_size > MAX_CLASSES or type_size > MAX_CLASSES * 4 or str_size > MAX_CLASSES * 8:
            raise ValueError("dex tables are too large")
        out: List[str] = []
        for i in range(defs_size):
            class_idx, = struct.unpack_from("<I", data, defs_off + 32 * i)
            if class_idx >= type_size:
                raise ValueError("bad type index")
            desc_idx, = struct.unpack_from("<I", data, type_off + 4 * class_idx)
            if desc_idx >= str_size:
                raise ValueError("bad string index")
            data_off, = struct.unpack_from("<I", data, str_off + 4 * desc_idx)
            _, pos = _uleb(data, data_off)
            end = data.index(b"\0", pos, pos + MAX_STRING)
            out.append(data[pos:end].decode("utf-8", "replace"))
        return out
    except (struct.error, IndexError) as e:
        raise ValueError("malformed dex: %s" % e)
