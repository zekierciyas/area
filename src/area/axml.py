"""Minimal Android manifest parser: binary AXML (APK) and plain text XML (AAR)."""
from __future__ import annotations

import struct
from typing import Dict, Iterator, List, Optional
from xml.etree import ElementTree as ET

NO_INDEX = 0xFFFFFFFF
MAX_ATTRS = 512


class Element:
    def __init__(self, tag: str, attrs: Dict[str, str]):
        self.tag = tag
        self.attrs = attrs
        self.children: List["Element"] = []

    def get(self, name: str, default: Optional[str] = None) -> Optional[str]:
        return self.attrs.get(name, default)

    def iter(self, tag: Optional[str] = None) -> Iterator["Element"]:
        if tag is None or self.tag == tag:
            yield self
        for c in self.children:
            yield from c.iter(tag)

    def child(self, tag: str) -> Optional["Element"]:
        for c in self.children:
            if c.tag == tag:
                return c
        return None


def parse_manifest(data: bytes) -> Element:
    if data[:2] == b"\x03\x00":
        return _parse_axml(data)
    return _parse_text(data)


def _local(name: str) -> str:
    return name.rsplit("}", 1)[-1]


def _parse_text(data: bytes) -> Element:
    # Manifests come from untrusted archives: refuse DTDs and entities.
    if b"<!DOCTYPE" in data or b"<!ENTITY" in data:
        raise ValueError("DTD or entity declaration in manifest")

    def conv(node: ET.Element) -> Element:
        e = Element(_local(node.tag), {_local(k): v for k, v in node.attrib.items()})
        e.children = [conv(c) for c in node]
        return e

    try:
        return conv(ET.fromstring(data))
    except ET.ParseError as e:
        raise ValueError("malformed XML manifest: %s" % e)


def _u16(d: bytes, o: int) -> int:
    return struct.unpack_from("<H", d, o)[0]


def _u32(d: bytes, o: int) -> int:
    return struct.unpack_from("<I", d, o)[0]


def _parse_pool(d: bytes, off: int) -> List[str]:
    count = _u32(d, off + 8)
    flags = _u32(d, off + 16)
    strings_start = _u32(d, off + 20)
    utf8 = bool(flags & 0x100)
    base = off + strings_start
    out: List[str] = []
    for i in range(min(count, 200000)):
        p = base + _u32(d, off + 28 + 4 * i)
        if utf8:
            if d[p] & 0x80:
                p += 1
            p += 1
            n = d[p]
            p += 1
            if n & 0x80:
                n = ((n & 0x7F) << 8) | d[p]
                p += 1
            out.append(d[p:p + n].decode("utf-8", "replace"))
        else:
            n = _u16(d, p)
            p += 2
            if n & 0x8000:
                n = ((n & 0x7FFF) << 16) | _u16(d, p)
                p += 2
            out.append(d[p:p + 2 * n].decode("utf-16-le", "replace"))
    return out


def _parse_axml(d: bytes) -> Element:
    strings: List[str] = []

    def s(i: int) -> str:
        return strings[i] if i != NO_INDEX and i < len(strings) else ""

    root: Optional[Element] = None
    stack: List[Element] = []
    try:
        off = _u16(d, 2)
        while off + 8 <= len(d):
            ctype = _u16(d, off)
            size = _u32(d, off + 4)
            if size < 8 or off + size > len(d):
                break
            if ctype == 0x0001:
                strings = _parse_pool(d, off)
            elif ctype == 0x0102:
                name = s(_u32(d, off + 20))
                attr_start = _u16(d, off + 24)
                attr_size = _u16(d, off + 26)
                attr_count = min(_u16(d, off + 28), MAX_ATTRS)
                attrs: Dict[str, str] = {}
                for i in range(attr_count):
                    a = off + 16 + attr_start + i * attr_size
                    aname = s(_u32(d, a + 4))
                    raw = _u32(d, a + 8)
                    dtype = d[a + 15]
                    data = _u32(d, a + 16)
                    if raw != NO_INDEX:
                        val = s(raw)
                    elif dtype == 0x12:
                        val = "true" if data else "false"
                    elif dtype == 0x10:
                        val = str(struct.unpack_from("<i", d, a + 16)[0])
                    elif dtype == 0x01:
                        val = "@%x" % data
                    else:
                        val = str(data)
                    if aname:
                        attrs[aname] = val
                el = Element(name, attrs)
                if stack:
                    stack[-1].children.append(el)
                elif root is None:
                    root = el
                stack.append(el)
            elif ctype == 0x0103 and stack:
                stack.pop()
            off += size
    except (struct.error, IndexError) as e:
        raise ValueError("malformed AXML: %s" % e)
    if root is None:
        raise ValueError("no root element in manifest")
    return root
