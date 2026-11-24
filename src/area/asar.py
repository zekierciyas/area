"""Read-only Electron ASAR archive reader."""
from __future__ import annotations

import json
import struct
from typing import Any, Dict, List, Tuple

MAX_HEADER = 64 * 1024 * 1024
MAX_FILE = 20 * 1024 * 1024


class Asar:
    def __init__(self, path: str):
        self.path = path
        with open(path, "rb") as f:
            head = f.read(16)
            if len(head) < 16:
                raise ValueError("truncated asar")
            _, header_size, _, json_len = struct.unpack("<4I", head)
            if json_len == 0 or json_len > MAX_HEADER or json_len > header_size:
                raise ValueError("bad asar header")
            raw = f.read(json_len)
        if len(raw) != json_len:
            raise ValueError("truncated asar header")
        self.base = 8 + header_size
        try:
            self.header: Dict[str, Any] = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as e:
            raise ValueError("bad asar header json: %s" % e)
        self._files: Dict[str, Dict[str, Any]] = {}
        self._walk(self.header.get("files", {}), "")

    def _walk(self, node: Dict[str, Any], prefix: str, depth: int = 0) -> None:
        if depth > 64:
            return
        for name, meta in sorted(node.items()):
            if not isinstance(meta, dict):
                continue
            full = prefix + name
            if "files" in meta:
                self._walk(meta["files"], full + "/", depth + 1)
            elif "offset" in meta and not meta.get("unpacked") and "link" not in meta:
                self._files[full] = meta

    def names(self) -> List[str]:
        return sorted(self._files)

    def read(self, name: str) -> bytes:
        meta = self._files[name]
        size = int(meta.get("size", 0))
        if size > MAX_FILE or size < 0:
            return b""
        with open(self.path, "rb") as f:
            f.seek(self.base + int(meta["offset"]))
            return f.read(size)

    def entries(self) -> List[Tuple[str, Any]]:
        return [(n, (lambda n=n: self.read(n))) for n in self.names()]
