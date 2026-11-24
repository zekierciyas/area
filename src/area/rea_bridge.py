"""REA availability detection.

REA runs through MCP or its own CLI, which the agent calls. This module only reports whether
REA looks installed, so the skill can offer the deep-analysis workflow. A scan is always
"builtin"; importing REA findings (area import) turns the result into "hybrid".
"""
from __future__ import annotations

import os
import shutil
from typing import Optional


def rea_command() -> Optional[str]:
    """Path of the `rea` command, or None."""
    forced = os.environ.get("AREA_REA")
    if forced == "0":
        return None
    if forced == "1":
        return shutil.which("rea") or "rea"
    return shutil.which("rea") or shutil.which("rea-agents")


def rea_available() -> bool:
    return rea_command() is not None


def analysis_mode() -> str:
    return "builtin"
