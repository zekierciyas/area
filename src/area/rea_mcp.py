"""A small MCP stdio client for REA (`rea --mcp`).

area starts REA's MCP server as a child process, speaks newline-delimited JSON-RPC to it, and calls
its tools. Nothing here needs an agent: the scan runs REA in the background by itself. If the server
cannot start or a call fails, the caller falls back to the `rea` command line.
"""
from __future__ import annotations

import json
import os
import queue
import subprocess
import threading
import time
from typing import Any, Callable, Dict, List, Optional

from .rea_bridge import tool_env
from .toolchain import REA_VERSION

PROTOCOL = "2024-11-05"
Out = Callable[[str], None]


class McpError(Exception):
    pass


class ReaVersionError(McpError):
    """REA runs, but not at the version area is built and tested for."""


class McpTimeout(McpError):
    """A call used up its time budget. REA was told to cancel it."""


def format_rea_log(line: str) -> str:
    """REA logs one JSON object per line on stderr. Turn the useful ones into a short line and drop
    the rest. Lines that are not JSON pass through."""
    if not line.startswith("{"):
        return line
    try:
        d = json.loads(line)
    except ValueError:
        return line
    if not isinstance(d, dict):
        return line
    tool, level = d.get("tool"), d.get("level", 30)
    if tool and "durationMs" in d:
        status = d.get("status", "ok")
        return "%s: %s (%d ms)" % (tool, status, round(float(d["durationMs"])))
    if isinstance(level, int) and level >= 40 and d.get("msg"):
        return str(d["msg"])
    return ""


def tool_name(command: str) -> str:
    """REA's CLI command `audit-release-exposure` is the MCP tool `audit_release_exposure`."""
    return command.replace("-", "_")


class McpSession:
    """One `rea --mcp` process. Use as a context manager."""

    def __init__(self, rea: str, out: Optional[Out] = None, prefix: str = "rea: ",
                 start_timeout: float = 30.0, enforce_version: bool = True):
        self.rea = rea
        self.out = out or (lambda s: None)
        self.prefix = prefix
        self.start_timeout = start_timeout
        self.enforce_version = enforce_version
        self.proc: Optional[subprocess.Popen] = None
        self._lines: "queue.Queue[Optional[str]]" = queue.Queue()
        self._next = 0
        self.server_version = ""

    def __enter__(self) -> "McpSession":
        self.start()
        return self

    def __exit__(self, *exc: Any) -> None:
        self.close()

    def start(self) -> None:
        try:
            self.proc = subprocess.Popen([self.rea, "--mcp"], stdin=subprocess.PIPE,
                                         stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
                                         bufsize=1, env=tool_env())
        except OSError as e:
            raise McpError("cannot start REA MCP server: %s" % e)
        threading.Thread(target=self._read_stdout, daemon=True).start()
        threading.Thread(target=self._read_stderr, daemon=True).start()
        res = self._request("initialize", {"protocolVersion": PROTOCOL, "capabilities": {},
                                           "clientInfo": {"name": "area", "version": "1"}},
                            self.start_timeout)
        self.server_version = str((res.get("serverInfo") or {}).get("version") or "")
        if self.enforce_version and self.server_version != REA_VERSION \
                and not os.environ.get("AREA_ALLOW_REA_VERSION"):
            self.close()
            raise ReaVersionError(
                "REA %s is running, but area is built for REA %s only (tool arguments and evidence "
                "shapes can differ between versions). Run `area setup` to install the pinned version."
                % (self.server_version or "of unknown version", REA_VERSION))
        self._send({"jsonrpc": "2.0", "method": "notifications/initialized"})

    def close(self) -> None:
        p = self.proc
        if p is None:
            return
        self.proc = None
        try:
            if p.stdin:
                p.stdin.close()
        except OSError:
            pass
        try:
            p.wait(timeout=3)
        except subprocess.TimeoutExpired:
            p.kill()
            p.wait()
        for pipe in (p.stdout, p.stderr):
            try:
                if pipe:
                    pipe.close()
            except OSError:
                pass

    def _read_stdout(self) -> None:
        assert self.proc is not None and self.proc.stdout is not None
        for line in self.proc.stdout:
            self._lines.put(line)
        self._lines.put(None)

    def _read_stderr(self) -> None:
        assert self.proc is not None and self.proc.stderr is not None
        for line in self.proc.stderr:
            line = format_rea_log(line.rstrip())
            if line:
                self.out("  %s%s" % (self.prefix, line[:300]))

    def _send(self, msg: Dict[str, Any]) -> None:
        if self.proc is None or self.proc.stdin is None:
            raise McpError("REA MCP server is not running")
        try:
            self.proc.stdin.write(json.dumps(msg) + "\n")
            self.proc.stdin.flush()
        except OSError as e:
            raise McpError("REA MCP server closed the connection: %s" % e)

    def _request(self, method: str, params: Dict[str, Any], timeout: float,
                 heartbeat: float = 10.0, label: str = "") -> Dict[str, Any]:
        self._next += 1
        rid = self._next
        self._send({"jsonrpc": "2.0", "id": rid, "method": method, "params": params})
        start = time.time()
        deadline = start + timeout
        last = start
        while True:
            now = time.time()
            if now >= deadline:
                try:
                    self._send({"jsonrpc": "2.0", "method": "notifications/cancelled",
                                "params": {"requestId": rid, "reason": "area time budget"}})
                except McpError:
                    pass
                raise McpTimeout("%s timed out after %ds" % (method, timeout))
            try:
                line = self._lines.get(timeout=min(1.0, deadline - now))
            except queue.Empty:
                if label and time.time() - last >= heartbeat:
                    self.out("  %s%s... still running (%ds)" % (self.prefix, label, time.time() - start))
                    last = time.time()
                continue
            if line is None:
                raise McpError("REA MCP server exited")
            try:
                msg = json.loads(line)
            except ValueError:
                continue
            if msg.get("id") != rid:
                continue
            if "error" in msg:
                raise McpError(str(msg["error"].get("message", msg["error"]))[:300])
            return msg.get("result", {})

    def tools(self) -> List[str]:
        return [t["name"] for t in self._request("tools/list", {}, 30).get("tools", [])]

    def call(self, command: str, arguments: Dict[str, Any], timeout: float = 900.0) -> Dict[str, Any]:
        """Call the tool for a REA command. Returns REA's evidence document."""
        name = tool_name(command)
        res = self._request("tools/call", {"name": name, "arguments": arguments}, timeout,
                            label=command)
        if res.get("isError"):
            text = " ".join(c.get("text", "") for c in res.get("content", []) if isinstance(c, dict))
            raise McpError("%s failed: %s" % (name, text[:300]))
        doc = res.get("structuredContent")
        if isinstance(doc, dict):
            return doc
        for c in res.get("content", []):
            if isinstance(c, dict) and c.get("type") == "text":
                try:
                    parsed = json.loads(c.get("text", ""))
                except ValueError:
                    continue
                if isinstance(parsed, dict):
                    return parsed
        raise McpError("%s returned no evidence" % name)
