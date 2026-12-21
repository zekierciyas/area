"""Terminal look and feel for area: colors, spinner, radar animation, success banner, progress modes.

Three progress modes, chosen from the environment (override with AREA_PROGRESS or --progress):

  rich   a terminal: animated spinner, colors, radar. Written to stderr, so JSON on stdout stays clean.
  lines  no terminal (a pipe, CI, an AI agent's shell): one plain line per event, plus a heartbeat
         with a turning glyph while a step is quiet. This is what shows up in an agent chat.
  json   one JSON object per event, for programs.

NO_COLOR, AREA_COLOR=always|never and AREA_NO_ANIM are respected. Standard library only.
"""
from __future__ import annotations

import json
import math
import os
import sys
import threading
import time
from typing import Any, Callable, Dict, List, Optional, Sequence

WORDMARK = [
    " █████╗ ██████╗ ███████╗ █████╗ ",
    "██╔══██╗██╔══██╗██╔════╝██╔══██╗",
    "███████║██████╔╝█████╗  ███████║",
    "██╔══██║██╔══██╗██╔══╝  ██╔══██║",
    "██║  ██║██║  ██║███████╗██║  ██║",
    "╚═╝  ╚═╝╚═╝  ╚═╝╚══════╝╚═╝  ╚═╝",
]
WORDMARK_ASCII = ["  A    R R R  E E E  A  ", " A A   R   R  E     A A ",
                  "AAAAA  RRRR   EEE  AAAAA", "A   A  R  R   E    A   A",
                  "A   A  R   R  E E E A   A"]
TAGLINE = "Anti-Reverse-Engineering Auditor"

CODES = {"teal": "38;5;43", "red": "38;5;203", "orange": "38;5;208", "amber": "38;5;214",
         "blue": "38;5;75", "green": "38;5;78", "gray": "38;5;245", "white": "38;5;255",
         "bold": "1", "dim": "2"}
SPIN_UNICODE = "⠋⠙⠹⠸⠼⠴⠦⠧⠇⠏"
SPIN_ASCII = "|/-\\"
BEAT_UNICODE = "◜◝◞◟"
BEAT_ASCII = ".oO0"
SHADES = " ·░▒▓█"
SHADES_ASCII = " .:+*#"
RADAR_W, RADAR_H = 25, 11


def radar_frame(tick: int, unicode_ok: bool = True, sweeping: bool = True) -> List[str]:
    """One frame of the radar: rings, a crosshair, and a sweep that turns with `tick`."""
    shades = SHADES if unicode_ok else SHADES_ASCII
    cx, cy = (RADAR_W - 1) / 2.0, (RADAR_H - 1) / 2.0
    rx, ry = cx, cy
    sweep = (tick * 0.32) % (2 * math.pi)
    blips = [(0.55, 0.9), (0.8, 3.9), (0.35, 5.2)]  # radius, angle
    rows = []
    for y in range(RADAR_H):
        row = []
        for x in range(RADAR_W):
            dx, dy = (x - cx) / rx, (y - cy) / ry
            r = math.hypot(dx, dy)
            if r > 1.06:
                row.append(" ")
                continue
            a = math.atan2(dy, dx) % (2 * math.pi)
            behind = (sweep - a) % (2 * math.pi)
            ch = " "
            if abs(r - 1.0) < 0.11 or abs(r - 0.5) < 0.06:
                ch = "·" if unicode_ok else "."
            if abs(dx) < 0.045 or abs(dy) < 0.09:
                ch = "┼" if (unicode_ok and abs(dx) < 0.045 and abs(dy) < 0.09) else ch if ch != " " else (
                    "┆" if unicode_ok and abs(dx) < 0.045 else "┄" if unicode_ok else "'")
            if sweeping and r <= 1.0 and behind < 1.3:
                level = int((1 - behind / 1.3) * (len(shades) - 1))
                if level > 0 and (ch == " " or level >= 2):
                    ch = shades[level]
            for br, ba in (blips if sweeping else []):
                if abs(r - br) < 0.1 and abs(((a - ba + math.pi) % (2 * math.pi)) - math.pi) < 0.22 \
                        and behind < 3.0:
                    ch = "◉" if unicode_ok else "@"
            row.append(ch)
        rows.append("".join(row))
    return rows


def check_frame(unicode_ok: bool = True) -> List[str]:
    """The radar after the sweep has locked on: the rings with a check mark in the middle."""
    clean = [list(r) for r in radar_frame(0, unicode_ok, sweeping=False)]
    cx, cy = RADAR_W // 2, RADAR_H // 2
    for y in range(RADAR_H):
        for x in range(RADAR_W):
            if (x == cx or y == cy) and clean[y][x] in "┆┄┼'":
                clean[y][x] = " "
    mark = "✔" if unicode_ok else "OK"
    start = cx - len(mark) // 2
    for i, c in enumerate(mark):
        clean[cy][start + i] = c
    return ["".join(r) for r in clean]


class Term:
    """Output helper bound to one stream (stderr by default)."""

    def __init__(self, stream: Any = None, mode: Optional[str] = None, color: Optional[bool] = None,
                 unicode_ok: Optional[bool] = None, anim: Optional[bool] = None,
                 sleep: Callable[[float], None] = time.sleep,
                 clock: Callable[[], float] = time.time, heartbeat: float = 10.0):
        self.stream = stream if stream is not None else sys.stderr
        self.is_tty = bool(getattr(self.stream, "isatty", lambda: False)())
        env = os.environ
        wanted = mode or env.get("AREA_PROGRESS")
        self.mode = wanted if wanted in ("rich", "lines", "json") else ("rich" if self.is_tty else "lines")
        if self.mode == "rich" and not self.is_tty:
            self.mode = "lines"  # a pipe cannot show a spinner
        force = env.get("AREA_COLOR", "")
        if color is None:
            color = (force == "always") or (self.is_tty and "NO_COLOR" not in env and force != "never"
                                           and env.get("TERM") != "dumb")
        self.color = color and self.mode != "json"
        enc = (getattr(self.stream, "encoding", None) or "").lower()
        self.unicode_ok = unicode_ok if unicode_ok is not None else ("utf" in enc)
        self.anim = (anim if anim is not None else (self.mode == "rich" and "AREA_NO_ANIM" not in env
                                                    and "CI" not in env))
        self.sleep, self.clock, self.heartbeat = sleep, clock, heartbeat
        self._lock = threading.Lock()

    # ---- basics
    def c(self, text: str, *styles: str) -> str:
        if not self.color or not styles:
            return text
        return "".join("\x1b[%sm" % CODES[s] for s in styles) + text + "\x1b[0m"

    def write(self, text: str = "", end: str = "\n") -> None:
        with self._lock:
            self.stream.write(text + end)
            self.stream.flush()

    def glyph(self, kind: str) -> str:
        u = self.unicode_ok
        return {"ok": "✔" if u else "OK", "fail": "✘" if u else "FAIL", "dot": "●" if u else "*",
                "arrow": "›" if u else ">", "warn": "!" if u else "!"}[kind]

    def event(self, **fields: Any) -> None:
        """A machine-readable event, used in json mode."""
        self.write(json.dumps(fields, sort_keys=True))

    # ---- wordmark
    def wordmark_lines(self) -> List[str]:
        lines = WORDMARK if self.unicode_ok else WORDMARK_ASCII
        return [self.c(l, "teal", "bold") for l in lines]

    def banner(self, subtitle: str = TAGLINE) -> None:
        if self.mode == "json":
            return
        if self.mode == "lines":
            self.write("AREA - " + subtitle)
            return
        for line in self.wordmark_lines():
            self.write(line)
            if self.anim:
                self.sleep(0.03)
        self.write(self.c(subtitle, "gray"))
        self.write()

    # ---- steps
    def step(self, title: str) -> "Step":
        return Step(self, title)

    def info(self, text: str) -> None:
        if self.mode == "json":
            self.event(event="info", text=text)
        else:
            self.write("  " + self.c(text, "gray"))

    def warn(self, text: str) -> None:
        if self.mode == "json":
            self.event(event="warn", text=text)
        else:
            self.write(self.c("%s %s" % (self.glyph("warn"), text), "amber"))

    # ---- success animation
    def success(self, title: str, lines: Sequence[str] = ()) -> None:
        if self.mode == "json":
            self.event(event="success", title=title)
            return
        if self.mode == "lines" or not self.anim:
            self.write(self.c("%s %s" % (self.glyph("ok"), title), "green", "bold"))
            for l in lines:
                self.write("  " + l)
            return
        out = self.stream
        height = RADAR_H
        for tick in range(0, 34):
            frame = radar_frame(tick, self.unicode_ok)
            if tick:
                out.write("\x1b[%dA" % height)
            for l in frame:
                out.write("\x1b[2K  " + self.c(l, "teal") + "\n")
            out.flush()
            self.sleep(0.045)
        out.write("\x1b[%dA" % height)
        for l in check_frame(self.unicode_ok):
            out.write("\x1b[2K  " + self.c(l, "green") + "\n")
        out.flush()
        self.sleep(0.25)
        self.write()
        for l in self.wordmark_lines():
            self.write(l)
            self.sleep(0.03)
        self.write()
        self.write(self.c("%s %s" % (self.glyph("ok"), title), "green", "bold"))
        for l in lines:
            self.write("  " + l)

    # ---- prompts
    def interactive(self, stdin: Any = None) -> bool:
        stdin = stdin if stdin is not None else sys.stdin
        return self.is_tty and bool(getattr(stdin, "isatty", lambda: False)()) \
            and "AREA_NO_INPUT" not in os.environ

    def choose(self, question: str, options: Sequence[str], default: int = 0,
               ask: Callable[[str], str] = input) -> int:
        """A numbered menu. Returns the index. The default is used when nothing is typed."""
        self.write(self.c(question, "bold"))
        for i, o in enumerate(options, 1):
            mark = self.c("(default)", "gray") if i - 1 == default else ""
            self.write("  %s %s %s" % (self.c("%d)" % i, "teal"), o, mark))
        while True:
            raw = ask("choose [%d]: " % (default + 1)).strip()
            if not raw:
                return default
            if raw.isdigit() and 1 <= int(raw) <= len(options):
                return int(raw) - 1
            self.write(self.c("type a number from 1 to %d" % len(options), "amber"))

    def confirm(self, question: str, default: bool = False, ask: Callable[[str], str] = input) -> bool:
        raw = ask("%s [%s]: " % (question, "Y/n" if default else "y/N")).strip().lower()
        if not raw:
            return default
        return raw in ("y", "yes", "e", "evet")


class Step:
    """One unit of work. Use as a context manager, then call ok() or fail() (or let it finish)."""

    def __init__(self, term: Term, title: str):
        self.t, self.title = term, title
        self.start = 0.0
        self._stop = threading.Event()
        self._thread: Optional[threading.Thread] = None
        self._note = ""
        self._done = False

    def __enter__(self) -> "Step":
        t = self.t
        self.start = t.clock()
        if t.mode == "json":
            t.event(event="start", step=self.title)
        elif t.mode == "lines":
            t.write("%s %s" % (t.glyph("dot"), self.title))
            self._thread = threading.Thread(target=self._beat, daemon=True)
            self._thread.start()
        elif t.anim:
            self._thread = threading.Thread(target=self._spin, daemon=True)
            self._thread.start()
        else:
            t.write("%s %s ..." % (t.glyph("arrow"), self.title))
        return self

    def update(self, note: str) -> None:
        self._note = note

    def _spin(self) -> None:
        t, i = self.t, 0
        frames = SPIN_UNICODE if t.unicode_ok else SPIN_ASCII
        t.stream.write("\x1b[?25l")
        while not self._stop.wait(0.08):
            el = t.clock() - self.start
            line = "%s %s %s%s" % (t.c(frames[i % len(frames)], "teal"), self.title,
                                   t.c("%.0fs" % el, "gray"), t.c("  " + self._note, "gray") if self._note else "")
            with t._lock:
                t.stream.write("\r\x1b[2K" + line)
                t.stream.flush()
            i += 1

    def _beat(self) -> None:
        t, i, last = self.t, 0, self.start
        beats = BEAT_UNICODE if t.unicode_ok else BEAT_ASCII
        while not self._stop.wait(1.0):
            now = t.clock()
            if now - last >= t.heartbeat:
                i += 1
                t.write("  %s still running (%ds)%s" % (beats[i % len(beats)], now - self.start,
                                                        ": " + self._note if self._note else ""))
                last = now

    def _finish(self, ok: bool, note: str) -> None:
        if self._done:
            return
        self._done = True
        t = self.t
        self._stop.set()
        if self._thread:
            self._thread.join(timeout=2)
        el = t.clock() - self.start
        if t.mode == "json":
            t.event(event="done" if ok else "fail", step=self.title, seconds=round(el, 1), note=note)
            return
        tail = "(%.1fs)" % el + (" " + note if note else "")
        mark = t.c(t.glyph("ok"), "green") if ok else t.c(t.glyph("fail"), "red")
        if t.mode == "rich" and t.anim:
            with t._lock:
                t.stream.write("\r\x1b[2K\x1b[?25h")
        t.write("%s %s %s" % (mark, self.title, t.c(tail, "gray")))

    def ok(self, note: str = "") -> None:
        self._finish(True, note)

    def fail(self, note: str = "") -> None:
        self._finish(False, note)

    def __exit__(self, et: Any, ev: Any, tb: Any) -> bool:
        self._finish(et is None, "" if et is None else type(ev).__name__)
        return False
