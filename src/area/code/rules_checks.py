"""Rules about how security checks behave: made but not enforced, or failing open.

A protection that exists in the code but whose result nothing acts on protects nothing. These rules read
the statements around each call to a protection check and around catch blocks in security methods.
"""
from __future__ import annotations

import re
from typing import List, Optional, Tuple

from .engine import Ctx, Hit, Rule, hit_at, words
from .index import Index
from .java import FileInfo, Method, _match, calls_in

PROTECTION_WORDS = {"root", "rooted", "jailbroken", "jailbreak", "debugger", "debuggable", "emulator",
                    "frida", "hooked", "hook", "xposed", "magisk", "tampered", "tamper", "integrity",
                    "compromised", "signature"}
PROTECTION_PREFIX = {"is", "check", "detect", "verify", "has", "are", "device", "app"}
ENFORCE = re.compile(r"\b(exit|finish|finishAffinity|killProcess|kill|throw|abort|logout|signOut|wipe|clear|"
                     r"disable|block|lock|crash|halt|terminate|shutdown|deny|reject|return)\b")
REPORT_ONLY = re.compile(r"^\s*(Log\.|System\.out|Toast|print|android\.util\.Log|Timber)")


def is_protection(name: str) -> bool:
    w = words(name)
    return bool(w) and any(x in PROTECTION_WORDS for x in w) and all(
        x in PROTECTION_WORDS or x in PROTECTION_PREFIX or x in ("device", "su", "binary", "valid", "app",
                                                                  "enabled", "connected", "detected", "present")
        for x in w)


def _stmt_bounds(fi: FileInfo, k: int, lo: int, hi: int) -> Tuple[int, int]:
    toks = fi.toks
    a = k
    while a > lo and not (toks[a - 1].kind == "p" and toks[a - 1].val in (";", "{", "}")):
        a -= 1
    b = k
    while b < hi and not (toks[b].kind == "p" and toks[b].val in (";", "{", "}")):
        b += 1
    return a, b


def _enclosing_if(fi: FileInfo, k: int, lo: int) -> Optional[Tuple[int, int]]:
    """Token range of the condition parentheses of an `if` or `while` that contains token k."""
    toks = fi.toks
    j = k
    depth = 0
    while j >= lo:
        v = toks[j].val
        if toks[j].kind == "p" and v == ")":
            depth += 1
        elif toks[j].kind == "p" and v == "(":
            if depth == 0:
                if j > lo and toks[j - 1].kind == "id" and toks[j - 1].val in ("if", "while"):
                    return j, _match(toks, j, "(", ")")
                return None
            depth -= 1
        j -= 1
    return None


def _block_after(fi: FileInfo, close: int, hi: int) -> Tuple[int, int]:
    toks = fi.toks
    if close + 1 < hi and toks[close + 1].val == "{":
        end = _match(toks, close + 1, "{", "}")
        return close + 2, end
    k = close + 1
    while k < hi and toks[k].val != ";":
        k += 1
    return close + 1, k


def _acts(fi: FileInfo, a: int, b: int) -> bool:
    """Does the code in tokens a..b do something that enforces a check (exit, throw, return, ...)?"""
    text = fi.src(a, b - 1) if b > a else ""
    parts = [p for p in re.split(r"[;{}]", text) if p.strip()]
    return any(ENFORCE.search(p) and not REPORT_ONLY.match(p) for p in parts)


def not_enforced(ix: Index, ctx: Ctx) -> List[Hit]:
    hits = []
    for m in ix.methods:
        if Index.is_library(m.cls.file.path) or is_protection(m.name):
            continue
        fi = m.cls.file
        toks = fi.toks
        lo, hi = m.body
        for c in ix.calls(m):
            if c.kind != "call" or not is_protection(c.name):
                continue
            a, b = _stmt_bounds(fi, c.tok, lo, hi)
            cond = _enclosing_if(fi, c.tok, lo)
            if cond:
                ba, bb = _block_after(fi, cond[1], hi)
                has_else = bb + 1 < hi and toks[bb + 1].val == "else"
                if not _acts(fi, ba, bb) and not has_else:
                    hits.append(hit_at(m, c.line, "The check is made in a condition, but the code it guards "
                                                  "only logs or shows a message."))
                continue
            first = toks[a]
            assigned = None
            for k in range(a, c.tok):
                if toks[k].val == "=" and toks[k].kind == "p" and toks[k + 1].val != "=":
                    assigned = toks[k - 1].val
                    break
            if assigned is None:
                if first.val in ("return", "throw"):
                    continue
                call_only = fi.src(a, b - 1).strip().rstrip(";")
                if call_only.endswith(")") and not re.match(r"\s*(if|while|for|return|assert)\b", call_only):
                    hits.append(hit_at(m, c.line, "The result of the check is dropped."))
                continue
            used = False
            enforced = False
            for k in range(b + 1, hi):
                t = toks[k]
                if t.kind == "id" and t.val == assigned and toks[k - 1].val != ".":
                    used = True
                    cond2 = _enclosing_if(fi, k, lo)
                    sa, sb = _stmt_bounds(fi, k, lo, hi)
                    stmt = fi.src(sa, sb - 1) if sb > sa else ""
                    if cond2:
                        ba, bb = _block_after(fi, cond2[1], hi)
                        if _acts(fi, ba, bb) or (bb + 1 < hi and toks[bb + 1].val == "else"):
                            enforced = True
                    elif re.match(r"\s*(return|throw)\b", stmt) or "?" in stmt:
                        enforced = True
                    elif not REPORT_ONLY.match(stmt) and "Log." not in stmt:
                        enforced = True  # passed on to other code (a server call, a field, ...)
            if not enforced:
                hits.append(hit_at(m, c.line, "The result is %s." % (
                    "only logged or shown" if used else "never used")))
    return hits


POSITIVE = {"valid", "trusted", "authentic", "authenticated", "authorized", "verified", "allowed",
            "permitted", "secure", "safe", "verify", "validate", "authenticate", "authorize", "matches",
            "match", "matched", "ok", "passed", "intact", "genuine", "same"}
NEGATIVE = PROTECTION_WORDS


def fail_open(ix: Index, ctx: Ctx) -> List[Hit]:
    hits = []
    for m in ix.methods:
        if "boolean" not in m.ret or m.name.startswith("<") or Index.is_library(m.cls.file.path):
            continue
        w = set(words(m.name))
        pos, neg = bool(w & POSITIVE), bool(w & NEGATIVE)
        if not (pos or neg):
            continue
        fi = m.cls.file
        toks = fi.toks
        lo, hi = m.body
        k = lo
        while k < hi:
            if toks[k].kind == "id" and toks[k].val == "catch" and toks[k + 1].val == "(":
                close = _match(toks, k + 1, "(", ")")
                if close + 1 < hi and toks[close + 1].val == "{":
                    end = _match(toks, close + 1, "{", "}")
                    for j in range(close + 2, end):
                        if toks[j].val == "return" and toks[j + 1].kind == "id" and toks[j + 1].val in ("true", "false"):
                            val = toks[j + 1].val
                            if (pos and val == "true") or (neg and not pos and val == "false"):
                                hits.append(hit_at(m, toks[j].line, "An exception inside the check makes it "
                                                   "answer %s." % ("\"valid\"" if val == "true"
                                                                   else "\"not detected\"")))
                    k = end
            k += 1
    return hits


GAP_MARKERS = re.compile(r"JADX ERROR|Method dump skipped|Code restructure failed|Method generation error|"
                         r"Can't load method|decompilation failed|Failed to decompile")


def decompile_gaps(ix: Index, ctx: Ctx) -> List[Hit]:
    """Classes JADX could not fully decompile. Rules did not see the missing code."""
    bad = []
    for fi in ix.files:
        marks = GAP_MARKERS.findall(fi.raw)
        if marks:
            line = next(i + 1 for i, ln in enumerate(fi.raw.split("\n")) if GAP_MARKERS.search(ln))
            bad.append((fi, line, len(marks)))
    if not bad:
        return []
    bad.sort(key=lambda x: (-x[2], x[0].path))
    fi, line, _ = bad[0]
    total = sum(n for _, _, n in bad)
    note = "%d place(s) in %d of %d classes. The code there was not analyzed. Classes: %s." % (
        total, len(bad), len(ix.files), ", ".join(f.path.rsplit("/", 1)[-1][:-5] for f, _, _ in bad[:8]) +
        (" and %d more" % (len(bad) - 8) if len(bad) > 8 else ""))
    return [Hit(fi.path, line, fi.lines(line, 0, 2), note)]


RULES = [
    Rule("REA-LOGIC-001", "A protection check is made but nothing acts on its result", "medium",
         "anti_debug", "MASVS-RESILIENCE-4",
         "Root, debugger, hook or integrity checks only help if the app ends, locks or reports when they "
         "fire. When the result is dropped or only logged, an attacker does not even need to bypass them.",
         "Act on the result: end the session, withhold secrets and tell the server. Do the decision where "
         "an attacker cannot patch it out, and do not leave the check as a single boolean.", 0.7, "M",
         not_enforced, attacker="minutes",
         limits="Reads the statements around each call to a check named like isRooted or detectFrida. A "
                "result passed to other code counts as used."),
    Rule("REA-COV-001", "Decompilation was incomplete: some code was not analyzed", "info", "obfuscation",
         "MASVS-RESILIENCE-3",
         "JADX could not rebuild some methods. A rule or flow that depends on them could not be checked, "
         "so the absence of a finding there is not a clean result.",
         "Nothing to fix in the app. Read those classes with another decompiler (REA with Ghidra or "
         "Hopper) if they matter. Heavy obfuscation or unusual bytecode causes this.", 0.9, "S",
         decompile_gaps, attacker="hours",
         limits="Counts JADX markers (ERROR, method dump skipped, code restructure failed) in the output."),
    Rule("REA-LOGIC-002", "A security check allows access when it fails", "high", "anti_tamper",
         "MASVS-RESILIENCE-2",
         "If an exception makes the check answer \"valid\" (or \"not rooted\"), an attacker only has to "
         "make it throw, for example by feeding bad input or removing a permission.",
         "Fail closed: in the catch block deny access and report.", 0.7, "S", fail_open, attacker="minutes"),
]
