"""Findings from decompiled native code (pseudo C from REA's `decompile_all`).

REA decompiles native functions through Ghidra, Hopper or another provider; each function comes back as
C-like text. These rules read that text per function: unsafe C calls, crypto with a constant key,
weak crypto, disabled TLS checks, and debugger or jailbreak checks that nothing acts on. They are
pattern checks on pseudo code, which is not the original source. Each finding names the function.

Checked against real output: `tests/fixtures/rea/native-*.c` are functions Ghidra 12.2 decompiled through
REA 6.10.1 from the demo's native library. Hopper output is not covered: it was never run here.
"""
from __future__ import annotations

import re
from typing import Any, Dict, List, Tuple

LIMIT = ("Pattern check on pseudo code that a decompiler produced. Names, types and control flow can be "
         "wrong, and a match shows the call exists, not that it runs.")
UNSAFE = ("strcpy", "strcat", "sprintf", "vsprintf", "gets", "stpcpy")
EXEC = ("system", "popen")
JB_PATHS = re.compile(r"/Applications/Cydia\.app|/bin/bash|/usr/sbin/sshd|/etc/apt|/private/var/lib/apt|"
                      r"cydia://|/Library/MobileSubstrate|/system/xbin/su|/system/bin/su|/sbin/su|"
                      r"magisk|/data/local/(xbin|bin)/su|frida|libhooker|substrate", re.I)
ENFORCE = re.compile(r"\b(exit|_exit|abort|kill|raise|__builtin_trap|pthread_exit|exitProcess|"
                     r"ExitProcess|terminate)\s*\(")
CRYPTO_KEY_CALLS = {
    "CCCrypt": 3, "AES_set_encrypt_key": 0, "AES_set_decrypt_key": 0, "EVP_EncryptInit_ex": 3,
    "EVP_DecryptInit_ex": 3, "mbedtls_aes_setkey_enc": 1, "mbedtls_aes_setkey_dec": 1,
    "CCCryptorCreate": 3, "wc_AesSetKey": 1, "DES_set_key": 0,
}


def _calls(text: str, name: str):
    """(args list, offset) of each call to `name` in text. Handles nested parentheses and strings."""
    for m in re.finditer(r"\b%s\s*\(" % re.escape(name), text):
        i, depth, args, cur, in_str = m.end(), 1, [], "", False
        while i < len(text) and depth:
            ch = text[i]
            if in_str:
                cur += ch
                if ch == "\\":
                    cur += text[i + 1] if i + 1 < len(text) else ""
                    i += 1
                elif ch == '"':
                    in_str = False
            elif ch == '"':
                in_str = True
                cur += ch
            elif ch in "([{":
                depth += 1
                cur += ch
            elif ch in ")]}":
                depth -= 1
                if depth:
                    cur += ch
            elif ch == "," and depth == 1:
                args.append(cur.strip())
                cur = ""
            else:
                cur += ch
            i += 1
        if cur.strip():
            args.append(cur.strip())
        yield args, m.start()


def _line(text: str, off: int) -> int:
    return text.count("\n", 0, off) + 1


def _finding(ident, title, cat, sev, fn, text, off, impact, fix, conf, note="", effort="M"):
    line = _line(text, off)
    rows = text.split("\n")
    snippet = "\n".join(r.rstrip()[:160] for r in rows[max(0, line - 2):line + 2])
    return {"id": ident, "title": title, "category": cat, "severity": sev,
            "evidence": {"file": "native:" + fn, "line": line, "snippet": snippet,
                         "limitations": (LIMIT + " " + note).strip()},
            "impact": impact, "fix": {"summary": fix}, "attacker_effort": "hours", "effort": effort,
            "confidence": conf}


def is_stub(fn: str, text: str) -> bool:
    """An import stub or PLT thunk, not code of the library: Ghidra writes `int system(char *c) { return
    system(c); }` for the import and `<EXTERNAL>::strcpy` for the external symbol. Findings belong to the
    functions that call them."""
    if "<EXTERNAL>" in fn:
        return True
    tail = fn.rsplit(":", 1)[-1]
    body = text.split("{", 1)[-1]
    return len(text.splitlines()) < 24 and bool(re.search(r"\b%s\s*\(" % re.escape(tail), body))


def analyze_pseudocode(functions: Dict[str, str]) -> List[Dict[str, Any]]:
    """Findings from {function name: pseudo C text}. One finding per rule, the worst function as evidence."""
    hits: Dict[str, List[Dict[str, Any]]] = {}

    def add(f):
        hits.setdefault(f["id"], []).append(f)

    for fn, text in sorted(functions.items()):
        if is_stub(fn, text):
            continue
        for u in UNSAFE:
            for args, off in _calls(text, u):
                if args and not re.match(r'^"', args[-1] if u != "gets" else "x"):
                    add(_finding("REA-NATIVE-001", "Native code calls an unbounded string function", "exposure",
                                 "medium", fn, text, off,
                                 "%s does not check the size of the destination, so long input overwrites memory "
                                 "(buffer overflow)." % u, "Use the bounded variants (strlcpy, snprintf, "
                                 "strncat) or C++ strings and check lengths.", 0.5,
                                 "Whether the input is attacker controlled was not traced."))
        for e in EXEC:
            for args, off in _calls(text, e):
                if args and not args[0].startswith('"'):
                    add(_finding("REA-NATIVE-002", "Native code runs a command built at run time", "exposure",
                                 "high", fn, text, off, "%s with a variable argument runs whatever the string "
                                 "contains, which is command injection when it holds outside data." % e,
                                 "Avoid system() and popen(). Call the API directly, or use execve with a fixed "
                                 "argument list.", 0.55))
        for api, idx in CRYPTO_KEY_CALLS.items():
            for args, off in _calls(text, api):
                key = args[idx] if idx < len(args) else ""
                if re.match(r'^(\(\w+\s*\*?\)\s*)?"[^"]{8,}"$', key) or re.match(r"^&?(DAT|PTR|s|g)_[0-9a-fA-F]+$", key):
                    add(_finding("REA-NATIVE-003", "Native code encrypts with a constant key", "secrets", "high",
                                 fn, text, off, "A key stored in the binary can be read by anyone who disassembles "
                                 "it, so the encryption protects nothing against them.",
                                 "Do not embed keys. Derive them from a secret the device or server holds, or keep "
                                 "them in the Keychain or Keystore.", 0.65,
                                 "A key in a data symbol (DAT_xxx) is a constant only when the symbol is not written "
                                 "at run time."))
        for pat, why in ((r"\b(CC_MD5|MD5_Init|MD5|CC_SHA1|SHA1_Init|SHA1)\s*\(", "MD5 or SHA-1"),
                         (r"kCCAlgorithmDES|kCCAlgorithmRC4|kCCAlgorithmRC2|DES_ecb_encrypt|RC4\s*\(", "DES or RC4"),
                         (r"kCCOptionECBMode|_ecb_encrypt|EVP_aes_\d+_ecb", "ECB mode")):
            m = re.search(pat, text)
            if m:
                add(_finding("REA-NATIVE-004", "Native code uses weak cryptography (%s)" % why, "secrets", "medium",
                             fn, text, m.start(), "These algorithms are broken or leak patterns.",
                             "Use SHA-256 or better, AES-GCM and a random IV.", 0.6))
        for pat in (r"SSL_CTX_set_verify\s*\([^;]*SSL_VERIFY_NONE", r"CURLOPT_SSL_VERIFYPEER\s*,\s*(0|false)",
                    r"CURLOPT_SSL_VERIFYHOST\s*,\s*0", r"kCFStreamSSLValidatesCertificateChain[^;]*(0|false|kCFBooleanFalse)",
                    r"setAllowsAnyHTTPSCertificate"):
            m = re.search(pat, text)
            if m:
                add(_finding("REA-NATIVE-005", "Native code switches TLS certificate checks off", "network", "high",
                             fn, text, m.start(), "Any certificate is accepted, so traffic can be intercepted.",
                             "Leave verification on and pin the server key.", 0.8, effort="S"))
        for fmt in ("printf", "NSLog", "syslog", "fprintf"):
            for args, off in _calls(text, fmt):
                first = args[1] if fmt in ("fprintf", "syslog") and len(args) > 1 else (args[0] if args else "")
                if first and not first.startswith(('"', "@")) and re.fullmatch(r"[A-Za-z_]\w*", first):
                    add(_finding("REA-NATIVE-006", "Native code passes a variable as a format string", "exposure",
                                 "low", fn, text, off, "If the string holds outside data, %n and %s in it read or "
                                 "write memory (format string bug).", 'Use a constant format: printf("%s", s).',
                                 0.4))
        # a debugger or jailbreak check whose function never reacts
        m_dbg = re.search(r"ptrace\s*\(\s*(31|PT_DENY_ATTACH)|sysctl\s*\([^;]*\)|P_TRACED|0x800\b|"
                          r"IsDebuggerPresent|isatty\s*\(", text)
        m_jb = JB_PATHS.search(text) if re.search(
            r"\b(fopen|access|stat|lstat|open|fileExistsAtPath|opendir)\b", text) else None
        found = m_dbg or m_jb
        if found and not ENFORCE.search(text) and "return" in text:
            kind = "debugger" if m_dbg else "jailbreak or root"
            add(_finding("REA-NATIVE-007", "Native %s check only returns a value" % kind, "anti_debug", "low", fn,
                         text, found.start(), "The function detects the condition but does not react. Whether the "
                         "caller acts on the result was not traced, so check the callers.",
                         "React where the check is made, for example end the session, and report to the server.",
                         0.4, "Callers of this function were not examined."))
    out = []
    order = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}
    for ident, fs in sorted(hits.items()):
        fs.sort(key=lambda f: (-order[f["severity"]], f["evidence"]["file"]))
        top = dict(fs[0])
        others = ["also: %s:%d" % (f["evidence"]["file"], f["evidence"]["line"]) for f in fs[1:6]]
        if len(fs) > 6:
            others.append("(+%d more function(s))" % (len(fs) - 6))
        top["evidence"] = dict(top["evidence"], snippet="\n".join([top["evidence"]["snippet"]] + others))
        out.append(top)
    return out
