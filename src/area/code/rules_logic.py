"""Authentication, entitlement and RE-resistance rules that read the logic of the code."""
from __future__ import annotations

import re
from typing import List, Optional

from .engine import Ctx, Hit, NET_HINT, Rule, class_hit, has_word, hit_at, literal, param_names
from .index import Index

DEFAULT_CRED = {"admin", "root", "test", "demo", "guest", "user", "password", "passwd", "1234", "12345",
                "123456", "0000", "letmein", "changeme", "default", "debug"}
ATTEMPT = re.compile(r"(?i)attempt|retry|retries|lock(ed|out)?\b|fail(ed|ure)s?|backoff|throttl|delay|"
                     r"remaining|tries|counter|maxTries")
OTP_WORDS = ("otp", "2fa", "mfa", "verification", "passcode", "totp", "hotp")
PIN_WORDS = ("pin", "passcode", "unlock", "lockscreen")
PREMIUM = re.compile(r"(?i)^(is|has|can)(premium|pro|paid|vip|licensed?|subscribed|subscriber|unlocked|"
                     r"purchased|admin|trial)\w*$|^(check|verify)License$")


def literal_compare(fi, c) -> Optional[str]:
    """The string literal an equals() call compares with, or None."""
    if c.name not in ("equals", "equalsIgnoreCase"):
        return None
    toks = fi.toks
    if c.tok >= 2 and toks[c.tok - 1].val == "." and toks[c.tok - 2].kind == "str":
        return literal(toks[c.tok - 2].val)
    if len(c.args) == 1:
        return literal(c.args[0])
    return None


def test_credentials(ix: Index, ctx: Ctx) -> List[Hit]:
    hits = []
    for m in ix.methods:
        f = m.cls.file
        lits = [(literal_compare(f, c), c) for c in ix.calls(m)]
        lits = [(v, c) for v, c in lits if v]
        defaults = [v for v, _ in lits if v.lower() in DEFAULT_CRED]
        if len(lits) >= 2 and defaults:
            hits.append(hit_at(m, lits[0][1].line, "Compared with literals: %s." % ", ".join(
                '"%s"' % v for v, _ in lits[:4])))
    return hits


def jwt_none(ix: Index, ctx: Ctx) -> List[Hit]:
    hits = []
    for m in ix.methods:
        f = m.cls.file
        for c in ix.calls(m):
            if c.name in ("contains", "equals", "equalsIgnoreCase", "startsWith", "indexOf") and any(
                    re.search(r'(?i)alg\W{1,8}none|^"none"$', a) for a in c.args):
                # accepted: the comparison is returned, or leads to `return true`
                stmt = f.src(max(0, c.tok - 12), min(len(f.toks) - 1, c.close + 8))
                body = ix.body_text(m)
                rejects = re.search(r"(?i)(throw|return\s+false)", stmt) or "!" in stmt[:stmt.find(c.name)]
                accepts = re.search(r"return\b[^;]*" + re.escape(c.name), body) and not rejects
                if accepts:
                    hits.append(hit_at(m, c.line, 'The "none" algorithm is treated as acceptable.', before=1))
    return hits


def pin_check(ix: Index, ctx: Ctx) -> List[Hit]:
    hits = []
    for c in ix.classes:
        if not has_word(c.name, *PIN_WORDS):
            continue
        text = ix.class_text(c)
        if ATTEMPT.search(text):
            continue
        for m in c.methods:
            f = c.file
            for call in ix.calls(m):
                lit = literal_compare(f, call)
                if lit is not None and re.fullmatch(r"\d{4,8}", lit):
                    hits.append(hit_at(m, call.line, "The PIN is the literal compared here, and the class has "
                                                     "no attempt counter or delay.", sev="high", conf=0.75))
                elif call.name in ("equals", "isEqual", "matches") and m.params.strip():
                    hits.append(hit_at(m, call.line, "A PIN is compared locally and the class has no attempt "
                                                     "counter or delay.", conf=0.5))
    return hits


def numeric_code_constant(ix: Index, ctx: Ctx) -> List[Hit]:
    """A boolean method that compares its own parameter with a 4 to 8 digit constant. It needs no names, so
    it still works when an obfuscator renamed everything. A PIN or code that a class named pin or otp
    handles is reported by the rules that read names."""
    hits = []
    for m in ix.methods:
        if "boolean" not in m.ret or m.name.startswith("<") or not m.params.strip():
            continue
        if has_word(m.cls.name + " " + m.name, *PIN_WORDS, *OTP_WORDS) or Index.is_library(m.cls.file.path):
            continue
        params = set(param_names(m.params))
        for c in ix.calls(m):
            lit = literal_compare(m.cls.file, c)
            if lit is None or not re.fullmatch(r"\d{4,8}", lit) or re.fullmatch(r"(19|20)\d\d", lit):
                continue
            target = c.qual if c.qual and not c.qual.startswith('"') else (c.args[0] if c.args else "")
            if any(re.fullmatch(r"%s" % re.escape(p), target.strip()) for p in params) or \
                    (c.args and c.args[0].strip() in params):
                hits.append(hit_at(m, c.line, "The method answers true when its argument equals the constant "
                                              "%s. The constant is in the app, so anyone can read it." % lit,
                                   sev="medium", conf=0.5))
    return hits


def otp_on_client(ix: Index, ctx: Ctx) -> List[Hit]:
    hits = []
    for m in ix.methods:
        if m.name.startswith("<") or "boolean" not in m.ret:
            continue
        name = m.cls.name + " " + m.name
        if not has_word(name, *OTP_WORDS):
            continue
        body = ix.body_text(m)
        if NET_HINT.search(body) or re.search(r"(?i)\bverify\w*\(|\.post\(|submit", body):
            continue
        if any(c.name in ("equals", "isEqual", "contentEquals") or (c.name == "equals" and c.qual == "Arrays")
               for c in ix.calls(m)):
            c = next(c for c in ix.calls(m) if c.name in ("equals", "isEqual", "contentEquals"))
            hits.append(hit_at(m, c.line, "The check compares with a value held by the app and makes no "
                                          "request to a server."))
    return hits


def premium_boolean(ix: Index, ctx: Ctx) -> List[Hit]:
    hits = []
    for m in ix.methods:
        if "boolean" not in m.ret or not PREMIUM.match(m.name):
            continue
        body = ix.body_text(m)
        if NET_HINT.search(body) or re.search(r"(?i)verify|signature|BillingClient|queryPurchases|Purchase|"
                                              r"Receipt|Integrity", body):
            continue
        a, b = m.body
        if b - a > 60:
            continue
        local = next((c for c in ix.calls(m) if c.name in ("getBoolean", "getInt", "getString")), None)
        simple_return = re.fullmatch(r"\s*return\s+[\w.()]+\s*;\s*", body) is not None
        if local or simple_return:
            hits.append(hit_at(m, local.line if local else m.line,
                               "The result comes from a value kept on the device, with no server or store "
                               "check in this method."))
    return hits


def reflection_by_name(ix: Index, ctx: Ctx) -> List[Hit]:
    hits = []
    for m, c in ix.find_calls("forName", "Class"):
        v = literal(c.args[0]) if c.args else None
        if v and "." in v and not v.startswith(("java.", "android.", "javax.", "kotlin.", "dalvik.")):
            hits.append(hit_at(m, c.line, 'Class "%s" is looked up by its plain name.' % v))
    return hits


RULES = [
    Rule("REA-AUTH-001", "Hard-coded test credentials in the code", "high", "secrets", "MASVS-AUTH-1",
         "A built-in login for testing works in the release build. Anyone who reads the code has it.",
         "Remove debug accounts from release builds, or compile them out with a build flag.", 0.75, "S",
         test_credentials, attacker="minutes"),
    Rule("REA-AUTH-002", "JWT with algorithm none is accepted", "high", "secrets", "MASVS-AUTH-1",
         "A token that says its algorithm is none needs no signature, so anyone can forge one.",
         "Reject alg none and fix the expected algorithm in the verifier. Verify tokens on the server.", 0.7,
         "S", jwt_none, attacker="minutes",
         limits="Reads one method. Whether the result is enforced elsewhere is not traced."),
    Rule("REA-AUTH-003", "PIN check has no attempt limit", "medium", "secrets", "MASVS-AUTH-2",
         "A short PIN can be tried in full when nothing slows or stops guesses. A PIN in the code can "
         "simply be read.", "Count failed attempts, add growing delays or a lock-out, compare in constant "
         "time, and bind the PIN to a Keystore key.", 0.6, "M", pin_check,
         limits="Judged from class names (pin, passcode, unlock). An attempt limit elsewhere is not seen."),
    Rule("REA-AUTH-005", "A short numeric code is compared with a constant", "medium", "secrets",
         "MASVS-AUTH-2",
         "A 4 to 8 digit code that the app compares with a constant can be read from the code, so the check "
         "protects nothing, and a short code can be tried in full.", "Do not keep the code in the app. Let "
         "the server decide, or compare a hash made with a Keystore key.", 0.5, "M", numeric_code_constant,
         limits="Needs no names, so it also works on obfuscated code. It cannot tell a PIN from another number "
                "such as an error code, which is why confidence is low."),
    Rule("REA-AUTH-004", "One-time code is checked on the device", "medium", "secrets", "MASVS-AUTH-3",
         "If the app decides whether a code is right, a patched app or a hook on one method passes the "
         "check, and the code or its hash sits on the device.", "Send the code to the server and let the "
         "server decide.", 0.5, "M", otp_on_client,
         limits="Judged from names (otp, 2fa, verification) and the absence of a server call in the method."),
    Rule("REA-BIZ-001", "Premium or license check is a value kept on the device", "medium", "anti_tamper",
         "MASVS-RESILIENCE-2",
         "A flag in preferences or a field is changed by editing the app data or patching one method, "
         "which unlocks paid features.", "Decide entitlements on the server, and check purchase receipts "
         "or tokens signed by the store.", 0.6, "M", premium_boolean, attacker="minutes",
         limits="Judged from the method name (isPremium, hasLicense, ...). Obfuscated names are missed."),
    Rule("REA-REF-001", "Class is loaded by its plain name", "low", "obfuscation", "MASVS-RESILIENCE-3",
         "A string with a class name keeps that class readable and blocks renaming, and it tells a "
         "reverse engineer where the interesting code is.", "Call the class directly, or keep the name "
         "with a narrow ProGuard rule and nothing more.", 0.6, "S", reflection_by_name, attacker="minutes"),
]
