"""Crypto and network rules for decompiled Java."""
from __future__ import annotations

import re
from typing import List

import base64

from ..checks.common import SECRET_RULES
from .engine import Ctx, Hit, Rule, hit_at, is_sensitive, literal, number
from .index import Index

RANDOM_CONTEXT = re.compile(r"(?i)(otp|token|nonce|salt|secret|session|passw|passcode|\bpin\b|key|\biv\b|"
                            r"csrf|captcha|verif|reset|credential|auth)")
MAC_NAMES = re.compile(r"\b(hmac|mac|signature|sig|digest|checksum|hash)\w*\b", re.I)
MAC_OR_CALL = re.compile(r"doFinal\(|digest\(|\b(hmac|mac|signature|sig|digest|checksum|hash)\w*\b", re.I)
DEVICE_ID = re.compile(r"(?i)android_id|ANDROID_ID|getDeviceId|getImei|getSerial|Build\.SERIAL|"
                       r"getMacAddress|getSimSerialNumber")
KEY_SINKS = ("getInstance", "SecretKeySpec", "PBEKeySpec", "KeyGenerator", "Mac")
FILL = r"nextBytes\(\s*{v}\b|\b{v}\s*\[|arraycopy\([^;]*\b{v}\b|\.read\(\s*{v}\b|\.get\(\s*{v}\b|" \
       r"generateSeed|getBytes\(\)"


def _iv_arg(call) -> str:
    if call.name == "IvParameterSpec":
        return call.args[0] if call.args else ""
    return call.args[1] if len(call.args) > 1 else ""


def constant_iv(ix: Index, ctx: Ctx) -> List[Hit]:
    hits = []
    for name in ("IvParameterSpec", "GCMParameterSpec"):
        for m, c in ix.find_calls(name, kind="new"):
            arg = _iv_arg(c)
            if not arg:
                continue
            if re.fullmatch(r"new byte\[\s*\w+\s*\]", arg):
                hits.append(hit_at(m, c.line, "The IV is a new, all-zero array."))
            elif re.match(r"new byte\[\]\s*\{", arg):
                hits.append(hit_at(m, c.line, "The IV is a literal array."))
            elif re.match(r'".*"\.getBytes', arg):
                hits.append(hit_at(m, c.line, "The IV is a string literal."))
            elif re.fullmatch(r"[A-Za-z_]\w*", arg):
                body = ix.body_text(m)
                decl = re.search(r"byte\[\]\s*%s\s*=\s*new byte\[\s*\w+\s*\]\s*;" % re.escape(arg), body)
                if decl and not re.search(FILL.format(v=re.escape(arg)), body):
                    hits.append(hit_at(m, c.line, "The IV array %s is never filled." % arg, conf=0.7))
    return hits


def key_from_device_id(ix: Index, ctx: Ctx) -> List[Hit]:
    hits = []
    for m in ix.methods:
        body = ix.body_text(m)
        d = DEVICE_ID.search(body)
        if not d:
            continue
        calls = ix.calls(m)
        sink = [c for c in calls if (c.name in ("SecretKeySpec", "PBEKeySpec") and c.kind == "new")
                or (c.name == "getInstance" and c.qual.split(".")[-1] in ("MessageDigest", "Mac",
                                                                          "KeyGenerator", "SecretKeyFactory"))]
        if sink:
            line = next((c.line for c in calls if DEVICE_ID.search(" ".join(c.args) + c.name)), sink[0].line)
            hits.append(hit_at(m, line, "A device identifier feeds %s." % sink[0].name))
    return hits


def insecure_random(ix: Index, ctx: Ctx) -> List[Hit]:
    hits = []
    for m in ix.methods:
        for c in ix.calls(m):
            if (c.kind == "new" and c.name == "Random") or (c.name == "random" and c.qual == "Math"):
                context = " ".join([m.cls.name, m.name, ix.body_text(m)])
                found = RANDOM_CONTEXT.search(context)
                if found and "SecureRandom" not in c.args:
                    hits.append(hit_at(m, c.line, "Used for a security value (%s)." % found.group(1)))
    return hits


def nonconstant_compare(ix: Index, ctx: Ctx) -> List[Hit]:
    hits = []
    for m in ix.methods:
        toks = m.cls.file.toks
        for c in ix.calls(m):
            if c.name == "equals" and c.qual == "Arrays" and any(MAC_OR_CALL.search(a) for a in c.args):
                hits.append(hit_at(m, c.line))
            elif c.name in ("equals", "contentEquals") and c.kind == "call":
                recv_lit = c.tok >= 2 and toks[c.tok - 2].kind == "str"
                txt = c.qual + " " + " ".join(c.args) + " " + c.recv_call
                if not recv_lit and (MAC_NAMES.search(txt) or c.recv_call in ("doFinal", "digest")) \
                        and not any(literal(a) is not None for a in c.args):
                    hits.append(hit_at(m, c.line, conf=0.5))
    return hits


def seeded_secure_random(ix: Index, ctx: Ctx) -> List[Hit]:
    hits = []
    for m in ix.methods:
        body = ix.body_text(m)
        if "SecureRandom" not in body:
            continue
        for c in ix.calls(m):
            const = lambda a: number(a) is not None or a.strip().startswith('"') or \
                re.match(r"new byte\[\]\s*\{", a.strip())  # noqa: E731
            if c.name == "setSeed" and c.args and const(c.args[0]):
                hits.append(hit_at(m, c.line, "The seed is a constant."))
            elif c.kind == "new" and c.name == "SecureRandom" and c.args and const(c.args[0]):
                hits.append(hit_at(m, c.line, "The seed is a constant."))
    return hits


def rsa_pkcs1(ix: Index, ctx: Ctx) -> List[Hit]:
    hits = []
    for m, c in ix.find_calls("getInstance", "Cipher"):
        v = literal(c.args[0]) if c.args else None
        if v and re.fullmatch(r"RSA(/[A-Z]+/PKCS1Padding)?", v):
            hits.append(hit_at(m, c.line, "Cipher %s%s." % (v, " (a bare RSA name means PKCS#1 v1.5 on Android)"
                                                         if v == "RSA" else "")))
    return hits


def weak_cipher(ix: Index, ctx: Ctx) -> List[Hit]:
    hits = []
    for m, c in ix.find_calls("getInstance", "Cipher"):
        v = literal(c.args[0]) if c.args else None
        if not v:
            continue
        alg = v.split("/")[0].upper()
        if alg in ("DES", "RC4", "ARCFOUR", "RC2"):
            hits.append(hit_at(m, c.line, "Cipher %s." % v))
        elif alg in ("DESEDE", "TRIPLEDES", "3DES"):
            hits.append(hit_at(m, c.line, "Cipher %s (3DES, deprecated)." % v, sev="low"))
    return hits


def weak_kdf(ix: Index, ctx: Ctx) -> List[Hit]:
    hits = []
    for m, c in ix.find_calls("PBEKeySpec", kind="new"):
        n = number(c.args[2]) if len(c.args) > 2 else None
        if n is not None and n < 10000:
            hits.append(hit_at(m, c.line, "%d iterations (use at least 100000 for PBKDF2-HMAC-SHA256)." % n))
    return hits


def hardcoded_key(ix: Index, ctx: Ctx) -> List[Hit]:
    """A key or IV written into the code: in the call, or as a constant array field."""
    hits = []
    for m, c in ix.find_calls("SecretKeySpec", kind="new"):
        a = c.args[0] if c.args else ""
        if re.match(r'"[^"]{8,}"\.getBytes', a) or re.match(r"new byte\[\]\s*\{", a):
            hits.append(hit_at(m, c.line, "The key is a literal in the call."))
        elif re.fullmatch(r"[A-Za-z_]\w*", a):
            f = next((x for x in m.cls.fields if x.name == a and "static" in x.modifiers), None)
            if f and _literal_bytes(m.cls.file, f):
                hits.append(hit_at(m, c.line, "The key is the constant array %s, defined at line %d." % (a, f.line)))
    for m, c in ix.find_calls("IvParameterSpec", kind="new"):
        if c.args and re.match(r"new byte\[\]\s*\{", c.args[0]):
            hits.append(hit_at(m, c.line, "The IV is a literal array."))
    return hits


def _literal_bytes(fi, f) -> bool:
    a, b = f.init
    return b - a >= 9 and all(t.kind == "num" or t.val in "{},-" for t in fi.toks[a:b])


def xor_decoded_constant(ix: Index, ctx: Ctx) -> List[Hit]:
    hits = []
    for c in ix.classes:
        consts = [f for f in c.fields if _literal_bytes(c.file, f)]
        for f in consts:
            for m in c.methods:
                a, b = m.body
                toks = c.file.toks[a:b]
                uses = any(t.kind == "id" and t.val == f.name for t in toks)
                xor = any(t.val == "^" for t in toks)
                if uses and xor:
                    hits.append(hit_at(m, next(t.line for t in toks if t.val == "^"),
                                       "The constant array %s is decoded with XOR at run time." % f.name))
    return hits


def old_tls(ix: Index, ctx: Ctx) -> List[Hit]:
    hits = []
    for m, c in ix.find_calls("getInstance", "SSLContext"):
        v = literal(c.args[0]) if c.args else None
        if v and v.upper() in ("TLSV1", "TLSV1.1", "SSLV3", "SSLV2", "SSL"):
            hits.append(hit_at(m, c.line, "Protocol %s." % v, sev="high" if v.upper().startswith("SSL") else None))
    for m, c in ix.find_calls("setEnabledProtocols"):
        txt = " ".join(c.args)
        if re.search(r'"(TLSv1|TLSv1\.1|SSLv3|SSLv2Hello)"', txt):
            hits.append(hit_at(m, c.line, "Old protocols are enabled."))
    return hits


URL_KEY = re.compile(r"(?i)[?&](api[_-]?key|apikey|access[_-]?token|auth[_-]?token|token|secret|password|"
                     r"passwd|client[_-]?secret|signature|key)=")


def key_in_url(ix: Index, ctx: Ctx) -> List[Hit]:
    hits = []
    for m in ix.methods:
        toks = m.cls.file.toks
        for t in toks[m.body[0]:m.body[1]]:
            if t.kind == "str" and URL_KEY.search(t.val) and ("http" in t.val or t.val[1] in "?&"):
                hits.append(hit_at(m, t.line, "Query parameter %s." % URL_KEY.search(t.val).group(1)))
    return hits


def _string_constants(ix: Index) -> dict:
    """{ "Class.NAME": value, "NAME": value (when unique) } of static final String fields with a
    literal value."""
    out, plain = {}, {}
    for c in ix.classes:
        fi = c.file
        for f in c.fields:
            a, b = f.init
            if b - a == 1 and fi.toks[a].kind == "str" and "String" in f.type:
                v = literal(fi.toks[a].val)
                if v is not None:
                    out["%s.%s" % (c.name, f.name)] = v
                    plain.setdefault(f.name, []).append(v)
    for name, vals in plain.items():
        if len(vals) == 1:
            out[name] = vals[0]
    return out


def _secret_kind(value: bytes):
    for rid, title, pat, sev in SECRET_RULES:
        if re.search(pat, value):
            return title, sev.value
    return None


def _b64(value: str):
    try:
        pad = "=" * (-len(value) % 4)
        return base64.b64decode(value.replace("-", "+").replace("_", "/") + pad, validate=False)
    except ValueError:
        return b""


def hidden_secret(ix: Index, ctx: Ctx) -> List[Hit]:
    """A secret that a plain text search misses: Base64 decoded at run time, or joined from constants."""
    consts = _string_constants(ix)
    hits = []
    for m in ix.methods:
        fi = m.cls.file
        toks = fi.toks
        for c in ix.calls(m):
            if c.name == "decode" and c.qual.split(".")[-1] == "Base64" and c.args:
                arg = c.args[0].strip()
                value = literal(arg) if arg.startswith('"') else consts.get(arg) or consts.get(
                    "%s.%s" % (m.cls.name, arg))
                if value:
                    found = _secret_kind(_b64(value))
                    if found:
                        hits.append(hit_at(m, c.line, "A %s is Base64-encoded in the code and decoded at run "
                                                      "time." % found[0], sev=found[1], conf=0.85))
        a, b = m.body
        i = a
        while i < b:
            if toks[i].kind in ("str", "id") and i + 2 < b and toks[i + 1].val == "+":
                parts, j, ok = [], i, True
                while j < b and toks[j].kind in ("str", "id"):
                    t = toks[j]
                    if t.kind == "str":
                        v = literal(t.val)
                    else:
                        v = consts.get(t.val)
                        if v is None and j > i and toks[j - 1].val == ".":
                            v = None
                    if v is None:
                        ok = False
                        break
                    parts.append(v)
                    if j + 1 < b and toks[j + 1].val == "+":
                        j += 2
                    else:
                        j += 1
                        break
                if ok and len(parts) >= 2:
                    found = _secret_kind("".join(parts).encode())
                    if found:
                        hits.append(hit_at(m, toks[i].line, "A %s is joined from %d constants at run time."
                                           % (found[0], len(parts)), sev=found[1], conf=0.85))
                i = j + 1 if j > i else i + 1
            else:
                i += 1
    return hits


RULES = [
    Rule("REA-SEC-001", "Secret hidden by encoding or splitting", "high", "secrets", "MASVS-CRYPTO-2",
         "Base64 and string concatenation hide a token from a plain text search, not from anyone who "
         "reads the code. The value is still in the app and still works.",
         "Remove the secret from the app. Issue short-lived credentials from a backend, and rotate the "
         "exposed one.", 0.85, "M", hidden_secret, attacker="minutes",
         limits="Checks Base64 literals and joins of constant strings against the known token formats."),
    Rule("REA-CRY-004", "IV or nonce is constant", "high", "secrets", "MASVS-CRYPTO-1",
         "A fixed IV or GCM nonce repeats across messages. With GCM that breaks both secrecy and "
         "authenticity, with CBC it leaks equal prefixes.",
         "Generate a new random IV (12 bytes for GCM) for every message with SecureRandom and send it "
         "with the ciphertext.", 0.8, "S", constant_iv,
         fixed_code='byte[] iv = new byte[12];\nnew SecureRandom().nextBytes(iv);\n'
                    'cipher.init(Cipher.ENCRYPT_MODE, key, new GCMParameterSpec(128, iv));'),
    Rule("REA-CRY-005", "Key is derived from a device identifier", "medium", "secrets", "MASVS-CRYPTO-2",
         "Device identifiers are not secret: other apps and the user can read them, so a key built from "
         "one can be rebuilt by anyone.",
         "Use a random key stored in the Android Keystore. Do not derive keys from device identifiers.",
         0.7, "M", key_from_device_id),
    Rule("REA-CRY-006", "java.util.Random produces a security value", "medium", "secrets", "MASVS-CRYPTO-1",
         "java.util.Random is predictable: a few outputs reveal the state, so an OTP, token or salt can "
         "be guessed.", "Use java.security.SecureRandom.", 0.6, "S", insecure_random,
         limits="Judged from names near the call (otp, token, key, ...). A harmless use is possible."),
    Rule("REA-CRY-007", "Secret value is compared without a constant-time check", "medium", "secrets",
         "MASVS-CRYPTO-1",
         "Arrays.equals and String.equals stop at the first difference, so response time can leak how "
         "much of a MAC or hash matched.", "Compare with MessageDigest.isEqual.", 0.55, "S",
         nonconstant_compare,
         limits="Judged from the names and calls around the comparison. Remote timing needs many requests."),
    Rule("REA-CRY-008", "SecureRandom is seeded with a constant", "high", "secrets", "MASVS-CRYPTO-1",
         "A constant seed makes the random stream the same on every run, so keys and tokens repeat.",
         "Do not call setSeed on SecureRandom. Let it seed itself.", 0.8, "S", seeded_secure_random),
    Rule("REA-CRY-009", "RSA uses PKCS#1 v1.5 padding", "medium", "secrets", "MASVS-CRYPTO-1",
         "PKCS#1 v1.5 encryption padding is open to padding-oracle attacks (Bleichenbacher).",
         "Use RSA/ECB/OAEPWithSHA-256AndMGF1Padding.", 0.8, "S", rsa_pkcs1,
         fixed_code='Cipher.getInstance("RSA/ECB/OAEPWithSHA-256AndMGF1Padding")'),
    Rule("REA-CRY-010", "Password-based key derivation uses few iterations", "medium", "secrets",
         "MASVS-CRYPTO-1", "A low iteration count lets an attacker try passwords quickly.",
         "Use at least 100000 iterations for PBKDF2-HMAC-SHA256, or use Argon2 or scrypt.", 0.8, "S",
         weak_kdf),
    Rule("REA-CRY-011", "Weak cipher algorithm", "medium", "secrets", "MASVS-CRYPTO-1",
         "DES, RC4 and RC2 are broken. 3DES has a 64-bit block.", "Use AES-GCM.", 0.85, "M", weak_cipher),
    Rule("REA-CRY-003", "Key material is written into the code", "high", "secrets", "MASVS-CRYPTO-2",
         "A key or IV in code can be read by anyone who decompiles the app.",
         "Derive keys at run time or keep them in the Keystore. Use a random IV per message.", 0.8, "M",
         hardcoded_key, attacker="minutes"),
    Rule("REA-CRY-012", "A constant is hidden with XOR and decoded at run time", "low", "obfuscation",
         "MASVS-RESILIENCE-3",
         "XOR with a fixed byte hides a string from a plain text search but not from anyone who reads the "
         "decoder next to it. If the string is a key or token it is exposed.",
         "Do not ship the secret. Fetch it after authentication, or protect it with the Keystore.", 0.6, "M",
         xor_decoded_constant, attacker="minutes"),
    Rule("REA-NET-004", "Old TLS or SSL protocol", "medium", "network", "MASVS-NETWORK-1",
         "SSLv3, TLS 1.0 and TLS 1.1 have known attacks and are rejected by current servers.",
         'Use SSLContext.getInstance("TLSv1.2") or "TLS", and let the platform pick the version.', 0.85,
         "S", old_tls),
    Rule("REA-NET-005", "Secret sent in the URL query", "medium", "network", "MASVS-NETWORK-1",
         "URLs are logged by proxies, servers and browsers, and kept in history. A key in the query leaks "
         "through all of them.", "Send keys and tokens in a header or the request body.", 0.65, "S",
         key_in_url),
]
