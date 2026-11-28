"""WebView, storage and IPC rules for decompiled Java."""
from __future__ import annotations

import re
from typing import List

from .engine import (Ctx, Hit, Rule, class_hit, hit_at, is_sensitive, literal, number, param_names,
                     SENSITIVE)
from .index import Index

SENS_KEY = re.compile(r"(?i)(token|passw|passwd|pwd|secret|\bpin\b|session|auth|api[_-]?key|credential|jwt|"
                      r"refresh|\botp\b|private)")
GUARD_WEB = re.compile(r"getHost\(|getAuthority\(|startsWith\(\"https?:|(?i:allow|trusted|whitelist)|"
                       r"getScheme\(")
WEB_SOURCES = ("getData", "getDataString", "getStringExtra", "getQueryParameter", "getExtras",
               "getParcelableExtra", "getIntent", "getString", "getLastPathSegment", "getPath")


# --- WebView
def js_bridge(ix: Index, ctx: Ctx) -> List[Hit]:
    hits = []
    for m, c in ix.find_calls("addJavascriptInterface"):
        cls_name = ""
        if c.args:
            mm = re.match(r"new\s+([\w.]+)\s*\(", c.args[0])
            cls_name = mm.group(1).split(".")[-1] if mm else ""
        sens, note = False, "The exposed object is not known."
        for k in ix.by_name.get(cls_name, []):
            exposed = [x for x in k.methods if "JavascriptInterface" in x.annotations]
            if exposed:
                names = [x.name for x in exposed]
                note = "Exposed methods of %s: %s." % (cls_name, ", ".join(names[:6]))
                fields = " ".join(f.name for f in k.fields)
                sens = any(is_sensitive(n) for n in names) or is_sensitive(fields)
        hits.append(hit_at(m, c.line, note, sev="high" if sens else "medium", conf=0.8 if sens else 0.65))
    return hits


def untrusted_url(ix: Index, ctx: Ctx) -> List[Hit]:
    hits = []
    for m in ix.methods:
        params = set(param_names(m.params))
        body = ix.body_text(m)
        for c in ix.calls(m):
            if c.name not in ("loadUrl", "loadDataWithBaseURL", "evaluateJavascript", "postUrl") or not c.args:
                continue
            arg = c.args[0]
            if re.fullmatch(r'("[^"]*"\s*\+?\s*)+', arg):
                continue
            ids = set(re.findall(r"[A-Za-z_]\w*", arg))
            calls = {x.name for x in ix.calls(m) if c.tok < x.tok < c.close} | set(re.findall(r"(\w+)\(", arg))
            from_input = bool(ids & params) or bool(calls & set(WEB_SOURCES))
            if not from_input:
                continue
            guarded = bool(GUARD_WEB.search(body))
            js = "setJavaScriptEnabled(true)" in ix.class_text(m.cls)
            if guarded:
                continue
            hits.append(hit_at(m, c.line, "The URL comes from a parameter or intent data and no host or "
                                          "scheme check is visible in this method.",
                               sev="high" if js else "medium", conf=0.6))
    return hits


def mixed_content(ix: Index, ctx: Ctx) -> List[Hit]:
    hits = []
    for m, c in ix.find_calls("setMixedContentMode"):
        a = c.args[0] if c.args else ""
        if a.strip() == "0" or a.endswith("MIXED_CONTENT_ALWAYS_ALLOW"):
            hits.append(hit_at(m, c.line, "MIXED_CONTENT_ALWAYS_ALLOW."))
        elif a.strip() == "2" or a.endswith("MIXED_CONTENT_COMPATIBILITY_MODE"):
            hits.append(hit_at(m, c.line, "MIXED_CONTENT_COMPATIBILITY_MODE.", sev="low", conf=0.6))
    return hits


def webview_debug(ix: Index, ctx: Ctx) -> List[Hit]:
    hits = []
    for m, c in ix.find_calls("setWebContentsDebuggingEnabled"):
        if c.args and c.args[0].strip() == "true":
            guarded = re.search(r"BuildConfig\.DEBUG|FLAG_DEBUGGABLE", ix.body_text(m))
            hits.append(hit_at(m, c.line, "Debugging is switched on when the build is debuggable only."
                               if guarded else "", sev="low" if guarded else None))
    return hits


# --- storage
def _sealed(body: str, value: str) -> bool:
    """Is the stored value the output of an encryption in this method (`ct = cipher.doFinal(...)`, then
    `Base64.encodeToString(ct, 0)`)? Then it is ciphertext, not the secret."""
    for name in set(re.findall(r"[A-Za-z_]\w*", value)):
        if re.search(r"\b%s\s*=\s*[^;]*\.(doFinal|wrap|update)\(" % re.escape(name), body):
            return True
    return False


def prefs_secret(ix: Index, ctx: Ctx) -> List[Hit]:
    hits = []
    for m in ix.methods:
        body = ix.body_text(m)
        if re.search(r"EncryptedSharedPreferences|MasterKey|AndroidKeyStore", body + m.cls.name):
            continue
        for c in ix.calls(m):
            if c.name in ("putString", "putStringSet", "putInt", "putLong") and c.args and \
                    (c.recv_call in ("edit", "putString", "putInt", "putLong", "putBoolean") or
                     "edit" in c.qual.lower() or "pref" in c.qual.lower() or "editor" in c.qual.lower()):
                key = literal(c.args[0])
                value = " ".join(c.args[1:])
                if key and SENS_KEY.search(key) and not re.search(r"(?i)encrypt|cipher|seal|wrap", value) \
                        and not _sealed(body, value):
                    hits.append(hit_at(m, c.line, 'Preference key "%s".' % key))
    return hits


def world_readable(ix: Index, ctx: Ctx) -> List[Hit]:
    hits = []
    for m in ix.methods:
        for c in ix.calls(m):
            if c.name in ("getSharedPreferences", "openFileOutput", "getDir") and len(c.args) > 1:
                mode = c.args[1]
                n = number(mode)
                if (n is not None and n in (1, 2, 3)) or re.search(r"MODE_WORLD_(READ|WRITE)ABLE", mode):
                    hits.append(hit_at(m, c.line, "File mode %s." % mode))
    return hits


WRITE = re.compile(r"FileOutputStream|FileWriter|openFileOutput|\.write\(|PrintWriter|BufferedWriter")


def external_storage(ix: Index, ctx: Ctx) -> List[Hit]:
    hits = []
    for m in ix.methods:
        body = ix.body_text(m)
        if not WRITE.search(body):
            continue
        for c in ix.calls(m):
            public = c.name in ("getExternalStorageDirectory", "getExternalStoragePublicDirectory")
            private = c.name in ("getExternalFilesDir", "getExternalCacheDir", "getExternalFilesDirs")
            if not (public or private):
                continue
            sens = is_sensitive(body) or is_sensitive(m.name + m.cls.name)
            if public:
                hits.append(hit_at(m, c.line, "Writes under shared external storage." +
                                   (" The data looks sensitive." if sens else ""),
                                   sev="high" if sens else None))
            else:
                hits.append(hit_at(m, c.line, "Writes under app-specific external storage, readable by "
                                              "other apps before Android 11.", sev="low", conf=0.5))
    return hits


def clipboard(ix: Index, ctx: Ctx) -> List[Hit]:
    hits = []
    for m, c in ix.find_calls("setPrimaryClip"):
        ctxtext = ix.body_text(m) + " " + m.cls.name + " " + m.name
        if is_sensitive(ctxtext) and not re.search(r"EXTRA_IS_SENSITIVE", ctxtext):
            hits.append(hit_at(m, c.line, "The clip is built from a sensitive-looking value."))
    return hits


SENSITIVE_UI = re.compile(r"TYPE_TEXT_VARIATION_PASSWORD|PasswordTransformationMethod|BiometricPrompt|"
                          r"setInputType\(\s*(129|18|225|145)\s*\)|TYPE_NUMBER_VARIATION_PASSWORD")


def no_flag_secure(ix: Index, ctx: Ctx) -> List[Hit]:
    if ctx.library:
        return []
    anywhere = False
    first = None
    for m in ix.methods:
        if Index.is_library(m.cls.file.path):
            continue
        body = ix.body_text(m)
        if re.search(r"FLAG_SECURE|\b8192\b|setSecure\(", body):
            anywhere = True
            break
        if first is None:
            mt = SENSITIVE_UI.search(body)
            if mt:
                call = next((c for c in ix.calls(m)), None)
                first = hit_at(m, call.line if call else m.line,
                               "A screen with a password or biometric input exists (%s) and no code in the "
                               "app sets FLAG_SECURE, so screenshots, screen recording and the recent-apps "
                               "preview can show it." % mt.group(0)[:40])
    return [first] if first and not anywhere else []


def password_input_flags(ix: Index, ctx: Ctx) -> List[Hit]:
    hits = []
    for m, c in ix.find_calls("setInputType"):
        a = c.args[0] if c.args else ""
        n = number(a)
        if n is not None:
            is_pw = (n & 0xFFF) in (0x81, 0x91, 0xE1, 0x12)  # class+variation: password kinds
            has_flag = bool(n & 0x80000)
        else:
            is_pw = bool(re.search(r"TYPE_TEXT_VARIATION_(VISIBLE_|WEB_)?PASSWORD|TYPE_NUMBER_VARIATION_PASSWORD", a))
            has_flag = "NO_SUGGESTIONS" in a
        if is_pw and not has_flag:
            hits.append(hit_at(m, c.line, "The input type has no TYPE_TEXT_FLAG_NO_SUGGESTIONS."))
    return hits


# --- IPC and platform
IMMUTABLE = 0x4000000


def mutable_pending_intent(ix: Index, ctx: Ctx) -> List[Hit]:
    hits = []
    for m in ix.methods:
        for c in ix.calls(m):
            if c.qual.split(".")[-1] != "PendingIntent" or c.name not in (
                    "getActivity", "getBroadcast", "getService", "getForegroundService", "getActivities"):
                continue
            if len(c.args) < 4:
                continue
            flags, intent = c.args[3], c.args[2]
            if "FLAG_IMMUTABLE" in flags:
                continue
            parts = [number(p) for p in flags.split("|")]
            if all(p is not None for p in parts):
                mutable = not any(p & IMMUTABLE for p in parts)
            else:
                mutable = True  # no FLAG_IMMUTABLE: mutable by default before Android 12
            if not mutable:
                continue
            empty = bool(re.fullmatch(r"new Intent\(\s*\)", intent.strip()))
            implicit = bool(re.fullmatch(r'new Intent\(\s*"[^"]*"\s*\)', intent.strip()))
            hits.append(hit_at(m, c.line, "Flags %s, base intent %s." % (
                flags, "is empty" if empty else "is implicit" if implicit else "is not shown as explicit"),
                sev="high" if (empty or implicit) else "medium", conf=0.8 if (empty or implicit) else 0.6))
    return hits


REDIRECT_GUARD = re.compile(r"getComponent\(|setComponent\(|getPackage\(|setPackage\(|resolveActivity\(|"
                            r"(?i:allow|whitelist|trusted)|\.contains\(|\.equals\(")
SINKS = ("startActivity", "startActivityForResult", "startService", "sendBroadcast", "startForegroundService",
         "bindService", "sendOrderedBroadcast")


def intent_redirection(ix: Index, ctx: Ctx) -> List[Hit]:
    hits = []
    for m in ix.methods:
        body = ix.body_text(m)
        if "getParcelableExtra" not in body and "getParcelable(" not in body and "getSerializableExtra" not in body:
            continue
        tainted = set()
        for mm in re.finditer(r"(?:Intent|Parcelable)?\s*(\w+)\s*=\s*\(?(?:\(Intent\)\s*)?[\w.()]*"
                              r"get(?:Parcelable|Serializable)(?:Extra)?\(", body):
            tainted.add(mm.group(1))
        for c in ix.calls(m):
            if c.name in SINKS and c.args:
                a = c.args[0]
                direct = re.search(r"get(Parcelable|Serializable)(Extra)?\(", a)
                var = a.strip() in tainted
                if direct or var:
                    guarded = bool(REDIRECT_GUARD.search(body.replace(a, "")))
                    if guarded:
                        continue
                    hits.append(hit_at(m, c.line, "An Intent taken from another Intent's extras is started "
                                                  "without checking its target.", before=2, after=1))
    return hits


def implicit_broadcast(ix: Index, ctx: Ctx) -> List[Hit]:
    hits = []
    for m in ix.methods:
        body = ix.body_text(m)
        implicit_vars = set(re.findall(r'Intent\s+(\w+)\s*=\s*new Intent\(\s*"[^"]*"\s*\)\s*;', body))
        for c in ix.calls(m):
            if c.name in ("sendBroadcast", "sendStickyBroadcast") and len(c.args) == 1 and \
                    c.args[0].strip() in implicit_vars:
                v = c.args[0].strip()
                if re.search(r"\b%s\.(setPackage|setComponent)\(" % re.escape(v), body):
                    continue
                extras = [x for x in ix.calls(m) if x.name == "putExtra" and x.qual == v]
                sens = [x for x in extras if x.args and ((literal(x.args[0]) and SENS_KEY.search(
                    literal(x.args[0]) or "")) or is_sensitive(" ".join(x.args[1:])))]
                if sens:
                    hits.append(hit_at(m, c.line, 'The broadcast carries "%s" and any app can receive it.'
                                       % (literal(sens[0].args[0]) or sens[0].args[0])))
    return hits


FILE_GUARD = re.compile(r"getCanonicalPath\(|getCanonicalFile\(|toRealPath\(|normalize\(|startsWith\(|"
                        r"contains\(\"\.\.\"|\"\.\.\"")


def provider_traversal(ix: Index, ctx: Ctx) -> List[Hit]:
    hits = []
    for c in ix.classes:
        if not ix.is_subclass_of(c, "ContentProvider"):
            continue
        for m in c.methods:
            body = ix.body_text(m)
            if FILE_GUARD.search(body):
                continue
            for call in ix.calls(m):
                if call.kind == "new" and call.name == "File" and len(call.args) == 2 and re.search(
                        r"getPath\(|getLastPathSegment\(|getPathSegments\(|getEncodedPath\(|toString\(", call.args[1]):
                    hits.append(hit_at(m, call.line, "The file path comes from the request URI and is not "
                                                     "checked against the base directory."))
    return hits


def zip_slip(ix: Index, ctx: Ctx) -> List[Hit]:
    hits = []
    for m in ix.methods:
        body = ix.body_text(m)
        if not re.search(r"getNextEntry\(|\.entries\(\)|nextElement\(|ZipInputStream|ZipFile", body):
            continue
        if FILE_GUARD.search(body):
            continue
        for c in ix.calls(m):
            if c.kind == "new" and c.name in ("File", "FileOutputStream") and any(
                    ".getName()" in a for a in c.args):
                hits.append(hit_at(m, c.line, "An archive entry name is used as a file path without a "
                                              "canonical path check."))
    return hits


def local_server(ix: Index, ctx: Ctx) -> List[Hit]:
    hits = []
    for m in ix.methods:
        for c in ix.calls(m):
            if c.kind == "new" and c.name == "ServerSocket":
                if len(c.args) == 3 and re.search(r"(?i)loopback|127\.0\.0\.1|localhost", c.args[2]):
                    continue
                if len(c.args) <= 3 and c.args:
                    hits.append(hit_at(m, c.line, "The socket binds every network interface."))
            elif c.kind == "new" and c.name == "InetSocketAddress" and len(c.args) == 1 and \
                    re.search(r"\bport\b|\d{2,5}", c.args[0]) and "HttpServer" in ix.body_text(m):
                hits.append(hit_at(m, c.line, "The HTTP server binds every network interface."))
    return hits


RULES = [
    Rule("REA-WEB-002", "JavaScript bridge exposes app code to web content", "medium", "exposure",
         "MASVS-PLATFORM-2",
         "Every page the WebView shows can call the exposed methods. If a page is not fully trusted, it "
         "can read what they return.", "Expose nothing sensitive. Load only trusted https pages in a "
         "WebView with a bridge, and keep the bridge object minimal.", 0.65, "M", js_bridge),
    Rule("REA-WEB-003", "WebView loads a URL that comes from outside the app", "medium", "exposure",
         "MASVS-PLATFORM-2",
         "A deep link or intent can make the app load any page, with JavaScript and the app's cookies and "
         "bridges available to it.", "Allow only https URLs on a fixed list of hosts before calling "
         "loadUrl.", 0.6, "S", untrusted_url,
         limits="Looks at one method. A check made by the caller is not seen. Flow analysis (phase 13) "
                "follows the value across methods."),
    Rule("REA-WEB-004", "WebView allows mixed content", "medium", "network", "MASVS-NETWORK-1",
         "An https page can load scripts and images over http, which a network attacker can change.",
         "Use MIXED_CONTENT_NEVER_ALLOW.", 0.85, "S", mixed_content,
         fixed_code="webView.getSettings().setMixedContentMode(WebSettings.MIXED_CONTENT_NEVER_ALLOW);"),
    Rule("REA-WEB-005", "WebView debugging is switched on", "medium", "exposure", "MASVS-PLATFORM-2",
         "Anyone with a USB cable can inspect and script every WebView through Chrome DevTools.",
         "Enable it only in debug builds: guard it with BuildConfig.DEBUG.", 0.8, "S", webview_debug),
    Rule("REA-STO-001", "Secret kept in SharedPreferences", "medium", "storage", "MASVS-STORAGE-1",
         "Preference files are plain XML. A rooted device, a backup or another vulnerability reads them.",
         "Keep tokens in EncryptedSharedPreferences or the Android Keystore.", 0.75, "M", prefs_secret),
    Rule("REA-STO-002", "File is world readable or writable", "high", "storage", "MASVS-STORAGE-1",
         "MODE_WORLD_READABLE and MODE_WORLD_WRITEABLE let other apps read or change the file (and throw "
         "on newer Android).", "Use MODE_PRIVATE and share data through a FileProvider.", 0.9, "S",
         world_readable),
    Rule("REA-STO-003", "Data is written to external storage", "medium", "storage", "MASVS-STORAGE-2",
         "Shared storage is readable by other apps and by the user's computer. App-specific external "
         "storage was readable by apps with storage permission before Android 11.",
         "Write app data under getFilesDir() and keep secrets out of files.", 0.7, "M", external_storage),
    Rule("REA-STO-004", "Sensitive value is copied to the clipboard", "medium", "storage", "MASVS-STORAGE-2",
         "On older Android any app can read the clipboard, and clipboard managers and cloud sync copy it.",
         "Do not put secrets on the clipboard. If you must, mark the clip with EXTRA_IS_SENSITIVE and clear "
         "it after a short time.", 0.65, "S", clipboard),
    Rule("REA-STO-005", "No screen capture protection (FLAG_SECURE)", "low", "storage", "MASVS-PLATFORM-3",
         "Screenshots, screen recording and the recent-apps preview can show sensitive screens.",
         "Set WindowManager.LayoutParams.FLAG_SECURE on screens that show credentials or personal data.",
         0.6, "S", no_flag_secure,
         fixed_code="getWindow().setFlags(WindowManager.LayoutParams.FLAG_SECURE,\n"
                    "                WindowManager.LayoutParams.FLAG_SECURE);",
         limits="Absence of FLAG_SECURE anywhere in the app's own code, with a password or biometric screen "
                "present. Which screens are sensitive is a judgment."),
    Rule("REA-STO-006", "Password field lets the keyboard suggest and learn", "low", "storage",
         "MASVS-PLATFORM-3",
         "Without TYPE_TEXT_FLAG_NO_SUGGESTIONS some keyboards may store what is typed.",
         "Add TYPE_TEXT_FLAG_NO_SUGGESTIONS to the input type of password fields.", 0.5, "S",
         password_input_flags),
    Rule("REA-IPC-001", "Mutable PendingIntent", "medium", "exposure", "MASVS-PLATFORM-1",
         "Another app that receives a mutable PendingIntent can fill in the empty fields and make the app "
         "act on its behalf (Intent redirection).", "Use FLAG_IMMUTABLE and an explicit intent, or "
         "FLAG_MUTABLE only where an app really must change it.", 0.7, "S", mutable_pending_intent,
         fixed_code="PendingIntent.getActivity(ctx, 0, new Intent(ctx, Target.class),\n"
                    "        PendingIntent.FLAG_IMMUTABLE | PendingIntent.FLAG_UPDATE_CURRENT);"),
    Rule("REA-IPC-002", "Intent taken from an extra is started without a check", "high", "exposure",
         "MASVS-PLATFORM-1",
         "Another app can put any Intent in the extra, so this app starts components for it, including "
         "ones that are not exported (Intent redirection).",
         "Check the target component against a fixed list, or do not start Intents from extras.", 0.7, "M",
         intent_redirection,
         limits="Looks at one method. A check made by the caller is not seen."),
    Rule("REA-IPC-003", "Sensitive data in an implicit broadcast", "medium", "exposure", "MASVS-PLATFORM-1",
         "Any app that registers for the action receives the broadcast and its extras.",
         "Use an explicit broadcast with setPackage, a permission, or LocalBroadcastManager-style "
         "in-process messaging.", 0.7, "S", implicit_broadcast),
    Rule("REA-IPC-004", "Content provider builds a file path from the URI without a check", "high",
         "exposure", "MASVS-PLATFORM-1",
         "A URI such as content://auth/../../shared_prefs/x can reach files outside the intended "
         "directory (path traversal).", "Resolve the file, call getCanonicalPath() and check that it "
         "starts with the allowed base directory.", 0.8, "S", provider_traversal,
         fixed_code="File f = new File(base, uri.getLastPathSegment()).getCanonicalFile();\n"
                    "if (!f.getPath().startsWith(base.getCanonicalPath() + File.separator)) {\n"
                    "    throw new SecurityException();\n}"),
    Rule("REA-IPC-005", "Zip entry name used as a file path (Zip Slip)", "high", "exposure",
         "MASVS-STORAGE-2",
         "An archive entry named ../../x writes outside the target folder, which can overwrite app code "
         "or data.", "Check the canonical path of every entry against the target directory.", 0.85, "S",
         zip_slip),
    Rule("REA-NET-006", "Local server listens on every network interface", "medium", "network",
         "MASVS-NETWORK-1",
         "A server on 0.0.0.0 can be reached from the local network and from other apps, with no "
         "authentication.", "Bind to the loopback address only, and authenticate requests.", 0.7, "S",
         local_server,
         fixed_code="new ServerSocket(0, 50, InetAddress.getLoopbackAddress());"),
]
