"""Checks for Electron apps and JavaScript bundles (stdlib only).

Targets: .asar files, Electron app directories (also macOS .app), JS app directories,
single .js/.mjs/.map files. All checks are heuristics and state their limitations.
"""
from __future__ import annotations

import functools
import mmap
import os
import re
from typing import Any, Callable, Dict, List, Optional, Tuple

from ..asar import Asar
from ..detect import detect_kind
from ..models import Category, Finding, Severity, TargetKind, UnreadableTarget
from ..registry import check
from .common import MAX_ENTRY, list_lines, make_finding as _finding, scan_secrets

JS_KINDS = (TargetKind.ELECTRON, TargetKind.WEB_JS)
CODE_EXT = (".js", ".mjs", ".cjs", ".jsx")
MAX_FILES = 20000
FUSE_SENTINEL = b"dL7pKGdnNz796PbbjQWNKmHXBZaB9tsX"
FUSE_NAMES = ["RunAsNode", "EnableCookieEncryption", "EnableNodeOptionsEnvironmentVariable",
              "EnableNodeCliInspectArguments", "EnableEmbeddedAsarIntegrityValidation",
              "OnlyLoadAppFromAsar", "LoadBrowserProcessSpecificV8Snapshot",
              "GrantFileProtocolExtraPrivileges"]


class Tree:
    """Files of the target as (name, lazy reader) pairs, plus optional Electron fuse bytes."""

    def __init__(self, entries: List[Tuple[str, Callable[[], bytes]]],
                 fuses: Optional[bytes] = None):
        self.entries = entries
        self.fuses = fuses

    def app_code(self) -> List[Tuple[str, bytes]]:
        out = []
        for name, read in self.entries:
            if name.lower().endswith(CODE_EXT) and "node_modules/" not in name:
                out.append((name, read()))
        return out


def _read_file(path: str) -> bytes:
    try:
        if os.path.getsize(path) > MAX_ENTRY:
            return b""
        with open(path, "rb") as f:
            return f.read()
    except OSError:
        return b""


def _dir_entries(root: str) -> List[Tuple[str, Callable[[], bytes]]]:
    out: List[Tuple[str, Callable[[], bytes]]] = []
    for base, dirs, files in os.walk(root):
        dirs.sort()
        for fn in sorted(files):
            fp = os.path.join(base, fn)
            if os.path.islink(fp):
                continue
            out.append((os.path.relpath(fp, root).replace(os.sep, "/"),
                        (lambda fp=fp: _read_file(fp))))
            if len(out) >= MAX_FILES:
                return out
    return out


def _find_fuses(root: str) -> Optional[bytes]:
    cands = []
    for sub in ("", "Contents/MacOS", "Contents/Frameworks/Electron Framework.framework",
                "Contents/Frameworks/Electron Framework.framework/Versions/A"):
        d = os.path.join(root, sub)
        if os.path.isdir(d):
            for fn in sorted(os.listdir(d)):
                fp = os.path.join(d, fn)
                if os.path.isfile(fp) and not os.path.islink(fp) and \
                        os.path.getsize(fp) > 5 * 1024 * 1024:
                    cands.append(fp)
    # the executable can be small (a launcher): look at files named like Electron too
    for sub in ("", "Contents/MacOS"):
        d = os.path.join(root, sub)
        if os.path.isdir(d):
            for fn in sorted(os.listdir(d)):
                fp = os.path.join(d, fn)
                if fp not in cands and os.path.isfile(fp) and not os.path.islink(fp) and \
                        fn.lower() in ("electron", "electron.exe") and os.path.getsize(fp) < 2 * 1024 * 1024 * 1024:
                    cands.append(fp)
    for fp in cands[:8]:
        try:
            with open(fp, "rb") as f, mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ) as mm:
                i = mm.find(FUSE_SENTINEL)
                if i < 0:
                    continue
                p = i + len(FUSE_SENTINEL)
                n = mm[p + 1]
                return bytes(mm[p + 2:p + 2 + n])
        except (OSError, ValueError, IndexError):
            continue
    return None


def _build_tree(path: str) -> Tree:
    if os.path.isfile(path):
        if path.lower().endswith(".asar"):
            try:
                return Tree(Asar(path).entries())
            except (OSError, ValueError, KeyError) as e:
                raise UnreadableTarget("bad asar: %s" % e)
        return Tree([(os.path.basename(path), lambda: _read_file(path))])
    entries: List[Tuple[str, Callable[[], bytes]]] = []
    for rel in ("app.asar", "resources/app.asar", "Contents/Resources/app.asar"):
        fp = os.path.join(path, *rel.split("/"))
        if os.path.isfile(fp):
            try:
                entries = [("%s!%s" % (rel, n), r) for n, r in Asar(fp).entries()]
            except (OSError, ValueError, KeyError) as e:
                raise UnreadableTarget("bad asar: %s" % e)
            break
    if not entries:
        entries = _dir_entries(path)
    if not entries:
        raise UnreadableTarget("no files found in %s" % path)
    return Tree(entries, _find_fuses(path))


@functools.lru_cache(maxsize=2)
def _tree(path: str) -> Tree:
    return _build_tree(path)


def _is_electron(path: str) -> bool:
    return detect_kind(path) == TargetKind.ELECTRON


# ----------------------------------------------------------------- obfuscation

OBF_MARKER = re.compile(rb"_0x[0-9a-f]{4,6}")
HEX_ESC = re.compile(rb"\\x[0-9a-f]{2}")
MAP_URL = re.compile(rb"sourceMappingURL=")


@check("js_obfuscation", JS_KINDS, [Category.OBFUSCATION])
def obfuscation_check(path: str) -> List[Finding]:
    t = _tree(path)
    out: List[Finding] = []
    maps = [n for n, _ in t.entries if n.lower().endswith(".map") and "node_modules/" not in n]
    code = t.app_code()
    for n, data in code:
        if MAP_URL.search(data) and n not in maps and not n.endswith(".map"):
            maps.append(n)
    if maps:
        out.append(_finding(
            "AREA-JS-002", "Source maps are shipped", Category.OBFUSCATION, Severity.HIGH,
            maps[0], list_lines(maps, 5),
            "Source maps restore original file names, comments and often the full source.",
            "Do not ship source maps. Upload them to your error tracker instead.",
            "// webpack: devtool: false   (or 'hidden-source-map' and keep the files out of the package)",
            masvs="MASVS-RESILIENCE-3", effort="S", attacker="minutes", conf=0.9,
            limits="A sourceMappingURL comment or .map file exists. The map itself was not parsed."))
    total = sum(len(d) for _, d in code)
    if any(n.lower().endswith(".jsc") for n, _ in t.entries):
        return out  # V8 bytecode (for example bytenode): no readable source
    if total < 1024:
        if not out:
            out.append(_finding(
                "AREA-JS-000", "Too little application code to rate obfuscation",
                Category.OBFUSCATION, Severity.INFO, "code", "%d bytes of app JavaScript" % total,
                "Obfuscation level could not be rated.", "Rescan a full build.", conf=1.0,
                limits="Files under node_modules are not rated.", inconclusive=True))
        return out
    lines = sum(d.count(b"\n") + 1 for _, d in code)
    avg = total / lines
    longest = max((len(ln) for _, d in code for ln in d.split(b"\n")), default=0)
    markers = sum(len(OBF_MARKER.findall(d)) for _, d in code)
    escapes = sum(len(HEX_ESC.findall(d)) for _, d in code)
    # a small app has few identifiers, so also count how dense the obfuscator's names are
    if markers >= 100 or escapes >= 200 or (markers >= 10 and markers * 1000 >= 8 * total):
        return out
    limits = ("Heuristic on code shape (line length, identifier patterns). It does not measure "
              "string encryption or control-flow protection.")
    fix = ("Use a JavaScript obfuscator (string array encoding, control-flow flattening) or "
           "compile to V8 bytecode, and keep security-critical logic on the server.")
    if avg > 300 or longest > 10000:
        out.append(_finding(
            "AREA-JS-001", "Code is minified but not obfuscated", Category.OBFUSCATION,
            Severity.MEDIUM, code[0][0], "average line length %d, no obfuscator patterns" % avg,
            "A beautifier restores the structure in seconds. Strings and logic stay readable.",
            fix, masvs="MASVS-RESILIENCE-3", effort="M", attacker="minutes", conf=0.7,
            limits=limits))
    else:
        out.append(_finding(
            "AREA-JS-001", "Source code is readable", Category.OBFUSCATION, Severity.HIGH,
            code[0][0], "average line length %d, %d files, no minification" % (avg, len(code)),
            "The shipped code is the original source, so the logic is directly readable.",
            fix, masvs="MASVS-RESILIENCE-3", effort="M", attacker="minutes", conf=0.85,
            limits=limits))
    if _is_site(path):
        for f in out:
            if f.id == "AREA-JS-001":       # readable front-end code is normal on the web, not a hole
                f.severity = Severity.INFO
                f.impact = ("Every visitor's browser receives this code, so anyone can read it. That is normal "
                            "for a website; it matters only if the code holds secrets or makes security "
                            "decisions that the server does not repeat.")
                f.fix.summary = ("Keep secrets, prices and authorization checks on the server. Obfuscation is "
                                 "optional for a website and does not stop a determined reader.")
                f.fix.code = ""
    return out


def _is_site(path: str) -> bool:
    from ..web import read_marker

    return os.path.isdir(path) and read_marker(path) is not None


# --------------------------------------------------------------------- secrets

SECRET_FILE = re.compile(r"(^|/)(\.env(\.[\w-]+)?|id_rsa|id_ed25519|[^/]+\.(pem|p12|pfx|jks|keystore))$",
                         re.IGNORECASE)
SECRET_FILE_OK = re.compile(r"\.(example|sample|template|dist)$", re.IGNORECASE)


@check("js_secrets", JS_KINDS, [Category.SECRETS])
def secrets_check(path: str) -> List[Finding]:
    t = _tree(path)
    out = scan_secrets(t.entries)
    files = [n for n, _ in t.entries if SECRET_FILE.search(n) and not SECRET_FILE_OK.search(n)
             and "node_modules/" not in n]
    if files:
        out.append(_finding(
            "AREA-JS-003", "Secret or key files are shipped", Category.SECRETS, Severity.HIGH,
            files[0], list_lines(files, 5),
            "Environment files and key stores in the package give attackers credentials.",
            "Exclude these files from the package and rotate anything they contained.",
            '"files": ["dist/**"]   // package.json allow-list',
            masvs="MASVS-CRYPTO-2", effort="S", attacker="minutes", conf=0.8,
            limits="File names only. The content was not judged."))
    return out


HTTP_URL = re.compile(
    rb"http://(?!localhost|127\.0\.0\.1|0\.0\.0\.0|www\.w3\.org|schemas\.|json-schema\.org|"
    rb"example\.)[A-Za-z0-9.-]+\.[A-Za-z]{2,}[^\s\"'<>)]*")


@check("js_network", JS_KINDS, [Category.NETWORK], quick=False)
def network_check(path: str) -> List[Finding]:
    hosts = set()
    for _, data in _tree(path).app_code():
        for m in HTTP_URL.finditer(data):
            hosts.add(re.sub(rb"^http://([^/:]+).*$", rb"\1", m.group(0)).decode("ascii", "replace"))
    if not hosts:
        return []
    return [_finding(
        "AREA-JS-004", "Cleartext http:// endpoints in code", Category.NETWORK, Severity.LOW,
        "code", list_lines(sorted(hosts), 8),
        "Requests to these hosts can be read and modified in transit.",
        "Use https:// for every endpoint.", masvs="MASVS-NETWORK-1", effort="S",
        attacker="minutes", conf=0.6,
        limits="URL pattern match. Some URLs may be identifiers or documentation links.")]


# ------------------------------------------------------------ code patterns (the app's own code, read only)

TOKEN_STORE = re.compile(
    rb"(?:localStorage|sessionStorage)\s*(?:\.setItem\(\s*|\[\s*)[\"'`]([^\"'`]{0,40}"
    rb"(?:token|jwt|auth|session|secret|passw|bearer|refresh)[^\"'`]{0,40})[\"'`]", re.I)
MSG_LISTENER = re.compile(rb"(?:window|self|globalThis)?\.?(?:addEventListener\(\s*[\"']message[\"']|onmessage\s*=)")
WORKER_HINT = re.compile(rb"importScripts\(|WorkerGlobalScope|DedicatedWorker")
HTML_SINK = re.compile(
    rb"(?:\.(?:innerHTML|outerHTML)\s*\+?=|\.insertAdjacentHTML\(\s*[^,]{1,20},|document\.write(?:ln)?\(|"
    rb"\beval\(|setTimeout\(\s*(?=[^,)]*\+)|new\s+Function\()"
    rb"[^;\n]{0,160}?(location\.(?:hash|search|href)|document\.(?:URL|documentURI|referrer)|"
    rb"URLSearchParams|\b(?:e|ev|evt|event|msg|message)\.data\b)")


def _where(name: str, data: bytes, at: int) -> str:
    line = data.count(b"\n", 0, at) + 1
    text = data[at: at + 90].split(b"\n", 1)[0].decode("latin-1").strip()
    return "%s:%d: %s" % (name, line, text)


@check("js_code_patterns", JS_KINDS, [], quick=False)
def code_patterns_check(path: str) -> List[Finding]:
    """Three weak patterns in the app's own front-end code: tokens kept where any script can read them,
    message listeners that take messages from any window, and page address or message data written into HTML."""
    return list(_code_patterns(path))


def _pattern_categories(path: str) -> List[Category]:
    # A few patterns do not cover storage or exposure as a whole: a clean result claims nothing, a hit
    # counts in its category.
    return sorted({f.category for f in _code_patterns(path)}, key=lambda c: c.value)


code_patterns_check.categories_for = _pattern_categories  # type: ignore[attr-defined]


@functools.lru_cache(maxsize=8)
def _code_patterns(path: str) -> Tuple[Finding, ...]:
    store, listen, sink = [], [], []
    for name, data in _tree(path).app_code():
        if len(data) > 8 * 1024 * 1024:
            continue
        for m in TOKEN_STORE.finditer(data):
            store.append(_where(name, data, m.start()))
        if not WORKER_HINT.search(data):
            for m in MSG_LISTENER.finditer(data):
                body = data[m.end(): m.end() + 600]
                if b"origin" not in body and b"source" not in body:
                    listen.append(_where(name, data, m.start()))
        for m in HTML_SINK.finditer(data):
            sink.append(_where(name, data, m.start()))
    out: List[Finding] = []
    if store:
        out.append(_finding(
            "AREA-JS-005", "Login tokens are kept in localStorage or sessionStorage", Category.STORAGE,
            Severity.MEDIUM, store[0].split(":", 1)[0], list_lines(sorted(set(store)), 6),
            "Any script that runs in the page, including one injected through a single XSS bug or a compromised "
            "dependency, can read these values and use the session elsewhere.",
            "Keep session tokens in an HttpOnly, Secure, SameSite cookie set by the server, or keep them in memory "
            "only.", "Set-Cookie: session=...; HttpOnly; Secure; SameSite=Lax; Path=/",
            masvs="MASVS-STORAGE-1", effort="M", attacker="hours", conf=0.6,
            limits="Key-name match (token, jwt, auth, session, ...). Values stored under other names are not seen."))
    if listen:
        out.append(_finding(
            "AREA-JS-006", "A message listener does not check the sender's origin", Category.EXPOSURE,
            Severity.MEDIUM, listen[0].split(":", 1)[0], list_lines(sorted(set(listen)), 6),
            "Any site that opens or frames this page can send it messages, and the page acts on them as if they "
            "came from a trusted window.",
            "Compare event.origin with a fixed list of allowed origins before reading event.data.",
            "window.addEventListener('message', (e) => {\n  if (e.origin !== 'https://app.example.com') return;\n"
            "  handle(e.data);\n});", masvs="MASVS-PLATFORM-2", effort="S", attacker="hours", conf=0.5,
            limits="Looks for an origin or source check in the listener's next lines. A check in another function "
                   "is not seen; worker scripts are skipped."))
    if sink:
        out.append(_finding(
            "AREA-JS-007", "Page address or message data is written into HTML or run as code", Category.EXPOSURE,
            Severity.HIGH, sink[0].split(":", 1)[0], list_lines(sorted(set(sink)), 6),
            "Parts of the address or of a message come from whoever made the link or sent the message. Written "
            "into the page as HTML, or run as code, they can run script as your site (DOM-based XSS).",
            "Write such values with textContent, or build elements with createElement. Never pass them to "
            "innerHTML, document.write, eval or new Function. Add a strict Content-Security-Policy as a second "
            "line of defence.", "el.textContent = new URLSearchParams(location.search).get('name') || '';",
            masvs="MASVS-PLATFORM-2", effort="S", attacker="hours", conf=0.6,
            limits="Same-statement pattern match. Data that passes through a variable first is not followed, and a "
                   "sanitizer called in between is not recognised."))
    return tuple(out)


# ------------------------------------------------------------ electron settings

_T = rb"(?:true|!0)"
_F = rb"(?:false|!1)"
WEBPREF = ("webPreferences: { nodeIntegration: false, contextIsolation: true, sandbox: true,\n"
           "  webSecurity: true, preload: path.join(__dirname, 'preload.js') }")

# id, title, pattern, severity, category, impact, fix, code, effort, attacker, confidence
ELECTRON_RULES = [
    ("AREA-ELEC-001", "Node integration is enabled in a renderer", rb"nodeIntegration\s*:\s*" + _T,
     Severity.HIGH, Category.EXPOSURE,
     "Any script that runs in the window gets full Node.js access, so an XSS becomes code execution.",
     "Set nodeIntegration to false and expose a narrow API from a preload script.", WEBPREF, 0.85),
    ("AREA-ELEC-002", "Context isolation is disabled", rb"contextIsolation\s*:\s*" + _F,
     Severity.HIGH, Category.EXPOSURE,
     "Page scripts can reach the preload script's globals and Electron internals.",
     "Enable contextIsolation and use contextBridge.exposeInMainWorld.", WEBPREF, 0.85),
    ("AREA-ELEC-003", "Web security is disabled", rb"webSecurity\s*:\s*" + _F,
     Severity.HIGH, Category.EXPOSURE,
     "The same-origin policy is off, so any loaded page can read other origins' data.",
     "Remove webSecurity: false and fix the CORS problem it was hiding.", WEBPREF, 0.85),
    ("AREA-ELEC-004", "Renderer sandbox is disabled", rb"sandbox\s*:\s*" + _F,
     Severity.MEDIUM, Category.EXPOSURE,
     "A compromised renderer can reach the operating system without the Chromium sandbox.",
     "Enable the sandbox for all windows.", WEBPREF, 0.7),
    ("AREA-ELEC-005", "Remote module is enabled", rb"enableRemoteModule\s*:\s*" + _T,
     Severity.MEDIUM, Category.EXPOSURE,
     "Renderers can call main-process APIs directly, which widens the attack surface.",
     "Remove the remote module and use explicit IPC handlers.", "", 0.8),
    ("AREA-ELEC-006", "Insecure content is allowed", rb"allowRunningInsecureContent\s*:\s*" + _T,
     Severity.MEDIUM, Category.EXPOSURE,
     "HTTPS pages may load scripts over HTTP, which an attacker on the network can replace.",
     "Remove the option and serve all content over HTTPS.", "", 0.8),
    ("AREA-ELEC-007", "DevTools is opened from code", rb"openDevTools\s*\(",
     Severity.MEDIUM, Category.ANTI_DEBUG,
     "If this runs in release builds, anyone can inspect and change the app at runtime.",
     "Open DevTools only when the app is not packaged.",
     "if (!app.isPackaged) win.webContents.openDevTools()", 0.5),
    ("AREA-ELEC-008", "Inspector or remote debugging flag in code",
     rb"--inspect(?:-brk)?\b|--remote-debugging-port|appendSwitch\(\s*[\"']remote-debugging-port",
     Severity.MEDIUM, Category.ANTI_DEBUG,
     "A debugging port lets other processes attach to the app and run code in it.",
     "Remove debugging switches from release builds and disable the inspect fuses.", "", 0.5),
]

FUSE_CODE = ("await flipFuses(require('electron'), { version: FuseVersion.V1,\n"
             "  [FuseV1Options.RunAsNode]: false,\n"
             "  [FuseV1Options.EnableNodeOptionsEnvironmentVariable]: false,\n"
             "  [FuseV1Options.EnableNodeCliInspectArguments]: false,\n"
             "  [FuseV1Options.EnableEmbeddedAsarIntegrityValidation]: true,\n"
             "  [FuseV1Options.OnlyLoadAppFromAsar]: true })  // @electron/fuses")


@check("electron_config", [TargetKind.ELECTRON], [Category.EXPOSURE, Category.ANTI_DEBUG])
def electron_config_check(path: str) -> List[Finding]:
    code = _tree(path).app_code()
    out: List[Finding] = []
    for rid, title, pat, sev, cat, impact, fix, code_fix, conf in ELECTRON_RULES:
        hits = [n for n, d in code if re.search(pat, d)]
        if hits:
            out.append(_finding(
                rid, title, cat, sev, hits[0], list_lines(hits, 5), impact, fix, code_fix,
                masvs="MASVS-PLATFORM-2" if cat == Category.EXPOSURE else "MASVS-RESILIENCE-4",
                effort="S", attacker="minutes", conf=conf,
                limits="Pattern match on source. Dead or conditional code can still match."))
    return out


IPC_HANDLER = re.compile(rb"ipcMain\s*\.\s*(?:handle|handleOnce|on|once)\s*\(")
RUNS_INPUT = re.compile(rb"\b(?:exec|execSync|spawn|spawnSync|execFile|execFileSync)\s*\(\s*[A-Za-z_$]|"
                        rb"\beval\s*\(|new\s+Function\s*\(")
OPEN_EXTERNAL = re.compile(rb"openExternal\s*\(\s*([A-Za-z_$][\w$.]*)")
URL_GUARD = re.compile(rb"new URL\(|startsWith\(|\.has\(|\.includes\(|\.test\(|ALLOW|allowlist|whitelist")


@check("electron_ipc", [TargetKind.ELECTRON], [Category.EXPOSURE])
def electron_ipc_check(path: str) -> List[Finding]:
    """Main-process code that a compromised or malicious page can drive through IPC or a link."""
    code = _tree(path).app_code()
    out: List[Finding] = []
    run, ext = [], []
    for name, data in code:
        for m in IPC_HANDLER.finditer(data):
            nxt = IPC_HANDLER.search(data, m.end())
            window = data[m.end(): min(nxt.start() if nxt else len(data), m.end() + 700)]
            if RUNS_INPUT.search(window):
                run.append("%s: %s" % (name, data[m.start():m.start() + 60].decode("latin-1").splitlines()[0]))
        for m in OPEN_EXTERNAL.finditer(data):
            if not URL_GUARD.search(data[max(0, m.start() - 250): m.end() + 60]):
                ext.append("%s: openExternal(%s)" % (name, m.group(1).decode("latin-1")))
    if run:
        out.append(_finding(
            "AREA-ELEC-015", "An IPC handler runs a command or code from its argument", Category.EXPOSURE,
            Severity.HIGH, run[0].split(": ", 1)[0], list_lines(run, 5),
            "Any page the window loads, including an injected script, can make the main process run a command "
            "with the user's rights.", "Never pass an IPC argument to exec, spawn or eval. Offer fixed, named "
            "actions and validate their arguments.", "ipcMain.handle('open-report', (e, id) => openReport(String(id)));",
            masvs="MASVS-PLATFORM-2", effort="M", attacker="minutes", conf=0.6,
            limits="Pattern match in the handler's next lines. A check made elsewhere is not seen."))
    if ext:
        out.append(_finding(
            "AREA-ELEC-016", "shell.openExternal is called with an unchecked URL", Category.EXPOSURE,
            Severity.MEDIUM, ext[0].split(": ", 1)[0], list_lines(ext, 5),
            "A link in remote or user content can open file:, smb: or custom-protocol URLs and start programs.",
            "Open only https URLs of a fixed list of hosts.",
            "if (new URL(url).protocol === 'https:' && ALLOWED.has(new URL(url).host)) shell.openExternal(url);",
            masvs="MASVS-PLATFORM-2", effort="S", attacker="minutes", conf=0.5,
            limits="Looks for a check near the call. A check in another function is not seen."))
    return out


@check("electron_fuses", [TargetKind.ELECTRON], [Category.ANTI_TAMPER, Category.ANTI_DEBUG], quick=False)
def electron_fuses_check(path: str) -> List[Finding]:
    f = _tree(path).fuses
    if f is None:
        why = ("The Electron binary was not part of the target, so its fuses were not read. "
               "Scan the full app directory.")
        return [_finding("AREA-ELEC-009", "Electron fuses could not be read", cat, Severity.INFO,
                         "electron binary", "fuse sentinel not found", why,
                         "Scan the unpacked app directory that contains the Electron binary.",
                         conf=1.0, limits=why, inconclusive=True)
                for cat in (Category.ANTI_TAMPER, Category.ANTI_DEBUG)]

    def on(i: int) -> Optional[bool]:
        return None if i >= len(f) else f[i:i + 1] == b"1"

    rules: List[Tuple[str, str, Category, Severity, bool, int, str]] = [
        ("AREA-ELEC-010", "RunAsNode fuse is enabled", Category.ANTI_TAMPER, Severity.MEDIUM,
         True, 0, "The binary can be run as a plain Node.js interpreter to execute arbitrary code "
                  "with the app's identity."),
        ("AREA-ELEC-011", "Node CLI inspect fuse is enabled", Category.ANTI_DEBUG, Severity.HIGH,
         True, 3, "The app accepts --inspect on the command line, so a debugger can attach."),
        ("AREA-ELEC-012", "NODE_OPTIONS fuse is enabled", Category.ANTI_DEBUG, Severity.MEDIUM,
         True, 2, "NODE_OPTIONS can inject code or debugger flags into the app."),
        ("AREA-ELEC-013", "ASAR integrity validation fuse is disabled", Category.ANTI_TAMPER,
         Severity.HIGH, False, 4, "A modified app.asar is loaded without detection."),
        ("AREA-ELEC-014", "OnlyLoadAppFromAsar fuse is disabled", Category.ANTI_TAMPER,
         Severity.MEDIUM, False, 5, "The app loads code from an unpacked folder, which is easy "
                                    "to replace."),
    ]
    out: List[Finding] = []
    for rid, title, cat, sev, bad_when, idx, impact in rules:
        state = on(idx)
        if state is bad_when:
            out.append(_finding(
                rid, title, cat, sev, "electron binary",
                "%s = %s" % (FUSE_NAMES[idx], "enabled" if state else "disabled"), impact,
                "Flip the fuse at package time.", FUSE_CODE,
                masvs="MASVS-RESILIENCE-2" if cat == Category.ANTI_TAMPER else "MASVS-RESILIENCE-4",
                effort="S", attacker="minutes", conf=1.0))
    return out
