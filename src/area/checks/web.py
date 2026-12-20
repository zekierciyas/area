"""Checks on a website snapshot (`area scan https://...`): what the page and its headers give away.

The JavaScript checks (obfuscation, source maps, secrets, cleartext endpoints) already run on the snapshot
folder. These add what only a site has: response headers, cookies, scripts from other origins and mixed content.
They read the one response `area-web.json` recorded; nothing is requested again.
"""
from __future__ import annotations

import re
from typing import Any, Dict, List

from ..models import Category, Finding, Severity, TargetKind
from ..registry import check
from ..web import read_marker
from .common import list_lines, make_finding as _finding

LIMIT = ("Read from one GET of the page URL. Headers can differ by path, by login state and by what a CDN adds; "
         "a header set only on other pages is not seen.")
VERSIONED = re.compile(r"[A-Za-z][\w.-]*/\d+(\.\d+)+|\bPHP/\d|\bExpress\b|\bASP\.NET\b", re.I)


def _h(m: Dict[str, Any], name: str) -> str:
    v = m.get("headers", {}).get(name, "")
    return v if isinstance(v, str) else ", ".join(v)


@check("web_site", [TargetKind.WEB_JS], [])
def web_site_check(path: str) -> List[Finding]:
    m = read_marker(path)
    if not m:
        return []
    url = str(m.get("final_url") or m.get("url") or "")
    https = url.lower().startswith("https://")
    out: List[Finding] = []
    csp = _h(m, "content-security-policy")

    if not https:
        out.append(_finding("AREA-WEB-003", "The page is served over http", Category.NETWORK, Severity.HIGH, url,
                            "final address: " + url,
                            "Everything on the page can be read and changed by anyone on the network path.",
                            "Serve the site over https and redirect http to it.", masvs="MASVS-NETWORK-1",
                            effort="S", attacker="minutes", conf=0.95, limits=LIMIT))
    if not csp:
        out.append(_finding("AREA-WEB-001", "No Content-Security-Policy header", Category.EXPOSURE, Severity.MEDIUM,
                            url, "response had no content-security-policy header",
                            "Script injected into the page runs with the site's full rights.",
                            "Send a Content-Security-Policy that limits script sources, without 'unsafe-inline'.",
                            code="Content-Security-Policy: default-src 'self'; script-src 'self'; object-src 'none'",
                            masvs="MASVS-PLATFORM-2", effort="M", attacker="hours", conf=0.9, limits=LIMIT))
    elif re.search(r"script-src[^;]*'unsafe-(inline|eval)'|default-src[^;]*'unsafe-inline'", csp):
        out.append(_finding("AREA-WEB-001", "Content-Security-Policy allows inline or eval script",
                            Category.EXPOSURE, Severity.LOW, url, csp[:300],
                            "An allowed 'unsafe-inline' or 'unsafe-eval' lets injected script run, so the policy "
                            "stops little.", "Remove 'unsafe-inline' and 'unsafe-eval'. Use nonces or hashes.",
                            masvs="MASVS-PLATFORM-2", effort="M", attacker="hours", conf=0.85, limits=LIMIT))
    if https and not _h(m, "strict-transport-security"):
        out.append(_finding("AREA-WEB-002", "No Strict-Transport-Security header", Category.NETWORK,
                            Severity.MEDIUM, url, "response had no strict-transport-security header",
                            "A first visit over http can be downgraded and intercepted.",
                            "Send Strict-Transport-Security with a long max-age.",
                            code="Strict-Transport-Security: max-age=31536000; includeSubDomains",
                            masvs="MASVS-NETWORK-1", effort="S", attacker="hours", conf=0.9, limits=LIMIT))
    if not re.search(r"frame-ancestors", csp, re.I) and not _h(m, "x-frame-options"):
        out.append(_finding("AREA-WEB-004", "The page can be framed by other sites", Category.EXPOSURE,
                            Severity.LOW, url, "no x-frame-options header and no frame-ancestors in the CSP",
                            "Another site can embed the page and trick users into clicking (clickjacking).",
                            "Send frame-ancestors 'none' in the CSP, or X-Frame-Options: DENY.",
                            masvs="MASVS-PLATFORM-2", effort="S", attacker="hours", conf=0.8, limits=LIMIT))
    if _h(m, "x-content-type-options").lower() != "nosniff":
        out.append(_finding("AREA-WEB-005", "X-Content-Type-Options: nosniff is missing", Category.EXPOSURE,
                            Severity.LOW, url, "x-content-type-options was '%s'" % _h(m, "x-content-type-options"),
                            "Browsers may treat uploaded or served files as script.",
                            "Send X-Content-Type-Options: nosniff.", masvs="MASVS-PLATFORM-2", effort="S",
                            attacker="hours", conf=0.8, limits=LIMIT))
    weak = []
    for c in m.get("headers", {}).get("set-cookie", []) or []:
        flags = c.lower()
        name = c.split("=", 1)[0].strip()
        miss = [f for f, ok in (("Secure", "secure" in flags or not https), ("HttpOnly", "httponly" in flags),
                                ("SameSite", "samesite" in flags)) if not ok]
        if miss:
            weak.append("%s: no %s" % (name, ", ".join(miss)))
    if weak:
        out.append(_finding("AREA-WEB-006", "Cookies without Secure, HttpOnly or SameSite", Category.EXPOSURE,
                            Severity.MEDIUM, url, list_lines(weak),
                            "A cookie without HttpOnly can be read by injected script, without Secure it travels "
                            "over http, without SameSite it is sent on cross-site requests.",
                            "Set Secure, HttpOnly and SameSite=Lax (or Strict) on session cookies.",
                            masvs="MASVS-STORAGE-1", effort="S", attacker="hours", conf=0.8,
                            limits=LIMIT + " Whether a cookie is a session cookie is not known."))
    ext = [s["url"] for s in m.get("scripts", []) if not s.get("same_origin") and not s.get("integrity")
           and not s.get("source_map")]
    if ext:
        out.append(_finding("AREA-WEB-007", "Scripts from other origins have no integrity attribute",
                            Category.THIRD_PARTY, Severity.LOW, url, list_lines(ext),
                            "If that host is compromised, its script runs on your page.",
                            "Add integrity (SRI) and crossorigin attributes, or host the script yourself.",
                            masvs="MASVS-CODE-3", effort="S", attacker="days", conf=0.85,
                            limits="Third-party scripts are listed, not downloaded or analyzed."))
    leak = _h(m, "server") + " " + _h(m, "x-powered-by")
    if VERSIONED.search(leak):
        out.append(_finding("AREA-WEB-008", "Server software and version are disclosed", Category.EXPOSURE,
                            Severity.LOW, url, "server: %s; x-powered-by: %s" % (_h(m, "server"),
                                                                                _h(m, "x-powered-by")),
                            "A known version tells an attacker which public exploits to try.",
                            "Remove or genericize the Server and X-Powered-By headers.", masvs="MASVS-CODE-4",
                            effort="S", attacker="minutes", conf=0.8, limits=LIMIT))
    if _h(m, "access-control-allow-origin").strip() == "*" and \
            _h(m, "access-control-allow-credentials").lower() == "true":
        out.append(_finding("AREA-WEB-009", "CORS allows any origin together with credentials", Category.EXPOSURE,
                            Severity.HIGH, url, "access-control-allow-origin: *; access-control-allow-credentials: true",
                            "Any site can make authenticated requests and read the answers.",
                            "Answer with the exact allowed origin, never * together with credentials.",
                            masvs="MASVS-NETWORK-1", effort="S", attacker="minutes", conf=0.9, limits=LIMIT))
    if https and m.get("http_subresources"):
        out.append(_finding("AREA-WEB-010", "An https page loads resources over http", Category.NETWORK,
                            Severity.MEDIUM, url, list_lines(m["http_subresources"]),
                            "Mixed content can be replaced in transit; a script loaded this way takes over the page.",
                            "Load every resource over https.", masvs="MASVS-NETWORK-1", effort="S",
                            attacker="minutes", conf=0.9, limits=LIMIT))
    if m.get("errors") or m.get("skipped"):
        out.append(_finding("AREA-WEB-000", "Part of the site could not be fetched", Category.EXPOSURE,
                            Severity.INFO, url, list_lines((m.get("errors") or []) + (m.get("skipped") or [])),
                            "Those files were not analyzed.", "Run again when the server answers, or scan the "
                            "build output folder.", masvs=None, effort="S", attacker="hours", conf=0.9,
                            limits="Limits: 150 files, 60 MB in all, 15 MB per file.", inconclusive=True))
    return out


# A plain JS bundle has no headers to check, so this check only counts as assessing these categories for a site.
web_site_check.categories_for = lambda path: ([Category.EXPOSURE, Category.NETWORK] if read_marker(path) else [])  # type: ignore[attr-defined]
