"""Checks on a website snapshot (`area scan https://...`): what the page, its headers and its TLS setup show.

The JavaScript checks (secrets, source maps, cleartext endpoints) already run on the snapshot folder. These
add what only a site has: response headers, cookies, TLS, scripts from other origins, mixed content, forms
and client libraries with published advisories. They read what `area-web.json` recorded; nothing is
requested again.

They aim to report what a browser actually enforces, so a policy that is present but weak is told apart
from a missing one, and a report-only policy, a <meta> policy, a nonce-based policy and the browser's own
defaults (SameSite=Lax, Referrer-Policy) are taken into account.
"""
from __future__ import annotations

import re
from typing import Any, Dict, List, Optional, Tuple

from .. import weblibs
from ..models import Category, Finding, Severity, TargetKind
from ..registry import check
from ..web import read_marker
from .common import list_lines, make_finding as _finding

LIMIT = ("Read from one GET of the page URL. Headers can differ by path, by login state and by what a CDN adds; "
         "a header set only on other pages is not seen.")
VERSIONED = re.compile(r"[A-Za-z][\w.-]*/\d+(\.\d+)+|\bPHP/\d|\bExpress\b|\bASP\.NET\b|^\d+\.\d+", re.I)
SESSION_COOKIE = re.compile(r"sess|^sid$|auth|token|jwt|login|remember|identity|connect\.sid|phpsessid|jsessionid|"
                            r"aspsessionid|asp\.net_sessionid|laravel_session|_session$|^session", re.I)
CSRF_COOKIE = re.compile(r"csrf|xsrf", re.I)     # read by script on purpose, so HttpOnly is not expected
HSTS_MIN = 15552000                              # 180 days
SEV_ORDER = [Severity.INFO, Severity.LOW, Severity.MEDIUM, Severity.HIGH, Severity.CRITICAL]


def _h(m: Dict[str, Any], name: str) -> str:
    v = m.get("headers", {}).get(name, "")
    return v if isinstance(v, str) else ", ".join(v)


def _web(f: Finding, cwe: str) -> Finding:
    f.cwe = [cwe]
    return f


def parse_csp(policy: str) -> Dict[str, List[str]]:
    """Directive -> source list. The first occurrence of a directive wins, as in browsers."""
    out: Dict[str, List[str]] = {}
    for part in policy.split(";"):
        toks = part.strip().split()
        if toks and toks[0].lower() not in out:
            out[toks[0].lower()] = toks[1:]
    return out


def csp_weaknesses(policy: str) -> List[Tuple[Severity, str]]:
    """What a policy fails to stop. A nonce or hash makes browsers ignore 'unsafe-inline', and
    'strict-dynamic' makes them ignore host allow-lists, so neither is counted against such a policy."""
    d = parse_csp(policy)
    out: List[Tuple[Severity, str]] = []
    script = d.get("script-src", d.get("default-src"))
    if script is None:
        return [(Severity.MEDIUM, "no script-src or default-src: script may come from anywhere")]
    low = [t.lower() for t in script]
    keyed = any(t.startswith(("'nonce-", "'sha256-", "'sha384-", "'sha512-")) for t in low)
    dynamic = "'strict-dynamic'" in low
    if "'unsafe-inline'" in low and not keyed:
        out.append((Severity.MEDIUM, "'unsafe-inline' without a nonce or hash: injected inline script runs"))
    wide = [t for t in low if t in ("*", "http:", "https:", "data:", "blob:")]
    if wide and not dynamic:
        out.append((Severity.MEDIUM, "script allowed from any host (%s)" % " ".join(wide)))
    if "'unsafe-eval'" in low:
        out.append((Severity.LOW, "'unsafe-eval': strings can be run as code"))
    if "object-src" not in d and "default-src" not in d:
        out.append((Severity.LOW, "object-src is not restricted (add object-src 'none')"))
    if keyed and "base-uri" not in d:
        out.append((Severity.LOW, "no base-uri: an injected <base> tag can redirect relative script URLs"))
    return out


def _worst(items: List[Tuple[Severity, str]]) -> Severity:
    return max((s for s, _ in items), key=SEV_ORDER.index)


def _csp(m: Dict[str, Any], url: str) -> Optional[Finding]:
    header = _h(m, "content-security-policy")
    meta = [p for p in m.get("meta_csp", []) or [] if p.strip()]
    report_only = _h(m, "content-security-policy-report-only")
    code = ("Content-Security-Policy: default-src 'self'; script-src 'self' 'nonce-{random per response}'; "
            "object-src 'none'; base-uri 'self'; frame-ancestors 'none'")
    if not header and not meta:
        if report_only:
            weak = csp_weaknesses(report_only)
            return _finding(
                "AREA-WEB-001", "Content-Security-Policy is only in report-only mode", Category.EXPOSURE,
                Severity.LOW, url, "content-security-policy-report-only: " + report_only[:300],
                "Browsers report violations of a report-only policy but still run the injected script.",
                "When the reports are clean, send the same policy as Content-Security-Policy so it is enforced."
                + (" Fix first: " + "; ".join(w for _, w in weak) + "." if weak else ""),
                code=code, masvs="MASVS-PLATFORM-2", effort="M", attacker="hours", conf=0.9, limits=LIMIT)
        return _finding(
            "AREA-WEB-001", "No Content-Security-Policy", Category.EXPOSURE, Severity.MEDIUM, url,
            "no content-security-policy header, no <meta http-equiv> policy, no report-only policy",
            "Script injected into the page (through an XSS bug) runs with the site's full rights.",
            "Start with Content-Security-Policy-Report-Only, read the reports, then enforce. Prefer nonces "
            "over host allow-lists.", code=code, masvs="MASVS-PLATFORM-2", effort="M", attacker="hours",
            conf=0.9, limits=LIMIT)
    policy = header or meta[0]
    weak = csp_weaknesses(policy)
    if not weak:
        return None
    return _finding(
        "AREA-WEB-001", "Content-Security-Policy does not stop injected script", Category.EXPOSURE,
        _worst(weak), url, ("policy: %s\n" % policy[:300]) + list_lines(w for _, w in weak),
        "The policy is enforced, but these gaps let injected script run anyway.",
        "Close the listed gaps: nonces or hashes instead of 'unsafe-inline', no wildcard script sources, "
        "object-src 'none' and base-uri 'self'.", code=code, masvs="MASVS-PLATFORM-2", effort="M",
        attacker="hours", conf=0.85, limits=LIMIT + ("" if header else " The policy came from a <meta> tag."))


def _hsts(m: Dict[str, Any], url: str) -> Optional[Finding]:
    v = _h(m, "strict-transport-security")
    code = "Strict-Transport-Security: max-age=31536000; includeSubDomains"
    if not v:
        return _finding("AREA-WEB-002", "No Strict-Transport-Security header", Category.NETWORK,
                        Severity.MEDIUM, url, "response had no strict-transport-security header",
                        "A visitor who types the bare domain or follows an http:// link can be downgraded "
                        "and intercepted (SSL stripping) before the redirect to https.",
                        "Send Strict-Transport-Security with max-age of at least a year. Add includeSubDomains "
                        "and preload once every subdomain serves https.", code=code, masvs="MASVS-NETWORK-1",
                        effort="S", attacker="hours", conf=0.9,
                        limits=LIMIT + " A domain on the browsers' HSTS preload list is protected without the "
                        "header; the list is not checked.")
    mm = re.search(r"max-age\s*=\s*\"?(\d+)", v, re.I)
    age = int(mm.group(1)) if mm else 0
    if age < HSTS_MIN:
        return _finding("AREA-WEB-002", "Strict-Transport-Security max-age is too short", Category.NETWORK,
                        Severity.MEDIUM if age == 0 else Severity.LOW, url, "strict-transport-security: " + v,
                        "max-age=0 turns HSTS off; a short max-age lets the protection lapse between visits.",
                        "Use max-age=31536000 (one year) or more.", code=code, masvs="MASVS-NETWORK-1",
                        effort="S", attacker="hours", conf=0.9, limits=LIMIT)
    return None


def _cookies(m: Dict[str, Any], url: str, https: bool) -> Optional[Finding]:
    lines, worst = [], Severity.INFO
    for c in m.get("headers", {}).get("set-cookie", []) or []:
        name = c.split("=", 1)[0].strip()
        attrs = [a.strip().lower() for a in c.split(";")[1:]]
        secure = "secure" in attrs
        httponly = "httponly" in attrs
        samesite = next((a.split("=", 1)[1].strip() for a in attrs if a.startswith("samesite=")), "")
        session = bool(SESSION_COOKIE.search(name)) and not CSRF_COOKIE.search(name)
        miss = []
        if https and not secure:
            miss.append("Secure")
        if session and not httponly:
            miss.append("HttpOnly")
        if samesite == "none" and not secure:
            miss.append("Secure (SameSite=None without Secure is rejected by browsers)")
        if not miss:
            continue
        sev = Severity.MEDIUM if session else Severity.LOW
        worst = max(worst, sev, key=SEV_ORDER.index)
        lines.append("%s%s: no %s" % (name, " (looks like a session cookie)" if session else "", ", ".join(miss)))
    if not lines:
        return None
    return _finding(
        "AREA-WEB-006", "Cookies without Secure or HttpOnly", Category.EXPOSURE, worst, url, list_lines(lines),
        "A session cookie without HttpOnly can be stolen by injected script; a cookie without Secure is sent "
        "over plain http, where anyone on the network path reads it.",
        "Set Secure on every cookie of an https site and HttpOnly on session cookies. Prefer the __Host- prefix "
        "for session cookies.", code="Set-Cookie: __Host-session=...; Path=/; Secure; HttpOnly; SameSite=Lax",
        masvs="MASVS-STORAGE-1", effort="S", attacker="hours", conf=0.8,
        limits=LIMIT + " Whether a cookie is a session cookie is guessed from its name. A missing SameSite is "
        "not reported: browsers treat it as Lax.")


def _tls(m: Dict[str, Any], url: str) -> List[Finding]:
    t = m.get("tls") or {}
    out: List[Finding] = []
    days = t.get("days_left")
    if t.get("verify_error") or (isinstance(days, int) and days < 0):
        out.append(_finding(
            "AREA-WEB-012", "The TLS certificate is not valid", Category.NETWORK, Severity.HIGH, url,
            "verify error: %s" % (t.get("verify_error") or "expired on %s" % t.get("not_after")),
            "Browsers show a warning page. Users who click through, and API clients that skip the check, accept "
            "any certificate, so an attacker on the network path can read and change the traffic.",
            "Install a certificate from a trusted CA that covers this host name, with the full chain, and renew "
            "it automatically (for example with an ACME client).", masvs="MASVS-NETWORK-1", effort="S",
            attacker="minutes", conf=0.95, limits="One TLS handshake from the machine that ran the scan."))
    elif isinstance(days, int) and days < 30:
        out.append(_finding(
            "AREA-WEB-012", "The TLS certificate expires in %d day(s)" % days, Category.NETWORK,
            Severity.MEDIUM if days < 14 else Severity.LOW, url,
            "not after: %s; issuer: %s" % (t.get("not_after"), t.get("issuer", "")),
            "When it expires every visitor gets a certificate warning and the site is unusable.",
            "Renew now and automate renewal.", masvs="MASVS-NETWORK-1", effort="S", attacker="days", conf=0.95,
            limits="One TLS handshake from the machine that ran the scan."))
    if t.get("version") in ("SSLv3", "TLSv1", "TLSv1.1"):
        out.append(_finding(
            "AREA-WEB-013", "The server negotiates an outdated TLS version", Category.NETWORK, Severity.HIGH, url,
            "negotiated %s" % t["version"],
            "TLS 1.0 and 1.1 have known weaknesses and are disabled in current browsers.",
            "Allow only TLS 1.2 and 1.3.", code="# nginx\nssl_protocols TLSv1.2 TLSv1.3;",
            masvs="MASVS-NETWORK-1", effort="S", attacker="days", conf=0.9,
            limits="The version the scanning machine negotiated; older versions the server also accepts are not "
            "tested."))
    return out


def _redirect(m: Dict[str, Any], url: str) -> Optional[Finding]:
    r = m.get("http_redirect") or {}
    st = r.get("status")
    if r.get("to_https") is False and isinstance(st, int) and st < 400:
        return _finding(
            "AREA-WEB-011", "The http:// address does not redirect to https", Category.NETWORK, Severity.MEDIUM,
            r.get("url", url), "%s answered %d%s" % (r.get("url"), st,
                                                     " -> " + r["location"] if r.get("location") else ""),
            "Visitors who type the bare domain stay on an unencrypted page that anyone on the network path can "
            "read and change.", "Answer every http request with a 301 to the same path on https.",
            code="# nginx\nserver { listen 80; server_name example.com; return 301 https://$host$request_uri; }",
            masvs="MASVS-NETWORK-1", effort="S", attacker="minutes", conf=0.9,
            limits="One GET of the http:// form of the page address.")
    return None


def _libraries(m: Dict[str, Any], path: str, url: str) -> List[Finding]:
    import os

    files = []
    for s in m.get("scripts", []):
        if s.get("file") and not s.get("source_map"):
            try:
                with open(os.path.join(path, s["file"]), "rb") as f:
                    files.append((s["url"], f.read(4000)))
            except OSError:
                pass
    out = []
    for lib in weblibs.detect([s["url"] for s in m.get("scripts", [])], files):
        hits = weblibs.advisories(lib["name"], lib["version"])
        if not hits:
            continue
        fixed = weblibs.fixed_version(lib["name"], lib["version"])
        sev = Severity.MEDIUM if any(h[3] in ("medium", "high") for h in hits) else Severity.LOW
        out.append(_finding(
            "AREA-WEB-014", "%s %s has known vulnerabilities" % (lib["name"], lib["version"]),
            Category.THIRD_PARTY, sev, lib["where"],
            list_lines("%s: %s" % (h[2], h[4]) for h in hits),
            "Public advisories describe how to attack this version. Whether the page is exploitable depends on "
            "how it uses the library, for example passing user input to the affected function.",
            ("Upgrade %s to %s or later (the current release is best)." % (lib["name"], fixed)) if fixed else
            ("Replace %s: this version line no longer gets security fixes." % lib["name"]),
            masvs="MASVS-CODE-3", effort="M", attacker="hours", conf=0.75,
            limits="Version read from the script URL or its license banner, matched against a short built-in "
            "list of browser libraries. Libraries bundled without a banner are not seen."))
    return out


def _forms(m: Dict[str, Any], url: str, https: bool) -> Optional[Finding]:
    bad = []
    for f in m.get("forms", []) or []:
        action = str(f.get("action", ""))
        if f.get("password") and not https:
            bad.append("password form on an http page (action %s)" % action)
        elif https and action.lower().startswith("http://"):
            bad.append("%sform submits to %s" % ("password " if f.get("password") else "", action))
    if not bad:
        return None
    return _finding(
        "AREA-WEB-015", "A form sends data over plain http", Category.NETWORK, Severity.HIGH, url, list_lines(bad),
        "Whatever is typed into the form, passwords included, crosses the network unencrypted.",
        "Serve the page over https and point every form action to an https address (or a relative path).",
        masvs="MASVS-NETWORK-1", effort="S", attacker="minutes", conf=0.9, limits="Forms in the fetched HTML only.")


@check("web_site", [TargetKind.WEB_JS], [])
def web_site_check(path: str) -> List[Finding]:
    m = read_marker(path)
    if not m:
        return []
    url = str(m.get("final_url") or m.get("url") or "")
    https = url.lower().startswith("https://")
    out: List[Finding] = []
    header_csp = _h(m, "content-security-policy")

    if not https:
        out.append(_web(_finding("AREA-WEB-003", "The page is served over http", Category.NETWORK, Severity.HIGH, url,
                                 "final address: " + url,
                                 "Everything on the page can be read and changed by anyone on the network path.",
                                 "Serve the site over https and redirect http to it.", masvs="MASVS-NETWORK-1",
                                 effort="S", attacker="minutes", conf=0.95, limits=LIMIT), "CWE-319"))
    f = _csp(m, url)
    if f:
        out.append(_web(f, "CWE-693"))
    if https:
        f = _hsts(m, url)
        if f:
            out.append(_web(f, "CWE-523"))
        f = _redirect(m, url)
        if f:
            out.append(_web(f, "CWE-319"))
        out.extend(_web(f, "CWE-295") for f in _tls(m, url))
    xfo = _h(m, "x-frame-options").strip().lower()
    if not re.search(r"frame-ancestors", header_csp, re.I) and xfo not in ("deny", "sameorigin"):
        out.append(_web(_finding(
            "AREA-WEB-004", "The page can be framed by other sites", Category.EXPOSURE, Severity.LOW, url,
            "x-frame-options: '%s'; no frame-ancestors in the CSP header" % _h(m, "x-frame-options"),
            "Another site can embed the page and trick users into clicking (clickjacking).",
            "Send frame-ancestors 'none' (or 'self') in the CSP header, or X-Frame-Options: DENY.",
            code="Content-Security-Policy: frame-ancestors 'self'\nX-Frame-Options: SAMEORIGIN",
            masvs="MASVS-PLATFORM-2", effort="S", attacker="hours", conf=0.8,
            limits=LIMIT + " frame-ancestors in a <meta> policy is ignored by browsers, so it does not count."),
            "CWE-1021"))
    if _h(m, "x-content-type-options").strip().lower() != "nosniff":
        out.append(_web(_finding(
            "AREA-WEB-005", "X-Content-Type-Options: nosniff is missing", Category.EXPOSURE, Severity.LOW, url,
            "x-content-type-options was '%s'" % _h(m, "x-content-type-options"),
            "Browsers may guess a file's type, so an uploaded or served file can be run as script.",
            "Send X-Content-Type-Options: nosniff on every response.", code="X-Content-Type-Options: nosniff",
            masvs="MASVS-PLATFORM-2", effort="S", attacker="hours", conf=0.8, limits=LIMIT), "CWE-693"))
    f = _cookies(m, url, https)
    if f:
        out.append(_web(f, "CWE-614"))
    ext = [s["url"] for s in m.get("scripts", []) if not s.get("same_origin") and not s.get("integrity")
           and not s.get("source_map")]
    if ext:
        out.append(_web(_finding(
            "AREA-WEB-007", "Scripts from other origins have no integrity attribute", Category.THIRD_PARTY,
            Severity.LOW, url, list_lines(ext), "If that host is compromised, its script runs on your page.",
            "Add integrity (SRI) and crossorigin attributes to pinned versions, or host the script yourself.",
            code='<script src="https://cdn.example/lib.min.js" integrity="sha384-..." crossorigin="anonymous">'
                 '</script>', masvs="MASVS-CODE-3", effort="S", attacker="days", conf=0.85,
            limits="Third-party scripts are listed, not downloaded or analyzed. Scripts that change on purpose "
            "(analytics loaders) cannot carry SRI; host a copy or accept the risk."), "CWE-829"))
    leak_headers = [(k, _h(m, k)) for k in ("server", "x-powered-by", "x-aspnet-version", "x-aspnetmvc-version")]
    leaked = [(k, v) for k, v in leak_headers if v and VERSIONED.search(v)]
    if leaked:
        out.append(_web(_finding(
            "AREA-WEB-008", "Server software and version are disclosed", Category.EXPOSURE, Severity.LOW, url,
            "; ".join("%s: %s" % kv for kv in leaked),
            "A known version tells an attacker which public exploits to try.",
            "Remove the version from these headers and keep the software patched.",
            code="# nginx\nserver_tokens off;\n# Express\napp.disable('x-powered-by');\n# PHP (php.ini)\n"
                 "expose_php = Off", masvs="MASVS-CODE-4", effort="S", attacker="minutes", conf=0.8,
            limits=LIMIT), "CWE-200"))
    if _h(m, "access-control-allow-origin").strip() == "*" and \
            _h(m, "access-control-allow-credentials").strip().lower() == "true":
        out.append(_web(_finding(
            "AREA-WEB-009", "CORS allows any origin together with credentials", Category.EXPOSURE, Severity.HIGH,
            url, "access-control-allow-origin: *; access-control-allow-credentials: true",
            "Any site can make authenticated requests and read the answers.",
            "Answer with the exact allowed origin from an allow-list, never * together with credentials.",
            masvs="MASVS-NETWORK-1", effort="S", attacker="minutes", conf=0.9, limits=LIMIT), "CWE-942"))
    if https and m.get("http_subresources"):
        out.append(_web(_finding(
            "AREA-WEB-010", "An https page loads resources over http", Category.NETWORK, Severity.MEDIUM, url,
            list_lines(m["http_subresources"]),
            "Mixed content can be replaced in transit; a script loaded this way takes over the page.",
            "Load every resource over https.", code="Content-Security-Policy: upgrade-insecure-requests",
            masvs="MASVS-NETWORK-1", effort="S", attacker="minutes", conf=0.9, limits=LIMIT), "CWE-319"))
    out.extend(_web(f, "CWE-1395") for f in _libraries(m, path, url))
    f = _forms(m, url, https)
    if f:
        out.append(_web(f, "CWE-319"))
    if m.get("errors") or m.get("skipped"):
        out.append(_finding("AREA-WEB-000", "Part of the site could not be fetched", Category.EXPOSURE,
                            Severity.INFO, url, list_lines((m.get("errors") or []) + (m.get("skipped") or [])),
                            "Those files were not analyzed.", "Run again when the server answers, or scan the "
                            "build output folder.", masvs=None, effort="S", attacker="hours", conf=0.9,
                            limits="Limits: 150 files, 60 MB in all, 15 MB per file.", inconclusive=True))
    return out


# A plain JS bundle has no headers to check, so this check only counts as assessing these categories for a site.
web_site_check.categories_for = lambda path: ([Category.EXPOSURE, Category.NETWORK] if read_marker(path) else [])  # type: ignore[attr-defined]
