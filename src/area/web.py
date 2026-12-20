"""Fetch a website's public front end so the JavaScript checks can run on it.

`area scan https://example.com` gets the page the URL points to, the same-origin scripts it declares and the
source maps those scripts point to, and writes them into a folder. The folder holds a small `area-web.json`
(headers, script list) that marks it as a website snapshot. Nothing else is touched.

What it does not do: it does not crawl links, guess paths, submit forms, run JavaScript or send anything but
plain GET requests. Third-party scripts are listed but not downloaded.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import socket
import urllib.error
import urllib.request
from html.parser import HTMLParser
from typing import Any, Callable, Dict, List, Optional, Tuple
from urllib.parse import urljoin, urlparse

MARKER = "area-web.json"
MAX_FILES = 150
MAX_FILE = 15 << 20
MAX_TOTAL = 60 << 20
MAX_REDIRECTS = 5
TIMEOUT = 20
USER_AGENT = "area/0.2 (static security audit of a site you own; contact: the site owner who ran it)"
Log = Callable[[str], None]


class WebFetchError(Exception):
    pass


def is_url(target: str) -> bool:
    return bool(re.match(r"^https?://", target, re.I))


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a: Any, **k: Any) -> None:     # redirects are followed by hand, with a check
        return None


_OPENER = urllib.request.build_opener(_NoRedirect)


def _get(url: str, limit: int) -> Tuple[int, Dict[str, Any], bytes, str]:
    """One GET with a size cap. Follows up to MAX_REDIRECTS redirects to http or https only.
    Returns status, headers (lower-case names, Set-Cookie as a list), body and the final URL."""
    for _ in range(MAX_REDIRECTS + 1):
        req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT, "Accept": "*/*"})
        try:
            r = _OPENER.open(req, timeout=TIMEOUT)
        except urllib.error.HTTPError as e:
            if e.code in (301, 302, 303, 307, 308) and e.headers.get("Location"):
                url = urljoin(url, e.headers["Location"])
                if not is_url(url):
                    raise WebFetchError("redirect to a non-http address: %s" % url[:80])
                continue
            r = e
        except (urllib.error.URLError, socket.timeout, OSError, ValueError) as e:
            raise WebFetchError("cannot reach %s: %s" % (url[:100], getattr(e, "reason", e)))
        body = r.read(limit + 1)
        if len(body) > limit:
            raise WebFetchError("%s is larger than %d MB" % (url[:100], limit >> 20))
        headers: Dict[str, Any] = {}
        for k in set(h.lower() for h in r.headers.keys()):
            vals = r.headers.get_all(k) or []
            headers[k] = vals if k == "set-cookie" else ", ".join(vals)
        return getattr(r, "status", None) or r.getcode(), headers, body, url
    raise WebFetchError("too many redirects")


class _Page(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.scripts: List[Dict[str, Any]] = []
        self.inline: List[str] = []
        self.assets: List[str] = []         # other subresources, only to spot http:// on an https page
        self._inline: Optional[List[str]] = None

    def handle_starttag(self, tag: str, attrs: List[Tuple[str, Optional[str]]]) -> None:
        a = {k.lower(): (v or "") for k, v in attrs}
        if tag == "script":
            if a.get("src"):
                self.scripts.append({"src": a["src"], "integrity": bool(a.get("integrity")),
                                     "crossorigin": "crossorigin" in a})
            else:
                self._inline = []
        elif tag == "link" and a.get("href") and a.get("rel", "").lower() in (
                "stylesheet", "modulepreload", "preload", "icon"):
            if a.get("rel", "").lower() == "modulepreload" or a.get("as") == "script":
                self.scripts.append({"src": a["href"], "integrity": bool(a.get("integrity")),
                                     "crossorigin": "crossorigin" in a})
            else:
                self.assets.append(a["href"])
        elif tag in ("img", "iframe", "audio", "video", "source") and a.get("src"):
            self.assets.append(a["src"])

    def handle_data(self, data: str) -> None:
        if self._inline is not None:
            self._inline.append(data)

    def handle_endtag(self, tag: str) -> None:
        if tag == "script" and self._inline is not None:
            text = "".join(self._inline).strip()
            if text:
                self.inline.append(text)
            self._inline = None


def _safe_name(url: str) -> str:
    p = urlparse(url)
    parts = [re.sub(r"[^A-Za-z0-9._-]", "_", s) for s in p.path.split("/") if s not in ("", ".", "..")]
    name = "/".join(parts) or "index"
    if p.query:
        name += "_" + hashlib.sha1(p.query.encode()).hexdigest()[:8]
    return name


def _origin(u: str) -> Tuple[str, str]:
    p = urlparse(u)
    return p.scheme.lower(), (p.netloc or "").lower()


def fetch_site(url: str, out_dir: str, log: Log = print) -> str:
    """Download the page, its same-origin scripts and their source maps into `out_dir` (emptied first, so an
    earlier snapshot never leaks into this one). Returns `out_dir`."""
    p = urlparse(url)
    if p.scheme not in ("http", "https") or not p.netloc:
        raise WebFetchError("not an http or https address: %s" % url[:100])
    shutil.rmtree(out_dir, ignore_errors=True)
    os.makedirs(out_dir)
    root = os.path.realpath(out_dir)
    total = 0
    files = 0
    errors: List[str] = []
    skipped: List[str] = []

    def save(rel: str, data: bytes) -> str:
        nonlocal total, files
        dest = os.path.realpath(os.path.join(root, rel))
        if not dest.startswith(root + os.sep):
            raise WebFetchError("unsafe file name: %s" % rel)
        os.makedirs(os.path.dirname(dest), exist_ok=True)
        with open(dest, "wb") as f:
            f.write(data)
        total += len(data)
        files += 1
        return rel

    log("GET %s" % url)
    status, headers, body, final = _get(url, MAX_FILE)
    ctype = str(headers.get("content-type", ""))
    if status >= 400:
        raise WebFetchError("the server answered %d for %s" % (status, url[:100]))
    if "html" not in ctype.lower() and not body.lstrip()[:15].lower().startswith((b"<!doctype", b"<html")):
        raise WebFetchError("the address did not return an HTML page (content-type: %s)" % (ctype or "none"))
    page = _Page()
    page.feed(body.decode("utf-8", "replace"))
    save("index.html", body)
    for i, text in enumerate(page.inline, 1):
        save("inline-%d.js" % i, text.encode("utf-8"))

    base = _origin(final)
    scripts: List[Dict[str, Any]] = []
    seen = set()
    queue = [(urljoin(final, s["src"]), s) for s in page.scripts]
    while queue:
        surl, meta = queue.pop(0)
        if surl in seen:
            continue
        seen.add(surl)
        same = _origin(surl) == base
        entry = {"url": surl, "same_origin": same, "integrity": meta.get("integrity", False), "file": None}
        scripts.append(entry)
        if not same:
            continue
        if files >= MAX_FILES or total >= MAX_TOTAL:
            skipped.append(surl)
            continue
        try:
            st, _, data, _ = _get(surl, MAX_FILE)
        except WebFetchError as e:
            errors.append(str(e))
            continue
        if st >= 400:
            errors.append("%s answered %d" % (surl[:100], st))
            continue
        entry["file"] = save("site/" + _safe_name(surl), data)
        log("script %s (%d KB)" % (urlparse(surl).path[-60:], len(data) >> 10))
        m = re.search(rb"sourceMappingURL=([^\s*]+)\s*(?:\*/)?\s*$", data[-2000:])
        if m and not m.group(1).startswith(b"data:"):
            murl = urljoin(surl, m.group(1).decode("ascii", "replace"))
            if murl not in seen and _origin(murl) == base:
                seen.add(murl)
                if files >= MAX_FILES or total >= MAX_TOTAL:
                    skipped.append(murl)
                    continue
                try:
                    st2, _, mdata, _ = _get(murl, MAX_FILE)
                    if st2 < 400:
                        scripts.append({"url": murl, "same_origin": True, "integrity": False,
                                        "file": save("site/" + _safe_name(murl), mdata), "source_map": True})
                        log("source map %s" % urlparse(murl).path[-60:])
                except WebFetchError as e:
                    errors.append(str(e))

    http_assets = [urljoin(final, a) for a in page.assets if urljoin(final, a).lower().startswith("http://")]
    http_assets += [s["url"] for s in scripts if s["url"].lower().startswith("http://")]
    marker = {"url": url, "final_url": final, "status": status, "headers": headers, "scripts": scripts,
              "http_subresources": sorted(set(http_assets)), "skipped": skipped, "errors": errors}
    with open(os.path.join(root, MARKER), "w", encoding="utf-8") as f:
        json.dump(marker, f, indent=2, sort_keys=True)
    log("saved %d file(s), %d KB, to %s" % (files, total >> 10, out_dir))
    return out_dir


def read_marker(path: str) -> Optional[Dict[str, Any]]:
    p = os.path.join(path, MARKER)
    if not os.path.isfile(p):
        return None
    try:
        with open(p, encoding="utf-8") as f:
            data = json.load(f)
    except (OSError, ValueError):
        return None
    return data if isinstance(data, dict) else None
