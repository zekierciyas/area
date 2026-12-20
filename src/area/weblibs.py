"""Client-side libraries with published advisories, found by version in a website snapshot.

The version comes from the script URL (CDN paths and file names such as jquery-3.4.1.min.js) or from the
license banner at the top of a downloaded file. Nothing is requested: the table below is local and short on
purpose. It lists widely used browser libraries whose advisories affect the browser build, with the first
version that fixes each one. A library that is not in the table is not reported, so a clean result here
does not mean every dependency is current.
"""
from __future__ import annotations

import re
from typing import Dict, Iterable, List, Optional, Tuple

V = r"v?(\d+\.\d+\.\d+)"

# name -> (URL patterns, banner patterns). Patterns capture the version.
DETECT: Dict[str, Tuple[Tuple[str, ...], Tuple[str, ...]]] = {
    "jquery-ui": ((r"jquery-ui[.-]" + V, r"/jqueryui/" + V + "/", r"jquery-ui@" + V),
                  (r"jQuery UI - " + V,)),
    "jquery": ((r"/jquery[.-]" + V + r"(?:\.slim)?(?:\.min)?\.js", r"/jquery/" + V + "/", r"/jquery@" + V),
               (r"jQuery v" + V + r" \|", r"jQuery JavaScript Library " + V)),
    "bootstrap": ((r"/bootstrap[.-]" + V, r"/bootstrap/" + V + "/", r"/bootstrap@" + V),
                  (r"Bootstrap " + V + r" \(https?://getbootstrap", r"Bootstrap v" + V)),
    "angularjs": ((r"/angular(?:js)?[.-]" + V, r"/angular\.js/" + V + "/", r"/angularjs/" + V + "/",
                   r"/angular@(1\.\d+\.\d+)"),
                  (r"AngularJS " + V,)),
    "lodash": ((r"/lodash[.-]" + V, r"/lodash\.js/" + V + "/", r"/lodash@" + V),
               (r"Lodash(?: <https://lodash\.com/>)? " + V, r"lodash " + V + " <https://lodash")),
    "moment": ((r"/moment[.-]" + V, r"/moment\.js/" + V + "/", r"/moment@" + V),
               (r"//! moment\.js\s*\n//! version : " + r"(\d+\.\d+\.\d+)",)),
    "handlebars": ((r"/handlebars[.-]" + V, r"/handlebars\.js/" + V + "/", r"/handlebars@" + V),
                   (r"handlebars " + V,)),
    "dompurify": ((r"/dompurify/" + V + "/", r"/dompurify@" + V),
                  (r"DOMPurify " + V,)),
    "vue": ((r"/vue/(2\.\d+\.\d+)/", r"/vue@(2\.\d+\.\d+)"),
            (r"Vue\.js v(2\.\d+\.\d+)",)),
}

# name -> list of (first affected, first fixed or None for end of life, advisory, severity, note)
ADVISORIES: Dict[str, List[Tuple[str, Optional[str], str, str, str]]] = {
    "jquery": [
        ("0.0.0", "1.9.0", "CVE-2012-6708", "medium", "XSS when a string that starts with text is passed to $()"),
        ("0.0.0", "3.0.0", "CVE-2015-9251", "medium", "XSS from cross-domain ajax responses run as script"),
        ("0.0.0", "3.4.0", "CVE-2019-11358", "medium", "prototype pollution in $.extend(true, ...)"),
        ("0.0.0", "3.5.0", "CVE-2020-11022, CVE-2020-11023", "medium",
         "XSS when untrusted HTML is passed to .html(), .append() and similar"),
    ],
    "jquery-ui": [
        ("0.0.0", "1.13.0", "CVE-2021-41182, CVE-2021-41183, CVE-2021-41184", "medium",
         "XSS through options such as altField, closeText and of"),
        ("0.0.0", "1.13.2", "CVE-2022-31160", "medium", "XSS in checkboxradio labels"),
    ],
    "bootstrap": [
        ("0.0.0", "3.4.0", "CVE-2018-14040, CVE-2018-14041, CVE-2018-14042", "medium",
         "XSS in data-parent, data-target and data-container"),
        ("0.0.0", "3.4.1", "CVE-2019-8331", "medium", "XSS in the tooltip and popover data-template"),
        ("4.0.0", "4.3.1", "CVE-2019-8331", "medium", "XSS in the tooltip and popover data-template"),
    ],
    "angularjs": [
        ("1.0.0", "1.8.0", "CVE-2020-7676", "medium", "XSS through sanitized HTML in some elements"),
        ("1.0.0", None, "end of life (January 2022)", "medium",
         "AngularJS gets no more security fixes; move to a maintained framework"),
    ],
    "lodash": [
        ("0.0.0", "4.17.12", "CVE-2019-10744", "medium", "prototype pollution in defaultsDeep"),
        ("0.0.0", "4.17.21", "CVE-2021-23337", "medium", "code injection through _.template"),
    ],
    "moment": [
        ("0.0.0", "2.29.4", "CVE-2022-31129", "low", "slow parsing of long crafted dates (ReDoS)"),
    ],
    "handlebars": [
        ("0.0.0", "4.5.3", "CVE-2019-19919", "medium", "prototype pollution through templates"),
        ("0.0.0", "4.7.7", "CVE-2021-23369", "medium", "code execution when compiling untrusted templates"),
    ],
    "dompurify": [
        ("0.0.0", "2.0.17", "CVE-2020-26870", "medium", "mutation XSS bypasses the sanitizer"),
    ],
    "vue": [
        ("2.0.0", None, "end of life (December 2023)", "low", "Vue 2 gets no more security fixes; move to Vue 3"),
    ],
}

RANK = {"low": 1, "medium": 2, "high": 3}


def version_tuple(v: str) -> Tuple[int, ...]:
    return tuple(int(x) for x in re.findall(r"\d+", v)[:3])


def detect(urls: Iterable[str], files: Iterable[Tuple[str, bytes]]) -> List[Dict[str, str]]:
    """Each library seen once per version: {name, version, where}."""
    found: Dict[Tuple[str, str], str] = {}
    for u in urls:
        low = u.lower()
        for name, (url_pats, _) in DETECT.items():
            for pat in url_pats:
                m = re.search(pat, low)
                if m:
                    found.setdefault((name, m.group(1)), u)
                    break
            else:
                continue
            break           # one library per URL: jquery-ui is tried before jquery
    for fname, data in files:
        head = data[:4000].decode("utf-8", "replace")
        for name, (_, banner_pats) in DETECT.items():
            for pat in banner_pats:
                m = re.search(pat, head)
                if m:
                    found.setdefault((name, m.group(1)), fname)
                    break
    return [{"name": n, "version": v, "where": w} for (n, v), w in sorted(found.items())]


def advisories(name: str, version: str) -> List[Tuple[str, Optional[str], str, str, str]]:
    v = version_tuple(version)
    return [a for a in ADVISORIES.get(name, []) if version_tuple(a[0]) <= v
            and (a[1] is None or v < version_tuple(a[1]))]


def fixed_version(name: str, version: str) -> Optional[str]:
    """The lowest version that fixes every advisory that applies, or None when only leaving the library helps."""
    hits = advisories(name, version)
    if any(a[1] is None for a in hits):
        return None
    return max((a[1] for a in hits if a[1]), key=version_tuple, default=None)
