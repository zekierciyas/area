"""Website checks read a recorded snapshot: these build the snapshot by hand, so no network is used."""
import contextlib
import io
import json
import os
import tempfile
import unittest

from area import cli, weblibs
from area.checks.web import csp_weaknesses, web_site_check
from area.web import MARKER

GOOGLE_LIKE = {
    "content-security-policy-report-only": "object-src 'none';base-uri 'self';script-src 'nonce-abc' "
                                           "'strict-dynamic' 'report-sample' 'unsafe-eval' 'unsafe-inline' https: http:",
    "x-frame-options": "SAMEORIGIN",
    "server": "gws",
    "set-cookie": ["AEC=x; path=/; Secure; HttpOnly; SameSite=lax", "NID=y; path=/; HttpOnly"],
}
GOOD = {
    "content-security-policy": "default-src 'self'; script-src 'self' 'nonce-r4nd' 'strict-dynamic' 'unsafe-inline'; "
                               "object-src 'none'; base-uri 'self'; frame-ancestors 'none'",
    "strict-transport-security": "max-age=63072000; includeSubDomains; preload",
    "x-content-type-options": "nosniff",
    "set-cookie": ["__Host-session=z; Path=/; Secure; HttpOnly; SameSite=Lax"],
}


def snapshot(headers, url="https://site.example/", **extra):
    d = tempfile.mkdtemp()
    m = {"url": url, "final_url": url, "status": 200, "headers": headers, "scripts": [],
         "http_subresources": [], "errors": [], "skipped": [], "meta_csp": [], "forms": [],
         "tls": {"version": "TLSv1.3", "days_left": 200, "verify_error": None},
         "http_redirect": {"url": "http://site.example/", "status": 301, "to_https": True}}
    m.update(extra)
    with open(os.path.join(d, MARKER), "w") as f:
        json.dump(m, f)
    return d


def by_id(path):
    return {f.id: f for f in web_site_check(path)}


class HeaderAccuracyTests(unittest.TestCase):
    def test_google_like_site_gets_measured_findings(self):
        f = by_id(snapshot(GOOGLE_LIKE))
        self.assertEqual(f["AREA-WEB-001"].severity.value, "low")          # report-only, not missing
        self.assertIn("report-only", f["AREA-WEB-001"].title)
        self.assertNotIn("AREA-WEB-004", f)                                 # SAMEORIGIN protects
        self.assertNotIn("AREA-WEB-008", f)                                 # a bare product name
        self.assertEqual(f["AREA-WEB-006"].severity.value, "low")          # NID is not a session cookie
        self.assertIn("NID", f["AREA-WEB-006"].evidence.snippet)
        self.assertNotIn("AEC", f["AREA-WEB-006"].evidence.snippet)

    def test_hardened_site_has_no_findings(self):
        self.assertEqual(by_id(snapshot(GOOD)), {})

    def test_nonce_and_strict_dynamic_make_inline_and_hosts_harmless(self):
        self.assertEqual(csp_weaknesses(GOOD["content-security-policy"]), [])
        weak = csp_weaknesses("script-src 'self' 'unsafe-inline' https:")
        self.assertEqual({s.value for s, _ in weak}, {"medium", "low"})

    def test_enforced_weak_policy_and_meta_policy(self):
        f = by_id(snapshot({"content-security-policy": "default-src 'self' 'unsafe-inline'"}))
        self.assertEqual(f["AREA-WEB-001"].severity.value, "medium")
        meta = by_id(snapshot({}, meta_csp=["default-src 'self'; object-src 'none'"]))
        self.assertNotIn("AREA-WEB-001", meta)
        self.assertIn("AREA-WEB-004", meta)                 # frame-ancestors cannot come from <meta>

    def test_hsts_max_age(self):
        self.assertEqual(by_id(snapshot({"strict-transport-security": "max-age=600"}))["AREA-WEB-002"]
                         .severity.value, "low")
        self.assertEqual(by_id(snapshot({"strict-transport-security": "max-age=0"}))["AREA-WEB-002"]
                         .severity.value, "medium")

    def test_session_cookie_without_httponly_is_medium(self):
        f = by_id(snapshot({"set-cookie": ["PHPSESSID=a; Path=/; Secure", "XSRF-TOKEN=b; Path=/; Secure"]}))
        self.assertEqual(f["AREA-WEB-006"].severity.value, "medium")
        self.assertNotIn("XSRF", f["AREA-WEB-006"].evidence.snippet)    # csrf cookies are read by script

    def test_version_disclosure(self):
        f = by_id(snapshot({"server": "Apache/2.4.29 (Ubuntu)", "x-powered-by": "PHP/7.2.1"}))
        self.assertIn("Apache/2.4.29", f["AREA-WEB-008"].evidence.snippet)


class TransportTests(unittest.TestCase):
    def test_tls_problems(self):
        f = by_id(snapshot(GOOD, tls={"verify_error": "certificate has expired", "version": "TLSv1.2"}))
        self.assertEqual(f["AREA-WEB-012"].severity.value, "high")
        f = by_id(snapshot(GOOD, tls={"days_left": 9, "not_after": "x", "version": "TLSv1.2"}))
        self.assertEqual(f["AREA-WEB-012"].severity.value, "medium")
        f = by_id(snapshot(GOOD, tls={"days_left": 300, "version": "TLSv1"}))
        self.assertIn("AREA-WEB-013", f)

    def test_http_address_without_redirect(self):
        f = by_id(snapshot(GOOD, http_redirect={"url": "http://site.example/", "status": 200, "to_https": False}))
        self.assertIn("AREA-WEB-011", f)
        closed = by_id(snapshot(GOOD, http_redirect={"url": "http://site.example/", "status": None,
                                                     "to_https": None, "error": "refused"}))
        self.assertNotIn("AREA-WEB-011", closed)

    def test_password_form_over_http(self):
        f = by_id(snapshot({}, url="http://site.example/login",
                           forms=[{"action": "http://site.example/login", "method": "post", "password": True}]))
        self.assertEqual(f["AREA-WEB-015"].severity.value, "high")
        self.assertIn("AREA-WEB-003", f)


class LibraryTests(unittest.TestCase):
    def test_versions_and_fixes(self):
        self.assertEqual(weblibs.fixed_version("jquery", "3.4.1"), "3.5.0")
        self.assertEqual(weblibs.advisories("jquery", "3.7.1"), [])
        self.assertIsNone(weblibs.fixed_version("angularjs", "1.8.2"))         # end of life
        self.assertEqual(weblibs.advisories("bootstrap", "4.6.2"), [])
        self.assertTrue(weblibs.advisories("bootstrap", "4.1.0"))

    def test_detected_from_url_and_banner(self):
        libs = weblibs.detect(["https://code.jquery.com/jquery-3.4.1.min.js",
                               "https://cdn.example/ajax/libs/jqueryui/1.12.1/jquery-ui.min.js"],
                              [("app/vendor.js", b"/*! lodash 4.17.15 <https://lodash.com/> */")])
        self.assertEqual({(x["name"], x["version"]) for x in libs},
                         {("jquery", "3.4.1"), ("jquery-ui", "1.12.1"), ("lodash", "4.17.15")})

    def test_finding(self):
        scripts = [{"url": "https://code.jquery.com/jquery-3.4.1.min.js", "same_origin": False,
                    "integrity": True, "file": None}]
        f = by_id(snapshot(GOOD, scripts=scripts))
        self.assertIn("CVE-2020-11022", f["AREA-WEB-014"].evidence.snippet)
        self.assertIn("3.5.0", f["AREA-WEB-014"].fix.summary)


class HardenTests(unittest.TestCase):
    def test_harden_writes_config_for_the_findings(self):
        from area.scan import run_scan

        site = snapshot({"server": "nginx/1.18.0"}, http_redirect={"url": "http://site.example/", "status": 200,
                                                                    "to_https": False},
                        scripts=[{"url": "https://cdn.example.net/lib.js", "same_origin": False,
                                  "integrity": False, "file": None}])
        d = tempfile.mkdtemp()
        scan_path = os.path.join(d, "s.json")
        with open(scan_path, "w") as f:
            json.dump(run_scan(site, authorized=True, quick=True).to_dict(), f)
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = cli.main(["harden", scan_path, "-o", os.path.join(d, "h")])
        self.assertEqual(code, 0)
        nginx = open(os.path.join(d, "h", "nginx.conf")).read()
        self.assertIn("Content-Security-Policy-Report-Only", nginx)
        self.assertIn("https://cdn.example.net", nginx)          # observed script origin is allowed
        self.assertIn("Strict-Transport-Security", nginx)
        self.assertIn("server_tokens off", nginx)
        self.assertIn("return 301 https://", nginx)
        self.assertIn("Header always set X-Content-Type-Options", open(os.path.join(d, "h", "apache.htaccess")).read())
        self.assertIn("/*", open(os.path.join(d, "h", "_headers")).read())

    def test_harden_refuses_a_non_website_scan(self):
        d = tempfile.mkdtemp()
        p = os.path.join(d, "s.json")
        with open(p, "w") as f:
            json.dump({"provenance": {"kind": "android_apk"}, "findings": []}, f)
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            self.assertEqual(cli.main(["harden", p, "-o", os.path.join(d, "h")]), 2)
        self.assertIn("not a website scan", err.getvalue())

    def test_verify_against_a_url_needs_authorization(self):
        d = tempfile.mkdtemp()
        p = os.path.join(d, "s.json")
        with open(p, "w") as f:
            json.dump({"findings": [], "score": {}}, f)
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            self.assertEqual(cli.main(["verify", p, "https://site.example/"]), 2)
        self.assertIn("Ownership", err.getvalue())


if __name__ == "__main__":
    unittest.main()
