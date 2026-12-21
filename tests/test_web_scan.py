import contextlib
import http.server
import io
import json
import os
import tempfile
import threading
import unittest

from area import cli
from area.web import WebFetchError, fetch_site, is_url

KEY = "AKIA" + "IOSFODNN7EXAMPLE"
HTML = ('<!doctype html><html><head><script src="/app.js"></script>'
        '<script src="https://cdn.example.net/lib.js"></script></head>'
        '<body><script>var inline = 1;</script><img src="http://insecure.example.net/x.png"></body></html>')
FILES = {"/": ("text/html", HTML.encode()),
         "/app.js": ("application/javascript",
                     ('var k="%s";fetch("http://api.example.net/v1");\n//# sourceMappingURL=app.js.map\n' % KEY).encode()),
         "/app.js.map": ("application/json", b'{"version":3,"sources":["src/a.js"],"mappings":""}'),
         "/data.json": ("application/json", b"{}")}


class Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        f = FILES.get(self.path)
        if not f:
            self.send_response(404)
            self.end_headers()
            return
        self.send_response(200)
        self.send_header("Content-Type", f[0])
        self.send_header("Server", "nginx/1.18.0")
        self.send_header("Set-Cookie", "sid=abc; Path=/")
        self.end_headers()
        self.wfile.write(f[1])

    def log_message(self, *a):
        pass


class WebScanTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        cls.base = "http://127.0.0.1:%d" % cls.srv.server_address[1]
        threading.Thread(target=cls.srv.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown()
        cls.srv.server_close()

    def scan(self, url):
        d = tempfile.mkdtemp()
        old = os.getcwd()
        os.chdir(d)
        try:
            out, err = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                code = cli.main(["scan", url, "--level", "quick", "--authorized", "-o", os.path.join(d, "s.json")])
            scan = None
            if os.path.exists(os.path.join(d, "s.json")):
                with open(os.path.join(d, "s.json")) as f:
                    scan = json.load(f)
            return code, scan, err.getvalue()
        finally:
            os.chdir(old)

    def test_url_scan_finds_header_and_code_problems(self):
        code, scan, err = self.scan(self.base + "/")
        self.assertEqual(code, 0, err)
        ids = {f["id"] for f in scan["findings"]}
        for rid in ("AREA-WEB-001", "AREA-WEB-003", "AREA-WEB-004", "AREA-WEB-005", "AREA-WEB-006",
                    "AREA-WEB-007", "AREA-WEB-008", "AREA-JS-002", "AREA-SECRET-001"):
            self.assertIn(rid, ids)
        self.assertNotIn("AREA-WEB-002", ids)       # HSTS only matters on https
        self.assertNotIn("AREA-WEB-010", ids)       # mixed content only matters on https
        blob = json.dumps(scan)
        self.assertNotIn(KEY, blob)                 # secrets stay masked

    def test_rules_for_https_only_findings_exist(self):
        from area.catalog import CATALOG
        for rid in ("AREA-WEB-000", "AREA-WEB-002", "AREA-WEB-009", "AREA-WEB-010"):
            self.assertIn(rid, CATALOG)

    def test_snapshot_is_replaced_not_merged(self):
        d = tempfile.mkdtemp()
        out = os.path.join(d, "site")
        fetch_site(self.base + "/", out, lambda s: None)
        stale = os.path.join(out, "old.js")
        with open(stale, "w") as f:
            f.write("x")
        fetch_site(self.base + "/", out, lambda s: None)
        self.assertFalse(os.path.exists(stale))

    def test_bad_addresses_are_refused(self):
        d = tempfile.mkdtemp()
        with self.assertRaises(WebFetchError):
            fetch_site("ftp://example.com/", os.path.join(d, "a"), lambda s: None)
        with self.assertRaises(WebFetchError):
            fetch_site(self.base + "/missing", os.path.join(d, "b"), lambda s: None)
        with self.assertRaises(WebFetchError):
            fetch_site(self.base + "/data.json", os.path.join(d, "c"), lambda s: None)   # not a page
        self.assertTrue(is_url("https://a.b") and not is_url("app.apk"))

    def test_scan_needs_authorization(self):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = cli.main(["scan", self.base + "/", "--level", "quick"])
        self.assertEqual(code, 2)
        self.assertIn("Ownership", err.getvalue())


class StartedFromReadOnlyFolderTests(unittest.TestCase):
    def test_site_copy_goes_next_to_the_output_file(self):
        srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        d = tempfile.mkdtemp()
        old = os.getcwd()
        os.chdir(tempfile.gettempdir())
        try:
            out, err = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                code = cli.main(["scan", "http://127.0.0.1:%d/" % srv.server_address[1], "--level", "quick",
                                 "--authorized", "-o", os.path.join(d, "s.json")])
            self.assertEqual(code, 0, err.getvalue())
            self.assertTrue([n for n in os.listdir(d) if n.endswith(".web")])
        finally:
            os.chdir(old)
            srv.shutdown()
            srv.server_close()
