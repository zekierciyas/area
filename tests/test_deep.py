import hashlib
import io
import json
import os
import stat
import sys
import tarfile
import tempfile
import unittest
import zipfile
from contextlib import redirect_stderr, redirect_stdout
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
sys.path.insert(0, os.path.dirname(__file__))

from area import deep, setup  # noqa: E402
from area.cli import main  # noqa: E402
from area.jadx_checks import analyze_sources  # noqa: E402
from area.models import TargetKind  # noqa: E402
from area.rea_import import import_rea  # noqa: E402
from area.scan import run_scan  # noqa: E402
from test_android import BAD_MANIFEST, PLAIN_NAMES, build_axml, dex_like, make_apk  # noqa: E402


def tar_bytes(members):
    """members: list of (name, kind, data_or_link). kind: file, dir, sym, fifo."""
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as t:
        for name, kind, extra in members:
            info = tarfile.TarInfo(name)
            if kind == "dir":
                info.type = tarfile.DIRTYPE
                t.addfile(info)
            elif kind == "file":
                info.size = len(extra)
                info.mode = 0o755
                t.addfile(info, io.BytesIO(extra))
            elif kind == "sym":
                info.type = tarfile.SYMTYPE
                info.linkname = extra
                t.addfile(info)
            else:
                info.type = tarfile.FIFOTYPE
                t.addfile(info)
    return buf.getvalue()


class SetupHelperTests(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()

    def write(self, name, data):
        p = os.path.join(self.d, name)
        with open(p, "wb") as f:
            f.write(data)
        return p

    def test_platform_and_urls(self):
        with mock.patch("platform.system", return_value="Darwin"), \
                mock.patch("platform.machine", return_value="arm64"):
            self.assertEqual(setup.node_platform(), "darwin-arm64")
        with mock.patch("platform.system", return_value="Linux"), \
                mock.patch("platform.machine", return_value="x86_64"):
            self.assertEqual(setup.node_platform(), "linux-x64")
        with mock.patch("platform.system", return_value="Windows"), \
                mock.patch("platform.machine", return_value="AMD64"):
            with self.assertRaises(setup.SetupError):
                setup.node_platform()
        url, sums = setup.node_url("darwin-arm64")
        self.assertTrue(url.startswith("https://nodejs.org/dist/%s/" % setup.NODE_VERSION))
        self.assertTrue(url.endswith("node-%s-darwin-arm64.tar.gz" % setup.NODE_VERSION))
        self.assertTrue(sums.endswith("SHASUMS256.txt"))

    def test_expected_sha(self):
        sums = "aa11  node-v1-linux-x64.tar.gz\nbb22  node-v1-darwin-arm64.tar.gz\n"
        self.assertEqual(setup.expected_sha(sums, "node-v1-darwin-arm64.tar.gz"), "bb22")
        with self.assertRaises(setup.SetupError):
            setup.expected_sha(sums, "other.tar.gz")

    def test_only_official_https_hosts(self):
        for ok in ("https://nodejs.org/dist/x", "https://github.com/skylot/jadx/x",
                   "https://objects.githubusercontent.com/a"):
            setup._check_url(ok)
        for bad in ("http://nodejs.org/x", "https://evil.example/x", "https://nodejs.org.evil.com/x",
                    "ftp://nodejs.org/x"):
            with self.assertRaises(setup.SetupError, msg=bad):
                setup._check_url(bad)

    def test_pinned_jadx_hash_is_sha256(self):
        self.assertRegex(setup.JADX_SHA256, r"^[0-9a-f]{64}$")
        self.assertTrue(setup.REA_SPEC.startswith("rea-agents@"))

    def test_tar_extract_strips_prefix_and_keeps_links(self):
        data = tar_bytes([("node-v1/", "dir", None), ("node-v1/bin/node", "file", b"#!/bin/sh\n"),
                          ("node-v1/lib/x.js", "file", b"x"), ("node-v1/bin/npm", "sym", "../lib/x.js")])
        arc = self.write("a.tar.gz", data)
        dest = os.path.join(self.d, "node")
        self.assertGreater(setup.safe_extract_tar(arc, dest), 2)
        self.assertTrue(os.access(os.path.join(dest, "bin", "node"), os.X_OK))
        self.assertEqual(os.readlink(os.path.join(dest, "bin", "npm")), "../lib/x.js")

    def test_tar_rejects_escapes_and_special_files(self):
        for members in ([("top/../../evil", "file", b"x")],
                        [("top/a", "sym", "../../../etc/passwd")],
                        [("top/a", "sym", "/etc/passwd")],
                        [("top/pipe", "fifo", None)]):
            arc = self.write("b.tar.gz", tar_bytes(members))
            with self.assertRaises(setup.SetupError, msg=str(members)):
                setup.safe_extract_tar(arc, os.path.join(self.d, "o"))
        self.assertFalse(os.path.exists(os.path.join(self.d, "evil")))

    def test_zip_extract(self):
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as z:
            z.writestr("bin/jadx", "#!/bin/sh")
            z.writestr("lib/a.jar", "x")
        arc = self.write("j.zip", buf.getvalue())
        dest = os.path.join(self.d, "jadx")
        self.assertEqual(setup.safe_extract_zip(arc, dest, strip=0), 2)
        self.assertTrue(os.path.isfile(os.path.join(dest, "bin", "jadx")))
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as z:
            z.writestr("x/../../evil", "x")
        arc = self.write("e.zip", buf.getvalue())
        with self.assertRaises(setup.SetupError):
            setup.safe_extract_zip(arc, os.path.join(self.d, "o2"), strip=0)

    def test_download_progress_and_hash(self):
        body = b"x" * (600 * 1024)

        class Resp(io.BytesIO):
            headers = {"Content-Length": str(len(body))}

            def geturl(self):
                return "https://nodejs.org/dist/f.tgz"

            def __enter__(self):
                return self

            def __exit__(self, *a):
                return False

        lines = []
        dest = os.path.join(self.d, "f.tgz")
        with mock.patch("urllib.request.urlopen", return_value=Resp(body)), \
                mock.patch("time.time", side_effect=lambda c=iter(range(0, 1000, 3)): next(c)):
            digest = setup.download("https://nodejs.org/dist/f.tgz", dest, lines.append, "f.tgz")
        self.assertEqual(digest, hashlib.sha256(body).hexdigest())
        text = "\n".join(lines)
        self.assertIn("downloading f.tgz (0.6 MB) from nodejs.org", text)
        self.assertIn("(", text)
        self.assertIn("downloaded 0.6 MB, sha256 " + digest, text)

    def test_download_refuses_redirect_to_other_host(self):
        class Resp(io.BytesIO):
            headers = {"Content-Length": "3"}

            def geturl(self):
                return "https://evil.example/f"

            def __enter__(self):
                return self

            def __exit__(self, *a):
                return False

        with mock.patch("urllib.request.urlopen", return_value=Resp(b"abc")):
            with self.assertRaises(setup.SetupError):
                setup.download("https://nodejs.org/f", os.path.join(self.d, "f"), lambda s: None, "f")

    def test_streamed_command_prints_lines_and_heartbeat(self):
        lines = []
        code = setup.run_streamed(
            [sys.executable, "-c", "import time;print('one',flush=True);time.sleep(2.6);print('two')"],
            lines.append, "t: ", dict(os.environ), heartbeat=1.0)
        self.assertEqual(code, 0)
        self.assertIn("  t: one", lines)
        self.assertIn("  t: two", lines)
        self.assertTrue(any("still running" in x for x in lines))


def java_tree(files):
    root = tempfile.mkdtemp()
    for rel, text in files.items():
        p = os.path.join(root, "sources", rel)
        os.makedirs(os.path.dirname(p), exist_ok=True)
        with open(p, "w") as f:
            f.write(text)
    return os.path.join(root, "sources")


BAD_JAVA = {
    "a/Net.java": 'class Net { boolean verify(String h, SSLSession s) { return true; }\n'
                  '  void checkServerTrusted(X509Certificate[] c, String t) throws CertificateException { }\n'
                  '  void onReceivedSslError(WebView v, SslErrorHandler h, SslError e) { h.proceed(); } }',
    "a/Crypto.java": 'class C { void f() { Cipher.getInstance("AES"); '
                     'MessageDigest.getInstance("MD5"); new SecretKeySpec("0123456789abcdef".getBytes(), "AES"); } }',
    "a/Web.java": "class W { void f(WebSettings s) { s.setAllowFileAccessFromFileURLs(true); } }",
    "a/Log.java": 'class L { void f(String token) { Log.d("t", "token=" + token); } }',
    "org/lib/X.java": "class X {}",
}


class JadxChecksTests(unittest.TestCase):
    def test_each_rule_fires(self):
        res = analyze_sources(java_tree(BAD_JAVA))
        ids = {f["id"] for f in res["findings"]}
        self.assertTrue({"REA-NET-001", "REA-NET-002", "REA-NET-003", "REA-CRY-001", "REA-CRY-002",
                         "REA-CRY-003", "REA-WEB-001", "REA-LOG-001", "REA-SDK-002"} <= ids, ids)
        net = [f for f in res["findings"] if f["id"] == "REA-NET-001"][0]
        self.assertTrue(net["evidence"]["file"].startswith("jadx:"))
        self.assertEqual(net["evidence"]["line"], 1)

    def test_clean_code_has_no_findings(self):
        files = {"a/Ok.java": 'class Ok { void f() { Cipher.getInstance("AES/GCM/NoPadding"); '
                              'MessageDigest.getInstance("SHA-256"); } }'}
        res = analyze_sources(java_tree(files))
        self.assertEqual([f["id"] for f in res["findings"]], ["REA-SDK-002"])
        self.assertTrue(res["findings"][0]["inconclusive"])
        self.assertEqual(analyze_sources(java_tree(files), inventory=False)["findings"], [])

    def test_inventory_has_no_sources_prefix(self):
        root = os.path.dirname(java_tree({"org/bouncycastle/A.java": "class A {}",
                                          "com/lib/B.java": "class B {}"}))
        snippet = analyze_sources(root)["findings"][0]["evidence"]["snippet"]
        self.assertIn("org.bouncycastle (1 classes)", snippet)
        self.assertNotIn("sources", snippet)

    def test_pinning_verdicts(self):
        v = lambda files: analyze_sources(java_tree(files))["verdicts"][0]  # noqa: E731
        self.assertEqual(v({"a/P.java": "new CertificatePinner.Builder()"})["status"], "refuted")
        self.assertEqual(v({"a/K.java": "ks.setCertificateEntry(a, b);"})["status"], "context")
        self.assertEqual(v({"a/N.java": "class N {}"})["status"], "confirmed")

    def verdict(self, files, rule):
        return [x for x in analyze_sources(java_tree(files))["verdicts"] if x["id"] == rule]

    def test_root_check_enforcement(self):
        lib = {"com/scottyab/rootbeer/RootBeer.java": "class RootBeer { boolean isRooted() { return false; } }"}
        unused = self.verdict(lib, "AREA-DEBUG-001")
        self.assertEqual(unused[0]["status"], "confirmed")
        self.assertIn("never runs", unused[0]["note"])
        used = self.verdict(dict(lib, **{"a/App.java": "if (new RootBeer(c).isRooted()) {}"}),
                            "AREA-DEBUG-001")
        self.assertEqual(used[0]["status"], "context")
        # RootBeer as an external dependency: the call site is the evidence, there is no library path
        external = self.verdict({"ai/x/Check.java": "class Check {\n  boolean f() {\n    "
                                 "return new RootBeer(ctx).isRooted();\n  }\n}"}, "AREA-DEBUG-001")
        self.assertEqual(external[0]["status"], "context")
        self.assertIn("ai/x/Check.java:3", external[0]["note"])
        self.assertEqual(self.verdict({"a/N.java": "class N {}"}, "AREA-DEBUG-001"), [])

    def test_every_verdict_names_its_basis(self):
        res = analyze_sources(java_tree(dict(BAD_JAVA, **{"a/App.java": "new RootBeer(c).isRooted()"})))
        self.assertGreaterEqual(len(res["verdicts"]), 3)
        for v in res["verdicts"]:
            self.assertIn(v["basis"], ("pattern", "traced"))

    def test_tamper_verdict(self):
        self.assertEqual(self.verdict({"a/N.java": "class N {}"}, "AREA-TAMPER-001")[0]["status"],
                         "confirmed")
        self.assertEqual(self.verdict({"a/S.java": "pm.getPackageInfo(p, GET_SIGNING_CERTIFICATES)"},
                                      "AREA-TAMPER-001")[0]["status"], "context")

    def test_empty_tree(self):
        with self.assertRaises(ValueError):
            analyze_sources(tempfile.mkdtemp())

    def test_payload_passes_the_import_validator(self):
        d = tempfile.mkdtemp()
        apk = os.path.join(d, "a.apk")
        make_apk(apk, build_axml(BAD_MANIFEST), dex_like(PLAIN_NAMES))
        scan = run_scan(apk, authorized=True).to_dict()
        payload = analyze_sources(java_tree(BAD_JAVA))
        merged, rep = import_rea(scan, payload)
        self.assertEqual(rep.rejected, [])
        self.assertGreaterEqual(len(rep.added), 8)
        self.assertEqual(merged["provenance"]["analysis_mode"], "hybrid")
        sdk = [f for f in merged["findings"] if f["id"] == "REA-SDK-002"][0]
        self.assertTrue(sdk["inconclusive"])
        self.assertTrue(merged["score"]["categories"]["third_party"]["inconclusive"])


EXPOSURE = {"normalized_result": {
    "checks": [
        {"id": "javascript.source_maps", "status": "exposed", "severity": "high",
         "confidence": "observed", "observation": {"counts": {"embedded": 2}},
         "locations": [{"kind": "artifact-path", "path": "/x/app.map"}], "remediation": "Drop maps."},
        {"id": "native.debug_symbols", "status": "not_observed", "severity": None},
        {"id": "pe.pdb", "status": "exposed", "severity": None, "observation": {}, "locations": []},
    ],
    "summary": {"by_status": {"exposed": 2, "not_observed": 1}}}}


class DeepUnitTests(unittest.TestCase):
    def test_exposure_findings(self):
        f = deep.exposure_findings(EXPOSURE)
        self.assertEqual([x["id"] for x in f], ["REA-EXP-001", "REA-EXP-002"])
        self.assertEqual(f[0]["category"], "obfuscation")
        self.assertEqual(f[0]["severity"], "high")
        self.assertEqual(f[0]["fix"]["summary"], "Drop maps.")
        self.assertEqual(f[1]["severity"], "medium")  # REA gave no severity
        self.assertEqual(deep.exposure_summary(EXPOSURE), "3 checks: 2 exposed, 1 not observed")

    def test_jadx_noise_is_counted_not_shown(self):
        hide = deep.hide_jadx_noise
        self.assertIsNone(hide("INFO  - progress: 437 of 707 (61%)"))
        self.assertIsNone(hide("INFO  - Loaded classes: 1367, methods: 7090"))
        self.assertEqual(hide("WARN  - Can't compare types, unknown hierarchy: a and b"), "warnings")
        self.assertEqual(hide("ERROR - Method generation error in method: a.b()"), "method errors")
        for line in ("\tat jadx.core.Foo.bar(Foo.java:1)", "  r0 = r4.b.compareAndSet(false, true);",
                     " in method: a.b():void, file: x.aar", "jadx.core.utils.exceptions.JadxRuntimeException: x",
                     "Caused by: java.lang.Exception"):
            self.assertEqual(hide(line), "detail lines", line)

    def test_plan(self):
        self.assertEqual(deep.plan(TargetKind.ANDROID_AAR), ["audit", "decompile"])
        self.assertEqual(deep.plan(TargetKind.ANDROID_AAR, pom=True),
                         ["audit", "decompile", "dependencies"])
        self.assertEqual(deep.plan(TargetKind.ELECTRON, pom=True), ["audit", "fuses", "javascript"])
        self.assertEqual(deep.plan(TargetKind.ANDROID_APK),
                         ["audit", "signature", "package", "jni", "decompile"])
        self.assertEqual(deep.plan(TargetKind.ANDROID_APK, feats={"native", "il2cpp", "flutter"}),
                         ["audit", "signature", "package", "hardening", "jni", "native-code", "il2cpp",
                          "flutter", "decompile"])
        self.assertEqual(deep.plan(TargetKind.ANDROID_APK, level="standard", feats={"native"}),
                         ["audit", "signature", "package", "hardening"])
        self.assertEqual(deep.plan(TargetKind.ELECTRON), ["audit", "fuses", "javascript"])
        self.assertEqual(deep.plan(TargetKind.DOTNET), ["audit"])


FAKE_REA = """#!/bin/sh
echo "rea: reading artifact" >&2
if [ -n "$FAKE_REA_FAIL" ]; then echo "rea: boom" >&2; exit 1; fi
cat <<'JSON'
%s
JSON
""" % json.dumps(EXPOSURE)

FAKE_JADX = """#!/bin/sh
echo "INFO  - loading ..." >&2
while [ "$#" -gt 0 ]; do if [ "$1" = "-d" ]; then D="$2"; fi; shift; done
mkdir -p "$D/sources/a"
cat > "$D/sources/a/Net.java" <<'EOF'
class Net { boolean verify(String h, SSLSession s) { return true; } }
EOF
echo "INFO  - done"
"""


class DeepRunTests(unittest.TestCase):
    def setUp(self):
        self.tools = tempfile.mkdtemp()
        os.makedirs(os.path.join(self.tools, "bin"))
        os.makedirs(os.path.join(self.tools, "jadx", "bin"))
        self.install("bin/rea", FAKE_REA)
        self.install("jadx/bin/jadx", FAKE_JADX)
        self.env = mock.patch.dict(os.environ, {"AREA_TOOLS": self.tools, "AREA_REA": "", "AREA_ALLOW_REA_VERSION": "1"})
        self.env.start()
        self.addCleanup(self.env.stop)
        self.d = tempfile.mkdtemp()
        self.aar = os.path.join(self.d, "lib.aar")
        with zipfile.ZipFile(self.aar, "w") as z:
            z.writestr("AndroidManifest.xml", "<manifest/>")
            z.writestr("classes.jar", b"x")

    def install(self, rel, text):
        p = os.path.join(self.tools, *rel.split("/"))
        with open(p, "w") as f:
            f.write(text)
        os.chmod(p, os.stat(p).st_mode | stat.S_IXUSR)

    def test_full_run_shows_progress_and_writes_payload(self):
        lines = []
        out_dir = os.path.join(self.d, "o")
        payload = deep.run_deep(self.aar, out_dir, lines.append)
        text = "\n".join(lines)
        for needle in ("area deep: lib.aar (android_aar), 2 step(s)",
                       "[deep 1/2] REA release-exposure audit", "rea: rea: reading artifact",
                       "done: 3 checks: 2 exposed, 1 not observed; 2 exposed",
                       "[deep 2/2] JADX decompile", "jadx: INFO  - loading",
                       "done: 1 sources checked", "findings file:"):
            self.assertIn(needle, text)
        ids = {f["id"] for f in payload["findings"]}
        self.assertTrue({"REA-EXP-001", "REA-NET-001"} <= ids)
        self.assertNotIn("REA-SDK-002", ids)  # a library's own packages are not a dependency list
        self.assertIn("no lib.pom next to the target", text)
        self.assertTrue(all(s["ok"] for s in payload["steps"]))
        with open(os.path.join(out_dir, "rea-findings.json")) as f:
            self.assertEqual(json.load(f)["target_kind"], "android_aar")

    def test_rescan_into_the_same_folder_drops_the_old_sources(self):
        out_dir = os.path.join(self.d, "o")
        deep.run_deep(self.aar, out_dir, lambda s: None)
        stale = os.path.join(out_dir, "jadx", "sources", "a", "Old.java")
        with open(stale, "w") as f:
            f.write("class Old {}")
        deep.run_deep(self.aar, out_dir, lambda s: None)
        self.assertFalse(os.path.exists(stale))

    def test_pom_next_to_the_target_adds_a_dependencies_step(self):
        with open(os.path.join(self.d, "lib.pom"), "w") as f:
            f.write('<project xmlns="http://maven.apache.org/POM/4.0.0"><dependencies>'
                    "<dependency><groupId>g</groupId><artifactId>a</artifactId><version>[1,2)</version>"
                    "</dependency></dependencies></project>")
        lines = []
        payload = deep.run_deep(self.aar, os.path.join(self.d, "o"), lines.append)
        text = "\n".join(lines)
        self.assertIn("[deep 3/3] Declared dependencies from lib.pom", text)
        self.assertIn("done: 1 dependencies, 1 with unpinned versions", text)
        ids = {f["id"] for f in payload["findings"]}
        self.assertTrue({"REA-SDK-001", "REA-DEP-001"} <= ids)
        self.assertNotIn("no lib.pom", text)

    def test_unreadable_pom_is_a_failed_step_not_a_crash(self):
        with open(os.path.join(self.d, "lib.pom"), "w") as f:
            f.write("<!DOCTYPE x [<!ENTITY a 'b'>]><project/>")
        lines = []
        payload = deep.run_deep(self.aar, os.path.join(self.d, "o"), lines.append)
        self.assertIn("FAILED: cannot read the POM", "\n".join(lines))
        self.assertFalse(payload["steps"][-1]["ok"])

    def test_failed_step_is_reported_and_the_rest_continues(self):
        lines = []
        with mock.patch.dict(os.environ, {"FAKE_REA_FAIL": "1"}):
            payload = deep.run_deep(self.aar, os.path.join(self.d, "o"), lines.append)
        text = "\n".join(lines)
        self.assertIn("FAILED: rea exited 1", text)
        self.assertIn("1 step(s) failed (audit)", text)
        self.assertEqual([s["ok"] for s in payload["steps"]], [False, True])
        self.assertTrue(any(f["id"] == "REA-NET-001" for f in payload["findings"]))

    def test_missing_rea_is_an_error(self):
        os.remove(os.path.join(self.tools, "bin", "rea"))
        with mock.patch("shutil.which", return_value=None):
            with self.assertRaises(deep.DeepError):
                deep.run_deep(self.aar, os.path.join(self.d, "o"), lambda s: None)

    def test_cli_requires_authorization_and_reports_exit_code(self):
        err = io.StringIO()
        with redirect_stderr(err):
            self.assertEqual(main(["deep", self.aar]), 2)
        self.assertIn("--authorized", err.getvalue())
        out = io.StringIO()
        with redirect_stdout(out):
            self.assertEqual(main(["deep", self.aar, "--authorized", "-o", os.path.join(self.d, "o")]), 0)
        self.assertIn("next: python3 -m area import", out.getvalue())
        with redirect_stderr(io.StringIO()):
            self.assertEqual(main(["deep", "/no/such", "--authorized"]), 2)


if __name__ == "__main__":
    unittest.main()


FAKE_MCP_REA = """#!/usr/bin/env python3
import json, sys
if "--mcp" not in sys.argv:
    sys.exit(3)
DOC = json.loads(%r)
for line in sys.stdin:
    m = json.loads(line)
    if "id" not in m:
        continue
    if m["method"] == "initialize":
        r = {"protocolVersion": "2024-11-05", "capabilities": {}, "serverInfo": {"name": "rea"}}
    elif m["method"] == "tools/call":
        assert m["params"]["name"] == "audit_release_exposure"
        assert m["params"]["arguments"]["path"].startswith("/")
        r = {"content": [], "structuredContent": DOC}
    else:
        r = {}
    print(json.dumps({"jsonrpc": "2.0", "id": m["id"], "result": r}), flush=True)
""" % json.dumps(EXPOSURE)


class DeepMcpTests(unittest.TestCase):
    install = DeepRunTests.install

    def setUp(self):
        DeepRunTests.setUp(self)
        self.install("bin/rea", FAKE_MCP_REA)

    def test_standard_level_uses_mcp_and_runs_only_the_audit(self):
        lines = []
        payload = deep.run_deep(self.aar, os.path.join(self.d, "o"), lines.append, level="standard")
        text = "\\n".join(lines)
        self.assertIn("MCP server started", text)
        self.assertIn("[standard 1/1] REA release-exposure audit", text)
        self.assertNotIn("JADX", text)
        self.assertEqual([s["step"] for s in payload["steps"]], ["audit"])
        self.assertTrue(any(f["id"] == "REA-EXP-001" for f in payload["findings"]))

    def test_deep_level_audit_goes_through_mcp(self):
        lines = []
        payload = deep.run_deep(self.aar, os.path.join(self.d, "o"), lines.append)
        self.assertIn("MCP server started", "\\n".join(lines))
        self.assertTrue(all(s["ok"] for s in payload["steps"]))

    def test_falls_back_to_the_command_line_when_mcp_is_missing(self):
        self.install("bin/rea", FAKE_REA)
        lines = []
        payload = deep.run_deep(self.aar, os.path.join(self.d, "o"), lines.append, level="standard")
        self.assertIn("MCP not available", "\\n".join(lines))
        self.assertTrue(payload["steps"][0]["ok"])


FAKE_APK_MCP = """#!/usr/bin/env python3
import json, sys
if "--mcp" not in sys.argv:
    sys.exit(3)
SIG = {"normalized_result": {"artifact": {"path": "/x/a.apk"}, "posture": {"v1_only": True},
       "schemes": {"v1": {"present": True, "signers": [{"certificate": {
           "sha256_fingerprint": "aa" * 32, "subject": "CN=Android Debug"}, "signer_infos": []}]},
                   "v2": {"present": False, "signers": []}, "v3": {"present": False, "signers": []},
                   "v3.1": {"present": False, "signers": []}}}}
AUDIT = {"normalized_result": {"checks": [], "summary": {"by_status": {"not_observed": 1}}}}
CALLS = open(sys.argv[0] + ".calls", "a")
for line in sys.stdin:
    m = json.loads(line)
    if "id" not in m:
        continue
    if m["method"] == "initialize":
        r = {"protocolVersion": "2024-11-05", "capabilities": {}, "serverInfo": {"name": "rea"}}
    elif m["method"] == "tools/call":
        name, args = m["params"]["name"], m["params"]["arguments"]
        CALLS.write(json.dumps([name, args]) + "\\n"); CALLS.flush()
        if name == "inspect_android_package":
            print(json.dumps({"jsonrpc": "2.0", "id": m["id"], "error": {
                "code": -32000, "message": "capability_unavailable: needs the JAR"}}), flush=True)
            continue
        r = {"content": [], "structuredContent": SIG if name == "inspect_apk_signature" else AUDIT}
    else:
        r = {}
    print(json.dumps({"jsonrpc": "2.0", "id": m["id"], "result": r}), flush=True)
"""


class ApkSigningStepTests(unittest.TestCase):
    def setUp(self):
        self.tools = tempfile.mkdtemp()
        os.makedirs(os.path.join(self.tools, "bin"))
        os.makedirs(os.path.join(self.tools, "jadx", "bin"))
        for rel, text in (("bin/rea", FAKE_APK_MCP), ("jadx/bin/jadx", FAKE_JADX)):
            p = os.path.join(self.tools, *rel.split("/"))
            with open(p, "w") as f:
                f.write(text)
            os.chmod(p, 0o755)
        env = mock.patch.dict(os.environ, {"AREA_TOOLS": self.tools, "AREA_REA": "", "AREA_ALLOW_REA_VERSION": "1"})
        env.start()
        self.addCleanup(env.stop)
        os.environ.pop("REA_JADX_MCP_JAR", None)
        self.d = tempfile.mkdtemp()
        self.apk = os.path.join(self.d, "a.apk")
        make_apk(self.apk, build_axml(BAD_MANIFEST), dex_like(PLAIN_NAMES))

    def calls(self):
        with open(os.path.join(self.tools, "bin", "rea.calls")) as f:
            return [json.loads(x) for x in f]

    def test_plan_has_the_signature_step_on_every_level_for_an_apk(self):
        self.assertEqual(deep.plan(TargetKind.ANDROID_APK, level="standard"),
                         ["audit", "signature", "package"])
        self.assertEqual(deep.plan(TargetKind.ANDROID_APK), ["audit", "signature", "package", "jni",
                                                             "decompile"])
        self.assertEqual(deep.plan(TargetKind.ANDROID_AAR, level="standard"), ["audit"])

    def test_standard_turns_signature_evidence_into_findings(self):
        lines = []
        payload = deep.run_deep(self.apk, os.path.join(self.d, "o"), lines.append, level="standard")
        self.assertEqual([f["id"] for f in payload["findings"]], ["REA-SIG-001", "REA-SIG-002"])
        self.assertIn("2 signing finding(s)", "\\n".join(lines))
        sig = [c for c in self.calls() if c[0] == "inspect_apk_signature"][0]
        self.assertEqual(sig[1]["detail"], "complete")  # MCP defaults to a summary view
        self.assertTrue(sig[1]["path"].startswith("/"))

    def test_missing_jar_skips_the_package_step_instead_of_failing(self):
        lines = []
        payload = deep.run_deep(self.apk, os.path.join(self.d, "o"), lines.append)
        text = "\\n".join(lines)
        pkg = [s for s in payload["steps"] if s["step"] == "package"][0]
        self.assertTrue(pkg["skipped"] and pkg["ok"])
        self.assertIn("skipped: needs the jadx-headless-mcp JAR", text)
        self.assertIn("0 step(s) failed", text)
        self.assertIn("1 skipped (package)", text)
        self.assertNotIn("inspect_android_package", [c[0] for c in self.calls()])

    def test_capability_unavailable_is_skipped_and_not_retried_on_the_command_line(self):
        jar = os.path.join(self.tools, "jadx-mcp", "jadx-headless-mcp-0.7.1-all.jar")
        os.makedirs(os.path.dirname(jar))
        open(jar, "wb").close()
        lines = []
        payload = deep.run_deep(self.apk, os.path.join(self.d, "o"), lines.append)
        pkg = [s for s in payload["steps"] if s["step"] == "package"][0]
        self.assertTrue(pkg["skipped"])
        self.assertEqual([c[0] for c in self.calls()].count("inspect_android_package"), 1)
        self.assertNotIn("using the rea command instead", "\\n".join(lines))


class JadxMcpJarTests(unittest.TestCase):
    def test_pin_matches_the_version_and_the_host_is_allowed(self):
        self.assertRegex(setup.JADX_MCP_SHA256, r"^[0-9a-f]{64}$")
        self.assertIn(setup.JADX_MCP_VERSION, setup.JADX_MCP_URL)
        self.assertIn("github.com", setup.JADX_MCP_URL)
        self.assertEqual(setup.JADX_MCP_NAME, "jadx-headless-mcp-%s-all.jar" % setup.JADX_MCP_VERSION)

    def test_wrapper_and_env_point_rea_at_the_jar(self):
        from area import rea_bridge

        tools = tempfile.mkdtemp()
        with mock.patch.dict(os.environ, {"AREA_TOOLS": tools}):
            os.environ.pop("REA_JADX_MCP_JAR", None)
            self.assertIsNone(rea_bridge.jadx_mcp_jar())
            self.assertNotIn("REA_JADX_MCP_JAR", rea_bridge.tool_env())
            jar = os.path.join(tools, "jadx-mcp", setup.JADX_MCP_NAME)
            os.makedirs(os.path.dirname(jar))
            open(jar, "wb").close()
            self.assertEqual(rea_bridge.jadx_mcp_jar(), jar)
            self.assertEqual(rea_bridge.tool_env()["REA_JADX_MCP_JAR"], jar)
            setup._write_wrapper(tools)
            with open(os.path.join(tools, "bin", "rea")) as f:
                self.assertIn("REA_JADX_MCP_JAR", f.read())
