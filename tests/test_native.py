import json
import os
import stat
import sys
import tempfile
import time
import unittest
import zipfile
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
sys.path.insert(0, os.path.dirname(__file__))

from area import deep  # noqa: E402
from area.models import TargetKind  # noqa: E402
from area.native import extract_native, features  # noqa: E402
from area.native_checks import (hardening_findings, il2cpp_findings,  # noqa: E402
                                package_findings)
from area.rea_import import _validate  # noqa: E402
from area.rea_mcp import McpSession, McpTimeout  # noqa: E402
from test_android import BAD_MANIFEST, PLAIN_NAMES, build_axml, dex_like  # noqa: E402

ELF = b"\x7fELF" + b"\x00" * 60
MACHO = b"\xcf\xfa\xed\xfe" + b"\x00" * 60


def zip_with(path, files):
    with zipfile.ZipFile(path, "w") as z:
        for k, v in files.items():
            z.writestr(k, v)
    return path


def hard(rows, status="parsed"):
    return {"normalized_result": {"images": [{"status": status, "architecture": "arm64", "rows": [
        {"property": k, "state": v, "basis": "basis of %s" % k} for k, v in rows.items()]}]}}


class ExtractTests(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()

    def test_one_binary_per_library_prefers_arm64_and_ignores_archive_names(self):
        apk = zip_with(os.path.join(self.d, "a.apk"), {
            "lib/x86/libfoo.so": ELF, "lib/arm64-v8a/libfoo.so": ELF + b"1",
            "lib/armeabi-v7a/libbar.so": ELF, "lib/../../evil.so": ELF, "res/x.so": ELF})
        got = extract_native(apk, TargetKind.ANDROID_APK, os.path.join(self.d, "n"))
        self.assertEqual([n for n, _ in got], ["libbar.so (armeabi-v7a)", "libfoo.so (arm64-v8a)"])
        for _, path in got:
            self.assertTrue(path.startswith(os.path.join(self.d, "n")))

    def test_aar_jni_folder_and_aab_base_folder(self):
        aar = zip_with(os.path.join(self.d, "a.aar"), {"jni/arm64-v8a/libx.so": ELF})
        aab = zip_with(os.path.join(self.d, "a.aab"), {"base/lib/arm64-v8a/liby.so": ELF})
        self.assertEqual(len(extract_native(aar, TargetKind.ANDROID_AAR, os.path.join(self.d, "n1"))), 1)
        self.assertEqual(len(extract_native(aab, TargetKind.ANDROID_AAB, os.path.join(self.d, "n2"))), 1)

    def test_ipa_takes_main_binary_frameworks_and_dylibs_only_when_macho(self):
        ipa = zip_with(os.path.join(self.d, "a.ipa"), {
            "Payload/App.app/App": MACHO, "Payload/App.app/Info.plist": b"<plist/>",
            "Payload/App.app/Frameworks/Net.framework/Net": MACHO,
            "Payload/App.app/libz.dylib": MACHO, "Payload/App.app/fake.dylib": b"text"})
        names = sorted(n for n, _ in extract_native(ipa, TargetKind.IOS_IPA, os.path.join(self.d, "n")))
        self.assertEqual(names, ["App.app/App", "App.app/Frameworks/Net.framework/Net",
                                 "App.app/libz.dylib"])

    def test_single_file_targets(self):
        f = os.path.join(self.d, "lib.dylib")
        open(f, "wb").write(MACHO)
        self.assertEqual(extract_native(f, TargetKind.IOS_DYLIB, os.path.join(self.d, "n")),
                         [("lib.dylib", f)])
        g = os.path.join(self.d, "readme")
        open(g, "wb").write(b"hello")
        self.assertEqual(extract_native(g, TargetKind.DOTNET, os.path.join(self.d, "n")), [])

    def test_features(self):
        apk = zip_with(os.path.join(self.d, "a.apk"), {
            "lib/arm64-v8a/libflutter.so": ELF, "assets/bin/Data/Managed/Metadata/global-metadata.dat": b"x"})
        self.assertEqual(features(apk, TargetKind.ANDROID_APK), {"native", "flutter", "il2cpp"})
        plain = zip_with(os.path.join(self.d, "p.apk"), {"classes.dex": b"x"})
        self.assertEqual(features(plain, TargetKind.ANDROID_APK), set())


class HardeningFindingTests(unittest.TestCase):
    def test_symbols_and_nx(self):
        out = hardening_findings([("libdemo.so (arm64-v8a)", hard({"nx": "disabled", "stripped": "disabled",
                                                                    "relro": "enabled"}))])
        self.assertEqual([f["id"] for f in out], ["REA-NAT-001", "REA-NAT-005"])
        self.assertIn("libdemo.so", out[1]["evidence"]["snippet"])
        for f in out:
            _validate(f)

    def test_hardened_library_is_clean(self):
        d = hard({"nx": "enabled", "relro": "enabled", "pie": "not_applicable", "stack_protector": "unknown",
                  "stripped": "enabled", "rpath": "disabled", "aarch64_bti_pac": "disabled"})
        self.assertEqual(hardening_findings([("libok.so", d)]), [])

    def test_one_finding_names_every_library(self):
        rows = {"stripped": "disabled"}
        out = hardening_findings([("liba.so", hard(rows)), ("libb.so", hard(rows))])
        self.assertEqual(len(out), 1)
        self.assertIn("2 libraries: liba.so, libb.so", out[0]["evidence"]["snippet"])

    def test_unparsed_images_and_unknown_states_give_nothing(self):
        self.assertEqual(hardening_findings([("x", hard({"nx": "disabled"}, status="failed"))]), [])
        self.assertEqual(hardening_findings([("x", hard({"nx": "unknown", "relro": "unknown"}))]), [])

    def test_pe_and_macho_names(self):
        out = hardening_findings([("a.exe", hard({"aslr": "disabled", "dep": "disabled"})),
                                  ("App", hard({"code_signature_present": "disabled"}))])
        self.assertEqual(sorted(f["id"] for f in out), ["REA-NAT-001", "REA-NAT-003", "REA-NAT-008"])


class PackageFindingTests(unittest.TestCase):
    def doc(self, **kw):
        return {"normalized_result": dict({"min_sdk": "21", "target_sdk": 28, "permissions": [
            "android.permission.INTERNET", "android.permission.SYSTEM_ALERT_WINDOW"]}, **kw)}

    def test_old_levels_and_overlay_with_numeric_strings(self):
        out = package_findings(self.doc())
        self.assertEqual([f["id"] for f in out], ["REA-PKG-001", "REA-PKG-002", "REA-PKG-003"])
        self.assertEqual(out[0]["severity"], "medium")
        self.assertEqual(out[1]["severity"], "low")
        for f in out:
            _validate(f)

    def test_modern_app_is_clean(self):
        self.assertEqual(package_findings(self.doc(min_sdk=26, target_sdk=34,
                                                   permissions=["android.permission.INTERNET"])), [])

    def test_codename_and_missing_levels_are_ignored(self):
        self.assertEqual(package_findings({"normalized_result": {"min_sdk": "Tiramisu"}}), [])

    def test_risky_permissions_as_objects(self):
        d = self.doc(min_sdk=30, target_sdk=34,
                     permissions=[{"name": "android.permission.READ_SMS"}])
        self.assertEqual([f["id"] for f in package_findings(d)], ["REA-PKG-004"])


class Il2cppTests(unittest.TestCase):
    def test_only_a_parsed_version_gives_a_finding(self):
        self.assertEqual(il2cpp_findings({"normalized_result": {"status": "error"}}, "m.dat"), [])
        self.assertEqual(il2cpp_findings({"normalized_result": {"kind": "summary"}}, "m.dat"), [])
        out = il2cpp_findings({"normalized_result": {"version": 29}}, "m.dat")
        self.assertEqual(out[0]["id"], "REA-UNITY-001")


FAKE_NATIVE_MCP = """#!/usr/bin/env python3
import json, sys, time
if "--mcp" not in sys.argv:
    sys.exit(3)
def doc(n):
    return {"evidence_id": "ev_" + n, "normalized_result": N[n]}
N = {
  "audit_release_exposure": {"checks": [], "summary": {"by_status": {}}},
  "inspect_apk_signature": {"schemes": {}},
  "inspect_android_package": {"min_sdk": "21", "target_sdk": "34", "permissions": []},
  "inspect_binary_hardening": {"images": [{"status": "parsed", "architecture": "arm64", "rows": [
      {"property": "stripped", "state": "disabled", "basis": "has SHT_SYMTAB"}]}]},
}
LOG = open(sys.argv[0] + ".calls", "a")
for line in sys.stdin:
    m = json.loads(line)
    if m.get("method") == "notifications/cancelled":
        LOG.write("CANCEL %s\\n" % m["params"]["requestId"]); LOG.flush()
    if "id" not in m:
        continue
    if m["method"] == "initialize":
        r = {"protocolVersion": "2024-11-05", "capabilities": {}, "serverInfo": {"name": "rea", "version": "9.9.9"}}
    elif m["method"] == "tools/call":
        name = m["params"]["name"]
        LOG.write(name + "\\n"); LOG.flush()
        if name == "slow":
            continue
        r = {"content": [], "structuredContent": doc(name) if name in N else {"evidence_id": "ev_x", "normalized_result": {}}}
    else:
        r = {}
    print(json.dumps({"jsonrpc": "2.0", "id": m["id"], "result": r}), flush=True)
"""


class FakeReaMixin:
    def start_fake(self):
        self.tools = tempfile.mkdtemp()
        os.makedirs(os.path.join(self.tools, "bin"))
        os.makedirs(os.path.join(self.tools, "jadx", "bin"))
        for rel, text in (("bin/rea", FAKE_NATIVE_MCP), ("jadx/bin/jadx", "#!/bin/sh\nmkdir -p \"$3/sources\"\n")):
            p = os.path.join(self.tools, *rel.split("/"))
            with open(p, "w") as f:
                f.write(text)
            os.chmod(p, os.stat(p).st_mode | stat.S_IXUSR)
        env = mock.patch.dict(os.environ, {"AREA_TOOLS": self.tools, "AREA_REA": "", "AREA_ALLOW_REA_VERSION": "1"})
        env.start()
        self.addCleanup(env.stop)
        os.environ.pop("REA_JADX_MCP_JAR", None)

    def calls(self):
        with open(os.path.join(self.tools, "bin", "rea.calls")) as f:
            return f.read().split()


class DeepNativeStepTests(FakeReaMixin, unittest.TestCase):
    def setUp(self):
        self.start_fake()
        self.d = tempfile.mkdtemp()
        self.apk = zip_with(os.path.join(self.d, "a.apk"), {
            "AndroidManifest.xml": build_axml(BAD_MANIFEST), "classes.dex": dex_like(PLAIN_NAMES),
            "lib/arm64-v8a/libdemo.so": ELF})
        jar = os.path.join(self.tools, "jadx-mcp", "jadx-headless-mcp-0.7.1-all.jar")
        os.makedirs(os.path.dirname(jar))
        open(jar, "wb").close()

    def test_standard_runs_hardening_on_extracted_libraries_and_records_provenance(self):
        lines = []
        payload = deep.run_deep(self.apk, os.path.join(self.d, "o"), lines.append, level="standard")
        ids = [f["id"] for f in payload["findings"]]
        self.assertIn("REA-NAT-005", ids)
        self.assertIn("REA-PKG-001", ids)
        self.assertEqual(payload["rea"], {"version": "9.9.9", "via": "mcp"})
        tools = [e["tool"] for e in payload["evidence"]]
        self.assertEqual(tools, ["audit_release_exposure", "inspect_apk_signature",
                                 "inspect_android_package", "inspect_binary_hardening"])
        self.assertTrue(all(e["evidence_id"].startswith("ev_") for e in payload["evidence"]))
        self.assertEqual(self.calls().count("inspect_binary_hardening"), 1)
        self.assertNotIn("inspect_android_jni_bindings", self.calls())  # deep only

    def test_deep_adds_the_jni_step(self):
        payload = deep.run_deep(self.apk, os.path.join(self.d, "o"), lambda s: None)
        self.assertIn("jni", [s["step"] for s in payload["steps"]])


class TimeoutTests(FakeReaMixin, unittest.TestCase):
    def test_a_call_over_its_budget_is_cancelled_and_the_session_stays_usable(self):
        self.start_fake()
        rea = os.path.join(self.tools, "bin", "rea")
        with McpSession(rea) as s:
            t0 = time.time()
            with self.assertRaises(McpTimeout):
                s.call("slow", {"path": "/x"}, timeout=1.5)
            self.assertLess(time.time() - t0, 6)
            doc = s.call("audit-release-exposure", {"path": "/x"}, timeout=10)
            self.assertEqual(doc["evidence_id"], "ev_audit_release_exposure")
        self.assertTrue(any(c == "CANCEL" for c in self.calls()))

    def test_deep_turns_a_timeout_into_a_skipped_step(self):
        self.start_fake()
        d = tempfile.mkdtemp()
        apk = zip_with(os.path.join(d, "a.apk"), {"AndroidManifest.xml": build_axml(BAD_MANIFEST),
                                                  "classes.dex": dex_like(PLAIN_NAMES)})
        with mock.patch.dict(deep.BUDGET, {"audit": 1}), \
                mock.patch("area.deep.rea_via_mcp", return_value=deep.TIMED_OUT):
            lines = []
            payload = deep.run_deep(apk, os.path.join(d, "o"), lines.append, level="standard")
        audit = payload["steps"][0]
        self.assertTrue(audit["skipped"])
        self.assertIn("ran out of its 1s budget", "\n".join(lines))


if __name__ == "__main__":
    unittest.main()
