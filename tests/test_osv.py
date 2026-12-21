import json
import os
import stat
import sys
import tempfile
import unittest
import zipfile
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
sys.path.insert(0, os.path.dirname(__file__))

from area import deep, osv  # noqa: E402
from area.pom import parse_pom, pom_findings  # noqa: E402
from area.rea_import import import_rea  # noqa: E402
from area.scan import run_scan  # noqa: E402
from test_android import BAD_MANIFEST, PLAIN_NAMES, build_axml, dex_like, make_apk  # noqa: E402

DEPS = [
    {"group": "com.google.code.gson", "artifact": "gson", "version": "2.8.6", "scope": "compile",
     "optional": "false"},
    {"group": "com.squareup.okhttp3", "artifact": "okhttp", "version": "4.12.0", "scope": "compile",
     "optional": "false"},
    {"group": "g", "artifact": "prop", "version": "${v}", "scope": "compile", "optional": "false"},
    {"group": "g", "artifact": "range", "version": "[1,2)", "scope": "compile", "optional": "false"},
    {"group": "g", "artifact": "snap", "version": "1.0-SNAPSHOT", "scope": "compile",
     "optional": "false"},
    {"group": "g", "artifact": "none", "version": "", "scope": "compile", "optional": "false"},
]

GSON_VULN = {
    "id": "GHSA-aaaa-bbbb-cccc", "aliases": ["CVE-2022-25647"], "summary": "Deserialization of untrusted data",
    "database_specific": {"severity": "HIGH"},
    "affected": [{"package": {"name": "com.google.code.gson:gson", "ecosystem": "Maven"},
                  "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "2.8.9"}]}]}]}
OLD_VULN = {"id": "GHSA-dddd-eeee-ffff", "summary": "Old and low", "database_specific": {"severity": "LOW"},
            "affected": [{"package": {"name": "com.google.code.gson:gson", "ecosystem": "Maven"},
                          "ranges": [{"events": [{"fixed": "2.10"}]}]}]}
WITHDRAWN = {"id": "GHSA-gone", "summary": "x", "withdrawn": "2024-01-01T00:00:00Z"}
RECORDS = {v["id"]: v for v in (GSON_VULN, OLD_VULN, WITHDRAWN)}


class FakeOsv:
    def __init__(self, vulns_for_first=("GHSA-aaaa-bbbb-cccc", "GHSA-dddd-eeee-ffff", "GHSA-gone")):
        self.posted = []
        self.got = []
        self.first = vulns_for_first

    def post(self, url, payload):
        self.posted.append((url, payload))
        results = [{"vulns": [{"id": i} for i in self.first]}, {}]
        return {"results": results}

    def get(self, url):
        self.got.append(url)
        return RECORDS[url.rsplit("/", 1)[1]]


class OsvTests(unittest.TestCase):
    def test_only_concrete_versions_are_asked(self):
        asked, skipped = osv.coordinates(DEPS)
        self.assertEqual([d["artifact"] for d in asked], ["gson", "okhttp"])
        self.assertEqual(skipped, 4)

    def test_only_public_coordinates_are_sent(self):
        fake, lines = FakeOsv(), []
        found = osv.query(DEPS, lines.append, fake.post, fake.get)
        url, payload = fake.posted[0]
        self.assertEqual(url, "https://api.osv.dev/v1/querybatch")
        self.assertEqual(payload, {"queries": [
            {"package": {"name": "com.google.code.gson:gson", "ecosystem": "Maven"}, "version": "2.8.6"},
            {"package": {"name": "com.squareup.okhttp3:okhttp", "ecosystem": "Maven"}, "version": "4.12.0"}]})
        self.assertTrue(all(u.startswith("https://api.osv.dev/v1/vulns/") for u in fake.got))
        text = "\n".join(lines)
        self.assertIn("sending 2 public Maven coordinates", text)
        self.assertIn("4 dependencies have no concrete version", text)
        self.assertEqual(list(found), ["com.google.code.gson:gson:2.8.6"])
        self.assertEqual({v["id"] for v in found["com.google.code.gson:gson:2.8.6"]},
                         {"GHSA-aaaa-bbbb-cccc", "GHSA-dddd-eeee-ffff"})  # withdrawn is dropped

    def test_clean_dependencies_give_nothing(self):
        fake = FakeOsv(vulns_for_first=())
        self.assertEqual(osv.query(DEPS, lambda s: None, fake.post, fake.get), {})
        self.assertEqual(osv.query([], lambda s: None, fake.post, fake.get), {})

    def test_mismatched_response_is_an_error(self):
        with self.assertRaises(osv.OsvError):
            osv.query(DEPS, lambda s: None, lambda u, p: {"results": []}, lambda u: {})

    def test_only_osv_is_contacted(self):
        for bad in ("http://api.osv.dev/v1/x", "https://evil.example/v1/x",
                    "https://api.osv.dev.evil.com/x"):
            with self.assertRaises(osv.OsvError, msg=bad):
                osv._check(bad)
        osv._check("https://api.osv.dev/v1/querybatch")

    def test_severity_and_fixes(self):
        self.assertEqual(osv.severity_of(GSON_VULN), "high")
        self.assertEqual(osv.severity_of({"database_specific": {"severity": "MODERATE"}}), "medium")
        self.assertEqual(osv.severity_of({}), "medium")
        self.assertEqual(osv.fixed_versions(GSON_VULN, "com.google.code.gson:gson"), ["2.8.9"])
        self.assertEqual(osv.fixed_versions(GSON_VULN, "other:pkg"), [])

    def test_findings_are_worst_first_and_valid(self):
        found = {"com.google.code.gson:gson:2.8.6": [GSON_VULN, OLD_VULN],
                 "org.x:y:1.0": [OLD_VULN]}
        f = osv.vuln_findings(found)
        self.assertEqual([x["id"] for x in f], ["REA-VULN-001", "REA-VULN-002"])
        self.assertEqual([x["severity"] for x in f], ["high", "low"])
        self.assertEqual(f[0]["title"], "gson 2.8.6 has 2 known vulnerabilities")
        self.assertIn("GHSA-aaaa-bbbb-cccc (CVE-2022-25647) [high]", f[0]["evidence"]["snippet"])
        self.assertIn("(fixed in 2.8.9)", f[0]["evidence"]["snippet"])
        # the two advisories are fixed in 2.8.9 and 2.10: the version that fixes both is 2.10
        self.assertIn("Update com.google.code.gson:gson to 2.10 or newer", f[0]["fix"]["summary"])
        self.assertEqual(f[0]["evidence"]["file"], "osv:com.google.code.gson:gson:2.8.6")
        # the import validator accepts them
        d = tempfile.mkdtemp()
        apk = os.path.join(d, "a.apk")
        make_apk(apk, build_axml(BAD_MANIFEST), dex_like(PLAIN_NAMES))
        merged, rep = import_rea(run_scan(apk, authorized=True).to_dict(), {"findings": f})
        self.assertEqual(rep.rejected, [])
        self.assertEqual(len(rep.added), 2)

    def test_fix_version_is_the_lowest_by_number(self):
        v = {"id": "X", "database_specific": {"severity": "HIGH"},
             "affected": [{"package": {"name": "a:b"}, "ranges": [{"events": [{"fixed": "2.10"},
                                                                              {"fixed": "2.9"}]}]}]}
        f = osv.vuln_findings({"a:b:1.0": [v]})
        self.assertIn("to 2.9 or newer", f[0]["fix"]["summary"])

    def test_recommended_version_fixes_every_advisory(self):
        # one advisory is fixed in 1.80.2 or 1.81.1, another only in 1.85: the answer is 1.85
        def vuln(vid, fixed):
            return {"id": vid, "database_specific": {"severity": "HIGH"},
                    "affected": [{"package": {"name": "o:bc"},
                                  "ranges": [{"events": [{"fixed": x} for x in fixed]}]}]}
        f = osv.vuln_findings({"o:bc:1.80": [vuln("A", ["1.80.2", "1.81.1"]), vuln("B", ["1.85"])]})
        self.assertIn("to 1.85 or newer", f[0]["fix"]["summary"])
        self.assertIn("fixes all 2 listed advisories that have a fix", f[0]["fix"]["summary"])
        # an advisory without any fix is called out
        f = osv.vuln_findings({"o:bc:1.80": [vuln("A", ["1.80.2"]), vuln("C", [])]})
        self.assertIn("to 1.80.2 or newer", f[0]["fix"]["summary"])
        self.assertIn("No fix is published for 1.", f[0]["fix"]["summary"])
        f = osv.vuln_findings({"o:bc:1.80": [vuln("C", [])]})
        self.assertIn("No fixed version is published", f[0]["fix"]["summary"])


POM = ('<project xmlns="http://maven.apache.org/POM/4.0.0"><dependencies>'
       "<dependency><groupId>com.google.code.gson</groupId><artifactId>gson</artifactId>"
       "<version>2.8.6</version></dependency><dependency><groupId>com.squareup.okhttp3</groupId>"
       "<artifactId>okhttp</artifactId><version>4.12.0</version></dependency>"
       "</dependencies></project>")

FAKE_REA = "#!/bin/sh\necho '{\"normalized_result\":{\"checks\":[],\"summary\":{\"by_status\":{}}}}'\n"
FAKE_JADX = ('#!/bin/sh\nwhile [ "$#" -gt 0 ]; do if [ "$1" = "-d" ]; then D="$2"; fi; shift; done\n'
             'mkdir -p "$D/sources/a"\necho "class A {}" > "$D/sources/a/A.java"\n')


class DeepOsvTests(unittest.TestCase):
    def setUp(self):
        self.tools = tempfile.mkdtemp()
        for rel, text in (("bin/rea", FAKE_REA), ("jadx/bin/jadx", FAKE_JADX)):
            p = os.path.join(self.tools, *rel.split("/"))
            os.makedirs(os.path.dirname(p), exist_ok=True)
            with open(p, "w") as f:
                f.write(text)
            os.chmod(p, os.stat(p).st_mode | stat.S_IXUSR)
        env = mock.patch.dict(os.environ, {"AREA_TOOLS": self.tools, "AREA_REA": "", "AREA_ALLOW_REA_VERSION": "1"})
        env.start()
        self.addCleanup(env.stop)
        self.d = tempfile.mkdtemp()
        self.aar = os.path.join(self.d, "lib.aar")
        with zipfile.ZipFile(self.aar, "w") as z:
            z.writestr("AndroidManifest.xml", "<manifest/>")
        with open(os.path.join(self.d, "lib.pom"), "w") as f:
            f.write(POM)

    def run_deep(self, osv_flag, **patches):
        lines = []
        fake = FakeOsv()
        with mock.patch.object(osv, "http_post", patches.get("post", fake.post)), \
                mock.patch.object(osv, "http_get", fake.get):
            payload = deep.run_deep(self.aar, os.path.join(self.d, "o"), lines.append, osv=osv_flag)
        return payload, "\n".join(lines), fake

    def test_osv_is_off_by_default_and_sends_nothing(self):
        payload, text, fake = self.run_deep(False)
        self.assertEqual(fake.posted, [])
        inv = [f for f in payload["findings"] if f["id"] == "REA-SDK-001"][0]
        self.assertTrue(inv["inconclusive"])
        self.assertEqual(payload["coverage"], [])
        self.assertNotIn("OSV", text)

    def test_osv_makes_third_party_assessed(self):
        payload, text, fake = self.run_deep(True)
        ids = {f["id"] for f in payload["findings"]}
        self.assertTrue({"REA-SDK-001", "REA-VULN-001"} <= ids)
        inv = [f for f in payload["findings"] if f["id"] == "REA-SDK-001"][0]
        self.assertFalse(inv["inconclusive"])
        self.assertIn("checked against OSV", inv["title"])
        self.assertEqual(payload["coverage"], ["third_party"])
        self.assertIn("sending 2 public Maven coordinates", text)
        self.assertIn("OSV: 1 vulnerable dependency", text)
        # end to end: the scan's third-party category becomes assessed
        apk_scan = os.path.join(self.d, "s.apk")
        make_apk(apk_scan, build_axml(BAD_MANIFEST), dex_like(PLAIN_NAMES))
        merged, rep = import_rea(run_scan(apk_scan, authorized=True).to_dict(), payload)
        self.assertEqual(rep.rejected, [])
        cat = merged["score"]["categories"]["third_party"]
        self.assertTrue(cat["assessed"])
        self.assertFalse(cat["inconclusive"])
        self.assertEqual(merged["score"]["coverage"], 100)

    def test_osv_failure_is_a_failed_step_and_keeps_the_inventory_inconclusive(self):
        def boom(url, payload):
            raise osv.OsvError("OSError: no network")

        payload, text, _ = self.run_deep(True, post=boom)
        self.assertIn("FAILED:", text)
        self.assertIn("OSV check failed (OSError: no network)", text)
        self.assertFalse(payload["steps"][-1]["ok"])
        inv = [f for f in payload["findings"] if f["id"] == "REA-SDK-001"][0]
        self.assertTrue(inv["inconclusive"])
        self.assertEqual(payload["coverage"], [])


if __name__ == "__main__":
    unittest.main()
