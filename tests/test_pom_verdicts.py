import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
sys.path.insert(0, os.path.dirname(__file__))

from area.pom import find_pom, parse_pom, pom_findings  # noqa: E402
from area.rea_import import import_rea  # noqa: E402
from area.scan import run_scan  # noqa: E402
from test_android import BAD_MANIFEST, PLAIN_NAMES, build_axml, dex_like, make_apk  # noqa: E402

POM = b"""<?xml version="1.0"?>
<project xmlns="http://maven.apache.org/POM/4.0.0">
  <dependencyManagement><dependencies><dependency><groupId>x</groupId><artifactId>managed</artifactId>
  <version>9</version></dependency></dependencies></dependencyManagement>
  <dependencies>
    <dependency><groupId>org.bouncycastle</groupId><artifactId>bcprov</artifactId>
      <version>1.70</version><scope>runtime</scope></dependency>
    <dependency><groupId>com.example</groupId><artifactId>loose</artifactId><version>[1.0,2.0)</version></dependency>
    <dependency><groupId>com.example</groupId><artifactId>snap</artifactId><version>1.2-SNAPSHOT</version></dependency>
    <dependency><groupId>com.example</groupId><artifactId>plus</artifactId><version>2.+</version></dependency>
    <dependency><groupId>com.example</groupId><artifactId>prop</artifactId><version>${prop.version}</version></dependency>
  </dependencies>
</project>"""


class PomTests(unittest.TestCase):
    def test_parse_ignores_dependency_management(self):
        deps = parse_pom(POM)
        self.assertEqual([d["artifact"] for d in deps], ["bcprov", "loose", "snap", "plus", "prop"])
        self.assertEqual(deps[0], {"group": "org.bouncycastle", "artifact": "bcprov",
                                   "version": "1.70", "scope": "runtime", "optional": "false"})
        self.assertEqual(deps[1]["scope"], "compile")

    def test_findings(self):
        f = pom_findings(parse_pom(POM), "x.pom")
        inv = [x for x in f if x["id"] == "REA-SDK-001"][0]
        self.assertTrue(inv["inconclusive"])
        self.assertEqual(inv["severity"], "info")
        self.assertIn("org.bouncycastle:bcprov:1.70 (runtime)", inv["evidence"]["snippet"])
        loose = [x for x in f if x["id"] == "REA-DEP-001"][0]
        snippet = loose["evidence"]["snippet"]
        for artifact in ("loose", "snap", "plus"):
            self.assertIn(artifact, snippet)
        self.assertNotIn("bcprov", snippet)
        self.assertNotIn("prop:", snippet)  # an unresolved property is not a range

    def test_pinned_pom_has_only_the_inventory(self):
        pom = (b'<project xmlns="http://maven.apache.org/POM/4.0.0"><dependencies><dependency>'
               b"<groupId>g</groupId><artifactId>a</artifactId><version>1.0.0</version></dependency>"
               b"</dependencies></project>")
        self.assertEqual([x["id"] for x in pom_findings(parse_pom(pom), "x.pom")], ["REA-SDK-001"])
        self.assertEqual(pom_findings([], "x.pom"), [])

    def test_hostile_poms(self):
        for bad in (b"<!DOCTYPE x [<!ENTITY a 'b'>]><project/>", b"<project>", b"x" * (3 * 1024 * 1024)):
            with self.assertRaises(ValueError):
                parse_pom(bad)

    def test_find_pom(self):
        d = tempfile.mkdtemp()
        aar = os.path.join(d, "lib-1.0.aar")
        open(aar, "wb").close()
        self.assertIsNone(find_pom(aar))
        open(os.path.join(d, "lib-1.0.pom"), "wb").close()
        self.assertEqual(find_pom(aar), os.path.join(d, "lib-1.0.pom"))


class VerdictBasisTests(unittest.TestCase):
    def setUp(self):
        d = tempfile.mkdtemp()
        apk = os.path.join(d, "a.apk")
        make_apk(apk, build_axml(BAD_MANIFEST), dex_like(PLAIN_NAMES))
        self.scan = run_scan(apk, authorized=True).to_dict()
        self.base = {f["id"]: f for f in self.scan["findings"]}

    def merged(self, verdict):
        out, rep = import_rea(self.scan, {"verdicts": [verdict]})
        return {f["id"]: f for f in out["findings"]}, rep

    def test_pattern_confirmation_does_not_reach_the_traced_confidence(self):
        before = self.base["AREA-TAMPER-001"]["confidence"] if "AREA-TAMPER-001" in self.base \
            else self.base["AREA-DEBUG-001"]["confidence"]
        ident = "AREA-TAMPER-001" if "AREA-TAMPER-001" in self.base else "AREA-DEBUG-001"
        self.assertLess(before, 0.8)
        for basis in ("pattern", None):
            v = {"id": ident, "status": "confirmed", "note": "nothing found in sources"}
            if basis:
                v["basis"] = basis
            got, rep = self.merged(v)
            self.assertEqual(got[ident]["confidence"], 0.8, basis)
            self.assertIn("REA confirmed (pattern): nothing found in sources",
                          got[ident]["evidence"]["limitations"])
            self.assertEqual(rep.confirmed, [ident])

    def test_traced_confirmation_reaches_the_cap(self):
        ident = "AREA-DEBUG-001" if "AREA-DEBUG-001" in self.base else "AREA-TAMPER-001"
        got, _ = self.merged({"id": ident, "status": "confirmed", "basis": "traced",
                              "note": "followed the call to the end"})
        self.assertEqual(got[ident]["confidence"], 0.95)
        self.assertIn("REA confirmed (traced)", got[ident]["evidence"]["limitations"])

    def test_a_confirmation_never_lowers_confidence(self):
        got, _ = self.merged({"id": "AREA-MANIFEST-001", "status": "confirmed"})
        self.assertEqual(got["AREA-MANIFEST-001"]["confidence"],
                         self.base["AREA-MANIFEST-001"]["confidence"])


if __name__ == "__main__":
    unittest.main()
