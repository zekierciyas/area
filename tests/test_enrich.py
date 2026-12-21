import copy
import json
import unittest

from area.enrich import BASES, enrich, enrich_dict
from area.models import (Category, Evidence, Finding, Fix, Provenance, ScanResult, Severity,
                         TargetKind)


def finding(ident, file="x", sev=Severity.MEDIUM, conf=0.9, cat=Category.STORAGE, **kw):
    return Finding(id=ident, title="t", category=cat, severity=sev,
                   evidence=Evidence(file=file, snippet="s", line=3), impact="i",
                   fix=Fix(summary="f"), confidence=conf, masvs=kw.pop("masvs", None), **kw)


def result(*fs):
    prov = Provenance("a", "0" * 64, TargetKind.ANDROID_APK, "now", "1",
                      categories_assessed=sorted({f.category.value for f in fs}))
    return ScanResult(prov, list(fs))


class EnrichTests(unittest.TestCase):
    def test_basis_and_fields(self):
        r = enrich(result(finding("AREA-MANIFEST-001", "AndroidManifest.xml", Severity.CRITICAL, 1.0),
                          finding("REA-STO-001", "jadx:a/B.java")))
        m, s = r.findings
        self.assertEqual(m.basis, "manifest")
        self.assertEqual(m.cwe, ["CWE-489"])
        self.assertEqual(m.confidence, 1.0)
        self.assertTrue(m.preconditions and m.dynamic_check and m.attacker_scenario)
        self.assertIn("isDebuggable = true", m.fix.before)
        self.assertIn("isDebuggable = false", m.fix.code)
        self.assertEqual(m.fix.lang, "kotlin")
        self.assertEqual(s.basis, "decompiled")
        self.assertTrue(s.needs_manual_verification)
        self.assertLessEqual(s.confidence, 0.8)

    def test_flow_basis_is_not_manual(self):
        f = finding("REA-FLOW-001", "jadx:a/B.java", flow=[{"file": "a", "line": 1, "role": "source"}])
        enrich(result(f))
        self.assertEqual(f.basis, "flow")
        self.assertFalse(f.needs_manual_verification)
        self.assertEqual(f.likelihood, "medium")

    def test_single_pattern_is_capped_and_corroboration_raises_it(self):
        a = finding("AREA-X-001", "lib/x.txt", conf=0.95, masvs="MASVS-STORAGE-1")
        enrich(result(a))
        self.assertEqual(a.basis, "pattern")
        self.assertEqual(a.confidence, 0.7)
        b = finding("AREA-X-002", "AndroidManifest.xml", masvs="MASVS-STORAGE-1")
        c = finding("AREA-X-003", "jadx:a/B.java", masvs="MASVS-STORAGE-1")
        a = finding("AREA-X-001", "lib/x.txt", conf=0.95, masvs="MASVS-STORAGE-1")
        enrich(result(a, b, c))
        self.assertEqual(a.confidence, 0.9)

    def test_idempotent_and_deterministic(self):
        fs = [finding("AREA-X-001", "lib/x.txt", conf=0.5, masvs="M"),
              finding("AREA-X-002", "AndroidManifest.xml", masvs="M")]
        once = enrich(result(*copy.deepcopy(fs))).to_dict()
        twice = enrich(ScanResult.from_dict(once)).to_dict()
        self.assertEqual(once["findings"], twice["findings"])
        self.assertEqual(once["score"], twice["score"])

    def test_possible_tier_never_changes_the_score(self):
        weak = finding("AREA-X-009", "lib/x.txt", Severity.HIGH, conf=0.3)
        r = enrich(result(weak))
        self.assertEqual(weak.tier, "possible")
        base = result()
        base.provenance.categories_assessed = ["storage"]
        self.assertEqual(r.to_dict()["score"]["categories"]["storage"]["score"],
                         base.to_dict()["score"]["categories"]["storage"]["score"])
        self.assertEqual(r.to_dict()["score"]["categories"]["storage"]["findings"], 0)

    def test_upgrade_from_version_2(self):
        old = result(finding("REA-STO-002", "jadx:a/B.java", Severity.HIGH)).to_dict()
        for f in old["findings"]:
            for k in ("basis", "tier", "cwe", "preconditions", "likelihood", "base_confidence"):
                f.pop(k, None)
        old["schema_version"] = 2
        new = enrich_dict(old)
        self.assertEqual(new["schema_version"], 3)
        f = new["findings"][0]
        self.assertEqual(f["cwe"], ["CWE-732"])
        self.assertIn(f["basis"], BASES)
        self.assertIn(f["tier"], ("confirmed", "likely"))
        json.dumps(new)

    def test_chain_carries_member_weaknesses(self):
        a = finding("AREA-MANIFEST-001", "AndroidManifest.xml", Severity.CRITICAL)
        b = finding("AREA-MANIFEST-002", "AndroidManifest.xml")
        c = finding("REA-CHAIN-001", "AndroidManifest.xml", Severity.CRITICAL,
                    chain=["AREA-MANIFEST-001", "AREA-MANIFEST-002"])
        enrich(result(a, b, c))
        self.assertEqual(c.cwe, ["CWE-489", "CWE-530"])
        self.assertEqual(c.basis, "chain")

    def test_kept_when_a_rule_set_them(self):
        f = finding("REA-STO-001", "jadx:a/B.java", cwe=["CWE-1"], likelihood="low",
                    attacker_scenario="mine", dynamic_check="mine")
        enrich(result(f))
        self.assertEqual((f.cwe, f.likelihood, f.attacker_scenario, f.dynamic_check),
                         (["CWE-1"], "low", "mine", "mine"))


if __name__ == "__main__":
    unittest.main()
