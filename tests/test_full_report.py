import json
import unittest

from area.enrich import enrich
from area.models import (Category, Evidence, Finding, Fix, Provenance, ScanResult, Severity,
                         TargetKind)
from area.rea_import import import_rea
from area.report import RENDERERS
from area.report.full import build_reviewer_blocks


def _scan():
    flow = [{"file": "A.java", "line": 3, "role": "source", "code": "getIntent()"},
            {"file": "B.java", "line": 9, "role": "sink", "code": "loadUrl(u)"}]
    fs = [
        Finding("AREA-MANIFEST-001", "Application is debuggable", Category.ANTI_DEBUG, Severity.CRITICAL,
                Evidence("AndroidManifest.xml", 'android:debuggable="true"'), "impact",
                Fix("remove it", "x"), confidence=1.0, masvs="MASVS-RESILIENCE-4"),
        Finding("REA-FLOW-001", "Outside data reaches a WebView load", Category.EXPOSURE, Severity.MEDIUM,
                Evidence("jadx:B.java", "loadUrl(u)", 9), "impact", Fix("check the host"),
                flow=flow, masvs="MASVS-PLATFORM-2"),
        Finding("REA-STO-005", "No screen capture protection", Category.STORAGE, Severity.LOW,
                Evidence("jadx:C.java", "setContentView", 4), "impact", Fix("set the flag"),
                confidence=0.3),
    ]
    prov = Provenance("a.apk", "0" * 64, TargetKind.ANDROID_APK, "2026-01-01T00:00:00+00:00", "0.2.0",
                      analysis_mode="hybrid", enabled_checks=["manifest", "rea"],
                      categories_assessed=["anti_debug", "exposure", "storage"])
    r = ScanResult(prov, fs)
    r.method = {"level": "deep", "steps": [
        {"step": "audit", "ok": True, "skipped": False, "note": "fine"},
        {"step": "native-code", "ok": True, "skipped": True, "note": "no decompiler"}],
        "rea": {"version": "6.10.1", "via": "mcp"}}
    r.surface = {"components": [{"kind": "activity", "name": "p.Main", "exported": True, "permission": "",
                                 "launcher": True, "actions": []}],
                 "deep_links": [], "permissions": [{"name": "android.permission.CAMERA", "dangerous": True}],
                 "native_libs": [], "endpoints": ["staging.example.org"], "sdks": ["Firebase"],
                 "webview": True, "local_server": False, "note": ""}
    return enrich(r).to_dict()


SECTIONS = ["1. Executive summary", "2. Scope and method", "3. Attack surface map",
            "4. Findings by severity", "5. Flow findings", "6. Attack chains",
            "7. Reverse-engineering resistance review", "8. Dependency and SDK review",
            "9. Low-likelihood and possible items", "10. Refuted false positives",
            "11. What needs a device or a server to confirm", "12. MASVS coverage and appendices"]


class FullReportTests(unittest.TestCase):
    def test_twelve_sections_in_order(self):
        heads = [b[1] for b in build_reviewer_blocks(_scan()) if b[0] == "h2"]
        self.assertEqual(heads, SECTIONS)

    def test_content(self):
        md = RENDERERS["md"](_scan(), "reviewer")
        self.assertIn("Not ready to ship", md)
        self.assertIn("skipped step native-code", md)       # a gap is said, not hidden
        self.assertIn("staging.example.org", md)
        self.assertIn("**Path through the code:**", md)
        self.assertIn("loadUrl(u)", md)
        self.assertIn("Possible findings", md)
        self.assertEqual(md, RENDERERS["md"](_scan(), "reviewer"))

    def test_possible_is_not_in_the_findings_section(self):
        sec4, on = [], False
        for b in build_reviewer_blocks(_scan()):
            if b[0] == "h2":
                on = b[1].startswith("4.")
            elif on and b[0] == "h4":
                sec4.append(b[1])
        self.assertTrue(any("AREA-MANIFEST-001" in h for h in sec4))
        self.assertFalse(any("REA-STO-005" in h for h in sec4))

    def test_every_format_renders(self):
        s = _scan()
        for fmt in ("md", "html", "sarif", "pdf", "docx"):
            self.assertTrue(RENDERERS[fmt](s, "reviewer"))
        self.assertTrue(RENDERERS["pdf"](s, "reviewer").startswith(b"%PDF"))
        self.assertIn("Path through the code", RENDERERS["html"](s, "reviewer"))

    def test_sarif_code_flows(self):
        doc = json.loads(RENDERERS["sarif"](_scan(), "reviewer"))
        res = {r["ruleId"]: r for r in doc["runs"][0]["results"]}
        steps = res["REA-FLOW-001"]["codeFlows"][0]["threadFlows"][0]["locations"]
        self.assertEqual([s["location"]["physicalLocation"]["region"]["startLine"] for s in steps], [3, 9])
        self.assertNotIn("codeFlows", res["AREA-MANIFEST-001"])
        tags = [t for r in doc["runs"][0]["tool"]["driver"]["rules"] for t in r["properties"]["tags"]]
        self.assertIn("external/cwe/cwe-489", tags)

    def test_reviewer_notes_must_cite_evidence(self):
        s = _scan()
        ev = s["findings"][0]["evidence"]["id"]
        payload = {"reviewer_notes": [
            {"section": "summary", "text": "The debuggable flag alone ends the review.", "evidence": [ev]},
            {"section": "finding", "finding": "REA-FLOW-001", "text": "Host check is missing here.",
             "evidence": ["REA-FLOW-001"]},
            {"section": "summary", "text": "No citation at all in this statement.", "evidence": []},
            {"section": "summary", "text": "Cites something that is not here.", "evidence": ["deadbeef"]},
            {"section": "finding", "finding": "REA-NOPE-001", "text": "About a missing finding.",
             "evidence": [ev]},
            {"section": "summary", "text": "short", "evidence": [ev]}]}
        merged, rep = import_rea(s, payload)
        self.assertEqual(rep.notes, 2)
        self.assertEqual(len(rep.rejected), 4)
        self.assertEqual(len(merged["reviewer_notes"]), 2)
        md = RENDERERS["md"](merged, "reviewer")
        self.assertIn("The debuggable flag alone ends the review.", md)
        self.assertIn(ev, md)
        again, rep2 = import_rea(merged, payload)
        self.assertEqual(rep2.notes, 0)
        self.assertEqual(len(again["reviewer_notes"]), 2)
        self.assertEqual(again["method"]["level"], "deep")


if __name__ == "__main__":
    unittest.main()
