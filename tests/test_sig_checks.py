import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from area.rea_mcp import format_rea_log  # noqa: E402
from area.sig_checks import signature_findings  # noqa: E402

DEBUG_CERT = {"sha256_fingerprint": "aa" * 32, "subject": "C=US\nO=Android\nCN=Android Debug"}
RELEASE_CERT = {"sha256_fingerprint": "bb" * 32, "subject": "CN=Acme Release, O=Acme"}
SHA256 = {"digest_algorithm_oid": "2.16.840.1.101.3.4.2.1", "signature_algorithm_oid": "1.2.840.113549.1.1.11"}


def doc(schemes, posture=None):
    full = {k: {"present": False, "signers": []} for k in ("v1", "v2", "v3", "v3.1")}
    for name, (cert, infos) in schemes.items():
        full[name] = {"present": True, "signers": [{"certificate": cert, "signer_infos": infos}]}
    return {"normalized_result": {"artifact": {"path": "/x/a.apk"}, "schemes": full,
                                  "posture": posture or {}}}


def ids(findings):
    return [f["id"] for f in findings]


class SignatureFindingTests(unittest.TestCase):
    def test_debug_certificate_and_v1_only(self):
        out = signature_findings(doc({"v1": (DEBUG_CERT, [SHA256])}, {"v1_only": True}))
        self.assertEqual(ids(out), ["REA-SIG-001", "REA-SIG-002"])
        self.assertIn("Android Debug", out[0]["evidence"]["snippet"])
        self.assertEqual(out[0]["severity"], "high")

    def test_release_signing_with_v2_and_v3_is_clean(self):
        d = doc({"v2": (RELEASE_CERT, [SHA256]), "v3": (RELEASE_CERT, [SHA256])})
        self.assertEqual(signature_findings(d), [])

    def test_v2_without_v3_is_low(self):
        out = signature_findings(doc({"v2": (RELEASE_CERT, [SHA256])}))
        self.assertEqual(ids(out), ["REA-SIG-003"])
        self.assertEqual(out[0]["severity"], "low")

    def test_sha1_digest(self):
        sha1 = {"digest_algorithm_oid": "1.3.14.3.2.26", "signature_algorithm_oid": "1.2.840.113549.1.1.1"}
        out = signature_findings(doc({"v2": (RELEASE_CERT, [sha1]), "v3": (RELEASE_CERT, [sha1])}))
        self.assertEqual(ids(out), ["REA-SIG-004"])

    def test_disagreeing_schemes(self):
        out = signature_findings(doc({"v2": (RELEASE_CERT, [SHA256]), "v3": (RELEASE_CERT, [SHA256])},
                                     {"self_consistent": False}))
        self.assertEqual(ids(out), ["REA-SIG-005"])

    def test_summary_view_without_schemes_gives_nothing(self):
        self.assertEqual(signature_findings({"normalized_result": {"kind": "summary"}}), [])

    def test_every_finding_validates_for_import(self):
        from area.rea_import import _validate

        for f in signature_findings(doc({"v1": (DEBUG_CERT, [SHA256])}, {"v1_only": True})):
            _validate(f)


class LogFormatTests(unittest.TestCase):
    def test_tool_line_becomes_one_short_line(self):
        line = '{"level":30,"tool":"audit_release_exposure","durationMs":20.79,"status":"ok","msg":"x"}'
        self.assertEqual(format_rea_log(line), "audit_release_exposure: ok (21 ms)")

    def test_plain_info_json_is_dropped_and_text_passes(self):
        self.assertEqual(format_rea_log('{"level":30,"msg":"started"}'), "")
        self.assertEqual(format_rea_log("reading artifact"), "reading artifact")

    def test_errors_keep_their_message(self):
        self.assertEqual(format_rea_log('{"level":50,"msg":"boom"}'), "boom")


if __name__ == "__main__":
    unittest.main()
