"""Code rules for .NET assemblies that read the metadata names and strings (AREA-DOTNET-007 to 011)."""
import os
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "src"))
sys.path.insert(0, HERE)

from area.scan import run_scan  # noqa: E402
from test_web import build_pe  # noqa: E402

FILLER = ["Customer%d" % i for i in range(25)]          # enough names to rate, all readable


def ids(names, strings=""):
    d = tempfile.mkdtemp()
    p = os.path.join(d, "app.dll")
    with open(p, "wb") as f:
        f.write(build_pe(FILLER + names, user_strings=strings))
    return {f.id for f in run_scan(p, authorized=True).findings}


class DotnetCodeRuleTests(unittest.TestCase):
    def test_weak_crypto_names(self):
        self.assertIn("AREA-DOTNET-007", ids(["MD5", "Create"]))
        self.assertIn("AREA-DOTNET-007", ids(["System.Security.Cryptography.DES"]))     # the shared-tail form
        self.assertIn("AREA-DOTNET-007", ids(["CipherMode", "ECB"]))
        self.assertNotIn("AREA-DOTNET-007", ids(["SHA256", "AesGcm", "Rfc2898DeriveBytes"]))

    def test_certificate_validation(self):
        self.assertIn("AREA-DOTNET-008", ids(["get_DangerousAcceptAnyServerCertificateValidator"]))
        self.assertIn("AREA-DOTNET-008", ids(["set_ServerCertificateValidationCallback"]))
        self.assertNotIn("AREA-DOTNET-008", ids(["HttpClientHandler", "SslProtocols"]))

    def test_process_start_needs_a_command_shape(self):
        self.assertIn("AREA-DOTNET-009", ids(["System.Diagnostics.Process", "Start"], "cmd.exe"))
        self.assertIn("AREA-DOTNET-009", ids(["Process", "Start", "ProcessStartInfo"]))
        self.assertNotIn("AREA-DOTNET-009", ids(["Process", "Start"], "hello"))     # could be anything
        self.assertNotIn("AREA-DOTNET-009", ids(["Process"], "cmd.exe"))

    def test_sql_built_by_joining(self):
        self.assertIn("AREA-DOTNET-010", ids([], "SELECT * FROM Customers WHERE Name = '"))
        self.assertNotIn("AREA-DOTNET-010", ids([], "SELECT * FROM Customers WHERE Name = @name"))
        self.assertNotIn("AREA-DOTNET-010", ids([], "Select a customer from the list"))

    def test_unsafe_deserializers(self):
        self.assertIn("AREA-DOTNET-011", ids(["BinaryFormatter", "Deserialize"]))
        self.assertNotIn("AREA-DOTNET-011", ids(["JsonSerializer", "Deserialize"]))

    def test_nothing_is_reported_for_a_plain_assembly(self):
        got = ids(["List", "Dictionary", "StringBuilder"])
        for rid in ("AREA-DOTNET-007", "AREA-DOTNET-008", "AREA-DOTNET-009", "AREA-DOTNET-010", "AREA-DOTNET-011"):
            self.assertNotIn(rid, got)


class MetadataTableTests(unittest.TestCase):
    def test_declared_names_are_told_from_referenced_ones(self):
        from area.pe import parse_dotnet
        dll = os.path.join(HERE, "fixtures", "dotnet", "Demo.Customers.dll")
        with open(dll, "rb") as f:
            img = parse_dotnet(f.read())
        self.assertIn("CustomerService", img.defined_names)
        self.assertIn("HashPassword", img.defined_names)
        self.assertNotIn("MD5", img.defined_names)            # referenced, not declared
        self.assertIn("MD5", img.names)
        self.assertLess(len(img.defined_names), len(img.names))

    def test_a_const_string_is_in_the_blob_heap(self):
        from area.pe import parse_dotnet
        with open(os.path.join(HERE, "fixtures", "dotnet", "Demo.Customers.dll"), "rb") as f:
            img = parse_dotnet(f.read())
        self.assertIn("AKIADEMO0FAKE1KEY2XY", img.blob_strings)


if __name__ == "__main__":
    unittest.main()
