"""Native rules against pseudo code that Ghidra 12.2 really produced through REA 6.10.1 (the demo's
native library). The fixtures are the function files `decompile_all` wrote, headers included."""
import os
import shutil
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "src"))

from area.deep import read_pseudocode  # noqa: E402
from area.native_flow import analyze_pseudocode, is_stub  # noqa: E402

FIX = os.path.join(HERE, "fixtures", "rea")


def functions(*names):
    d = tempfile.mkdtemp()
    for n in names:
        shutil.copy(os.path.join(FIX, n), os.path.join(d, n))
    return read_pseudocode(d, "libdemo.so")


class RealPseudoCodeTests(unittest.TestCase):
    ALL = ("native-copy.c", "native-run.c", "native-stub-system.c", "native-external-system.c", "native-key.c")

    def test_names_come_from_the_header_and_comments_are_dropped(self):
        f = functions(*self.ALL)
        self.assertIn("libdemo.so:Java_dev_area_demo_NativeKey_copy", f)
        self.assertIn("libdemo.so:Java_dev_area_demo_NativeKey_key", f)
        for text in f.values():
            self.assertFalse(any(ln.startswith("//") for ln in text.splitlines()))
            self.assertNotIn("ghidra-9996", text)       # the provider's long limitation text is not code

    def test_findings_name_the_calling_functions_not_the_import_stubs(self):
        found = {x["id"]: x for x in analyze_pseudocode(functions(*self.ALL))}
        self.assertEqual(sorted(found), ["REA-NATIVE-001", "REA-NATIVE-002"])
        self.assertIn("NativeKey_copy", found["REA-NATIVE-001"]["evidence"]["file"])
        self.assertIn("strcpy", found["REA-NATIVE-001"]["evidence"]["snippet"])
        self.assertIn("NativeKey_run", found["REA-NATIVE-002"]["evidence"]["file"])
        self.assertIn("system(", found["REA-NATIVE-002"]["evidence"]["snippet"])
        for x in found.values():
            self.assertNotIn("<EXTERNAL>", x["evidence"]["file"])

    def test_stubs_alone_give_no_finding(self):
        self.assertEqual(analyze_pseudocode(functions("native-stub-system.c", "native-external-system.c")), [])

    def test_a_function_that_only_returns_a_constant_is_clean(self):
        self.assertEqual(analyze_pseudocode(functions("native-key.c")), [])

    def test_stub_detection(self):
        f = functions("native-stub-system.c", "native-copy.c", "native-external-system.c")
        self.assertEqual(sorted(k for k in f if "system" in k),
                         ["libdemo.so:<EXTERNAL>::system", "libdemo.so:<EXTERNAL>::system@0x101990"])
        for k in f:
            self.assertEqual(is_stub(k, f[k]), "system" in k, k)
        # a thunk without the EXTERNAL marker is recognised by its body: it only calls its own name
        self.assertTrue(is_stub("lib:system", "int system(char *c)\n{\n  int r;\n  r = system(c);\n  return r;\n}\n"))


if __name__ == "__main__":
    unittest.main()
