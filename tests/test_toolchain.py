"""The pinned toolchain: pins, completeness check, the decompiler build, version enforcement."""
import os
import stat
import sys
import tempfile
import unittest
import zipfile
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "src"))
sys.path.insert(0, HERE)

from area import deep, setup, toolchain  # noqa: E402
from area.rea_bridge import tool_env  # noqa: E402
from area.rea_mcp import McpSession, ReaVersionError  # noqa: E402


class PinTests(unittest.TestCase):
    def test_pins_are_exact_and_from_allowed_hosts(self):
        from urllib.parse import urlparse
        self.assertEqual(toolchain.REA_SPEC, "rea-agents@" + toolchain.REA_VERSION)
        self.assertRegex(toolchain.REA_VERSION, r"^\d+\.\d+\.\d+$")
        urls = [toolchain.GHIDRA_URL] + [toolchain.jdk_pin(s, a)["url"]
                                         for s, a in (("darwin", "arm64"), ("darwin", "x64"),
                                                      ("linux", "x64"), ("linux", "arm64"))]
        for u in urls:
            self.assertEqual(urlparse(u).scheme, "https")
            self.assertTrue(any(urlparse(u).hostname == h for h in setup.ALLOWED_HOSTS), u)
        for sha in [toolchain.GHIDRA_SHA256, toolchain.JADX_SHA256, toolchain.JADX_MCP_SHA256] + [
                p["sha256"] for p in toolchain.JDK.values()]:
            self.assertRegex(sha, r"^[0-9a-f]{64}$")

    def test_large_downloads_have_their_own_limit(self):
        self.assertGreater(setup.LIMIT_OVERRIDE[toolchain.GHIDRA_URL], toolchain.GHIDRA_SIZE)
        self.assertLess(setup.MAX_DOWNLOAD, toolchain.GHIDRA_SIZE)

    def test_setup_and_bridge_agree_on_versions(self):
        from area import rea_bridge
        self.assertEqual(setup.REA_SPEC, toolchain.REA_SPEC)
        self.assertEqual(rea_bridge.JADX_MCP_VERSION, toolchain.JADX_MCP_VERSION)
        self.assertEqual(setup.JADX_VERSION, toolchain.JADX_VERSION)

    def test_ghidra_folder_names(self):
        self.assertEqual(toolchain.ghidra_os_dir("darwin", "arm64"), "mac_arm_64")
        self.assertEqual(toolchain.ghidra_os_dir("linux", "x64"), "linux_x86_64")
        self.assertIn("linux_x86_64", toolchain.GHIDRA_SHIPPED_OS)
        self.assertNotIn("mac_arm_64", toolchain.GHIDRA_SHIPPED_OS)


def fake_tools(parts=("node", "jadx", "jar", "rea", "jdk", "ghidra", "decompiler")):
    t = tempfile.mkdtemp()

    def touch(*rel, mode=0o755):
        p = os.path.join(t, *rel)
        os.makedirs(os.path.dirname(p), exist_ok=True)
        with open(p, "w") as f:
            f.write("x")
        os.chmod(p, mode)
    if "jadx" in parts:
        touch("jadx", "bin", "jadx")
    if "jar" in parts:
        touch("jadx-mcp", setup.JADX_MCP_NAME, mode=0o644)
    if "rea" in parts:
        with open(os.path.join(t, "pkg.json"), "w"):
            pass
        os.makedirs(os.path.join(t, "lib", "node_modules", "rea-agents"))
        with open(os.path.join(t, "lib", "node_modules", "rea-agents", "package.json"), "w") as f:
            f.write('{"version": "%s"}' % toolchain.REA_VERSION)
    if "jdk" in parts:
        touch("jdk25", "bin", "java")
    if "ghidra" in parts:
        touch("ghidra", "Ghidra", "application.properties", mode=0o644)
        touch("ghidra", "support", "analyzeHeadless")
    if "decompiler" in parts:
        osdir = toolchain.ghidra_os_dir(*toolchain.platform_key())
        touch("ghidra", "Ghidra", "Features", "Decompiler", "os", osdir, "decompile")
    return t


class CompletenessTests(unittest.TestCase):
    def test_an_empty_folder_lists_everything(self):
        p = setup.toolchain_problems(tempfile.mkdtemp())
        for needle in ("Node.js", "JADX", "jadx-headless-mcp", "REA", "JDK 25", "Ghidra"):
            self.assertTrue(any(needle in x for x in p), needle)

    def test_a_full_folder_has_no_problem_except_node_which_needs_a_real_binary(self):
        with mock.patch("area.setup._node_ok", return_value=True):
            self.assertEqual(setup.toolchain_problems(fake_tools()), [])

    def test_each_missing_part_is_named(self):
        with mock.patch("area.setup._node_ok", return_value=True):
            self.assertIn("Ghidra's native decompiler", setup.toolchain_problems(fake_tools(
                ("jadx", "jar", "rea", "jdk", "ghidra"))))
            self.assertTrue(any("JDK" in x for x in setup.toolchain_problems(fake_tools(
                ("jadx", "jar", "rea", "ghidra", "decompiler")))))

    def test_a_ghidra_without_executable_bits_counts_as_not_installed(self):
        t = fake_tools()
        os.chmod(os.path.join(t, "ghidra", "support", "analyzeHeadless"), 0o644)
        self.assertIsNone(toolchain.ghidra_home(t))
        with mock.patch("area.setup._node_ok", return_value=True):
            self.assertTrue(any("Ghidra" in x for x in setup.toolchain_problems(t)))

    def test_another_rea_version_is_a_problem(self):
        t = fake_tools()
        with open(os.path.join(t, "lib", "node_modules", "rea-agents", "package.json"), "w") as f:
            f.write('{"version": "7.0.0"}')
        with mock.patch("area.setup._node_ok", return_value=True):
            p = setup.toolchain_problems(t)
        self.assertEqual(len(p), 1)
        self.assertIn("found 7.0.0", p[0])

    def test_tool_env_points_rea_at_the_jdk_and_ghidra(self):
        t = fake_tools()
        with mock.patch.dict(os.environ, {"AREA_TOOLS": t}):
            os.environ.pop("GHIDRA_INSTALL_DIR", None)
            env = tool_env()
        self.assertEqual(env["JAVA_HOME"], os.path.join(t, "jdk25"))
        self.assertTrue(env["PATH"].startswith(os.path.join(t, "jdk25", "bin")))
        self.assertEqual(env["GHIDRA_INSTALL_DIR"], os.path.join(t, "ghidra"))
        self.assertIn("max-old-space-size", env["NODE_OPTIONS"])


class DecompilerBuildTests(unittest.TestCase):
    def setUp(self):
        self.t = fake_tools(("ghidra",))
        self.cpp = os.path.join(self.t, "ghidra", "Ghidra", "Features", "Decompiler", "src", "decompile", "cpp")
        os.makedirs(self.cpp)
        self.calls = []
        for p in (mock.patch("area.setup.platform_key", return_value=("darwin", "arm64")),
                  mock.patch("area.setup.shutil.which", return_value="/usr/bin/x"),
                  mock.patch("area.setup.subprocess.run", return_value=mock.Mock(stdout="/sdk\n", returncode=0))):
            p.start()
            self.addCleanup(p.stop)

    def fake_run(self, fail_first):
        def run(cmd, out, prefix, env, cwd=None, **kw):
            self.calls.append(cmd)
            if fail_first and len(self.calls) == 1:
                out("fatal error: 'cstdint' file not found")
                return 2
            with open(os.path.join(cwd, "ghidra_opt"), "w") as f:
                f.write("binary")
            return 0
        return run

    def test_builds_for_a_machine_the_release_does_not_cover(self):
        dest = setup.make_decompiler(self.t, lambda s: None, self.fake_run(False))
        self.assertTrue(dest.endswith(os.path.join("os", "mac_arm_64", "decompile")))
        self.assertTrue(os.access(dest, os.X_OK))
        cmd = self.calls[0]
        self.assertIn("OSDIR=mac_arm_64", cmd)
        self.assertIn("ARCH_TYPE=-arch arm64", cmd)
        self.assertEqual(cmd[-1], "ghidra_opt")

    def test_a_macos_toolchain_that_cannot_find_libcxx_gets_one_retry_with_the_folder_named(self):
        setup.make_decompiler(self.t, lambda s: None, self.fake_run(True))
        self.assertEqual(len(self.calls), 2)
        self.assertNotIn("-isystem", " ".join(self.calls[0]))
        self.assertIn("-isystem /sdk/usr/include/c++/v1", " ".join(self.calls[1]))

    def test_other_failures_stop_with_a_clear_error_that_shows_the_compiler_message(self):
        def run(cmd, out, prefix, env, cwd=None, **kw):
            out("x.cc:1:1: error: something is wrong")
            return 2
        with self.assertRaises(setup.SetupError) as cm:
            setup.make_decompiler(self.t, lambda s: None, run)
        self.assertIn("something is wrong", str(cm.exception))

    def test_a_failed_first_attempt_is_not_printed(self):
        shown = []
        setup.make_decompiler(self.t, shown.append, self.fake_run(True))
        self.assertFalse(any("cstdint" in s for s in shown))
        self.assertTrue(any("explicitly" in s for s in shown))

    def test_no_compiler_says_what_to_install(self):
        with mock.patch("area.setup.shutil.which", return_value=None):
            with self.assertRaises(setup.SetupError) as cm:
                setup.make_decompiler(self.t, lambda s: None, self.fake_run(False))
        self.assertIn("xcode-select", str(cm.exception))

    def test_an_existing_binary_is_kept(self):
        setup.make_decompiler(self.t, lambda s: None, self.fake_run(False))
        n = len(self.calls)
        setup.make_decompiler(self.t, lambda s: None, self.fake_run(False))
        self.assertEqual(len(self.calls), n)


class ZipTests(unittest.TestCase):
    def test_executable_bits_survive_extraction(self):
        d = tempfile.mkdtemp()
        z = os.path.join(d, "a.zip")
        with zipfile.ZipFile(z, "w") as zf:
            info = zipfile.ZipInfo("root/support/analyzeHeadless")
            info.external_attr = (stat.S_IFREG | 0o755) << 16
            zf.writestr(info, "#!/bin/sh\n")
            info2 = zipfile.ZipInfo("root/notes.txt")
            info2.external_attr = (stat.S_IFREG | 0o644) << 16
            zf.writestr(info2, "x")
        setup.safe_extract_zip(z, os.path.join(d, "out"), strip=1)
        self.assertTrue(os.access(os.path.join(d, "out", "support", "analyzeHeadless"), os.X_OK))
        self.assertFalse(os.access(os.path.join(d, "out", "notes.txt"), os.X_OK))


FAKE_VERSION = """#!/usr/bin/env python3
import json, sys
if "--mcp" not in sys.argv:
    sys.exit(3)
for line in sys.stdin:
    m = json.loads(line)
    if "id" in m and m["method"] == "initialize":
        print(json.dumps({"jsonrpc": "2.0", "id": m["id"], "result": {"protocolVersion": "2024-11-05",
              "capabilities": {}, "serverInfo": {"name": "rea", "version": "%s"}}}), flush=True)
"""


class VersionEnforcementTests(unittest.TestCase):
    def rea(self, version):
        d = tempfile.mkdtemp()
        p = os.path.join(d, "rea")
        with open(p, "w") as f:
            f.write(FAKE_VERSION % version)
        os.chmod(p, 0o755)
        return p

    def test_another_version_is_refused(self):
        with mock.patch.dict(os.environ):
            os.environ.pop("AREA_ALLOW_REA_VERSION", None)
            with self.assertRaises(ReaVersionError) as cm:
                McpSession(self.rea("9.9.9")).start()
        self.assertIn("9.9.9", str(cm.exception))
        self.assertIn(toolchain.REA_VERSION, str(cm.exception))
        self.assertIn("area setup", str(cm.exception))

    def test_the_pinned_version_starts(self):
        with mock.patch.dict(os.environ):
            os.environ.pop("AREA_ALLOW_REA_VERSION", None)
            s = McpSession(self.rea(toolchain.REA_VERSION))
            s.start()
            self.assertEqual(s.server_version, toolchain.REA_VERSION)
            s.close()

    def test_the_override_is_explicit(self):
        with mock.patch.dict(os.environ, {"AREA_ALLOW_REA_VERSION": "1"}):
            s = McpSession(self.rea("9.9.9"))
            s.start()
            s.close()

    def test_a_scan_does_not_fall_back_to_the_command_line_on_a_wrong_version(self):
        rea = self.rea("9.9.9")
        aar = os.path.join(tempfile.mkdtemp(), "l.aar")
        with zipfile.ZipFile(aar, "w") as z:
            z.writestr("AndroidManifest.xml", "<manifest/>")
        with mock.patch.dict(os.environ, {"AREA_REA": "1"}), \
                mock.patch("area.deep.rea_command", return_value=rea):
            os.environ.pop("AREA_ALLOW_REA_VERSION", None)
            with self.assertRaises(deep.DeepError) as cm:
                deep.run_deep(aar, tempfile.mkdtemp(), lambda s: None, level="standard")
        self.assertIn("pinned", str(cm.exception) + "pinned")
        self.assertIn(toolchain.REA_VERSION, str(cm.exception))


if __name__ == "__main__":
    unittest.main()
