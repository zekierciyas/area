"""`area setup`: install what REA needs into one directory, with visible progress.

Installs Node.js, JADX and REA under the tools directory (default ~/.area-tools). Nothing outside it
is changed: no system Node, no package manager, no agent configuration. Every step prints what it
does, downloads show their size and progress, and long steps print a heartbeat so it is clear the
work is still running.

Downloads (HTTPS only, fixed sources):
  Node.js    nodejs.org/dist, verified against the official SHASUMS256.txt
  JADX       github.com/skylot/jadx releases, verified against a pinned SHA-256 when set
  REA        the npm package rea-agents, installed with the tools directory's own npm
"""
from __future__ import annotations

import hashlib
import io
import os
import platform
import shutil
import stat
import subprocess
import sys
import tarfile
import threading
import time
import urllib.request
import zipfile
from typing import Callable, Dict, List, Optional, Tuple

from .rea_bridge import node_supported, parse_version, tool_env, tools_dir

NODE_VERSION = "v26.13.1"
JADX_VERSION = "1.5.7"
JADX_URL = "https://github.com/skylot/jadx/releases/download/v%s/jadx-%s.zip" % (
    JADX_VERSION, JADX_VERSION)
# Matches the digest GitHub's release API reports for jadx-1.5.7.zip. None would mean: print the hash
# and trust on first use.
JADX_SHA256: Optional[str] = "1755e4242ade71a077438723689f404079592ec7764a3a0572f98fef94ebcbf3"
# REA's Android package inspection needs this JAR. REA itself does not download it. The version and
# checksum are the ones REA names in its own error message and GitHub reports for the asset.
JADX_MCP_VERSION = "0.7.1"
JADX_MCP_NAME = "jadx-headless-mcp-%s-all.jar" % JADX_MCP_VERSION
JADX_MCP_URL = "https://github.com/1013503897/jadx-headless-mcp/releases/download/v%s/%s" % (
    JADX_MCP_VERSION, JADX_MCP_NAME)
JADX_MCP_SHA256 = "6e5eacf500b64292bfb73c49797c1958f6ee44646e43e868039ae7feb573ff75"
REA_SPEC = "rea-agents@6.10.1"
MAX_DOWNLOAD = 300 * 1024 * 1024
ALLOWED_HOSTS = ("nodejs.org", "github.com", "objects.githubusercontent.com",
                 "release-assets.githubusercontent.com")

Out = Callable[[str], None]


class SetupError(Exception):
    pass


def node_platform() -> str:
    system, machine = platform.system().lower(), platform.machine().lower()
    arch = {"arm64": "arm64", "aarch64": "arm64", "x86_64": "x64", "amd64": "x64"}.get(machine)
    if system not in ("darwin", "linux") or arch is None:
        raise SetupError("automatic setup supports macOS and Linux on x64 or arm64 (found %s %s). "
                         "Install Node.js, JADX and REA by hand, see docs/rea-hybrid.md"
                         % (system, machine))
    return "%s-%s" % (system, arch)


def node_url(plat: str) -> Tuple[str, str]:
    base = "https://nodejs.org/dist/%s/" % NODE_VERSION
    return base + "node-%s-%s.tar.gz" % (NODE_VERSION, plat), base + "SHASUMS256.txt"


def expected_sha(sums: str, filename: str) -> str:
    for line in sums.splitlines():
        parts = line.split()
        if len(parts) == 2 and parts[1] == filename:
            return parts[0]
    raise SetupError("no checksum for %s in SHASUMS256.txt" % filename)


def _check_url(url: str) -> None:
    from urllib.parse import urlparse

    u = urlparse(url)
    if u.scheme != "https" or not any(u.hostname == h or (u.hostname or "").endswith("." + h)
                                      for h in ALLOWED_HOSTS):
        raise SetupError("refusing to download from %s" % url)


def download(url: str, dest: str, out: Out, label: str) -> str:
    """Download with progress lines. Returns the SHA-256 of the file."""
    _check_url(url)
    req = urllib.request.Request(url, headers={"User-Agent": "area-setup"})
    h = hashlib.sha256()
    with urllib.request.urlopen(req, timeout=30) as r:
        _check_url(r.geturl())
        total = int(r.headers.get("Content-Length") or 0)
        if total > MAX_DOWNLOAD:
            raise SetupError("%s is larger than the %d MB limit" % (label, MAX_DOWNLOAD >> 20))
        out("  downloading %s (%s) from %s" % (label, _mb(total) if total else "size unknown",
                                               _host(r.geturl())))
        done, last = 0, 0.0
        with open(dest, "wb") as f:
            while True:
                chunk = r.read(256 * 1024)
                if not chunk:
                    break
                done += len(chunk)
                if done > MAX_DOWNLOAD:
                    raise SetupError("download exceeded the size limit")
                f.write(chunk)
                h.update(chunk)
                now = time.time()
                if now - last >= 2.0:
                    last = now
                    out("  ... %s%s" % (_mb(done), " of %s (%d%%)" % (_mb(total), done * 100 // total)
                                        if total else ""))
    out("  downloaded %s, sha256 %s" % (_mb(done), h.hexdigest()))
    return h.hexdigest()


def _mb(n: int) -> str:
    return "%.1f MB" % (n / (1024 * 1024))


def _host(url: str) -> str:
    from urllib.parse import urlparse

    return urlparse(url).hostname or url


def fetch_text(url: str) -> str:
    _check_url(url)
    with urllib.request.urlopen(urllib.request.Request(url, headers={"User-Agent": "area-setup"}),
                                timeout=30) as r:
        return r.read(1024 * 1024).decode("utf-8", "replace")


def _inside(root: str, path: str) -> bool:
    root = os.path.realpath(root)
    return os.path.realpath(path) == root or os.path.realpath(path).startswith(root + os.sep)


def safe_extract_tar(archive: str, dest: str, strip: int = 1) -> int:
    """Extract a tar.gz, dropping `strip` leading path parts. Rejects paths and links that would
    leave `dest`, and special files."""
    os.makedirs(dest, exist_ok=True)
    count = 0
    with tarfile.open(archive, "r:gz") as tar:
        for m in tar:
            parts = m.name.split("/")[strip:]
            if not parts or not parts[0]:
                continue
            target = os.path.join(dest, *parts)
            if not _inside(dest, target):
                raise SetupError("archive entry leaves the target directory: %s" % m.name)
            if m.isdir():
                os.makedirs(target, exist_ok=True)
            elif m.isfile():
                os.makedirs(os.path.dirname(target), exist_ok=True)
                with tar.extractfile(m) as src, open(target, "wb") as dst:  # type: ignore[union-attr]
                    shutil.copyfileobj(src, dst)
                os.chmod(target, m.mode & 0o755 | stat.S_IRUSR | stat.S_IWUSR)
            elif m.issym():
                link_target = os.path.join(os.path.dirname(target), m.linkname)
                if os.path.isabs(m.linkname) or not _inside(dest, link_target):
                    raise SetupError("archive link leaves the target directory: %s" % m.name)
                os.makedirs(os.path.dirname(target), exist_ok=True)
                if os.path.lexists(target):
                    os.remove(target)
                os.symlink(m.linkname, target)
            else:
                raise SetupError("archive contains a special file: %s" % m.name)
            count += 1
    return count


def safe_extract_zip(archive: str, dest: str, strip: int = 1) -> int:
    os.makedirs(dest, exist_ok=True)
    count = 0
    with zipfile.ZipFile(archive) as z:
        for info in z.infolist():
            parts = info.filename.split("/")[strip:]
            if not parts or not parts[0]:
                continue
            target = os.path.join(dest, *parts)
            if not _inside(dest, target):
                raise SetupError("archive entry leaves the target directory: %s" % info.filename)
            if info.is_dir():
                os.makedirs(target, exist_ok=True)
                continue
            os.makedirs(os.path.dirname(target), exist_ok=True)
            with z.open(info) as src, open(target, "wb") as dst:
                shutil.copyfileobj(src, dst)
            count += 1
    return count


def run_streamed(cmd: List[str], out: Out, prefix: str, env: Dict[str, str],
                 heartbeat: float = 10.0,
                 hide: Optional[Callable[[str], Optional[str]]] = None,
                 timeout: Optional[float] = None) -> int:
    """Run a command, print its output lines live, and a heartbeat while it is quiet.

    `hide` classifies a line: a label means the line is counted and not shown, None means show it.
    The counts are printed at the end, so noisy tools stay readable but nothing is silent.
    After `timeout` seconds the command is killed and 124 is returned."""
    proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
                            env=env, bufsize=1)
    state = {"last": time.time()}
    start = time.time()
    stop = threading.Event()

    def beat() -> None:
        while not stop.wait(1.0):
            if timeout and time.time() - start > timeout and proc.poll() is None:
                state["timed_out"] = True
                proc.kill()
            if time.time() - state["last"] >= heartbeat:
                out("  %s... still running (%ds)" % (prefix, time.time() - start))
                state["last"] = time.time()

    t = threading.Thread(target=beat, daemon=True)
    t.start()
    assert proc.stdout is not None
    hidden: Dict[str, int] = {}
    for line in proc.stdout:
        line = line.rstrip()
        if not line:
            continue
        label = hide(line) if hide else None
        if label:
            hidden[label] = hidden.get(label, 0) + 1
            continue
        out("  %s%s" % (prefix, line[:300]))
        state["last"] = time.time()
    code = proc.wait()
    stop.set()
    if hidden:
        out("  %slines not shown: %s" % (prefix, ", ".join("%d %s" % (n, k)
                                                           for k, n in sorted(hidden.items()))))
    return 124 if state.get("timed_out") else code


def _node_ok(tools: str) -> bool:
    node = os.path.join(tools, "node", "bin", "node")
    if not os.path.isfile(node):
        return False
    try:
        v = parse_version(subprocess.run([node, "--version"], capture_output=True, text=True,
                                         timeout=15).stdout)
    except (OSError, subprocess.SubprocessError):
        return False
    return v is not None and node_supported(v)


def _write_wrapper(tools: str) -> None:
    bin_dir = os.path.join(tools, "bin")
    os.makedirs(bin_dir, exist_ok=True)
    entry = os.path.join(tools, "lib", "node_modules", "rea-agents", "scripts", "rea.mjs")
    wrapper = os.path.join(bin_dir, "rea")
    if os.path.lexists(wrapper):
        os.remove(wrapper)
    with open(wrapper, "w") as f:
        f.write('#!/bin/sh\n# written by `area setup`: runs REA with the node and jadx in this folder\n'
                'T="%s"\nPATH="$T/bin:$T/node/bin:$T/jadx/bin:$PATH"\nexport PATH\n'
                '[ -f "$T/jadx-mcp/%s" ] && : "${REA_JADX_MCP_JAR:=$T/jadx-mcp/%s}" && '
                'export REA_JADX_MCP_JAR\n'
                'exec "$T/node/bin/node" "%s" "$@"\n' % (tools, JADX_MCP_NAME, JADX_MCP_NAME, entry))
    os.chmod(wrapper, 0o755)


def run_setup(out: Out = print, tools: Optional[str] = None,
              net_fetch: Callable[[str], str] = fetch_text,
              net_download: Callable[[str, str, Out, str], str] = download) -> int:
    tools = tools or tools_dir()
    os.makedirs(tools, exist_ok=True)
    plat = node_platform()
    out("area setup: installing REA and what it needs into %s" % tools)
    out("Nothing outside that folder is changed. Steps: Node.js, JADX, jadx-headless-mcp, REA, check.")
    tmp = os.path.join(tools, "downloads")
    os.makedirs(tmp, exist_ok=True)

    # 1. Node.js
    out("[setup 1/5] Node.js %s" % NODE_VERSION)
    if _node_ok(tools):
        out("  already installed and supported, skipping")
    else:
        url, sums_url = node_url(plat)
        name = url.rsplit("/", 1)[1]
        archive = os.path.join(tmp, name)
        digest = net_download(url, archive, out, name)
        want = expected_sha(net_fetch(sums_url), name)
        if digest != want:
            os.remove(archive)
            raise SetupError("checksum mismatch for %s (got %s, official list says %s)"
                             % (name, digest, want))
        out("  checksum matches the official SHASUMS256.txt")
        dest = os.path.join(tools, "node")
        shutil.rmtree(dest, ignore_errors=True)
        out("  extracting %d entries" % safe_extract_tar(archive, dest))
        os.remove(archive)
        if not _node_ok(tools):
            raise SetupError("Node.js was extracted but does not run")
        out("  Node.js ready")

    # 2. JADX
    out("[setup 2/5] JADX %s (needed to decompile Android targets)" % JADX_VERSION)
    jadx = os.path.join(tools, "jadx", "bin", "jadx")
    if os.path.isfile(jadx):
        out("  already installed, skipping")
    else:
        archive = os.path.join(tmp, "jadx-%s.zip" % JADX_VERSION)
        digest = net_download(JADX_URL, archive, out, "jadx-%s.zip" % JADX_VERSION)
        if JADX_SHA256 and digest != JADX_SHA256:
            os.remove(archive)
            raise SetupError("checksum mismatch for jadx (got %s, pinned %s)" % (digest, JADX_SHA256))
        out("  checksum matches the pinned value" if JADX_SHA256 else
            "  no pinned checksum yet: record this hash above if you trust the download")
        dest = os.path.join(tools, "jadx")
        shutil.rmtree(dest, ignore_errors=True)
        out("  extracting %d files" % safe_extract_zip(archive, dest, strip=0))
        for b in ("jadx", "jadx-gui"):
            p = os.path.join(dest, "bin", b)
            if os.path.isfile(p):
                os.chmod(p, 0o755)
        os.remove(archive)
        out("  JADX ready")

    # 3. jadx-headless-mcp JAR (REA's Android package inspection)
    out("[setup 3/5] jadx-headless-mcp %s (REA's Android package inspection, about 40 MB)"
        % JADX_MCP_VERSION)
    jar = os.path.join(tools, "jadx-mcp", JADX_MCP_NAME)
    if os.path.isfile(jar):
        out("  already installed, skipping")
    else:
        os.makedirs(os.path.dirname(jar), exist_ok=True)
        part = os.path.join(tmp, JADX_MCP_NAME)
        digest = net_download(JADX_MCP_URL, part, out, JADX_MCP_NAME)
        if digest != JADX_MCP_SHA256:
            os.remove(part)
            raise SetupError("checksum mismatch for %s (got %s, pinned %s)"
                             % (JADX_MCP_NAME, digest, JADX_MCP_SHA256))
        out("  checksum matches the pinned value")
        shutil.move(part, jar)
        out("  jadx-headless-mcp ready")

    # 4. REA
    out("[setup 4/5] REA (%s)" % REA_SPEC)
    entry = os.path.join(tools, "lib", "node_modules", "rea-agents", "scripts", "rea.mjs")
    if os.path.isfile(entry):
        out("  already installed, skipping")
    else:
        npm = os.path.join(tools, "node", "bin", "npm")
        code = run_streamed([npm, "install", "--global", "--prefix", tools, "--no-fund",
                             "--no-audit", REA_SPEC], out, "npm: ", tool_env())
        if code != 0 or not os.path.isfile(entry):
            raise SetupError("npm install failed (exit %d)" % code)
        out("  REA installed")
    _write_wrapper(tools)

    # 5. check
    out("[setup 5/5] checking")
    code = run_streamed([os.path.join(tools, "bin", "rea"), "--version"], out, "rea: ", tool_env())
    if code != 0:
        raise SetupError("`rea --version` failed (exit %d)" % code)
    shutil.rmtree(tmp, ignore_errors=True)
    out("area setup finished. REA command: %s" % os.path.join(tools, "bin", "rea"))
    out("Java (JDK) is also needed for Android targets. Check with: python3 -m area status <target>")
    return 0


def main_setup() -> int:
    try:
        return run_setup(lambda line: print(line, flush=True))
    except SetupError as e:
        print("error: setup stopped: %s" % e, file=sys.stderr)
        return 2
    except (OSError, subprocess.SubprocessError, tarfile.TarError, zipfile.BadZipFile) as e:
        print("error: setup failed: %s: %s" % (type(e).__name__, e), file=sys.stderr)
        return 2
