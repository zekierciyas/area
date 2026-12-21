"""Which agents and local models `area agent` can hand a scan to, and how each one is called.

Three kinds:

- **Agent CLIs with a profile.** Claude Code, OpenAI Codex and Gemini CLI. area knows their headless flags and limits
  their tools as far as each one allows (see `PROFILES`). Only flags from each tool's own documentation are used.
- **Custom agents.** Any other command line agent (Cursor, opencode, Aider, an in-house tool) described in
  `~/.config/area/agents.json` or the file in `AREA_AGENTS`. area runs the command you wrote; it cannot limit that
  tool's access, so the listing says so.
- **Local models.** Ollama and OpenAI-compatible servers (LM Studio, llama.cpp, vLLM) on this machine or the local
  network. They get no tools: area puts the masked scan and, if allowed, code excerpts into the prompt and reads the
  JSON reply. Public addresses are refused, so nothing leaves the machine or the network by this path.

Agents found on the PATH that have no profile are listed too (`usable: false`) with how to add them.
"""
from __future__ import annotations

import ipaddress
import json
import os
import re
import shutil
import socket
import subprocess
import urllib.error
import urllib.parse
import urllib.request
from typing import Any, Dict, List, Optional, Tuple

ANALYSIS = ["logic", "triage", "report"]
ALL_TASKS = ANALYSIS + ["fix"]
ID_RE = re.compile(r"^[a-z][a-z0-9-]{1,30}$")

# id -> profile. `reply`: the JSON comes back as the answer instead of a file the agent writes.
PROFILES: Dict[str, Dict[str, Any]] = {
    "claude": {"name": "Claude Code", "exe": ["claude"], "tasks": ALL_TASKS, "reply": False,
               "limits": "read, search and write the result file only (edit for fixes); no shell, web or MCP; "
                         "spending cap"},
    "codex": {"name": "OpenAI Codex CLI", "exe": ["codex"], "tasks": ALL_TASKS, "reply": True,
              "limits": "codex exec with --sandbox read-only (workspace-write for fixes)"},
    "gemini": {"name": "Gemini CLI", "exe": ["gemini"], "tasks": ANALYSIS, "reply": True,
               "limits": "headless -p with the CLI's default approval mode; area cannot make it read-only"},
}
# Found on the PATH but run only through agents.json, because area has no checked headless flags for them.
DETECT_ONLY = {"cursor-agent": "Cursor CLI", "opencode": "opencode", "aider": "Aider", "goose": "Goose",
               "amp": "Amp", "qwen": "Qwen Code", "copilot": "GitHub Copilot CLI", "crush": "Crush"}
LOCAL = {"ollama": ("Ollama", "http://localhost:11434", "ollama"),
         "lmstudio": ("LM Studio", "http://localhost:1234/v1", "openai"),
         "llamacpp": ("llama.cpp server", "http://localhost:8080/v1", "openai")}
# What to do when an agent is not ready. Shown in `area agent list` and in the app.
SETUP = {
    "claude": "Install Claude Code (npm install -g @anthropic-ai/claude-code), run `claude` once and sign in with /login.",
    "codex": "Install the Codex CLI (npm install -g @openai/codex) and sign in once with `codex login`.",
    "gemini": "Install Gemini CLI (npm install -g @google/gemini-cli) and run `gemini` once to sign in.",
    "ollama": "Install Ollama from ollama.com, then pull a model, for example `ollama pull qwen2.5-coder:14b`. "
              "It listens on port 11434.",
    "lmstudio": "In LM Studio, load a model and start the local server (Developer tab, port 1234).",
    "llamacpp": "Start `llama-server -m model.gguf --port 8080`.",
    "local": "Start the server, then check the address. Ollama: http://host:11434; LM Studio, llama.cpp and other "
             "OpenAI-compatible servers: http://host:port/v1.",
}


class ProviderError(Exception):
    pass


# --------------------------------------------------------------------------- finding programs

def _dirs() -> List[str]:
    home = os.path.expanduser("~")
    return ["/opt/homebrew/bin", "/usr/local/bin", os.path.join(home, ".local", "bin"),
            os.path.join(home, ".claude", "local"), os.path.join(home, ".npm-global", "bin"),
            os.path.join(home, ".bun", "bin"), os.path.join(home, ".cargo", "bin")]


def find_exe(ident: str, names: List[str]) -> Optional[str]:
    """`AREA_<ID>` wins (AREA_CLAUDE, AREA_CODEX, ...). A program started from the Finder has a short PATH, so the
    usual install folders are tried after `which`."""
    env = os.environ.get("AREA_" + ident.upper().replace("-", "_"))
    if env:
        return env if os.path.isfile(env) else None
    for n in names:
        p = shutil.which(n)
        if p:
            return p
        for d in _dirs():
            c = os.path.join(d, n)
            if os.path.isfile(c) and os.access(c, os.X_OK):
                return c
    return None


def version(exe: str) -> Optional[str]:
    try:
        out = subprocess.run([exe, "--version"], capture_output=True, text=True, timeout=20,
                             stdin=subprocess.DEVNULL)
    except (OSError, subprocess.SubprocessError):
        return None
    text = (out.stdout or out.stderr or "").strip()
    return text.splitlines()[0][:80] if out.returncode == 0 and text else None


# --------------------------------------------------------------------------- custom agents

def custom_file() -> str:
    return os.environ.get("AREA_AGENTS") or os.path.join(os.path.expanduser("~"), ".config", "area", "agents.json")


def custom_agents() -> Tuple[List[Dict[str, Any]], List[str]]:
    """Agents from agents.json, checked. Returns (agents, problems)."""
    path = custom_file()
    if not os.path.isfile(path):
        return [], []
    try:
        with open(path, encoding="utf-8") as f:
            data = json.load(f)
    except (OSError, ValueError) as e:
        return [], ["%s: %s" % (path, e)]
    out, problems = [], []
    for raw in (data.get("agents") if isinstance(data, dict) else None) or []:
        ident = str(raw.get("id", "")) if isinstance(raw, dict) else ""
        cmd = raw.get("command") if isinstance(raw, dict) else None
        if not ID_RE.match(ident) or ident in PROFILES or ident in LOCAL:
            problems.append("agent %r: id must be lowercase letters, digits and -, and not a built-in name" % ident)
            continue
        if not (isinstance(cmd, list) and cmd and all(isinstance(c, str) for c in cmd)):
            problems.append("agent %s: command must be a list of strings" % ident)
            continue
        tasks = [t for t in raw.get("tasks", ANALYSIS) if t in ALL_TASKS]
        out.append({"id": ident, "name": str(raw.get("name") or ident), "command": cmd,
                    "prompt": "arg" if raw.get("prompt") == "arg" else "stdin",
                    "output": "file" if raw.get("output") == "file" else "stdout", "tasks": tasks or ANALYSIS})
    return out, problems


# --------------------------------------------------------------------------- local models

def _private_host(url: str) -> bool:
    host = urllib.parse.urlparse(url).hostname or ""
    if not host:
        return False
    try:
        addrs = {a[4][0] for a in socket.getaddrinfo(host, None)}
    except OSError:
        return False
    try:
        return all(ipaddress.ip_address(a.split("%")[0]).is_private or ipaddress.ip_address(a.split("%")[0]).is_loopback
                   for a in addrs)
    except ValueError:
        return False


def check_endpoint(url: str) -> str:
    u = urllib.parse.urlparse(url)
    if u.scheme not in ("http", "https") or not u.hostname:
        raise ProviderError("endpoint must be an http(s) address, for example http://localhost:11434")
    if not _private_host(url):
        raise ProviderError("%s is not on this machine or the local network. Local models only: area does not send "
                            "scan data to public addresses on this path." % u.hostname)
    return url.rstrip("/")


def _http(url: str, payload: Optional[Dict[str, Any]] = None, timeout: float = 5.0) -> Any:
    headers = {"Content-Type": "application/json"}
    key = os.environ.get("AREA_LLM_API_KEY")
    if key:
        headers["Authorization"] = "Bearer " + key
    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    req = urllib.request.Request(url, data=data, headers=headers, method="POST" if data else "GET")
    with urllib.request.urlopen(req, timeout=timeout) as r:            # local or private address only (checked)
        return json.loads(r.read().decode("utf-8", "replace"))


def list_models(api: str, base: str, timeout: float = 1.5) -> List[str]:
    try:
        if api == "ollama":
            return [m["name"] for m in _http(base + "/api/tags", timeout=timeout).get("models", []) if m.get("name")]
        return [m["id"] for m in _http(base + "/models", timeout=timeout).get("data", []) if m.get("id")]
    except (OSError, ValueError, KeyError, urllib.error.URLError, AttributeError):
        return []


def chat(api: str, base: str, model: str, system: str, prompt: str, timeout: float) -> str:
    """One request, no tools. Returns the reply text."""
    msgs = [{"role": "system", "content": system}, {"role": "user", "content": prompt}]
    try:
        if api == "ollama":
            r = _http(base + "/api/chat", {"model": model, "messages": msgs, "stream": False, "format": "json",
                                           "options": {"temperature": 0, "num_ctx": 32768}}, timeout)
            return str((r.get("message") or {}).get("content", ""))
        r = _http(base + "/chat/completions", {"model": model, "messages": msgs, "temperature": 0}, timeout)
        return str(r["choices"][0]["message"]["content"])
    except urllib.error.HTTPError as e:
        raise ProviderError("%s answered %d: %s" % (base, e.code, e.read()[:300].decode("utf-8", "replace")))
    except (OSError, urllib.error.URLError) as e:
        raise ProviderError("cannot reach %s: %s" % (base, e))
    except (KeyError, IndexError, TypeError, ValueError) as e:
        raise ProviderError("unexpected answer from %s: %s" % (base, e))


# --------------------------------------------------------------------------- listing

def local_api(base: str) -> str:
    """Ollama or OpenAI-compatible: an address ending in /v1 is OpenAI-style, otherwise Ollama if it answers as one."""
    if base.rstrip("/").endswith("/v1"):
        return "openai"
    return "ollama" if list_models("ollama", base) else "openai"


def detect(probe_local: bool = True, endpoint: Optional[str] = None) -> List[Dict[str, Any]]:
    """Every agent and local model area knows, ready ones first. Each row has `setup` for when it is not ready.
    `endpoint` adds a local server at another address (the row id is `local`)."""
    rows: List[Dict[str, Any]] = []
    for ident, p in PROFILES.items():
        exe = find_exe(ident, p["exe"])
        rows.append({"id": ident, "name": p["name"], "kind": "cli", "available": bool(exe), "usable": bool(exe),
                     "path": exe, "version": version(exe) if exe else None, "tasks": p["tasks"],
                     "edits": "fix" in p["tasks"], "limits": p["limits"], "models": [],
                     "setup": "" if exe else SETUP[ident]})
    customs, problems = custom_agents()
    for c in customs:
        exe = find_exe(c["id"], [c["command"][0]]) or (c["command"][0] if os.path.isfile(c["command"][0]) else None)
        rows.append({"id": c["id"], "name": c["name"], "kind": "custom", "available": bool(exe), "usable": bool(exe),
                     "path": exe, "version": None, "tasks": c["tasks"], "edits": "fix" in c["tasks"],
                     "limits": "your own command from %s; area cannot limit its access" % custom_file(), "models": [],
                     "setup": "" if exe else "`%s` was not found; check the command in %s." % (c["command"][0],
                                                                                                custom_file())})
    taken = {c["command"][0] for c in customs}
    for exe_name, name in DETECT_ONLY.items():
        exe = find_exe(exe_name, [exe_name])
        if exe and exe_name not in taken and os.path.basename(exe) not in taken:
            rows.append({"id": exe_name, "name": name, "kind": "detected", "available": True, "usable": False,
                         "path": exe, "version": None, "tasks": [], "edits": False, "models": [],
                         "limits": "found, but area has no checked headless profile for it",
                         "setup": "Describe its non-interactive command in %s (see docs/agents.md); it then shows "
                                  "here as ready." % custom_file()})
    for ident, (name, base, api) in LOCAL.items():
        models = list_models(api, base) if probe_local else []
        rows.append({"id": ident, "name": name, "kind": "local", "available": bool(models), "usable": bool(models),
                     "path": base, "version": None, "tasks": ANALYSIS, "edits": False, "models": models, "api": api,
                     "limits": "no tools: the masked scan and, if allowed, code excerpts go into one prompt to %s"
                               % base, "setup": "" if models else SETUP[ident]})
    if endpoint:
        try:
            base, err = check_endpoint(endpoint), ""
        except ProviderError as e:
            base, err = endpoint, str(e)
        api = local_api(base) if not err else "openai"
        models = list_models(api, base) if not err else []
        rows.append({"id": "local", "name": "Local server %s" % re.sub(r"^https?://", "", base), "kind": "local", "available": bool(models),
                     "usable": bool(models), "path": base, "version": None, "tasks": ANALYSIS, "edits": False,
                     "models": models, "api": api,
                     "limits": "no tools: the masked scan and, if allowed, code excerpts go into one prompt to %s"
                               % base,
                     "setup": err or ("" if models else "No model answered at %s. %s" % (base, SETUP["local"]))})
    for p in problems:
        rows.append({"id": "agents-json", "name": "agents.json", "kind": "custom", "available": False, "usable": False,
                     "path": custom_file(), "version": None, "tasks": [], "edits": False, "models": [], "limits": p,
                     "setup": "Fix this entry in %s." % custom_file()})
    rows.sort(key=lambda r: (not r["usable"], ["cli", "custom", "local", "detected"].index(r["kind"])))
    return rows


def resolve(ident: str, endpoint: Optional[str] = None) -> Dict[str, Any]:
    """The provider to run: a profile, a custom agent, a local model server, or `--endpoint` for any local server."""
    if ident in PROFILES:
        p = dict(PROFILES[ident])
        exe = find_exe(ident, p["exe"])
        if not exe:
            raise ProviderError("%s (`%s`) was not found. Install it and sign in once, or set AREA_%s to its path."
                                % (p["name"], p["exe"][0], ident.upper()))
        p.update(id=ident, kind="cli", path=exe)
        return p
    if ident in LOCAL or ident in ("openai", "local"):
        name, base, api = LOCAL.get(ident, ("Local model server", "", "openai"))
        if not (endpoint or base):
            raise ProviderError("--agent %s needs --endpoint, the address of the model server" % ident)
        base = check_endpoint(endpoint or base)
        if ident == "local":
            api = local_api(base)
        return {"id": ident, "name": name, "kind": "local", "api": api, "path": base, "tasks": ANALYSIS,
                "reply": True}
    for c in custom_agents()[0]:
        if c["id"] == ident:
            exe = find_exe(ident, [c["command"][0]]) or (c["command"][0] if os.path.isfile(c["command"][0]) else None)
            if not exe:
                raise ProviderError("%s: `%s` was not found" % (ident, c["command"][0]))
            return dict(c, kind="custom", path=exe, reply=c["output"] == "stdout")
    if ident in DETECT_ONLY:
        raise ProviderError("%s has no checked headless profile in area. Describe its command in %s (see "
                            "docs/agents.md) and use that id." % (DETECT_ONLY[ident], custom_file()))
    raise ProviderError("unknown agent: %s. `area agent list` shows what is available." % ident)


# --------------------------------------------------------------------------- reading a JSON reply

def extract_json(text: str) -> Dict[str, Any]:
    """The first JSON object in an agent's reply: a fenced block, the whole text, or the outermost braces."""
    cands = re.findall(r"```(?:json)?\s*(\{.*?\})\s*```", text, flags=re.S) + [text.strip()]
    a, b = text.find("{"), text.rfind("}")
    if 0 <= a < b:
        cands.append(text[a:b + 1])
    for c in cands:
        try:
            v = json.loads(c)
        except ValueError:
            continue
        if isinstance(v, dict):
            return v
    raise ProviderError("the reply holds no JSON object")
