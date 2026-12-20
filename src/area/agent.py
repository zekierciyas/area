"""`area agent`: continue a scan with Claude. Optional; a scan never needs it.

The agent is the user's own Claude Code (`claude`), signed in with their account. area prepares a context folder
(the masked scan and reports, and the code only when the user agrees), gives it a ready prompt for one task and runs
`claude -p` with only the tools that task needs: no shell, no web, no MCP servers, safe mode, a spending cap. What
the agent writes enters through the `area import` gate into `<scan>.agent.json`; the scan file itself is never
changed, so the deterministic result stays as it was.

The same folder also works by hand: `start-claude.command` opens Claude Code on it with the prompt, and TASK.md can
be pasted into any other agent.
"""
from __future__ import annotations

import json
import os
import re
import shutil
import signal
import subprocess
import time
from typing import Any, Callable, Dict, List, Optional, Tuple

from . import agent_prompts

Emit = Callable[..., None]
CODE_PARTS = ("sources", "pseudocode", "site")
READ_TOOLS = ["Read", "Grep", "Glob"]
BLOCKED_TOOLS = ["Bash", "WebFetch", "WebSearch", "NotebookEdit", "Task", "Agent"]
DEFAULT_MODEL = "opus"
DEFAULT_BUDGET = 5.0
MAX_COPY = 200 << 20          # bytes of code copied into a context folder
OUTPUT = "agent-findings.json"


class AgentError(Exception):
    pass


# --------------------------------------------------------------------------- the claude command

def find_claude() -> Optional[str]:
    """The Claude Code command. A program started from the Finder has a short PATH, so the usual places are tried."""
    env = os.environ.get("AREA_CLAUDE")
    if env:
        return env if os.path.isfile(env) else None
    home = os.path.expanduser("~")
    cands = [shutil.which("claude"), "/opt/homebrew/bin/claude", "/usr/local/bin/claude",
             os.path.join(home, ".local", "bin", "claude"), os.path.join(home, ".claude", "local", "claude"),
             os.path.join(home, ".npm-global", "bin", "claude")]
    return next((c for c in cands if c and os.path.isfile(c) and os.access(c, os.X_OK)), None)


def status() -> Dict[str, Any]:
    exe = find_claude()
    if not exe:
        return {"available": False, "path": None, "version": None,
                "help": "Install Claude Code (https://claude.com/claude-code) and sign in once by running `claude`."}
    try:
        out = subprocess.run([exe, "--version"], capture_output=True, text=True, timeout=20)
        version = (out.stdout or out.stderr).strip().splitlines()[0] if (out.stdout or out.stderr).strip() else ""
    except (OSError, subprocess.SubprocessError):
        version = ""
    return {"available": True, "path": exe, "version": version or None,
            "help": "Uses your Claude Code sign-in. If a run says you are not logged in, run `claude` once in a terminal."}


# --------------------------------------------------------------------------- files

def agent_paths(scan_path: str) -> Tuple[str, str]:
    """(<scan>.agent.json, <scan>.agent/) next to the scan. Given the agent result itself, the same pair."""
    base = os.path.splitext(os.path.abspath(scan_path))[0]
    if base.endswith(".agent"):
        base = base[:-len(".agent")]
    return base + ".agent.json", base + ".agent"


def original_scan(scan_path: str) -> str:
    """The deterministic scan behind a path that may name its agent result."""
    base = os.path.splitext(os.path.abspath(scan_path))[0]
    if base.endswith(".agent") and os.path.isfile(base[:-len(".agent")] + ".json"):
        return base[:-len(".agent")] + ".json"
    return scan_path


def base_scan(scan_path: str) -> Tuple[Dict[str, Any], str]:
    """The scan the next task builds on: the agent result when there is one, so tasks add up, else the scan."""
    agent_json, _ = agent_paths(scan_path)
    src = agent_json if os.path.isfile(agent_json) else original_scan(scan_path)
    with open(src, encoding="utf-8") as f:
        data = json.load(f)
    if not isinstance(data, dict) or "findings" not in data:
        raise AgentError("%s is not an area scan result" % src)
    return data, src


def _skill_text() -> str:
    from .skill import source_dir

    root = source_dir()
    p = os.path.join(root, "skills", "area-logic-review", "SKILL.md") if root else ""
    if not p or not os.path.isfile(p):
        return ""
    with open(p, encoding="utf-8") as f:
        text = f.read()
    text = re.sub(r"\A---.*?---\s*", "", text, flags=re.S)           # front matter is for the skill loader
    m = re.search(r"^## Method.*", text, flags=re.S | re.M)
    return m.group(0) if m else text


def _copy_tree(src: str, dest: str, budget: List[int]) -> int:
    n = 0
    if os.path.isfile(src):
        size = os.path.getsize(src)
        if size <= budget[0]:
            os.makedirs(os.path.dirname(dest), exist_ok=True)
            shutil.copy2(src, dest)
            budget[0] -= size
            return 1
        return 0
    for root, dirs, files in os.walk(src):
        dirs[:] = [d for d in dirs if d not in (".git", "node_modules", "__pycache__", ".venv", "build", "dist")
                   or root != src]
        for name in files:
            p = os.path.join(root, name)
            if os.path.islink(p):
                continue
            size = os.path.getsize(p)
            if size > budget[0]:
                continue
            rel = os.path.relpath(p, src)
            d = os.path.join(dest, rel)
            os.makedirs(os.path.dirname(d), exist_ok=True)
            shutil.copy2(p, d)
            budget[0] -= size
            n += 1
    return n


def build_context(scan_path: str, task: str, out_dir: str, include_code: bool = False, code: Optional[str] = None,
                  lang: str = "en", source: Optional[str] = None, ids: Optional[List[str]] = None) -> Dict[str, Any]:
    """Write the folder an agent works in. Returns what it holds."""
    from . import pack

    if task not in agent_prompts.TASKS:
        raise AgentError("unknown task: %s (choose from %s)" % (task, ", ".join(agent_prompts.TASKS)))
    if task == "fix" and not source:
        raise AgentError("the fix task needs --source: the source repository to change")
    scan, scan_src = base_scan(scan_path)
    if os.path.isdir(out_dir):
        shutil.rmtree(out_dir)
    os.makedirs(out_dir)
    with open(os.path.join(out_dir, "scan.json"), "w", encoding="utf-8") as f:
        json.dump(scan, f, indent=2, ensure_ascii=False)
    for name, data in pack._reports(scan):
        p = os.path.join(out_dir, name)
        os.makedirs(os.path.dirname(p), exist_ok=True)
        with open(p, "wb") as f:
            f.write(data)
    copied = 0
    if include_code:
        budget = [MAX_COPY]
        for part, items in pack.sources(original_scan(scan_path), scan).items():
            if part not in CODE_PARTS:
                continue
            for name, disk in items:
                copied += _copy_tree(disk, os.path.join(out_dir, "code", name), budget)
        if code:
            if not os.path.exists(code):
                raise AgentError("code folder not found: %s" % code)
            copied += _copy_tree(os.path.abspath(code), os.path.join(out_dir, "code", "target",
                                 os.path.basename(code) if os.path.isfile(code) else ""), budget)
    has_code = copied > 0
    if task == "logic" and not has_code:
        raise AgentError("the logic review needs the code: allow sending it (--include-code), and give --code <folder> "
                         "for a JS folder or app source that the scan's own data does not hold")
    fix_ids = list(ids or [])
    if task == "fix" and not fix_ids:
        fix_ids = [f["id"] for f in scan.get("findings", []) if not f.get("inconclusive")
                   and f.get("severity") in ("critical", "high", "medium")]
    prompt = agent_prompts.build(task, scan, has_code, lang, _skill_text() if task == "logic" else "", fix_ids,
                                 source or "")
    with open(os.path.join(out_dir, "TASK.md"), "w", encoding="utf-8") as f:
        f.write(prompt)
    launcher = os.path.join(out_dir, "start-claude.command")
    work = os.path.abspath(source) if task == "fix" else os.path.abspath(out_dir)
    with open(launcher, "w", encoding="utf-8") as f:
        f.write("#!/bin/sh\n# Written by `area agent context`. Opens Claude Code on this task; you approve each tool use.\n"
                "cd %s || exit 1\nexec %s%s \"$(cat %s)\"\n" % (
                    _sh(work), _sh(find_claude() or "claude"),
                    " --add-dir %s" % _sh(os.path.abspath(out_dir)) if task == "fix" else "",
                    _sh(os.path.join(os.path.abspath(out_dir), "TASK.md"))))
    os.chmod(launcher, 0o755)
    return {"dir": os.path.abspath(out_dir), "task": task, "base": scan_src, "code_files": copied,
            "prompt": os.path.join(os.path.abspath(out_dir), "TASK.md"), "launcher": launcher,
            "fix_ids": fix_ids if task == "fix" else []}


def _sh(s: str) -> str:
    return "'" + s.replace("'", "'\\''") + "'"


# --------------------------------------------------------------------------- git (fix task)

def _git(repo: str, *args: str) -> str:
    out = subprocess.run(["git", "-C", repo] + list(args), capture_output=True, text=True, timeout=60)
    if out.returncode != 0:
        raise AgentError("git %s failed: %s" % (" ".join(args), (out.stderr or out.stdout).strip()[:300]))
    return out.stdout


def prepare_branch(repo: str) -> str:
    if not os.path.isdir(repo):
        raise AgentError("source folder not found: %s" % repo)
    try:
        _git(repo, "rev-parse", "--is-inside-work-tree")
    except AgentError:
        raise AgentError("%s is not a git repository; the fix task works on a new branch so you can review it" % repo)
    if _git(repo, "status", "--porcelain").strip():
        raise AgentError("%s has uncommitted changes. Commit or stash them first, so the fixes stay apart." % repo)
    branch = "area/claude-fix-" + time.strftime("%Y%m%d-%H%M%S")
    _git(repo, "switch", "-c", branch)
    return branch


# --------------------------------------------------------------------------- run

def claude_args(exe: str, task: str, model: str, budget: float, ctx: str) -> List[str]:
    tools = READ_TOOLS + (["Edit", "Write"] if task == "fix" else ["Write"])
    args = [exe, "-p", "--output-format", "stream-json", "--verbose", "--model", model,
            "--permission-mode", "dontAsk", "--allowedTools", ",".join(tools),
            "--disallowedTools", ",".join(BLOCKED_TOOLS), "--strict-mcp-config", "--safe-mode",
            "--no-session-persistence", "--max-budget-usd", "%.2f" % budget]
    if task == "fix":
        args += ["--add-dir", ctx]
    return args


def _describe(msg: Dict[str, Any]) -> List[str]:
    """Short lines for the progress log from one stream-json message. Unknown shapes give nothing."""
    out: List[str] = []
    if msg.get("type") == "assistant":
        for block in (msg.get("message") or {}).get("content") or []:
            if block.get("type") == "tool_use":
                inp = block.get("input") or {}
                what = inp.get("file_path") or inp.get("path") or inp.get("pattern") or ""
                out.append("%s %s" % (block.get("name", "tool"), os.path.basename(str(what)) if "/" in str(what)
                                      else str(what)[:80]))
            elif block.get("type") == "text" and str(block.get("text", "")).strip():
                out.append(str(block["text"]).strip().splitlines()[0][:200])
    return out


def run(scan_path: str, task: str, emit: Emit, include_code: bool = False, code: Optional[str] = None,
        lang: str = "en", source: Optional[str] = None, ids: Optional[List[str]] = None, model: str = DEFAULT_MODEL,
        budget: float = DEFAULT_BUDGET) -> Dict[str, Any]:
    """Run one task with Claude Code and import its result. `emit(event=..., text=...)` gets progress."""
    exe = find_claude()
    if not exe:
        raise AgentError("Claude Code (`claude`) was not found. Install it and sign in once, or set AREA_CLAUDE.")
    if budget <= 0:
        raise AgentError("--max-budget-usd must be above 0")
    agent_json, work = agent_paths(scan_path)
    ctx = os.path.join(work, task)
    info = build_context(scan_path, task, ctx, include_code, code, lang, source, ids)
    emit(event="info", text="context %s (%s)" % (ctx, "%d code file(s) shared" % info["code_files"]
                                                 if info["code_files"] else "masked scan and reports only"))
    branch = None
    if task == "fix":
        branch = prepare_branch(os.path.abspath(source or ""))
        emit(event="info", text="working on new branch %s in %s" % (branch, source))
    cwd = os.path.abspath(source) if task == "fix" else ctx
    args = claude_args(exe, task, model, budget, ctx)
    emit(event="info", text="starting Claude Code (%s, limit $%.2f, tools: read%s)" % (
        model, budget, ", edit" if task == "fix" else ", write the result file"))
    with open(info["prompt"], encoding="utf-8") as f:
        prompt = f.read()
    log_path = os.path.join(work, task + ".log")
    started = time.time()
    proc = subprocess.Popen(args, cwd=cwd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                            text=True, bufsize=1)

    def stop(signum: int, _frame: Any) -> None:
        if proc.poll() is None:
            proc.terminate()
        raise KeyboardInterrupt
    old = signal.signal(signal.SIGTERM, stop)
    result: Dict[str, Any] = {}
    try:
        assert proc.stdin is not None and proc.stdout is not None
        proc.stdin.write(prompt)
        proc.stdin.close()
        with open(log_path, "w", encoding="utf-8") as log:
            for line in proc.stdout:
                log.write(line)
                line = line.strip()
                if not line:
                    continue
                try:
                    msg = json.loads(line)
                except ValueError:
                    emit(event="agent", text=line[:200])
                    continue
                if msg.get("type") == "result":
                    result = msg
                for text in _describe(msg):
                    emit(event="agent", text=text)
        code_ = proc.wait()
        proc.stdout.close()
    except KeyboardInterrupt:
        proc.wait(timeout=30)
        raise AgentError("cancelled")
    finally:
        signal.signal(signal.SIGTERM, old)
    cost = result.get("total_cost_usd")
    if code_ != 0 or result.get("is_error"):
        why = str(result.get("result") or result.get("subtype") or "exit code %d" % code_)[:300]
        if "not logged in" in why.lower() or "/login" in why:
            raise AgentError("Claude Code is not signed in. Open Terminal, run `claude`, sign in with /login, then try "
                             "again.")
        raise AgentError("Claude Code stopped: %s (log: %s)" % (why, log_path))
    summary: Dict[str, Any] = {"task": task, "context": ctx, "log": log_path, "cost_usd": cost,
                               "seconds": round(time.time() - started, 1)}
    if task == "fix":
        repo = os.path.abspath(source or "")
        diff = _git(repo, "diff")
        changed = [l[3:] for l in _git(repo, "status", "--porcelain").splitlines() if l.strip()]
        diff_path = os.path.join(work, "fix.diff")
        with open(diff_path, "w", encoding="utf-8") as f:
            f.write(diff)
        fs = os.path.join(ctx, "fix-summary.md")
        summary.update({"branch": branch, "repo": repo, "changed": changed, "diff": diff_path,
                        "summary_md": fs if os.path.isfile(fs) else None})
        emit(event="info", text="%d file(s) changed on %s; nothing was committed" % (len(changed), branch))
        return summary
    out = os.path.join(ctx, OUTPUT)
    if not os.path.isfile(out):
        raise AgentError("Claude Code finished without writing %s (log: %s)" % (OUTPUT, log_path))
    imp = import_result(scan_path, out)
    summary.update(imp)
    md = os.path.join(ctx, "summary.md")
    if os.path.isfile(md):
        summary["summary_md"] = md
    return summary


def import_result(scan_path: str, findings_path: str) -> Dict[str, Any]:
    """Merge an agent's findings file into `<scan>.agent.json` through the import gate."""
    from .rea_import import import_rea

    scan, _ = base_scan(scan_path)
    try:
        with open(findings_path, encoding="utf-8") as f:
            payload = json.load(f)
    except (OSError, ValueError) as e:
        raise AgentError("cannot read %s: %s" % (findings_path, e))
    if not isinstance(payload, dict):
        raise AgentError("%s is not a findings object" % findings_path)
    try:
        merged, rep = import_rea(scan, payload)
    except ValueError as e:
        raise AgentError("%s was rejected: %s" % (findings_path, e))
    merged.setdefault("method", {})["agent"] = {"by": "claude-code", "imported": len(rep.added),
                                                "at": time.strftime("%Y-%m-%dT%H:%M:%S")}
    agent_json, _ = agent_paths(scan_path)
    with open(agent_json, "w", encoding="utf-8") as f:
        json.dump(merged, f, indent=2, ensure_ascii=False)
    return {"agent_scan": agent_json, "imported": len(rep.added), "rejected": [list(r) for r in rep.rejected],
            "confirmed": len(rep.confirmed), "refuted": len(rep.refuted), "context_verdicts": len(rep.context),
            "notes": rep.notes, "score": (merged.get("score") or {}).get("overall"),
            "grade": (merged.get("score") or {}).get("grade")}
