//! The app has no analysis logic. It starts the `area` command line engine, forwards its JSON progress
//! events (see schemas/progress-events.md) to the window and hands back the scan JSON it wrote.

use std::io::{BufRead, BufReader};
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

use serde::Serialize;
use tauri::{AppHandle, Emitter, Manager, State};

const LEVELS: [&str; 3] = ["quick", "standard", "deep"];
const FORMATS: [&str; 6] = ["pdf", "html", "md", "docx", "json", "sarif"];
const AUDIENCES: [&str; 3] = ["developer", "executive", "reviewer"];

/// State of the running scan: its process id (to cancel it) and the scan file it writes.
#[derive(Default)]
struct Session {
    pid: Mutex<Option<u32>>,
    scan_path: Mutex<Option<PathBuf>>,
    agent_pid: Mutex<Option<u32>>,
}

fn run_engine(args: &[&str]) -> Result<String, String> {
    let bin = engine().ok_or("The area command was not found.")?;
    let out = Command::new(bin).args(args).output().map_err(|e| e.to_string())?;
    let mut text = String::from_utf8_lossy(&out.stdout).into_owned();
    text.push_str(&String::from_utf8_lossy(&out.stderr));
    if out.status.success() { Ok(text) } else { Err(text.trim().to_string()) }
}

fn rule_id_ok(id: &str) -> bool {
    !id.is_empty() && id.len() < 64 && id.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
}

#[derive(Serialize, Clone)]
struct Done {
    code: i32,
    scan: Option<serde_json::Value>,
}

fn home() -> String {
    std::env::var("HOME").unwrap_or_default()
}

/// The app's own folder (same place Tauri calls the app data directory on macOS).
fn support_dir() -> PathBuf {
    PathBuf::from(home()).join("Library/Application Support/dev.area.app")
}

/// Where the engine lives. A GUI app does not get the shell PATH, so the usual places are tried too.
fn engine() -> Option<PathBuf> {
    if let Ok(p) = std::env::var("AREA_BIN") {
        return Some(PathBuf::from(p));
    }
    if let Ok(saved) = std::fs::read_to_string(support_dir().join("engine.txt")) {
        let p = PathBuf::from(saved.trim());
        if p.is_file() {
            return Some(p);
        }
    }
    let mut candidates = vec![PathBuf::from(home()).join(".local/bin/area")];
    if let Ok(path) = std::env::var("PATH") {
        candidates.extend(path.split(':').map(|d| PathBuf::from(d).join("area")));
    }
    candidates.into_iter().find(|p| p.is_file())
}

#[tauri::command]
fn engine_path() -> Option<String> {
    engine().map(|p| p.to_string_lossy().into_owned())
}

/// Runs `area scan` and streams its stderr lines as `area-event`. Returns at once; `area-done` follows.
#[tauri::command]
fn start_scan(
    app: AppHandle,
    session: State<'_, Session>,
    target: String,
    level: String,
    authorized: bool,
    mapping: Option<String>,
) -> Result<(), String> {
    if !authorized {
        return Err("Confirm that you own the target or may test it.".into());
    }
    if !LEVELS.contains(&level.as_str()) {
        return Err(format!("unknown level: {level}"));
    }
    let bin = engine().ok_or("The area command was not found. Run `python3 install.py` in the project.")?;
    let stamp = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_millis()).unwrap_or(0);
    // one folder per scan: the engine writes its tool output (JADX, REA, site copy) next to the result file
    let dir = std::env::temp_dir().join("area-app").join(stamp.to_string());
    std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    let out = dir.join(format!("scan-{stamp}.json"));

    // a program started from the Finder runs in "/", which is read-only: give the engine a folder of its own
    let work = support_dir().join("work");
    std::fs::create_dir_all(&work).map_err(|e| e.to_string())?;
    let mut cmd = Command::new(bin);
    cmd.current_dir(&work).arg("scan")
        .arg(&target)
        .args(["--level", &level, "--authorized", "--progress", "json", "-o"])
        .arg(&out);
    if let Some(m) = mapping.filter(|m| !m.is_empty()) {
        cmd.args(["--mapping", &m]);
    }
    let mut child = cmd
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| e.to_string())?;
    let stderr = child.stderr.take().ok_or("no output from the engine")?;
    *session.pid.lock().unwrap() = Some(child.id());
    *session.scan_path.lock().unwrap() = Some(out.clone());
    let dir = dir.clone();

    std::thread::spawn(move || {
        for line in BufReader::new(stderr).lines().map_while(Result::ok) {
            let _ = app.emit("area-event", line);
        }
        let code = child.wait().ok().and_then(|s| s.code()).unwrap_or(-1);
        if let Some(sess) = app.try_state::<Session>() {
            *sess.pid.lock().unwrap() = None;
        }
        let mut saved = out.clone();
        if out.is_file() {
            let keep = support_dir().join("scans");
            if std::fs::create_dir_all(&keep).is_ok() {
                let dest = keep.join(format!("scan-{stamp}.json"));
                if std::fs::copy(&out, &dest).is_ok() {
                    saved = dest;
                    keep_scan_data(&dir, &keep, stamp);
                }
            }
        }
        if let Some(sess) = app.try_state::<Session>() {
            *sess.scan_path.lock().unwrap() = Some(saved.clone());
        }
        let scan = std::fs::read_to_string(&saved)
            .ok()
            .and_then(|t| serde_json::from_str(&t).ok());
        let _ = app.emit("area-done", Done { code, scan });
    });
    Ok(())
}

/// Moves what the engine wrote next to the result (decompiled code, REA output, the site copy) beside the saved scan,
/// so that a report or an analysis pack can be made from it later.
fn keep_scan_data(from: &std::path::Path, keep: &std::path::Path, stamp: u128) {
    let Ok(entries) = std::fs::read_dir(from) else { return };
    let prefix = format!("scan-{stamp}.");
    for e in entries.flatten() {
        let name = e.file_name().to_string_lossy().into_owned();
        if !e.path().is_dir() { continue; }
        let dest = if name.starts_with(&prefix) {
            keep.join(&name)                                           // scan-<stamp>.deep / .rea / .data
        } else if name.ends_with(".web") {
            let site = keep.join(format!("scan-{stamp}.site"));        // the downloaded copy of a website
            let _ = std::fs::create_dir_all(&site);
            site.join(&name)
        } else { continue };
        if std::fs::rename(e.path(), &dest).is_err() {
            let _ = Command::new("mv").arg(e.path()).arg(&dest).status();
        }
    }
    let _ = std::fs::remove_dir_all(from);
}

/// Stops the running scan (SIGTERM). The engine then ends and `area-done` reports it.
#[tauri::command]
fn cancel_scan(session: State<'_, Session>) -> Result<(), String> {
    match session.pid.lock().unwrap().take() {
        Some(pid) => Command::new("kill").arg(pid.to_string()).status().map(|_| ()).map_err(|e| e.to_string()),
        None => Ok(()),
    }
}

/// Plain text of `area doctor`: what works on this machine.
#[tauri::command]
fn doctor() -> Result<String, String> {
    run_engine(&["doctor"])
}

#[tauri::command]
fn explain_finding(id: String) -> Result<String, String> {
    if !rule_id_ok(&id) { return Err("bad id".into()); }
    run_engine(&["explain", &id])
}

#[tauri::command]
fn fix_finding(session: State<'_, Session>, id: String) -> Result<String, String> {
    if !rule_id_ok(&id) { return Err("bad id".into()); }
    let path = session.scan_path.lock().unwrap().clone().ok_or("no scan yet")?;
    run_engine(&["fix", &path.to_string_lossy(), &id])
}

/// Writes a report next to the user's downloads and returns its path.
#[tauri::command]
fn export_report(session: State<'_, Session>, format: String, audience: String, dest: String) -> Result<String, String> {
    if !FORMATS.contains(&format.as_str()) || !AUDIENCES.contains(&audience.as_str()) {
        return Err("unknown format or audience".into());
    }
    let scan = session.scan_path.lock().unwrap().clone().ok_or("no scan yet")?;
    let target = PathBuf::from(&dest);
    if !target.is_absolute() { return Err("choose a full path".into()); }
    run_engine(&["report", &scan.to_string_lossy(), "-f", &format, "--audience", &audience,
                 "-o", &target.to_string_lossy()])?;
    Ok(target.to_string_lossy().into_owned())
}

/// What the open scan can put in an analysis pack (JSON from `area pack --list`).
#[tauri::command]
fn pack_options(session: State<'_, Session>) -> Result<serde_json::Value, String> {
    let scan = session.scan_path.lock().unwrap().clone().ok_or("no scan yet")?;
    let text = run_engine(&["pack", &scan.to_string_lossy(), "--list"])?;
    serde_json::from_str(&text).map_err(|e| e.to_string())
}

/// Saves the analysis pack (reports, evidence, decompiled code, pseudo code, site copy) to `dest`: a .zip or a new folder.
#[tauri::command]
fn export_pack(session: State<'_, Session>, parts: Vec<String>, dest: String) -> Result<String, String> {
    const OK: [&str; 6] = ["report", "evidence", "sources", "pseudocode", "binaries", "site"];
    if parts.is_empty() || parts.iter().any(|p| !OK.contains(&p.as_str())) {
        return Err("choose what to save".into());
    }
    let scan = session.scan_path.lock().unwrap().clone().ok_or("no scan yet")?;
    if !PathBuf::from(&dest).is_absolute() { return Err("choose a full path".into()); }
    run_engine(&["pack", &scan.to_string_lossy(), "-o", &dest, "--parts", &parts.join(",")])?;
    Ok(dest)
}

/// Save dialog (macOS). Returns None when cancelled.
#[tauri::command]
fn pick_save(name: String, prompt: String) -> Option<String> {
    let clean = |s: &str| s.chars().filter(|c| c.is_alphanumeric() || " ._-".contains(*c)).collect::<String>();
    let script = format!(
        "POSIX path of (choose file name with prompt \"{}\" default name \"{}\")", clean(&prompt), clean(&name));
    let out = Command::new("osascript").args(["-e", &script]).output().ok()?;
    if !out.status.success() { return None; }
    let p = String::from_utf8_lossy(&out.stdout).trim().to_string();
    if p.is_empty() { None } else { Some(p) }
}

#[tauri::command]
fn reveal(path: String) -> Result<(), String> {
    Command::new("open").args(["-R", &path]).status().map(|_| ()).map_err(|e| e.to_string())
}

/// Native file or folder picker through the system (macOS). Returns None when cancelled.
#[tauri::command]
fn pick(folder: bool) -> Option<String> {
    let script = if folder { "POSIX path of (choose folder)" } else { "POSIX path of (choose file)" };
    let out = Command::new("osascript").args(["-e", script]).output().ok()?;
    if !out.status.success() { return None; }
    let p = String::from_utf8_lossy(&out.stdout).trim().trim_end_matches('/').to_string();
    if p.is_empty() { None } else { Some(p) }
}


#[derive(Serialize)]
struct HistoryItem {
    id: String,
    time: u64,
    name: String,
    level: String,
    overall: Option<i64>,
    grade: String,
    findings: usize,
    agent: bool,
}

fn history_id_ok(id: &str) -> bool {
    id.starts_with("scan-") && id.ends_with(".json")
        && id.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '.')
}

/// Earlier scans the app saved, newest first.
#[tauri::command]
fn list_history() -> Vec<HistoryItem> {
    let dir = support_dir().join("scans");
    let mut items = Vec::new();
    let Ok(rd) = std::fs::read_dir(&dir) else { return items };
    for e in rd.flatten() {
        let id = e.file_name().to_string_lossy().into_owned();
        if !history_id_ok(&id) || id.ends_with(".agent.json") { continue; }
        let agent = dir.join(id.replace(".json", ".agent.json")).is_file();
        let Ok(text) = std::fs::read_to_string(e.path()) else { continue };
        let Ok(v) = serde_json::from_str::<serde_json::Value>(&text) else { continue };
        let time = e.metadata().and_then(|m| m.modified()).ok()
            .and_then(|t| t.duration_since(UNIX_EPOCH).ok()).map(|d| d.as_secs()).unwrap_or(0);
        items.push(HistoryItem {
            time,
            name: v["provenance"]["artifact_name"].as_str().unwrap_or("?").to_string(),
            level: v["method"]["level"].as_str().unwrap_or("?").to_string(),
            overall: v["score"]["overall"].as_i64(),
            grade: v["score"]["grade"].as_str().unwrap_or("").to_string(),
            findings: v["findings"].as_array().map(|a| a.len()).unwrap_or(0),
            agent,
            id,
        });
    }
    items.sort_by(|a, b| b.time.cmp(&a.time));
    items
}

/// Opens an earlier scan: later explain, fix and export calls then use it.
#[tauri::command]
fn open_history(session: State<'_, Session>, id: String) -> Result<serde_json::Value, String> {
    if !history_id_ok(&id) { return Err("bad id".into()); }
    let path = support_dir().join("scans").join(&id);
    let text = std::fs::read_to_string(&path).map_err(|e| e.to_string())?;
    let v = serde_json::from_str(&text).map_err(|e| e.to_string())?;
    *session.scan_path.lock().unwrap() = Some(path);
    Ok(v)
}

#[tauri::command]
fn delete_history(id: String) -> Result<(), String> {
    if !history_id_ok(&id) { return Err("bad id".into()); }
    let dir = support_dir().join("scans");
    let base = id.trim_end_matches(".json").to_string();
    for ext in ["deep", "rea", "data", "site", "agent"] {
        let _ = std::fs::remove_dir_all(dir.join(format!("{base}.{ext}")));
    }
    let _ = std::fs::remove_file(dir.join(format!("{base}.agent.json")));
    std::fs::remove_file(dir.join(id)).map_err(|e| e.to_string())
}

// ---------------------------------------------------------------- Claude (optional)
// The engine's `area agent` does the work (see src/area/agent.py): it runs the user's own Claude Code with only the
// tools a task needs and imports the result into `<scan>.agent.json`. The app only collects choices and shows progress.

const TASKS: [&str; 4] = ["logic", "triage", "report", "fix"];
const AGENT_LANGS: [&str; 2] = ["en", "tr"];

/// Stdout of an engine command whatever its exit code (`agent status` exits 1 when Claude Code is missing).
fn run_engine_stdout(args: &[&str]) -> Result<String, String> {
    let bin = engine().ok_or("The area command was not found.")?;
    let out = Command::new(bin).args(args).output().map_err(|e| e.to_string())?;
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

/// Every agent CLI and local model server the engine can see (`area agent list --json`).
#[tauri::command]
fn agent_list(endpoint: Option<String>) -> Result<serde_json::Value, String> {
    let mut args = vec!["agent".to_string(), "list".into(), "--json".into()];
    if let Some(ep) = endpoint.map(|s| s.trim().to_string()).filter(|s| !s.is_empty()) {
        // the engine refuses public addresses; here only the shape is checked
        if !(ep.starts_with("http://") || ep.starts_with("https://")) || ep.len() > 200 || ep.chars().any(|c| c.is_whitespace()) {
            return Err("The model server address must start with http:// or https://".into());
        }
        args.push("--endpoint".into());
        args.push(ep);
    }
    let refs: Vec<&str> = args.iter().map(|s| s.as_str()).collect();
    let text = run_engine_stdout(&refs)?;
    serde_json::from_str(&text).map_err(|e| format!("{e}: {text}"))
}

#[derive(serde::Deserialize)]
struct AgentOpts {
    agent: Option<String>,
    endpoint: Option<String>,
    task: String,
    include_code: bool,
    code: Option<String>,
    source: Option<String>,
    ids: Option<String>,
    lang: Option<String>,
    model: Option<String>,
    budget: Option<f64>,
}

fn agent_args(scan: &std::path::Path, o: &AgentOpts, action: &str) -> Result<Vec<String>, String> {
    if !TASKS.contains(&o.task.as_str()) { return Err(format!("unknown task: {}", o.task)); }
    let mut a: Vec<String> = vec!["agent".into(), action.into(), scan.to_string_lossy().into_owned(),
                                  "--task".into(), o.task.clone(), "--json".into()];
    if let Some(id) = o.agent.as_ref().filter(|s| !s.is_empty()) {
        if !(id.len() < 32 && id.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')) {
            return Err("bad agent id".into());
        }
        a.push("--agent".into()); a.push(id.clone());
    }
    if let Some(ep) = o.endpoint.as_ref().map(|s| s.trim().to_string()).filter(|s| !s.is_empty()) {
        // the engine refuses public addresses; here only the shape is checked
        if !(ep.starts_with("http://") || ep.starts_with("https://")) || ep.len() > 200 || ep.chars().any(|c| c.is_whitespace()) {
            return Err("The model server address must start with http:// or https://".into());
        }
        a.push("--endpoint".into()); a.push(ep);
    }
    if o.include_code { a.push("--include-code".into()); }
    let path_opt = |v: &Option<String>| v.as_ref().map(|s| s.trim().to_string()).filter(|s| !s.is_empty());
    if let Some(c) = path_opt(&o.code) {
        if !o.include_code { return Err("Allow sharing the code to send a code folder.".into()); }
        if !PathBuf::from(&c).is_absolute() { return Err("Choose the code folder with its full path.".into()); }
        a.push("--code".into()); a.push(c);
    }
    if let Some(src) = path_opt(&o.source) {
        if !PathBuf::from(&src).is_absolute() { return Err("Choose the source repository with its full path.".into()); }
        a.push("--source".into()); a.push(src);
    } else if o.task == "fix" {
        return Err("Choose the source repository to fix (a git checkout without uncommitted changes).".into());
    }
    if let Some(ids) = path_opt(&o.ids) {
        if !ids.split(',').all(|i| rule_id_ok(i.trim())) { return Err("bad finding id".into()); }
        a.push("--ids".into()); a.push(ids);
    }
    if let Some(l) = o.lang.as_ref().filter(|l| AGENT_LANGS.contains(&l.as_str())) {
        a.push("--lang".into()); a.push(l.clone());
    }
    if let Some(m) = o.model.as_ref().filter(|m| !m.is_empty()) {
        if m.len() > 120 || !m.chars().all(|c| c.is_ascii_alphanumeric() || "-._:/@".contains(c)) {
            return Err("bad model name".into());
        }
        a.push("--model".into()); a.push(m.clone());
    }
    if let Some(b) = o.budget {
        if !(b > 0.0 && b <= 100.0) { return Err("The spending limit must be between 0 and 100 dollars.".into()); }
        a.push("--max-budget-usd".into()); a.push(format!("{b:.2}"));
    }
    Ok(a)
}

#[derive(Serialize, Clone)]
struct AgentDone {
    code: i32,
    result: Option<serde_json::Value>,
    error: String,
}

/// Runs `area agent run` on the open scan. Progress goes to `agent-event`, the end to `agent-done`.
#[tauri::command]
fn start_agent(app: AppHandle, session: State<'_, Session>, opts: AgentOpts, authorized: bool) -> Result<(), String> {
    if !authorized { return Err("Confirm that you own the target or may test it.".into()); }
    if session.agent_pid.lock().unwrap().is_some() { return Err("Claude is already working on this scan.".into()); }
    let scan = session.scan_path.lock().unwrap().clone().ok_or("no scan yet")?;
    let mut args = agent_args(&scan, &opts, "run")?;
    args.extend(["--authorized".to_string(), "--progress".to_string(), "json".to_string()]);
    let bin = engine().ok_or("The area command was not found.")?;
    let work = support_dir().join("work");
    std::fs::create_dir_all(&work).map_err(|e| e.to_string())?;
    let mut child = Command::new(bin).current_dir(&work).args(&args)
        .stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped())
        .spawn().map_err(|e| e.to_string())?;
    *session.agent_pid.lock().unwrap() = Some(child.id());
    let stderr = child.stderr.take().ok_or("no output from the engine")?;
    let stdout = child.stdout.take().ok_or("no output from the engine")?;
    std::thread::spawn(move || {
        let reader = std::thread::spawn(move || {
            let mut s = String::new();
            let _ = std::io::Read::read_to_string(&mut BufReader::new(stdout), &mut s);
            s
        });
        let mut last_error = String::new();
        for line in BufReader::new(stderr).lines().map_while(Result::ok) {
            if line.starts_with("error:") { last_error = line.trim_start_matches("error:").trim().to_string(); }
            let _ = app.emit("agent-event", line);
        }
        let code = child.wait().ok().and_then(|s| s.code()).unwrap_or(-1);
        let out = reader.join().unwrap_or_default();
        if let Some(sess) = app.try_state::<Session>() { *sess.agent_pid.lock().unwrap() = None; }
        let result = serde_json::from_str(out.trim()).ok();
        let _ = app.emit("agent-done", AgentDone { code, result, error: last_error });
    });
    Ok(())
}

#[tauri::command]
fn cancel_agent(session: State<'_, Session>) -> Result<(), String> {
    match *session.agent_pid.lock().unwrap() {
        Some(pid) => Command::new("kill").arg(pid.to_string()).status().map(|_| ()).map_err(|e| e.to_string()),
        None => Ok(()),
    }
}

/// Writes the task folder (TASK.md, masked scan and reports, code if allowed, start-claude.command) and returns
/// what `area agent context --json` printed.
#[tauri::command]
fn agent_context(session: State<'_, Session>, opts: AgentOpts) -> Result<serde_json::Value, String> {
    let scan = session.scan_path.lock().unwrap().clone().ok_or("no scan yet")?;
    let args = agent_args(&scan, &opts, "context")?;
    let refs: Vec<&str> = args.iter().map(|s| s.as_str()).collect();
    let text = run_engine(&refs)?;
    serde_json::from_str(&text).map_err(|e| format!("{e}: {text}"))
}

/// Only files under the app's own folder are opened or read for the window.
fn inside_support(path: &str) -> Result<PathBuf, String> {
    let p = std::fs::canonicalize(path).map_err(|e| e.to_string())?;
    let root = std::fs::canonicalize(support_dir()).map_err(|e| e.to_string())?;
    if p.starts_with(&root) { Ok(p) } else { Err("not a file of this app".into()) }
}

/// Opens Claude Code in Terminal on a task folder (the `start-claude.command` the engine wrote).
#[tauri::command]
fn open_in_claude(launcher: String) -> Result<(), String> {
    let p = inside_support(&launcher)?;
    if p.file_name().and_then(|n| n.to_str()) != Some("start-claude.command") { return Err("not a launcher".into()); }
    Command::new("open").args(["-a", "Terminal"]).arg(&p).status().map(|_| ()).map_err(|e| e.to_string())
}

/// Text of a file the agent wrote (summary, fix summary, diff), at most 2 MB.
#[tauri::command]
fn read_agent_file(path: String) -> Result<String, String> {
    let p = inside_support(&path)?;
    let meta = std::fs::metadata(&p).map_err(|e| e.to_string())?;
    if meta.len() > 2 << 20 { return Err("file too large to show".into()); }
    std::fs::read_to_string(&p).map_err(|e| e.to_string())
}

#[tauri::command]
fn copy_text(text: String) -> Result<(), String> {
    use std::io::Write;
    let mut child = Command::new("pbcopy").stdin(Stdio::piped()).spawn().map_err(|e| e.to_string())?;
    child.stdin.take().ok_or("no clipboard")?.write_all(text.as_bytes()).map_err(|e| e.to_string())?;
    child.wait().map(|_| ()).map_err(|e| e.to_string())
}

fn agent_json_for(scan: &std::path::Path) -> PathBuf {
    let s = scan.to_string_lossy();
    let base = s.trim_end_matches(".json").trim_end_matches(".agent");
    PathBuf::from(format!("{base}.agent.json"))
}

fn plain_scan_for(scan: &std::path::Path) -> PathBuf {
    let s = scan.to_string_lossy();
    PathBuf::from(format!("{}.json", s.trim_end_matches(".json").trim_end_matches(".agent")))
}

/// Switches the open scan to its Claude result (`with_agent` true) or back to the plain scan.
#[tauri::command]
fn open_scan_variant(session: State<'_, Session>, with_agent: bool) -> Result<serde_json::Value, String> {
    let cur = session.scan_path.lock().unwrap().clone().ok_or("no scan yet")?;
    let path = if with_agent { agent_json_for(&cur) } else { plain_scan_for(&cur) };
    let text = std::fs::read_to_string(&path).map_err(|e| e.to_string())?;
    let v = serde_json::from_str(&text).map_err(|e| e.to_string())?;
    *session.scan_path.lock().unwrap() = Some(path);
    Ok(v)
}

/// Whether the open scan has a Claude result next to it.
#[tauri::command]
fn has_agent_result(session: State<'_, Session>) -> bool {
    session.scan_path.lock().unwrap().as_ref().map(|p| agent_json_for(p).is_file()).unwrap_or(false)
}

const REPO_URL: &str = "https://github.com/zekierciyas/area.git";

/// Remembers an existing `area` command (for example one built from a checkout).
#[tauri::command]
fn set_engine(path: String) -> Result<String, String> {
    let p = PathBuf::from(path.trim());
    if !p.is_file() { return Err("That file does not exist.".into()); }
    std::fs::create_dir_all(support_dir()).map_err(|e| e.to_string())?;
    std::fs::write(support_dir().join("engine.txt"), p.to_string_lossy().as_bytes()).map_err(|e| e.to_string())?;
    Ok(p.to_string_lossy().into_owned())
}

/// First run: clones the project from GitHub into `dir` and runs its installer. Output goes to `install-event`,
/// the end to `install-done` with `ok` and a message. The address is fixed, never taken from the window.
#[tauri::command]
fn install_engine(app: AppHandle, dir: String) -> Result<(), String> {
    let base = PathBuf::from(dir.trim());
    if !base.is_dir() { return Err("Choose an existing folder.".into()); }
    let target = base.join("area");
    if target.exists() { return Err(format!("{} already exists. Pick another folder or use that checkout.", target.display())); }
    std::thread::spawn(move || {
        let say = |line: String| { let _ = app.emit("install-event", line); };
        let run = |prog: &str, args: &[&str], cwd: &PathBuf| -> bool {
            say(format!("$ {} {}", prog, args.join(" ")));
            let child = Command::new(prog).args(args).current_dir(cwd)
                .env("GIT_TERMINAL_PROMPT", "0")
                .stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn();
            let Ok(mut child) = child else { say(format!("cannot start {prog}")); return false };
            let out = child.stdout.take();
            let err = child.stderr.take();
            let a = app.clone();
            let t1 = std::thread::spawn(move || {
                if let Some(o) = out { for l in BufReader::new(o).lines().map_while(Result::ok) { let _ = a.emit("install-event", l); } }
            });
            let a = app.clone();
            let t2 = std::thread::spawn(move || {
                if let Some(o) = err { for l in BufReader::new(o).lines().map_while(Result::ok) { let _ = a.emit("install-event", l); } }
            });
            let ok = child.wait().map(|s| s.success()).unwrap_or(false);
            let _ = t1.join();
            let _ = t2.join();
            ok
        };
        let done = |ok: bool, msg: String| { let _ = app.emit("install-done", serde_json::json!({"ok": ok, "message": msg})); };
        if !run("git", &["clone", "--depth", "1", REPO_URL, "area"], &base) {
            return done(false, "The download failed. If the repository is not public yet, clone it by hand or choose an existing checkout.".into());
        }
        if !run("python3", &["install.py", "--no-skill", "--no-anim", "--yes"], &target) {
            return done(false, "The installer failed. See the log above.".into());
        }
        match engine() {
            Some(p) => done(true, format!("Installed: {}", p.display())),
            None => done(false, "Installed, but the area command was not found in ~/.local/bin.".into()),
        }
    });
    Ok(())
}

pub fn run() {
    tauri::Builder::default()
        .manage(Session::default())
        .invoke_handler(tauri::generate_handler![
            engine_path, start_scan, cancel_scan, doctor, explain_finding, fix_finding, export_report,
            pack_options, export_pack, pick_save, reveal, pick, list_history, open_history, delete_history, set_engine, install_engine,
            agent_list, start_agent, cancel_agent, agent_context, open_in_claude, read_agent_file, copy_text,
            open_scan_variant, has_agent_result
        ])
        .run(tauri::generate_context!())
        .expect("error while running the app");
}
