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
        if !history_id_ok(&id) { continue; }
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
    for ext in ["deep", "rea", "data", "site"] {
        let _ = std::fs::remove_dir_all(dir.join(format!("{base}.{ext}")));
    }
    std::fs::remove_file(dir.join(id)).map_err(|e| e.to_string())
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
            pack_options, export_pack, pick_save, reveal, pick, list_history, open_history, delete_history, set_engine, install_engine
        ])
        .run(tauri::generate_context!())
        .expect("error while running the app");
}
