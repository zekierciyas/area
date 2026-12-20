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

/// Where the engine lives. A GUI app does not get the shell PATH, so the usual places are tried too.
fn engine() -> Option<PathBuf> {
    if let Ok(p) = std::env::var("AREA_BIN") {
        return Some(PathBuf::from(p));
    }
    let home = std::env::var("HOME").unwrap_or_default();
    let mut candidates = vec![PathBuf::from(&home).join(".local/bin/area")];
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
    let dir = std::env::temp_dir().join("area-app");
    std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    let out = dir.join(format!("scan-{stamp}.json"));

    let mut cmd = Command::new(bin);
    cmd.arg("scan")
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

    std::thread::spawn(move || {
        for line in BufReader::new(stderr).lines().map_while(Result::ok) {
            let _ = app.emit("area-event", line);
        }
        let code = child.wait().ok().and_then(|s| s.code()).unwrap_or(-1);
        if let Some(sess) = app.try_state::<Session>() {
            *sess.pid.lock().unwrap() = None;
        }
        let scan = std::fs::read_to_string(&out)
            .ok()
            .and_then(|t| serde_json::from_str(&t).ok());
        let _ = app.emit("area-done", Done { code, scan });
    });
    Ok(())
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
fn export_report(session: State<'_, Session>, format: String, audience: String) -> Result<String, String> {
    if !FORMATS.contains(&format.as_str()) || !AUDIENCES.contains(&audience.as_str()) {
        return Err("unknown format or audience".into());
    }
    let scan = session.scan_path.lock().unwrap().clone().ok_or("no scan yet")?;
    let home = std::env::var("HOME").map_err(|_| "no home folder")?;
    let dir = PathBuf::from(home).join("Downloads");
    let stamp = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
    let ext = if format == "sarif" { "sarif" } else { format.as_str() };
    let target = dir.join(format!("area-report-{stamp}.{ext}"));
    run_engine(&["report", &scan.to_string_lossy(), "-f", &format, "--audience", &audience,
                 "-o", &target.to_string_lossy()])?;
    Ok(target.to_string_lossy().into_owned())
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

pub fn run() {
    tauri::Builder::default()
        .manage(Session::default())
        .invoke_handler(tauri::generate_handler![
            engine_path, start_scan, cancel_scan, doctor, explain_finding, fix_finding, export_report,
            reveal, pick
        ])
        .run(tauri::generate_context!())
        .expect("error while running the app");
}
