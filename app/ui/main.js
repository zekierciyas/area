"use strict";
const { invoke } = window.__TAURI__.core;
const { listen } = window.__TAURI__.event;
const $ = (id) => document.getElementById(id);
const SEVERITIES = ["critical", "high", "medium", "low", "info"];
let busy = false;
let findings = [];
let selected = null;

function renderList() {
  const sev = $("sevFilter").value;
  const q = $("search").value.trim().toLowerCase();
  const rows = findings.filter((f) => (sev ? f.severity === sev : f.severity !== "info")
    && (!q || (f.id + " " + f.title).toLowerCase().includes(q)));
  $("top").replaceChildren(...rows.map((f) => {
    const li = document.createElement("li");
    li.tabIndex = 0;
    li.setAttribute("aria-selected", String(selected === f));
    const s = document.createElement("span");
    s.className = "sev " + f.severity;
    s.textContent = f.severity.toUpperCase();
    const t = document.createElement("span");
    t.textContent = f.id + "  " + f.title;
    li.append(s, t);
    const open = () => { selected = f; renderList(); showDetail(f); };
    li.addEventListener("click", open);
    li.addEventListener("keydown", (e) => { if (e.key === "Enter") open(); });
    return li;
  }));
}

function showDetail(f) {
  $("detail").hidden = false;
  $("dTitle").textContent = f.id + "  " + f.title;
  const ev = f.evidence || {};
  $("dWhere").textContent = (ev.file || "") + (ev.line ? ":" + ev.line : "") + "   confidence " +
    Math.round((f.confidence || 0) * 100) + "%";
  $("dEvidence").textContent = ev.snippet || "";
  $("dImpact").textContent = f.impact || "";
  $("dFix").textContent = (f.fix && f.fix.summary) ? "Fix: " + f.fix.summary : "";
  $("dText").hidden = true;
}

async function showText(cmd) {
  if (!selected) return;
  const box = $("dText");
  box.hidden = false;
  box.textContent = "...";
  try { box.textContent = await invoke(cmd, { id: selected.id }); } catch (e) { box.textContent = String(e); }
}

function show(name) {
  for (const id of ["start", "running", "result"]) $(id).hidden = id !== name;
}

function refresh() {
  $("go").disabled = busy || !$("target").value.trim() || !$("authorized").checked;
}

function addLog(text, cls) {
  const li = document.createElement("li");
  li.textContent = text;
  if (cls) li.className = cls;
  const log = $("log");
  log.appendChild(li);
  log.scrollTop = log.scrollHeight;
}

function onEvent(line) {
  let e;
  try { e = JSON.parse(line); } catch (_) { addLog(line); return; }   // the contract says every line is JSON
  if (e.event === "summary") return;
  addLog(e.text || e.event, e.event === "warn" || e.event === "error" ? e.event : "");
  if (e.event === "info" && /^target /.test(e.text || "")) $("runTitle").textContent = "Scanning " + e.text.slice(7);
}

function scoreText(s) {
  return s == null ? "not scored" : s;
}

function showResult(code, scan) {
  show("result");
  const banner = $("banner");
  banner.className = "";
  if (!scan) {
    banner.className = "error";
    banner.textContent = "The scan did not finish (exit code " + code + "). See the log above for the reason.";
    findings = [];
    $("reScore").textContent = $("depScore").textContent = "-";
    $("counts").textContent = "";
    $("top").replaceChildren();
    $("analysis").textContent = "";
    return;
  }
  if (code === 3) {
    banner.className = "warn";
    banner.textContent = "Incomplete: a REA step failed, so the result does not cover what that step checks.";
  } else {
    banner.textContent = "Scan finished.";
  }
  const s = scan.score || {};
  $("reScore").textContent = s.overall == null ? "not scored" : s.overall + " / 100  " + (s.grade || "");
  const dep = s.dependencies || {};
  $("depScore").textContent = dep.score != null ? dep.score + " / 100  " + (dep.grade || "")
    : dep.inconclusive ? "inconclusive" : "not assessed";
  const fs = scan.findings || [];
  const parts = SEVERITIES.map((sev) => [sev, fs.filter((f) => f.severity === sev).length]).filter((p) => p[1]);
  $("counts").textContent = fs.length ? fs.length + " finding(s): " + parts.map((p) => p[1] + " " + p[0]).join(", ") : "No findings.";
  findings = fs.filter((f) => !f.inconclusive);
  renderList();
  const m = scan.method || {};
  $("analysis").textContent = "Level: " + (m.level || "?") + ". " + (m.level === "quick"
    ? "Built-in static checks only. REA did not run, so this is not a full audit." : "REA ran.");
}

async function start() {
  $("startError").textContent = "";
  busy = true;
  refresh();
  $("log").replaceChildren();
  $("runTitle").textContent = "Scanning";
  selected = null;
  $("detail").hidden = true;
  $("exported").textContent = "";
  show("running");
  try {
    await invoke("start_scan", {
      target: $("target").value.trim(),
      level: $("level").value,
      authorized: $("authorized").checked,
      mapping: $("mapping").value.trim() || null,
    });
  } catch (err) {
    busy = false;
    show("start");
    $("startError").textContent = String(err);
    refresh();
  }
}

async function init() {
  await listen("area-event", (ev) => onEvent(ev.payload));
  await listen("area-done", (ev) => {
    busy = false;
    refresh();
    showResult(ev.payload.code, ev.payload.scan);
  });
  await listen("tauri://drag-drop", (ev) => {
    $("drop").classList.remove("over");
    const paths = (ev.payload && ev.payload.paths) || [];
    if (paths.length) { $("target").value = paths[0]; refresh(); }
  });
  await listen("tauri://drag-enter", () => $("drop").classList.add("over"));
  await listen("tauri://drag-leave", () => $("drop").classList.remove("over"));
  $("target").addEventListener("input", refresh);
  $("authorized").addEventListener("change", refresh);
  $("go").addEventListener("click", start);
  $("again").addEventListener("click", () => show("start"));
  $("sevFilter").addEventListener("change", renderList);
  $("search").addEventListener("input", renderList);
  $("explain").addEventListener("click", () => showText("explain_finding"));
  $("fixSteps").addEventListener("click", () => showText("fix_finding"));
  $("cancel").addEventListener("click", () => invoke("cancel_scan"));
  const pickInto = async (folder) => {
    const p = await invoke("pick", { folder });
    if (p) { $("target").value = p; refresh(); }
  };
  $("pickFile").addEventListener("click", () => pickInto(false));
  $("pickFolder").addEventListener("click", () => pickInto(true));
  $("doctor").addEventListener("click", async () => {
    $("doctorOut").textContent = "...";
    try { $("doctorOut").textContent = await invoke("doctor"); } catch (e) { $("doctorOut").textContent = String(e); }
  });
  $("export").addEventListener("click", async () => {
    const out = $("exported");
    out.textContent = "Writing...";
    try {
      const path = await invoke("export_report", { format: $("fmt").value, audience: $("aud").value });
      out.textContent = "Saved " + path + " ";
      const b = document.createElement("button");
      b.type = "button"; b.className = "ghost"; b.textContent = "Show in Finder";
      b.addEventListener("click", () => invoke("reveal", { path }));
      out.appendChild(b);
    } catch (e) { out.textContent = "Report failed: " + e; }
  });
  const bin = await invoke("engine_path");
  $("engine").textContent = bin ? "Engine: " + bin : "";
  if (!bin) $("startError").textContent = "The area command was not found. Run `python3 install.py` in the project folder.";
  refresh();
}

init();
