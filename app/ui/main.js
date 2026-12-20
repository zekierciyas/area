"use strict";
const { invoke } = window.__TAURI__.core;
const { listen } = window.__TAURI__.event;
const $ = (id) => document.getElementById(id);
const SEVERITIES = ["critical", "high", "medium", "low", "info"];
const GRADE_COLOR = { A: "#1fb373", B: "#1fb373", C: "#e39e0d", D: "#e04559", F: "#e04559" };
const SVG = "http://www.w3.org/2000/svg";

let busy = false;
let engineOk = false;
let findings = [];
let selected = null;
let installing = false;
let lastError = "";

/* ---------- views ---------- */
function setView(name) {
  for (const v of document.querySelectorAll(".view")) v.hidden = v.id !== name;
  const nav = { scan: "navScan", running: "navScan", result: "navScan", history: "navHistory", setup: "navSetup" }[name];
  for (const b of document.querySelectorAll(".nav")) b.removeAttribute("aria-current");
  if (nav) $(nav).setAttribute("aria-current", "page");
  if (name === "history") loadHistory();
}

function refresh() {
  const t = $("target").value.trim();
  $("go").disabled = busy || !engineOk || !t || !$("authorized").checked;
  $("webNote").hidden = !/^https?:\/\//i.test(t);
  $("drop").querySelector(".big").textContent = /^https?:\/\//i.test(t) ? "Scan this website" : "Drop an app here";
}

function level() {
  return document.querySelector("input[name=level]:checked").value;
}

/* ---------- log ---------- */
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
  try { e = JSON.parse(line); } catch (_) { addLog(line); lastError = line; return; }    // the contract says every line is JSON
  if (e.event === "error") lastError = e.text || "";
  if (e.event === "summary") return;
  addLog(e.text || e.event, e.event === "warn" || e.event === "error" ? e.event : "");
  if (e.event === "info" && /^target /.test(e.text || "")) $("runTitle").textContent = "Scanning " + e.text.slice(7);
}

/* ---------- score rings ---------- */
function ring(box, score, grade) {
  const size = 104, r = 42, c = 2 * Math.PI * r;
  const svg = document.createElementNS(SVG, "svg");
  svg.setAttribute("width", size);
  svg.setAttribute("height", size);
  svg.setAttribute("viewBox", "0 0 " + size + " " + size);
  svg.setAttribute("role", "img");
  svg.setAttribute("aria-label", score == null ? "not scored" : score + " out of 100, grade " + grade);
  const mk = (tag, attrs) => {
    const el = document.createElementNS(SVG, tag);
    for (const k in attrs) el.setAttribute(k, attrs[k]);
    return el;
  };
  svg.appendChild(mk("circle", { cx: 52, cy: 52, r, fill: "none", stroke: "#26354f", "stroke-width": 8 }));
  if (score != null) {
    svg.appendChild(mk("circle", {
      cx: 52, cy: 52, r, fill: "none", stroke: GRADE_COLOR[grade] || "#808c9e", "stroke-width": 8, "stroke-linecap": "round",
      "stroke-dasharray": (c * score / 100) + " " + c, transform: "rotate(-90 52 52)",
    }));
  }
  const t = mk("text", { x: 52, y: 55, "text-anchor": "middle", class: "ring-text" });
  t.textContent = score == null ? "-" : String(score);
  svg.appendChild(t);
  const g = mk("text", { x: 52, y: 72, "text-anchor": "middle", class: "ring-grade" });
  g.textContent = score == null ? "" : grade || "";
  svg.appendChild(g);
  box.replaceChildren(svg);
}

/* ---------- result ---------- */
function renderList() {
  const sev = $("sevFilter").value;
  const q = $("search").value.trim().toLowerCase();
  const rows = findings.filter((f) => (sev ? f.severity === sev : f.severity !== "info")
    && (!q || (f.id + " " + f.title).toLowerCase().includes(q)));
  if (!rows.length) {
    const li = document.createElement("li");
    li.textContent = findings.length ? "No findings match." : "No findings.";
    li.style.cursor = "default";
    $("top").replaceChildren(li);
    return;
  }
  $("top").replaceChildren(...rows.map((f) => {
    const li = document.createElement("li");
    li.tabIndex = 0;
    li.className = f.severity;
    li.setAttribute("aria-selected", String(selected === f));
    const s = document.createElement("span");
    s.className = "sev " + f.severity;
    s.textContent = f.severity.toUpperCase();
    const t = document.createElement("span");
    const id = document.createElement("span");
    id.className = "fid";
    id.textContent = f.id;
    t.append(id, document.createTextNode(f.title));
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

function showResult(code, scan) {
  setView("result");
  selected = null;
  $("detail").hidden = true;
  $("exported").textContent = "";
  const banner = $("banner");
  banner.className = "";
  banner.hidden = false;
  if (!scan) {
    banner.className = "error";
    banner.textContent = "The scan did not finish (exit code " + code + ")." + (lastError ? " " + lastError : " See the log for the reason.");
    findings = [];
    $("resName").textContent = "No result";
    $("resMeta").textContent = "";
    $("chips").replaceChildren();
    ring($("reRing"), null);
    ring($("depRing"), null);
    $("top").replaceChildren();
    $("analysis").textContent = "";
    return;
  }
  if (code === 3) {
    banner.className = "warn";
    banner.textContent = "Incomplete: a REA step failed or the code analysis ran out of time, so the result does not cover what that step checks.";
  } else {
    banner.hidden = true;
  }
  const prov = scan.provenance || {};
  const m = scan.method || {};
  $("resName").textContent = prov.artifact_name || "Scan";
  $("resMeta").textContent = [prov.kind, m.level && (m.level + " level"), prov.scan_timestamp && prov.scan_timestamp.slice(0, 10)]
    .filter(Boolean).join("  ·  ");
  const s = scan.score || {};
  ring($("reRing"), s.overall, s.grade);
  const dep = s.dependencies || {};
  ring($("depRing"), dep.score, dep.grade);
  const fs = scan.findings || [];
  findings = fs.filter((f) => !f.inconclusive);
  const chips = [];
  for (const sev of SEVERITIES) {
    const n = fs.filter((f) => f.severity === sev).length;
    if (!n) continue;
    const c = document.createElement("span");
    c.className = "chip " + sev;
    c.textContent = n + " " + sev;
    chips.push(c);
  }
  if (!chips.length) {
    const c = document.createElement("span");
    c.className = "chip none";
    c.textContent = "No findings";
    chips.push(c);
  }
  $("chips").replaceChildren(...chips);
  $("analysis").textContent = (dep.score == null ? "Dependency risk: " + (dep.inconclusive ? "inconclusive" : "not assessed") + ". " : "") +
    (m.level === "quick" ? "Quick level: built-in static checks only, REA did not run, so this is not a full audit." :
      "REA ran" + (m.rea && m.rea.version ? " (version " + m.rea.version + ")" : "") + ".");
  renderList();
  loadPackOptions();
}

/* ---------- saving ---------- */
function baseName() {
  return ($("resName").textContent || "area").replace(/[^A-Za-z0-9._-]+/g, "_");
}

function showSaved(out, path) {
  out.textContent = "Saved " + path + " ";
  const b = document.createElement("button");
  b.type = "button"; b.className = "ghost"; b.textContent = "Show in Finder";
  b.addEventListener("click", () => invoke("reveal", { path }));
  out.appendChild(b);
}

function formatBytes(n) {
  return n > 1048576 ? (n / 1048576).toFixed(1) + " MB" : Math.max(1, Math.round(n / 1024)) + " KB";
}

async function loadPackOptions() {
  const box = $("packParts");
  box.replaceChildren();
  $("packed").textContent = "";
  let opts = {};
  try { opts = await invoke("pack_options"); } catch (e) { box.textContent = String(e); return; }
  for (const [key, o] of Object.entries(opts)) {
    const label = document.createElement("label");
    label.className = "check small";
    const cb = document.createElement("input");
    cb.type = "checkbox"; cb.value = key; cb.checked = !!o.default;
    cb.addEventListener("change", warnUnmasked);
    const t = document.createElement("span");
    t.textContent = o.label + "  (" + o.files + " file" + (o.files === 1 ? "" : "s") + (o.bytes ? ", " + formatBytes(o.bytes) : "") + ")";
    label.append(cb, t);
    box.appendChild(label);
  }
  warnUnmasked();
}

function warnUnmasked() {
  const risky = ["sources", "pseudocode", "binaries", "site"];
  $("packWarn").hidden = ![...document.querySelectorAll("#packParts input:checked")].some((i) => risky.includes(i.value));
}

/* ---------- scan ---------- */
async function start() {
  $("startError").textContent = "";
  busy = true;
  refresh();
  $("log").replaceChildren();
  lastError = "";
  $("runTitle").textContent = "Scanning";
  setView("running");
  try {
    await invoke("start_scan", {
      target: $("target").value.trim(),
      level: level(),
      authorized: $("authorized").checked,
      mapping: $("mapping").value.trim() || null,
    });
  } catch (err) {
    busy = false;
    setView("scan");
    $("startError").textContent = String(err);
    refresh();
  }
}

/* ---------- history ---------- */
function fmtTime(sec) {
  return sec ? new Date(sec * 1000).toLocaleString() : "";
}

async function loadHistory() {
  const items = await invoke("list_history");
  $("histEmpty").hidden = items.length > 0;
  $("histList").replaceChildren(...items.map((it) => {
    const li = document.createElement("li");
    li.tabIndex = 0;
    const g = document.createElement("span");
    g.className = "grade";
    g.style.background = GRADE_COLOR[it.grade] || "#808c9e";
    g.textContent = it.overall == null ? "-" : it.grade;
    const mid = document.createElement("span");
    const name = document.createElement("span");
    name.className = "name";
    name.textContent = it.name;
    const meta = document.createElement("span");
    meta.className = "muted";
    meta.style.display = "block";
    meta.textContent = it.level + " level  ·  " + it.findings + " finding(s)  ·  " + fmtTime(it.time);
    mid.append(name, meta);
    const score = document.createElement("span");
    score.textContent = it.overall == null ? "not scored" : it.overall + " / 100";
    const del = document.createElement("button");
    del.type = "button";
    del.className = "ghost";
    del.textContent = "Delete";
    del.addEventListener("click", async (e) => {
      e.stopPropagation();
      await invoke("delete_history", { id: it.id });
      loadHistory();
    });
    li.append(g, mid, score, del);
    const open = async () => {
      try { showResult(0, await invoke("open_history", { id: it.id })); } catch (e) { alert(String(e)); }
    };
    li.addEventListener("click", open);
    li.addEventListener("keydown", (e) => { if (e.key === "Enter") open(); });
    return li;
  }));
}

/* ---------- setup / engine ---------- */
async function checkEngine() {
  const bin = await invoke("engine_path");
  engineOk = !!bin;
  $("dot").className = "dot " + (bin ? "ok" : "bad");
  $("engineText").textContent = bin ? bin : "Engine not installed";
  $("installCard").hidden = !!bin && !installing;
  refresh();
  return bin;
}

function addInstallLog(line) {
  const box = $("installLog");
  box.hidden = false;
  box.textContent += line + "\n";
  box.scrollTop = box.scrollHeight;
}

/* ---------- init ---------- */
async function init() {
  await listen("area-event", (ev) => onEvent(ev.payload));
  await listen("area-done", (ev) => {
    busy = false;
    refresh();
    showResult(ev.payload.code, ev.payload.scan);
  });
  await listen("install-event", (ev) => addInstallLog(ev.payload));
  await listen("install-done", async (ev) => {
    installing = false;
    $("install").disabled = false;
    $("installMsg").style.color = ev.payload.ok ? "var(--good)" : "";
    $("installMsg").textContent = ev.payload.message;
    await checkEngine();
  });
  await listen("tauri://drag-drop", (ev) => {
    $("drop").classList.remove("over");
    const paths = (ev.payload && ev.payload.paths) || [];
    if (paths.length) { $("target").value = paths[0]; refresh(); }
  });
  await listen("tauri://drag-enter", () => $("drop").classList.add("over"));
  await listen("tauri://drag-leave", () => $("drop").classList.remove("over"));

  for (const b of document.querySelectorAll(".nav")) {
    b.addEventListener("click", () => setView(b.dataset.view));
  }
  $("target").addEventListener("input", refresh);
  $("authorized").addEventListener("change", refresh);
  $("go").addEventListener("click", start);
  $("cancel").addEventListener("click", () => invoke("cancel_scan"));
  $("sevFilter").addEventListener("change", renderList);
  $("search").addEventListener("input", renderList);
  $("explain").addEventListener("click", () => showText("explain_finding"));
  $("fixSteps").addEventListener("click", () => showText("fix_finding"));
  const pickInto = async (folder, input) => {
    const p = await invoke("pick", { folder });
    if (p) { $(input).value = p; refresh(); }
  };
  $("pickFile").addEventListener("click", () => pickInto(false, "target"));
  $("pickFolder").addEventListener("click", () => pickInto(true, "target"));
  $("pickInstall").addEventListener("click", () => pickInto(true, "installDir"));
  $("doctor").addEventListener("click", async () => {
    const out = $("doctorOut");
    out.hidden = false;
    out.textContent = "...";
    try { out.textContent = await invoke("doctor"); } catch (e) { out.textContent = String(e); }
  });
  $("install").addEventListener("click", async () => {
    $("installMsg").textContent = "";
    $("installMsg").style.color = "";
    $("installLog").textContent = "";
    try {
      installing = true;
      $("install").disabled = true;
      await invoke("install_engine", { dir: $("installDir").value.trim() });
    } catch (e) {
      installing = false;
      $("install").disabled = false;
      $("installMsg").textContent = String(e);
    }
  });
  $("useEngine").addEventListener("click", async () => {
    try {
      await invoke("set_engine", { path: $("enginePath").value.trim() });
      $("installMsg").textContent = "";
      await checkEngine();
    } catch (e) { $("installMsg").textContent = String(e); }
  });
  $("export").addEventListener("click", async () => {
    const out = $("exported");
    const ext = $("fmt").value;
    const dest = await invoke("pick_save", { name: baseName() + "-report." + ext, prompt: "Save the report" });
    if (!dest) return;
    out.textContent = "Writing...";
    try {
      await invoke("export_report", { format: ext, audience: $("aud").value, dest });
      showSaved(out, dest);
    } catch (e) { out.textContent = "Report failed: " + e; }
  });
  $("packGo").addEventListener("click", async () => {
    const out = $("packed");
    const parts = [...document.querySelectorAll("#packParts input:checked")].map((i) => i.value);
    if (!parts.length) { out.textContent = "Choose at least one part."; return; }
    let dest;
    if ($("packKind").value === "zip") {
      dest = await invoke("pick_save", { name: baseName() + "-analysis-pack.zip", prompt: "Save the analysis pack" });
    } else {
      const dir = await invoke("pick", { folder: true });
      dest = dir && dir.replace(/\/$/, "") + "/" + baseName() + "-analysis-pack";
    }
    if (!dest) return;
    out.textContent = "Writing... large code folders can take a moment.";
    try {
      await invoke("export_pack", { parts, dest });
      showSaved(out, dest);
    } catch (e) { out.textContent = "Pack failed: " + e; }
  });

  const bin = await checkEngine();
  setView(bin ? "scan" : "setup");
  if (!bin) $("installMsg").textContent = "The area engine was not found. Install it to start scanning.";
}

init();
