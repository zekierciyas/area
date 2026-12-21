"use strict";
const { invoke } = window.__TAURI__.core;
const { listen } = window.__TAURI__.event;
const $ = (id) => document.getElementById(id);
const SEVERITIES = ["critical", "high", "medium", "low", "info"];
const GRADE_COLOR = { A: "#2bffa6", B: "#2bffa6", C: "#ffc53d", D: "#ff8a3d", F: "#ff3b6b" };
const SVG = "http://www.w3.org/2000/svg";

let busy = false;
let engineOk = false;
let findings = [];
let selected = null;
let installing = false;
let lastError = "";
let lastTarget = "";
let agentBusy = false;
let claude = { on: localStorage.getItem("area.claude") !== "0", available: false };
let viewingAgent = false;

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
  svg.appendChild(mk("circle", { cx: 52, cy: 52, r, fill: "none", stroke: "#152029", "stroke-width": 8 }));
  svg.appendChild(mk("circle", { cx: 52, cy: 52, r: r + 7, fill: "none", stroke: "#1e2c37", "stroke-width": 2,
    "stroke-dasharray": "1 5" }));
  if (score != null) {
    svg.appendChild(mk("circle", {
      cx: 52, cy: 52, r, fill: "none", stroke: GRADE_COLOR[grade] || "#7d8f9c", "stroke-width": 8, "stroke-linecap": "butt",
      class: "arc", style: "color:" + (GRADE_COLOR[grade] || "#7d8f9c"),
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
  refreshAgent(scan);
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

/* ---------- Agents and local models (optional) ---------- */
const TASK_DONE = { triage: "checked the findings", logic: "finished the logic review", report: "wrote the summary",
  fix: "made the fixes" };
const KIND_LABEL = { cli: "agent", custom: "custom agent", local: "local model", detected: "found, not set up" };
let agents = [];

function selectedAgent() { return agents.find((a) => a.id === $("agentWho").value) || null; }
function chosenAgent() { const a = selectedAgent(); return a && a.usable ? a : null; }
function claudeUsable() { return claude.on && !!chosenAgent(); }

const GROUPS = [
  ["Ready", (a) => a.usable],
  ["Agent CLIs, not installed", (a) => !a.usable && (a.kind === "cli" || a.kind === "custom")],
  ["Local models, not running", (a) => !a.usable && a.kind === "local"],
  ["Found, needs agents.json", (a) => !a.usable && a.kind === "detected"],
];

function stateText(a) {
  if (a.usable) return a.kind === "local" ? a.models.length + " model(s)" : "ready";
  return a.kind === "local" ? "not running" : a.kind === "detected" ? "needs setup" : "not installed";
}

/* every agent area knows, ready or not: the ones that are not ready say what to do */
function fillPicker(sel, keep) {
  sel.replaceChildren(...GROUPS.map(([label, test]) => {
    const g = document.createElement("optgroup");
    g.label = label;
    g.append(...agents.filter((a) => a.id !== "agents-json" && test(a)).map((a) => {
      const o = document.createElement("option");
      o.value = a.id;
      o.textContent = a.name + (a.usable && a.kind !== "local" ? "" : "  (" + stateText(a) + ")");
      return o;
    }));
    return g;
  }).filter((g) => g.children.length));
  if (agents.some((a) => a.id === keep)) sel.value = keep;
}

async function loadClaudeStatus() {
  const endpoint = localStorage.getItem("area.endpoint") || "";
  $("localEndpoint").value = endpoint;
  try { agents = await invoke("agent_list", { endpoint: endpoint || null }); }
  catch (e) { agents = []; $("claudeStatus").textContent = String(e); }
  claude.available = agents.some((a) => a.usable);
  $("agentList").replaceChildren(...agents.map((a) => {
    const li = document.createElement("li");
    const dot = document.createElement("span");
    dot.className = "dot " + (a.usable ? "ok" : a.available ? "" : "bad");
    const name = document.createElement("b");
    name.textContent = a.name;
    const meta = document.createElement("span");
    meta.className = "muted";
    meta.textContent = "  " + KIND_LABEL[a.kind] + " · " + stateText(a) + (a.version ? " · " + a.version : "");
    const why = document.createElement("div");
    why.className = "note";
    why.textContent = (a.tasks.length ? "Tasks: " + a.tasks.join(", ") + ". " : "") + a.limits;
    li.append(dot, name, meta, why);
    if (a.setup) {
      const how = document.createElement("div");
      how.className = "note setup";
      how.textContent = "To use it: " + a.setup;
      li.append(how);
    }
    return li;
  }));
  const ready = agents.filter((a) => a.usable).length;
  $("claudeStatus").textContent = ready + " of " + agents.filter((a) => a.id !== "agents-json").length +
    " ready. The others say what they need.";
  const saved = localStorage.getItem("area.agent");
  const keep = agents.some((a) => a.id === saved) ? saved : ((agents.find((a) => a.usable) || {}).id || "claude");
  fillPicker($("agentWho"), keep);
  fillPicker($("autoWho"), keep);
  $("scanClaude").hidden = !claude.on;
  onAgentChange();
}

async function connectLocal() {
  const ep = $("localEndpoint").value.trim();
  if (ep) localStorage.setItem("area.endpoint", ep); else localStorage.removeItem("area.endpoint");
  if (ep) localStorage.setItem("area.agent", "local");
  $("localStatus").textContent = ep ? "Looking for models at " + ep + "…" : "";
  await loadClaudeStatus();
  const row = agents.find((a) => a.id === "local");
  $("localStatus").textContent = !ep ? "" : row && row.usable
    ? "Connected: " + row.models.length + " model(s). It is now in the agent list as \"" + row.name + "\"."
    : "Not connected. " + ((row && row.setup) || "");
}

/* model choices follow the agent: Claude has its two aliases, a local server lists its models, others take free text */
function onAgentChange(ev) {
  if (ev && ev.target && ev.target.id === "autoWho") $("agentWho").value = $("autoWho").value;
  else $("autoWho").value = $("agentWho").value;
  const sel = selectedAgent();
  if (sel) localStorage.setItem("area.agent", sel.id);
  const a = chosenAgent();
  const setup = sel && !sel.usable ? (sel.name + " is not ready. " + (sel.setup || "")) : "";
  $("agentSetup").hidden = !setup;
  $("agentSetupText").textContent = setup;
  $("autoSetup").hidden = !setup;
  $("autoSetup").textContent = setup;
  const dl = $("agentModels");
  dl.replaceChildren(...((a && a.kind === "local") ? a.models : a && a.id === "claude" ? ["opus", "sonnet"] : [])
    .map((m) => { const o = document.createElement("option"); o.value = m; return o; }));
  $("agentModel").placeholder = !a ? "" : a.id === "claude" ? "Model (default: " + $("claudeModel").value + ")"
    : a.kind === "local" ? "Model (default: " + (a.models[0] || "first found") + ")" : "Model (default: the agent's own)";
  for (const o of $("agentTask").options) o.disabled = !!a && !a.tasks.includes(o.value);
  if (a && !a.tasks.includes($("agentTask").value)) $("agentTask").value = a.tasks[0];
  for (const o of $("autoTask").options) o.disabled = !!a && !a.tasks.includes(o.value);
  agentPrivacyText();
  agentButtons();
}

function agentOpts(task, includeCode, code) {
  const a = chosenAgent();
  const typed = $("agentModel").value.trim();
  return {
    agent: a ? a.id : "claude",
    endpoint: a && a.id === "local" ? (localStorage.getItem("area.endpoint") || null) : null,
    task,
    include_code: includeCode,
    code: includeCode ? (code || null) : null,
    source: task === "fix" ? ($("agentSource").value.trim() || null) : null,
    ids: task === "fix" ? ($("agentIds").value.trim() || null) : null,
    lang: $("agentLang").value,
    model: typed || (a && a.id === "claude" ? $("claudeModel").value : null),
    budget: parseFloat($("claudeBudget").value) || 5,
  };
}

function cardOpts() {
  const task = $("agentTask").value;
  return agentOpts(task, $("agentCode").checked, $("agentCodeDir").value.trim());
}

function agentPrivacyText() {
  const task = $("agentTask").value;
  const a = chosenAgent();
  const code = $("agentCode").checked || task === "fix";
  $("agentCodeRow").hidden = !$("agentCode").checked;
  $("agentSourceRow").hidden = task !== "fix";
  $("agentLangRow").hidden = task !== "report";
  const what = code ? "the masked scan and reports, and the code it reads (code is not masked and can hold real secrets)"
    : "the masked scan and reports only";
  let where;
  if (!a) where = "Run needs a ready agent. Copy prompt and Save task folder work with any agent and send nothing.";
  else if (a.kind === "local") where = "Stays on this machine or network: one prompt to " + a.name + (a.id === "local" ? "" : " at " + a.path) +
    " with " + what + ". The model gets no tools.";
  else if (a.id === "claude") where = "Sent to Anthropic through your Claude Code: " + what + ". Limit $" +
    (parseFloat($("claudeBudget").value) || 5) + " per task. No shell, web or MCP tools.";
  else where = "Sent to the provider of " + a.name + " through its own sign-in: " + what + ". " + a.limits + ".";
  $("agentPrivacy").textContent = where +
    (task === "logic" && !$("agentCode").checked ? " The logic review needs the code: tick the box above." : "");
}

/* Run needs a ready agent; Open needs Claude Code; Copy prompt and Save task folder work with any agent. */
function agentButtons() {
  const a = chosenAgent();
  const hasClaude = agents.some((x) => x.id === "claude" && x.usable);
  $("agentRun").disabled = agentBusy || !a;
  $("agentRun").textContent = a ? "Run with " + a.name : "Run";
  $("agentOpen").disabled = agentBusy || !hasClaude;
  $("agentOpen").hidden = !hasClaude;
  $("agentNoClaude").hidden = !!a || !$("agentSetup").hidden;
}

function setAgentBusy(on, text) {
  agentBusy = on;
  $("agentBusy").hidden = !on;
  if (text) $("agentBusyText").textContent = text;
  for (const id of ["agentCopy", "agentSave"]) $(id).disabled = on;
  agentButtons();
}

function addAgentLog(text, cls) {
  const log = $("agentLog");
  log.hidden = false;
  const li = document.createElement("li");
  li.textContent = text;
  if (cls) li.className = cls;
  log.appendChild(li);
  log.scrollTop = log.scrollHeight;
}

function onAgentEvent(line) {
  let e;
  try { e = JSON.parse(line); } catch (_) { addAgentLog(line, /^error/.test(line) ? "error" : ""); return; }
  if (e.event === "agent-done") return;
  addAgentLog(e.text || e.event, e.event === "warn" || e.event === "error" ? e.event : "");
}

async function refreshAgent(scan) {
  $("agentCard").hidden = !scan;
  agentButtons();
  viewingAgent = !!(scan && scan.method && scan.method.agent);
  let has = false;
  try { has = await invoke("has_agent_result"); } catch (_) { has = false; }
  const b = $("agentBanner");
  b.hidden = !has;
  if (has) {
    const a = (scan.method && scan.method.agent) || {};
    $("agentBannerText").textContent = viewingAgent
      ? "Showing the scan with the agent's findings (" + (a.imported || 0) + " added by " + (a.by || "an agent") +
        ", marked REA-…). Scores include them."
      : "This scan has an agent result.";
    $("agentSwitch").textContent = viewingAgent ? "Show the plain scan" : "Show with the agent's findings";
  }
  if (lastTarget && !/^https?:\/\//i.test(lastTarget) && !$("agentCodeDir").value) $("agentCodeDir").value = lastTarget;
  agentPrivacyText();
}

function clearAgent() {
  if (agentBusy) return;
  $("agentMsg").textContent = "";
  $("agentText").hidden = true;
  $("agentTextTools").hidden = true;
  $("agentLog").replaceChildren();
  $("agentLog").hidden = true;
}

async function showAgentText(path) {
  if (!path) return;
  try {
    $("agentText").textContent = await invoke("read_agent_file", { path });
    $("agentText").hidden = false;
    $("agentTextTools").hidden = false;
  } catch (e) { addAgentLog(String(e), "error"); }
}

async function runAgent(opts) {
  $("agentMsg").textContent = "";
  $("agentText").hidden = true;
  $("agentTextTools").hidden = true;
  $("agentLog").replaceChildren();
  $("agentCard").hidden = false;
  const who = (agents.find((a) => a.id === opts.agent) || { name: "The agent" }).name;
  setAgentBusy(true, who + " is working on: " + $("agentTask").querySelector("option[value=" + opts.task + "]").textContent);
  try {
    await invoke("start_agent", { opts, authorized: true });
  } catch (e) {
    setAgentBusy(false);
    $("agentMsg").textContent = String(e);
  }
}

async function onAgentDone(p) {
  setAgentBusy(false);
  const r = p.result;
  if (p.code !== 0 || !r) {
    $("agentMsg").textContent = "The agent did not finish: " + (p.error || "exit code " + p.code) ;
    return;
  }
  const cost = r.cost_usd != null ? "  ·  $" + Number(r.cost_usd).toFixed(2) : "";
  if (r.task === "fix") {
    $("agentMsg").textContent = "Fixes are on branch " + r.branch + " in " + r.repo + ": " + r.changed.length +
      " file(s) changed, nothing committed. Review the diff, build, then run area verify." + cost;
    await showAgentText(r.summary_md || r.diff);
    return;
  }
  const msg = (r.agent_name || r.agent || "The agent") + (r.model ? " (" + r.model + ")" : "") + " " + TASK_DONE[r.task] +
    ". " + r.imported + " finding(s) added, " + r.notes + " note(s)" +
    (r.confirmed || r.refuted || r.context_verdicts ? ", verdicts " + r.confirmed + " confirmed / " + r.refuted + " refuted / " + r.context_verdicts + " context" : "") +
    (r.rejected && r.rejected.length ? ", " + r.rejected.length + " rejected by the import check" : "") + cost + ".";
  try { showResult(0, await invoke("open_scan_variant", { withAgent: true })); } catch (e) { addAgentLog(String(e), "error"); }
  $("agentMsg").textContent = msg;
  if (r.summary_md) await showAgentText(r.summary_md);
}

/* ---------- scan ---------- */
async function start() {
  $("startError").textContent = "";
  busy = true;
  refresh();
  $("log").replaceChildren();
  lastError = "";
  $("runTitle").textContent = "Scanning";
  lastTarget = $("target").value.trim();
  clearAgent();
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
    meta.textContent = it.level + " level  ·  " + it.findings + " finding(s)" + (it.agent ? "  ·  agent result" : "") +
      "  ·  " + fmtTime(it.time);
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
      clearAgent();
      lastTarget = "";
      $("agentCodeDir").value = "";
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
    if (ev.payload.scan && ev.payload.code !== 2 && claudeUsable() && $("autoAgent").checked) {
      const task = $("autoTask").value;
      $("agentTask").value = task;
      $("agentCode").checked = $("autoCode").checked;
      agentPrivacyText();
      runAgent(agentOpts(task, $("autoCode").checked, /^https?:\/\//i.test(lastTarget) ? "" : lastTarget));
    }
  });
  await listen("agent-event", (ev) => onAgentEvent(ev.payload));
  await listen("agent-done", (ev) => onAgentDone(ev.payload));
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

  $("claudeOn").checked = claude.on;
  $("claudeModel").value = localStorage.getItem("area.claudeModel") || "opus";
  $("claudeBudget").value = localStorage.getItem("area.claudeBudget") || "5";
  $("claudeOn").addEventListener("change", () => {
    claude.on = $("claudeOn").checked;
    localStorage.setItem("area.claude", claude.on ? "1" : "0");
    loadClaudeStatus();
  });
  $("claudeModel").addEventListener("change", () => localStorage.setItem("area.claudeModel", $("claudeModel").value));
  $("claudeBudget").addEventListener("change", () => { localStorage.setItem("area.claudeBudget", $("claudeBudget").value); agentPrivacyText(); });
  $("autoAgent").addEventListener("change", () => { $("autoAgentOpts").hidden = !$("autoAgent").checked; });
  $("autoTask").addEventListener("change", () => { if ($("autoTask").value === "logic") $("autoCode").checked = true; });
  $("agentTask").addEventListener("change", () => {
    if ($("agentTask").value === "logic") $("agentCode").checked = true;
    agentPrivacyText();
  });
  $("agentCode").addEventListener("change", agentPrivacyText);
  $("agentWho").addEventListener("change", onAgentChange);
  $("autoWho").addEventListener("change", onAgentChange);
  $("agentRefresh").addEventListener("click", loadClaudeStatus);
  $("agentRecheck").addEventListener("click", loadClaudeStatus);
  $("localConnect").addEventListener("click", connectLocal);
  $("localEndpoint").addEventListener("keydown", (e) => { if (e.key === "Enter") connectLocal(); });
  $("pickAgentCode").addEventListener("click", () => pickInto(true, "agentCodeDir"));
  $("pickAgentSource").addEventListener("click", () => pickInto(true, "agentSource"));
  $("agentRun").addEventListener("click", () => runAgent(cardOpts()));
  $("agentCancel").addEventListener("click", () => invoke("cancel_agent"));
  $("agentOpen").addEventListener("click", async () => {
    try {
      const info = await invoke("agent_context", { opts: cardOpts() });
      await invoke("open_in_claude", { launcher: info.launcher });
      $("agentMsg").textContent = "Opened Claude Code in Terminal on " + info.dir + ". It asks before each tool use. " +
        "When it has written agent-findings.json, run: area agent import <scan> --findings " + info.dir + "/agent-findings.json";
    } catch (e) { $("agentMsg").textContent = String(e); }
  });
  $("agentCopy").addEventListener("click", async () => {
    try {
      const info = await invoke("agent_context", { opts: cardOpts() });
      const text = await invoke("read_agent_file", { path: info.prompt });
      await invoke("copy_text", { text });
      $("agentMsg").textContent = "Prompt copied. Its data folder: " + info.dir;
    } catch (e) { $("agentMsg").textContent = String(e); }
  });
  $("agentSave").addEventListener("click", async () => {
    try {
      const info = await invoke("agent_context", { opts: cardOpts() });
      await invoke("reveal", { path: info.prompt });
      $("agentMsg").textContent = "Task folder ready: " + info.dir + ". Give TASK.md and this folder to any agent; " +
        "when it has written agent-findings.json, import it with: area agent import <scan.json> --findings " +
        info.dir + "/agent-findings.json";
    } catch (e) { $("agentMsg").textContent = String(e); }
  });
  $("agentTextCopy").addEventListener("click", () => invoke("copy_text", { text: $("agentText").textContent }));
  $("agentSwitch").addEventListener("click", async () => {
    try { showResult(0, await invoke("open_scan_variant", { withAgent: !viewingAgent })); } catch (e) { alert(String(e)); }
  });
  loadClaudeStatus();

  const bin = await checkEngine();
  setView(bin ? "scan" : "setup");
  if (!bin) $("installMsg").textContent = "The area engine was not found. Install it to start scanning.";
}

init();
