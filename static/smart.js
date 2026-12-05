// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 The LanPulse authors
"use strict";
/* Smart detection: device fingerprints (role + clues), normal-behaviour baselines with "Mark as normal",
   and incidents that group related warnings with an AI-written summary. Loaded after timeline.js. */

const SEV_ORDER = {critical: 0, high: 1, medium: 2, low: 3};
const SRC_ICON = {anomaly: "fa-chart-line", lan: "fa-network-wired", honeypot: "fa-jar", dns: "fa-globe",
  traffic: "fa-arrow-right-from-bracket", file: "fa-file-circle-exclamation"};
const SRC_LABEL = {anomaly: "Unusual behaviour", lan: "Inside network", honeypot: "Honeypot", dns: "Malware DNS",
  traffic: "Bad destination", file: "Captured file"};
const CLUE_ICON = {mac: "fa-ethernet", ports: "fa-door-open", dhcp: "fa-tag", mdns: "fa-bullhorn", name: "fa-signature",
  traffic: "fa-arrow-right-arrow-left", dns: "fa-globe", type: "fa-shapes", network: "fa-route", lanpulse: "fa-wave-square",
  honeypot: "fa-jar"};
/* What each internet port is for, in plain English, for the learned "Internet ports" list. */
const PORT_NAME = {20: "FTP data", 21: "FTP file transfer", 22: "SSH remote login", 23: "Telnet", 25: "email sending (SMTP)",
  53: "DNS lookups", 67: "DHCP", 69: "TFTP file transfer", 80: "web (HTTP)", 110: "email (POP3)", 123: "NTP time sync",
  135: "Windows RPC", 137: "NetBIOS", 139: "NetBIOS", 143: "email (IMAP)", 161: "SNMP", 389: "LDAP directory",
  443: "web (HTTPS)", 445: "Windows file sharing", 465: "email sending (SMTPS)", 500: "VPN (IKE)", 514: "syslog",
  587: "email sending", 853: "DNS over TLS", 993: "email (IMAPS)", 995: "email (POP3S)", 1080: "SOCKS proxy",
  1194: "OpenVPN", 1337: "backdoor", 1883: "MQTT (smart home)", 1900: "UPnP discovery", 2323: "Telnet (alt)",
  3074: "Xbox Live", 3306: "MySQL database", 3389: "Remote Desktop", 3478: "STUN/TURN (calls)", 4444: "Metasploit shell",
  4500: "VPN (IPsec NAT)", 5060: "SIP phone calls", 5222: "XMPP chat", 5223: "Apple push", 5228: "Google push",
  5353: "mDNS", 5555: "Android debugging", 5900: "VNC remote control", 6660: "IRC (botnets)", 6667: "IRC (botnets)",
  6697: "IRC (botnets)", 8080: "web (alt HTTP)", 8443: "web (alt HTTPS)", 8883: "MQTT over TLS", 9001: "Tor",
  9030: "Tor", 9443: "web (alt HTTPS)", 9982: "Tvheadend / TV streaming", 19302: "Google Meet / WebRTC", 31337: "backdoor", 51820: "WireGuard VPN"};
const BL_SHOW = 6;   // chips shown before "+N more"

function blChip(kind, x) {
  if (kind !== "port") return `<span class="svc">${esc(x)}</span>`;
  const name = PORT_NAME[+x];
  return `<span class="svc" title="${name ? `Port ${esc(x)}: ${esc(name)}` : `Port ${esc(x)}: no common use LanPulse knows of`}"><b>${esc(x)}</b>${name ? ` · ${esc(name)}` : ""}</span>`;
}

function blList(b, kind) {
  const all = b.top[kind] || [];
  const total = Math.max(b.counts[kind] || 0, all.length);
  const extra = all.slice(BL_SHOW);
  const beyond = total - all.length;
  return `${all.slice(0, BL_SHOW).map((x) => blChip(kind, x)).join("")}${extra.length ? `<span class="bl-more hidden">${extra.map((x) => blChip(kind, x)).join("")}</span>
    <button class="linkbtn bl-more-btn" data-bl-more data-label="+${total - BL_SHOW} more" aria-expanded="false" title="Show the rest">+${total - BL_SHOW} more</button>` : beyond > 0 ? `<span class="muted"> +${beyond} more</span>` : ""}${extra.length && beyond > 0 ? `<span class="bl-more hidden muted"> and ${beyond} seen less often</span>` : ""}`;
}
let incidents = [];
let incOpen = null;

/* ------------------------------------------------------------ device panel */
function fpHtml(fp) {
  if (!fp || !fp.role) return "";
  const conf = {confirmed: "ok", likely: "medium", weak: "low"}[fp.confidence] || "low";
  const host = fp.host ? `<div class="fp-host"><i class="fa-solid fa-server"></i>Runs on <button class="linkbtn" data-fp-host="${esc(fp.host)}">${esc(fp.host_name || fp.host)}</button></div>` : "";
  const vms = fp.vms ? `<div class="fp-host"><i class="fa-solid fa-cubes"></i>Hosts ${fp.vms} virtual machine${fp.vms === 1 ? "" : "s"} on this network</div>` : "";
  return `<div class="fp-head"><span class="fp-role">${esc(fp.label)}</span><span class="sev ${conf}" title="How sure LanPulse is, from how many independent clues agree">${esc(fp.confidence)}</span>
      ${fp.virtual ? `<span class="badge"><i class="fa-solid fa-cube"></i>Virtual${fp.platform ? " · " + esc(fp.platform) : ""}</span>` : ""}</div>${host}${vms}
    <div class="evid">${(fp.clues || []).map((c) => `<span class="ev-chip ${c.role && c.role !== fp.role && !(c.role === "vm" && fp.virtual) ? "dim" : ""}" title="${esc(c.source)}"><i class="fa-solid ${CLUE_ICON[c.source] || "fa-fingerprint"}"></i>${esc(c.text)}</span>`).join("")}</div>`;
}

function hourStrip(hours, days) {
  const max = Math.max(1, ...hours);
  return `<div class="bl-hours" title="How many days it was active in each hour">${hours.map((n, i) =>
    `<span style="--v:${(n / max).toFixed(2)}" title="${String(i).padStart(2, "0")}:00 · active on ${n} of ${days} days"></span>`).join("")}</div>
    <div class="bl-hours-lbl"><span>00</span><span>06</span><span>12</span><span>18</span><span>23</span></div>`;
}

function baselineHtml(b) {
  if (b && b.state === "honeypot") return `<div class="ok-line"><i class="fa-solid fa-jar"></i>Not learned: this is a honeypot (${esc(b.reason)}).</div>
    <div class="muted small">A honeypot's job is to be attacked, so its internet traffic belongs to the attackers: payload downloads over FTP, TFTP and HTTP, odd ports, many destinations. LanPulse does not learn it as normal and does not raise incidents from it. It still warns if the honeypot reaches your other devices, because that would mean an attacker broke out of it.</div>`;
  if (!b || b.state === "none") return `<div class="muted">No internet traffic seen from this device yet. LanPulse learns its normal pattern from your router's connection log and DNS.</div>`;
  const pct = Math.round(100 * (b.progress || 0));
  const head = b.state === "learning"
    ? `<div class="bl-learn"><div class="txt">Learning what is normal: day ${Math.min(b.learn_days, Math.floor((Date.now() / 1000 - b.since) / 86400) + 1)} of ${b.learn_days}. Nothing is flagged until then.</div><div class="bar"><div style="width:${pct}%"></div></div></div>`
    : `<div class="ok-line"><i class="fa-solid fa-circle-check"></i>Learned over ${b.days} active days. Big changes from this pattern are flagged.</div>`;
  const tops = [["dest", "Usually talks to"], ["port", "Internet ports"], ["domain", "Usually looks up"]]
    .filter(([k]) => (b.top[k] || []).length)
    .map(([k, t]) => `<dt>${t}</dt><dd class="chips-wrap">${blList(b, k)}</dd>`).join("");
  const varied = Object.entries(b.varied || {}).filter(([, v]) => v).map(([k]) => k === "dest" ? "new networks" : "new domains");
  const anoms = (b.anomalies || []).filter((a) => a.status === "open");
  const shown = (b.anomalies || []).slice(0, 8);
  return `${head}${hourStrip(b.hours || [], b.days || 0)}
    <dl class="kv">${tops}${b.typical_hour ? `<dt>Typical busy hour</dt><dd>${fmtN(b.typical_hour)} connections</dd>` : ""}</dl>
    ${varied.length ? `<div class="muted small">This device sees ${varied.join(" and ")} every day, so single new ones are not flagged; only unusual bursts are.</div>` : ""}
    ${shown.length ? `<div class="bl-anoms"><div class="h-sub">Unusual behaviour${anoms.length ? ` · ${anoms.length} open` : ""}</div>${shown.map((a) => `
      <div class="finding ${a.status !== "open" ? "dismissed" : ""}"><span class="sev ${a.status !== "open" ? "ok" : a.score >= 60 ? "high" : a.score >= 35 ? "medium" : "low"}">${a.status !== "open" ? "normal" : a.score}</span>
        <span>${esc(a.text)} <span class="muted">· ${ago(a.t)}</span></span>
        ${a.status === "open" ? `<button class="linkbtn" data-normal="${a.id}" title="This is expected. Add it to the device's normal pattern so it is not flagged again.">Mark as normal</button>` : ""}</div>`).join("")}</div>` : ""}`;
}

function honeypotLine(id) {
  const d = devices.get(id) || {};
  if (d.is_self) return "";
  if (d.honeypot_sensor && !d.honeypot) return "";        // the clue already says it reports as a sensor
  return `<label class="chk-line"><input type="checkbox" data-honeypot ${d.honeypot ? "checked" : ""}>
    This is one of my honeypots (don't learn its traffic as normal or raise incidents from it)</label>`;
}

function smartPlaceholder(d) {
  return d && d.fp ? `<h4>What it is</h4>${fpHtml(d.fp)}` : "";
}

async function loadDeviceSmart(id) {
  const r = await api(`/api/devices/${encodeURIComponent(id)}/smart`, "GET");
  const box = $("smartBox");
  if (!r || selected !== id || !box) return;
  box.classList.remove("hidden");
  const inc = (r.incidents || []).filter((i) => i.status === "open");
  box.innerHTML = `${inc.map((i) => `<button class="inc-banner ${esc(i.severity)}" data-inc="${i.id}"><i class="fa-solid fa-layer-group"></i>
      <span><b>${esc(i.severity)} incident · ${i.score}/100</b><small>${i.count} related warning${i.count === 1 ? "" : "s"} · updated ${ago(i.updated)}</small></span><i class="fa-solid fa-chevron-right"></i></button>`).join("")}
    <h4>What it is</h4>${fpHtml(r.fp)}${honeypotLine(id)}
    <details class="fold bl-fold" data-fold="baseline" ${FOLD.baseline !== false ? "open" : ""}><summary><h4>Normal behaviour</h4><span class="hint muted">${r.baseline.state === "ready" ? "learned" : r.baseline.state === "learning" ? "learning" : ""}</span></summary>${baselineHtml(r.baseline)}</details>`;
}

/* ------------------------------------------------------------ sidebar: roles and incidents */
function renderRoles() {
  const counts = new Map();
  for (const d of devices.values()) {
    const fp = d.fp || {};
    const k = fp.role || "unknown";
    if (!counts.has(k)) counts.set(k, {label: fp.label || "Not sure yet", n: 0});
    counts.get(k).n++;
  }
  const sec = $("roleSec");
  if (!sec) return;
  sec.classList.toggle("hidden", !counts.size);
  const order = ["vm_host", "vm", "router", "network", "dns", "nas", "home_hub", "server", "camera", "media", "speaker", "printer", "iot", "console", "personal", "honeypot", "lanpulse", "unknown"];
  $("roleChips").innerHTML = [...counts.entries()].sort((a, b) => order.indexOf(a[0]) - order.indexOf(b[0]))
    .map(([k, v]) => `<button class="role-chip ${statFilter === "role:" + k ? "active" : ""}" data-role="${esc(k)}" title="Show only these on the map">${esc(v.label)} <b>${v.n}</b></button>`).join("");
}

async function loadIncidents() {
  const r = await api("/api/incidents?status=open", "GET");
  if (!r) return;
  incidents = r.items || [];
  renderIncidents();
}

function renderIncidents() {
  const list = incidents.filter((i) => !devices.get(i.dev)?.muted).sort((a, b) => (SEV_ORDER[a.severity] - SEV_ORDER[b.severity]) || b.score - a.score);
  $("incSec").classList.toggle("hidden", !list.length);
  $("incCount").textContent = list.length ? String(list.length) : "";
  $("incCount").classList.toggle("hot", list.some((i) => i.severity === "critical" || i.severity === "high"));
  $("incList").innerHTML = list.slice(0, 6).map((i) => `<button class="inc-row ${esc(i.severity)}" data-inc="${i.id}">
      <span class="inc-score">${i.score}</span>
      <span class="inc-body"><span class="inc-t">${esc(i.name)} <span class="sev ${i.severity === "critical" ? "high" : esc(i.severity)}">${esc(i.severity)}</span></span>
        <span class="inc-s">${esc(i.headline)}</span>
        <span class="inc-src">${(i.sources || []).map((s) => `<i class="fa-solid ${SRC_ICON[s] || "fa-circle"}" title="${esc(SRC_LABEL[s] || s)}"></i>`).join("")} ${i.count} warning${i.count === 1 ? "" : "s"} · ${ago(i.updated)}</span></span></button>`).join("");
}

/* ------------------------------------------------------------ incident detail */
async function openIncident(id) {
  const i = await api(`/api/incidents/${id}`, "GET");
  if (!i) return;
  incOpen = i;
  $("incModal").classList.remove("hidden");
  renderIncident();
}

function renderIncident(aiState) {
  const i = incOpen;
  const sev = i.severity === "critical" ? "high" : i.severity;
  $("incTitle").innerHTML = `<i class="fa-solid fa-layer-group"></i>${esc(i.name)}`;
  const ai = aiState || (i.ai ? {summary: i.ai, model: i.ai_model, t: i.ai_t} : null);
  $("incBody").innerHTML = `
    <div class="inc-top"><div class="inc-big ${esc(i.severity)}"><b>${i.score}</b><span>/100</span></div>
      <div><div><span class="sev ${sev}">${esc(i.severity)}</span> ${esc(i.role || "")}${i.ip ? ` · ${esc(i.ip)}` : ""}</div>
        <div class="muted small">${i.count} warning${i.count === 1 ? "" : "s"} from ${full(i.opened)} to ${full(i.updated)} · ${esc(i.status)}</div></div></div>
    <div class="inc-break">${(i.breakdown || []).map((b) => `<span class="ev-chip"><i class="fa-solid ${SRC_ICON[b.source] || "fa-circle"}"></i>${esc(b.label)} ×${b.count} · strongest ${b.top}</span>`).join("")}</div>
    <p class="hint">The score comes from fixed rules: the strongest warning of each kind, a little for repeats, and a bonus for each different kind of evidence that agrees.</p>
    <h4 class="inc-h">What happened (AI summary)</h4>
    <div class="inc-ai" id="incAi">${ai && ai.error ? `<div class="test-res bad">${esc(ai.error)}</div>`
      : ai && ai.summary ? `<div class="inc-ai-text">${esc(ai.summary)}</div><div class="muted small">Written by ${esc(ai.model || "the AI analyst")} from the evidence below${ai.omitted ? ` (the ${ai.omitted} oldest warnings were left out to fit its context)` : ""}. It explains; it did not decide anything.</div>`
      : ai && ai.busy ? `<div class="muted"><i class="fa-solid fa-spinner fa-spin"></i> Asking the AI analyst…</div>`
      : `<div class="muted">No summary yet.</div>`}
      <button class="btn sm" id="incExplain" ${ai && ai.busy ? "disabled" : ""}><i class="fa-solid fa-wand-magic-sparkles"></i>${ai && ai.summary ? "Write again" : "Explain with AI"}</button></div>
    <h4 class="inc-h">Suggested next steps</h4>
    <ol class="inc-sugg">${(i.suggestions || []).map((s) => `<li>${esc(s.text)}${s.action === "thorough" ? ` <button class="linkbtn" data-inc-thorough="${esc(i.dev)}">Start thorough scan</button>` : ""}</li>`).join("")}</ol>
    <p class="hint">Suggestions only. LanPulse never blocks, isolates or changes a device by itself.</p>
    <h4 class="inc-h">Evidence</h4>
    <div class="inc-sigs">${(i.signals || []).slice().reverse().map((s) => `<div class="inc-sig"><i class="fa-solid ${SRC_ICON[s.source] || "fa-circle"}" title="${esc(SRC_LABEL[s.source] || s.source)}"></i>
      <span>${esc(s.text)}</span><span class="muted">${clock(s.t)} · ${new Date(s.t * 1000).toLocaleDateString()}</span><span class="inc-w">${s.weight}</span>
      ${s.ref.startsWith("anom:") ? `<button class="linkbtn" data-normal="${esc(s.ref.slice(5))}">Mark as normal</button>` : ""}</div>`).join("")}
      ${i.extra ? `<div class="muted small">+${i.extra} more warnings counted but not stored.</div>` : ""}</div>
    <div class="modal-foot">
      <button class="btn" data-inc-dev="${esc(i.dev)}"><i class="fa-solid fa-display"></i>Open device</button>
      ${i.status === "open" ? `<button class="btn" data-inc-status="dismissed" title="Not a problem: close it and keep it out of the list">Not a problem</button>
      <button class="btn primary" data-inc-status="resolved"><i class="fa-solid fa-check"></i>Resolved</button>`
      : `<button class="btn" data-inc-status="open">Reopen</button>`}</div>`;
}

/* ------------------------------------------------------------ wiring */
(function initSmart() {
  const prevRender = renderSidebar;
  renderSidebar = function () { prevRender(); renderRoles(); };      // roles come with every snapshot
  $("roleChips").addEventListener("click", (e) => {
    const b = e.target.closest(".role-chip"); if (!b) return;
    const f = "role:" + b.dataset.role;
    statFilter = statFilter === f ? "" : f;
    document.querySelectorAll(".stat").forEach((s) => s.classList.toggle("active", s.dataset.filter === statFilter));
    syncMap(JSON.parse(layoutKey || "{}")); renderList(); renderRoles();
    if (statFilter) toast("The map shows only this kind of device. Click it again to show everything.");
  });
  $("incList").addEventListener("click", (e) => { const b = e.target.closest("[data-inc]"); if (b) openIncident(b.dataset.inc); });
  $("incClose").onclick = () => $("incModal").classList.add("hidden");
  $("incModal").addEventListener("click", async (e) => {
    if (e.target === $("incModal")) { $("incModal").classList.add("hidden"); return; }
    const t = e.target.closest("button"); if (!t || !incOpen) return;
    if (t.id === "incExplain") {
      renderIncident({busy: true});
      const r = await api(`/api/incidents/${incOpen.id}/explain`, "POST", {}, true);
      if (r && r.summary) { incOpen.ai = r.summary; incOpen.ai_model = r.model; renderIncident(r); }
      else renderIncident({error: (r && r.error) || "The AI analyst did not answer."});
    } else if (t.dataset.incStatus) {
      if (await api(`/api/incidents/${incOpen.id}`, "POST", {status: t.dataset.incStatus})) {
        toast(t.dataset.incStatus === "open" ? "Incident reopened" : "Incident closed");
        $("incModal").classList.add("hidden"); loadIncidents();
      }
    } else if (t.dataset.incDev) {
      $("incModal").classList.add("hidden"); pickDevice(t.dataset.incDev);
    } else if (t.dataset.incThorough) {
      if (await api(`/api/devices/${encodeURIComponent(t.dataset.incThorough)}`, "POST", {thorough: true})) toast("Thorough scan started");
    } else if (t.dataset.normal) {
      if (await api(`/api/smart/anomalies/${t.dataset.normal}/normal`, "POST")) {
        toast("Marked as normal. It is now part of the device's normal pattern.");
        openIncident(incOpen.id); loadIncidents();
      }
    }
  });
  $("panel").addEventListener("change", async (e) => {
    const c = e.target.closest("[data-honeypot]");
    if (!c || !selected) return;
    const id = selected;
    if (await api(`/api/devices/${encodeURIComponent(id)}`, "POST", {honeypot: c.checked})) {
      toast(c.checked ? "Marked as a honeypot. Its lure traffic is no longer learned or turned into incidents."
        : "No longer treated as a honeypot. LanPulse starts learning its normal behaviour again.");
      loadDeviceSmart(id); loadIncidents();
    }
  });
  $("panel").addEventListener("click", async (e) => {
    const m = e.target.closest("[data-bl-more]");
    if (m) {
      const open = m.getAttribute("aria-expanded") !== "true";
      m.parentElement.querySelectorAll(".bl-more").forEach((x) => x.classList.toggle("hidden", !open));
      m.setAttribute("aria-expanded", String(open));
      m.textContent = open ? "show less" : m.dataset.label;
      return;
    }
    const n = e.target.closest("[data-normal]");
    if (n && selected) {
      if (await api(`/api/smart/anomalies/${n.dataset.normal}/normal`, "POST")) {
        toast("Marked as normal. It is now part of the device's normal pattern.");
        loadDeviceSmart(selected); loadIncidents();
      }
      return;
    }
    const b = e.target.closest(".inc-banner"); if (b) { openIncident(b.dataset.inc); return; }
    const h = e.target.closest("[data-fp-host]"); if (h) pickDevice(h.dataset.fpHost);
  });
  document.addEventListener("keydown", (e) => { if (e.key === "Escape") $("incModal").classList.add("hidden"); });
  loadIncidents();
  setInterval(loadIncidents, 60000);
})();
