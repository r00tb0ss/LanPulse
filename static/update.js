// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 The LanPulse authors
"use strict";
/* Settings > Update: status, check for a new release, automatic updates, upload a release (.zip + .sha256),
   install it, follow progress. */

let updPoll = null;
let updTarget = "";

function updOpen() { return !$("settings").classList.contains("hidden") && setTab === "update"; }

async function renderUpdate(body) {
  clearInterval(updPoll);
  body.innerHTML = `<div class="loading-line"><i class="fa-solid fa-spinner fa-spin"></i>Checking…</div>`;
  const u = await api("/api/update", "GET");
  if (!updOpen()) return;
  if (!u) { body.innerHTML = `<p class="hint">Updates aren't available here.</p>`; return; }
  drawUpdate(body, u);
  if (u.state === "installing" || u.state === "queued") startUpdatePoll(body);
  else if (!(u.check && u.check.t) || Date.now() / 1000 - u.check.t > UPD_STALE) checkLatest(body, true);
}

const UPD_STALE = 6 * 3600;   // re-check for a new release when the tab opens and the last check is older than this

function updWhen(t) {
  if (!t) return "";
  const d = new Date(t * 1000);
  return d.toLocaleString([], {dateStyle: "short", timeStyle: "medium"});
}

// The one status line at the top: what happened last, and what's out there.
function updBanner(u, busy) {
  if (busy) return `<div class="upd-note busy upd-banner"><i class="fa-solid fa-spinner fa-spin"></i><div><b>${esc(u.message || "Installing…")}</b>
      <span>The dashboard will disconnect while LanPulse restarts, then reload by itself.</span>
      <div class="btns" style="margin-top:8px"><button class="btn sm" onclick="location.reload()"><i class="fa-solid fa-rotate"></i>Reload page</button></div></div></div>`;
  const c = u.check || {}, a = u.attempt || {};
  const checked = c.t ? ` Checked ${esc(updWhen(c.t))}.` : "";
  const tried = a.to ? `Tried v${esc(a.from)} -> v${esc(a.to)}${a.how === "automatic" ? " (automatic update)" : ""}. ` : "";
  const note = (cls, icon, title, text, extra = "") =>
    `<div class="upd-note ${cls} upd-banner"><i class="fa-solid ${icon}"></i><div><b>${title}</b><span>${text}</span>${extra}</div></div>`;
  if (u.outcome === "rollback_failed")
    return note("bad", "fa-circle-xmark", "Update failed and the rollback couldn't be verified",
      `${tried}${esc(u.message)}`, `<span class="upd-sub">On the server, run <code>sudo systemctl status lanpulse</code> and see the update log below.</span>`);
  if (u.outcome === "rolled_back")
    return note("bad", "fa-rotate-left", `Update failed, v${esc(a.from || u.current)} was restored`,
      `${tried}Your previous version was put back automatically, checked and is running. The update log below says what went wrong.`);
  if (u.outcome === "not_installed")
    return note("warn", "fa-triangle-exclamation", "Update not installed", `${tried}${esc(u.message)} Nothing was changed.`);
  const recentDone = a.result === "done" && a.to === u.current && Date.now() / 1000 - (a.settled_t || a.t || 0) < 7 * 86400;
  if (u.outcome === "done" || recentDone)
    return note("ok", "fa-circle-check", "Updated",
      a.to === u.current ? `Updated v${esc(a.from)} -> v${esc(a.to)}${a.how === "automatic" ? " automatically" : ""}.${checked}` : `${esc(u.message || "Update installed.")} You're on v${esc(u.current)}.${checked}`);
  if (c.newer) return note("info", "fa-circle-arrow-up", `v${esc(c.version)} is available`,
      `You're on v${esc(u.current)}.${checked}`);
  if (c.error) return note("warn", "fa-cloud-bolt", "Couldn't check for updates", `${esc(c.error)}${checked}`);
  if (c.version) return note("ok", "fa-circle-check", "Up to date", `v${esc(u.current)} is the newest release.${checked}`);
  return note("", "fa-circle-question", "Not checked yet", "Check for updates to see whether a newer release is out.");
}

function updVerified(staged) {
  if (staged.verified === "published")
    return `<span class="upd-ver ok"><i class="fa-solid fa-shield-halved"></i>Matches the checksum published on ${esc(staged.verified_by || "the release page")} for v${esc(staged.version)}</span>`;
  if (staged.verified === "sha256_file")
    return `<span class="upd-ver ok"><i class="fa-solid fa-file-shield"></i>Matches the .sha256 file you chose (v${esc(staged.version)} isn't a published release)</span>`;
  return `<span class="upd-ver warn"><i class="fa-solid fa-triangle-exclamation"></i>Not checked against a published checksum. ${esc(staged.verify_note || "")} Only install it if you trust where it came from.</span>`;
}

const UPD_AUTO = [
  ["off", "Off"],
  ["notify", "Tell me when a new release is out"],
  ["install", "Install new releases automatically (overnight)"],
];

function drawUpdate(body, u, staged = u.staged, note = "") {
  const busy = u.state === "installing" || u.state === "queued";
  const blocked = !u.updater ? "updater" : !u.login ? "login" : "";
  const kind = staged ? (staged.kind || (verCmp(staged.version, u.current) > 0 ? "newer" : verCmp(staged.version, u.current) < 0 ? "older" : "same")) : "";
  const c = u.check || {}, auto = u.auto || {mode: "off"};
  const notesVer = c.newer ? c.version : u.current;
  const notesUrl = c.newer ? c.notes_url : u.notes_url;
  const offerDownload = c.newer && !busy && !(staged && staged.version === c.version);
  body.innerHTML = `
    <div class="upd-head"><i class="fa-solid fa-wave-square"></i><div><b>LanPulse v${esc(u.current)}</b>
      <span>is running on this server</span></div></div>
    ${blocked === "updater" ? `<div class="upd-note warn"><i class="fa-solid fa-circle-info"></i><div>
      <b>One more terminal install first.</b> The updater ships with this version, so install it once from the Ubuntu box:
      <code>unzip -o lanpulse.zip -d ~ &amp;&amp; cd ~/lanpulse &amp;&amp; sudo ./install.sh</code>
      After that, updates work from here.</div></div>` : ""}
    ${blocked === "login" ? `<div class="upd-note warn"><i class="fa-solid fa-lock"></i><div>
      <b>Set a login first.</b> An update runs with administrator rights, so LanPulse only allows it when the dashboard is
      password protected. <button class="linkbtn" id="updToLogin">Go to Login</button></div></div>` : ""}
    ${updBanner(u, busy)}
    ${note ? `<div class="upd-note bad"><i class="fa-solid fa-triangle-exclamation"></i><div>${esc(note)}</div></div>` : ""}
    ${!busy ? `<div class="upd-latest" id="updLatest">
        <button class="btn" id="updCheck"><i class="fa-solid fa-rotate"></i>${c.t ? "Check again" : "Check for updates"}</button>
        ${offerDownload ? `<button class="btn primary" id="updFetch" ${blocked ? "disabled" : ""}><i class="fa-solid fa-download"></i>Download v${esc(c.version)}</button>` : ""}
        ${notesUrl ? `<a class="upd-notes" href="${esc(notesUrl)}" target="_blank" rel="noopener">Release notes for v${esc(notesVer)}</a>` : ""}
      </div>` : ""}
    ${staged && !busy ? `<div class="upd-staged">
        <div><span class="muted">Ready to install</span><b>v${esc(staged.version)}</b>
          <span class="upd-kind ${kind}">${kind === "newer" ? "newer" : kind === "older" ? "older than yours" : "same version (reinstall)"}</span>
          ${updVerified(staged)}</div>
        <div class="btns"><button class="btn" id="updDiscard">Remove</button>
          <button class="btn primary" id="updApply" ${blocked ? "disabled" : ""}><i class="fa-solid fa-download"></i>Install v${esc(staged.version)}</button></div>
      </div>` : ""}
    ${!busy ? `<div class="upd-auto">
        <label for="updAuto">Automatic updates</label>
        <select id="updAuto">${UPD_AUTO.map(([v, l]) => `<option value="${v}" ${auto.mode === v ? "selected" : ""} ${v === "install" && blocked ? "disabled" : ""}>${l}</option>`).join("")}</select>
        <span class="hint">${auto.mode === "install"
          ? "Checks twice a day. A newer release is downloaded, checked against its published checksum and installed between 03:00 and 05:00 (server time) with the same backup and automatic rollback. A version that failed once is not retried, and a file you staged yourself is left alone."
          : auto.mode === "notify" ? "Checks twice a day and sends one alert to your notification channels when a new release is out. Nothing is installed without you."
          : "Nothing is checked or installed in the background."}</span>
        ${auto.note ? `<span class="upd-auto-note"><i class="fa-solid fa-circle-info"></i>${esc(auto.note)}</span>` : ""}
      </div>` : ""}
    ${!busy ? `<label class="upd-drop ${blocked ? "off" : ""}" id="updDrop">
        <input type="file" id="updFile" multiple accept=".zip,.sha256,application/zip,text/plain" ${blocked ? "disabled" : ""}>
        <i class="fa-solid fa-file-zipper"></i>
        <b>${staged ? "Choose a different file" : "Choose the update file"}</b>
        <span>the <code>lanpulse.zip</code> release package (and its <code>.sha256</code>), or drop them here</span>
      </label>
      <p class="hint" style="margin-top:10px">Your devices, history, settings and login are kept. Downloaded releases are checked against the
        SHA-256 checksum published with the release. An uploaded package is checked against the checksum published on GitHub or GitLab
        for that version (or, for a version that isn't published, the <code>.sha256</code> you upload with it), and the root updater
        checks the staged file again before installing. Your current version is backed up first, and if anything goes wrong it's
        restored automatically. Only install manually supplied files from a source you trust.</p>` : ""}
    ${u.log ? `<details class="upd-log" ${busy || u.state === "failed" ? "open" : ""}><summary>Update log</summary><pre>${esc(u.log)}</pre></details>` : ""}`;

  $("updToLogin")?.addEventListener("click", () => { setTab = "account"; renderSettings(); });
  $("updDiscard")?.addEventListener("click", async () => { const r = await api("/api/update/discard", "POST"); if (r) drawUpdate(body, r, null); });
  $("updApply")?.addEventListener("click", async (e) => {
    if (!confirm(`Install LanPulse v${staged.version}? The dashboard will restart.`)) return;
    e.currentTarget.disabled = true;
    updTarget = staged.version !== u.current ? staged.version : "";
    const r = await api("/api/update/apply", "POST");
    if (r) { drawUpdate(body, r); startUpdatePoll(body); }
  });
  $("updCheck")?.addEventListener("click", () => checkLatest(body));
  const f = $("updFetch");
  if (f) f.onclick = async () => {
    f.disabled = true; f.innerHTML = `<i class="fa-solid fa-spinner fa-spin"></i>Downloading…`;
    const st = await api("/api/update/fetch", "POST");
    if (st) renderUpdate(body);   // shows the staged file with its Install button
    else { f.disabled = false; f.innerHTML = `<i class="fa-solid fa-download"></i>Download v${esc(c.version)}`; }
  };
  $("updAuto")?.addEventListener("change", async (e) => {
    const mode = e.target.value;
    if (mode === "install" && !confirm("Install new LanPulse releases automatically, overnight? Each one is checked against its published SHA-256 checksum, your current version is backed up first, and a failed update is rolled back.")) {
      e.target.value = auto.mode; return;
    }
    const r = await api("/api/update/auto", "POST", {mode});
    if (r) { drawUpdate(body, r, r.staged); toast(mode === "off" ? "Automatic updates are off" : "Automatic updates saved"); }
    else e.target.value = auto.mode;
  });
  const file = $("updFile"), drop = $("updDrop");
  if (file) file.addEventListener("change", () => file.files.length && uploadUpdate(body, u, [...file.files]));
  if (drop && !blocked) {
    drop.addEventListener("dragover", (e) => { e.preventDefault(); drop.classList.add("over"); });
    drop.addEventListener("dragleave", () => drop.classList.remove("over"));
    drop.addEventListener("drop", (e) => { e.preventDefault(); drop.classList.remove("over"); const fl = [...e.dataTransfer.files]; if (fl.length) uploadUpdate(body, u, fl); });
  }
}

// One or two files: the release zip, and optionally its .sha256 (checked on the server before the zip is staged).
async function uploadUpdate(body, u, files) {
  const zip = files.find((f) => /\.zip$/i.test(f.name) || f.type === "application/zip");
  const sum = files.find((f) => /\.sha256(sum)?$/i.test(f.name));
  if (!zip) { drawUpdate(body, u, u.staged, sum ? "Choose the lanpulse.zip together with its .sha256 file." : "Choose the lanpulse.zip release package."); return; }
  const headers = {"Content-Type": "application/zip"};
  if (sum) {
    const m = (await sum.text()).match(/^\s*([a-fA-F0-9]{64})\b/);
    if (!m) { drawUpdate(body, u, u.staged, `${sum.name} doesn't contain a SHA-256 checksum.`); return; }
    headers["X-LanPulse-SHA256"] = m[1].toLowerCase();
  }
  const drop = $("updDrop");
  if (drop) drop.innerHTML = `<i class="fa-solid fa-spinner fa-spin"></i><b>Uploading and checking ${esc(zip.name)}${sum ? ` with ${esc(sum.name)}` : ""}…</b>`;
  try {
    const r = await fetch("/api/update/upload", {method: "POST", body: zip, headers});
    if (r.status === 401) { location.href = "/login"; return; }
    const j = await r.json().catch(() => ({error: `Upload failed (${r.status})`}));
    if (!updOpen()) return;
    if (!r.ok) { drawUpdate(body, u, u.staged, j.error || "Upload failed."); return; }
    drawUpdate(body, {...u, state: "", message: "", outcome: ""}, j);
  } catch (_) {
    drawUpdate(body, u, u.staged, "Couldn't upload the file. Check your connection and try again.");
  }
}

function startUpdatePoll(body) {
  clearInterval(updPoll);
  let misses = 0, finishedSeen = 0;
  const startVersion = (typeof meta !== "undefined" && meta.version) || "";
  updPoll = setInterval(async () => {
    let u = null;
    try { const r = await fetch("/api/update"); if (r.ok) u = await r.json(); } catch (_) {}
    if (!u) {                                  // LanPulse is restarting
      misses++;
      const b = document.querySelector(".upd-note.busy b");
      if (b) b.textContent = "LanPulse is restarting…";
      if (misses > 300) clearInterval(updPoll);
      return;
    }
    if (u.state === "done" || (updTarget && u.current === updTarget)) {
      clearInterval(updPoll);
      toast(`Updated to v${u.current}. Reloading…`);
      setTimeout(() => location.reload(), 1500);
      return;
    }
    if (u.state === "failed") { clearInterval(updPoll); if (updOpen()) drawUpdate(body, u); return; }
    if (updOpen()) {
      const pre = document.querySelector(".upd-log pre");
      if (pre && u.log) { pre.textContent = u.log; pre.scrollTop = pre.scrollHeight; }
    }
    // The installer printed its last line: it's done even if the status file hasn't caught up.
    if (u.state === "installing" && /LanPulse is running\./.test(u.log || "")) {
      finishedSeen = finishedSeen || Date.now();
      if (Date.now() - finishedSeen > 15000 || u.current !== startVersion) {
        clearInterval(updPoll);
        toast(`Update finished (v${u.current}). Reloading…`);
        setTimeout(() => location.reload(), 1500);
      }
    }
  }, 2000);
}

function verCmp(a, b) {
  const p = (v) => String(v || "0").split(/[.-]/).map((x) => parseInt(x, 10) || 0);
  const x = p(a), y = p(b);
  for (let i = 0; i < Math.max(x.length, y.length); i++) if ((x[i] || 0) !== (y[i] || 0)) return (x[i] || 0) > (y[i] || 0) ? 1 : -1;
  return 0;
}

// Shown when the server was updated (from here or the terminal) while this page was open.
function showUpdatedBar(version) {
  if ($("updatedBar") || updPoll) return;
  const bar = document.createElement("div");
  bar.id = "updatedBar";
  bar.className = "updated-bar";
  bar.innerHTML = `<i class="fa-solid fa-circle-arrow-up"></i><span>LanPulse was updated to v${esc(version)}.</span>
    <button class="btn sm primary">Reload</button>`;
  bar.querySelector("button").onclick = () => location.reload();
  document.body.appendChild(bar);
}


// "Check again": ask for the newest release now. The answer (and when it was asked) is kept on the server, so the
// banner shows it; a newer release gets a Download button, and nothing installs without a click.
async function checkLatest(body, quiet = false) {
  const btn = $("updCheck");
  if (btn) { btn.disabled = true; btn.innerHTML = `<i class="fa-solid fa-rotate fa-spin"></i>Checking…`; }
  const r = await api(`/api/update/check?force=${quiet ? "false" : "true"}`, "GET");
  if (!updOpen()) return;
  const u = await api("/api/update", "GET");
  if (!updOpen() || !u) return;
  if (u.state === "installing" || u.state === "queued") return;
  drawUpdate(body, u, u.staged, r ? "" : "Couldn't check for updates.");
}
