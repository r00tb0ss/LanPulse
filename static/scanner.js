// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 The LanPulse authors
"use strict";
/* Settings > Scanner: install and use OpenVAS (Greenbone) for accurate vulnerability scanning. */

let ovPoll = null;
function ovOpen() { return !$("settings").classList.contains("hidden") && setTab === "scanner"; }

async function renderScanner(body) {
  clearInterval(ovPoll);
  body.innerHTML = `<div class="loading-line"><i class="fa-solid fa-spinner fa-spin"></i>Checking…</div>`;
  const s = await api("/api/openvas", "GET");
  if (!ovOpen()) return;
  if (!s) { body.innerHTML = `<p class="hint">The scanner isn't available here.</p>`; return; }
  drawScanner(body, s);
  const busy = s.helper.state === "installing" || s.helper.state === "queued" || (s.installed && !s.ready) ||
    (s.feeds || []).some((f) => f.syncing) ||
    s.scans.some((x) => ["Requested", "Queued", "Running", "New"].includes(x.status));
  if (busy) ovPoll = setInterval(async () => {
    if (!ovOpen()) { clearInterval(ovPoll); return; }
    const n = await api("/api/openvas", "GET", null, true);
    if (n && ovOpen()) drawScanner(body, n);
  }, 8000);
}

/* The feed block: how old OpenVAS's vulnerability tests are, and the button that fetches newer ones. */
function ovFeedBlock(s, off, updating) {
  const feeds = s.feeds || [], nvt = feeds.find((f) => f.type === "NVT") || {};
  const loading = feeds.some((f) => f.syncing);
  const days = nvt.date ? Math.max(0, Math.floor((Date.now() - Date.parse(nvt.date + "T00:00:00Z")) / 864e5)) : null;
  const when = days === null ? "OpenVAS hasn't reported its feed date yet." :
    `Tests from ${esc(nvt.date)} (${days === 0 ? "today" : days === 1 ? "1 day old" : days + " days old"}).`;
  return `<div class="chan" style="margin-top:12px"><div class="chan-head"><i class="fa-solid fa-database ci"></i><div class="txt"><b>Vulnerability feed</b>
      <small id="ovFeedAge">${when}${loading ? " OpenVAS is loading a feed now." : ""}</small></div></div>
      ${s.remote?.enabled ? "" : `<div class="btns" style="padding:0 12px"><button class="btn primary" id="ovFeedUpdate" ${off ? "disabled" : ""}>
        <i class="fa-solid fa-rotate ${updating ? "fa-spin" : ""}"></i>${updating ? "Updating feed…" : "Update feed now"}</button></div>`}
      <p class="hint" style="padding:0 12px;margin:10px 0 12px">Greenbone publishes new tests daily. ${s.remote?.enabled ? "Update the remote scanner's feed with the button in the section below." :
        "Updating downloads only the feed; your scans, findings and settings stay. Scans wait until the download is done."}</p></div>`;
}

function drawScanner(body, s) {
  const h = s.helper || {};
  const installing = h.state === "installing" || h.state === "queued";
  const updating = installing && h.action === "update";
  const blocked = !s.helper_installed ? "helper" : !s.login ? "login" : "";
  body.innerHTML = `
    <div class="upd-head"><i class="fa-solid fa-shield-halved"></i><div><b>OpenVAS vulnerability scanner</b>
      <span>${s.remote?.enabled ? (s.ready ? "remote scanner ready" : "remote scanner configured · not ready") : (s.ready ? "ready" : s.installed ? "installed, loading its feed" : "not installed")}</span></div></div>
    <p class="hint">nmap can only guess from banners. <b>OpenVAS</b> (Greenbone Community Edition) runs tens of thousands of
      real vulnerability tests, so it finds exploitable services that LanPulse's built-in checks miss. LanPulse runs its
      normal non-destructive scan and shows results in the Vulnerabilities tab; confirmed ones rank first.</p>
    ${blocked === "helper" && !s.installed ? `<div class="upd-note warn"><i class="fa-solid fa-circle-info"></i><div>
      <b>One more terminal install first.</b> The OpenVAS helper ships with this version. Run once on the Ubuntu box:
      <code>unzip -o lanpulse.zip -d ~ &amp;&amp; cd ~/lanpulse &amp;&amp; sudo ./install.sh --upgrade</code></div></div>` : ""}
    ${blocked === "login" && !s.installed ? `<div class="upd-note warn"><i class="fa-solid fa-lock"></i><div>
      <b>Set a login first.</b> Installing runs with administrator rights, so LanPulse only allows it when the dashboard
      is password protected. <button class="linkbtn" id="ovToLogin">Go to Login</button></div></div>` : ""}
    ${installing ? `<div class="upd-note busy"><i class="fa-solid fa-spinner fa-spin"></i><div><b>${esc(h.message || "Working…")}</b>
      <span>This runs in the background and can take ${updating ? "several minutes, depending on your connection" : "10 to 30 minutes"}. You can close this window.</span></div></div>` : ""}
    ${h.state === "failed" ? `<div class="upd-note bad"><i class="fa-solid fa-triangle-exclamation"></i><div><b>${esc(h.message)}</b></div></div>` : ""}
    ${h.state === "done" && (h.action === "update" || !s.ready) ? `<div class="upd-note ok"><i class="fa-solid fa-circle-check"></i><div><b>${esc(h.message)}</b></div></div>` : ""}
    ${s.installed && !s.ready && !s.remote?.enabled ? `<div class="upd-note busy"><i class="fa-solid fa-spinner fa-spin"></i><div><b>Waiting for OpenVAS to finish loading</b>
      <span>${esc(s.message || "")} The first load of the vulnerability feed takes 30 to 90 minutes.</span></div></div>` : ""}
    ${s.ready ? `<div class="upd-note ok"><i class="fa-solid fa-circle-check"></i><div><b>OpenVAS is ready.</b></div></div>` : ""}
    ${s.installed ? ovFeedBlock(s, blocked || installing, updating) : ""}
    <div class="chan" style="margin-top:12px"><div class="chan-head"><i class="fa-solid fa-network-wired ci"></i><div class="txt"><b>Remote Greenbone scanner</b>
      <small>Offload vulnerability scanning to another Linux host; findings still import into Vulnerabilities → Findings.</small></div></div>
      <div class="chan-fields">
        <label class="chk full"><input type="checkbox" id="ovRemoteOn" ${s.remote?.enabled ? "checked" : ""}>Use a remote Greenbone scanner</label>
        <label>Remote host<input id="ovRemoteHost" value="${esc(s.remote?.host || "")}" placeholder="192.168.0.50 or scanner.example.net"></label>
        <label>SSH username<input id="ovRemoteSshUser" value="${esc(s.remote?.ssh_user || "")}" placeholder="lanpulse"></label>
        <label>SSH port<input id="ovRemoteSshPort" type="number" min="1" max="65535" value="${Number(s.remote?.ssh_port || 22)}"></label>
        <label>Remote GMP loopback port<input id="ovRemoteGmpPort" type="number" min="1" max="65535" value="${Number(s.remote?.gmp_port || 9390)}"></label>
        <label>Greenbone username<input id="ovRemoteGmpUser" value="${esc(s.remote?.username || "admin")}" autocomplete="username"></label>
        <label>Greenbone password<input id="ovRemoteGmpPassword" type="password" autocomplete="new-password" placeholder="Leave blank to keep saved password"></label>
      </div>
      <div class="btns" style="margin-top:10px">
        <button class="btn" id="ovRemoteSave">Save remote settings</button>
        <button class="btn" id="ovRemoteKey">Generate SSH key</button>
        <button class="btn" id="ovRemoteHostKey">Check host fingerprint</button>
        <button class="btn" id="ovRemoteTrust" disabled>Trust displayed fingerprint</button>
        <button class="btn primary" id="ovRemoteTest">Test connection</button>
      </div>
      <div id="ovRemoteFeedback" class="hint" style="margin-top:8px">${s.remote?.host_key_trusted ? "SSH host key saved. Verify it again if the remote server is rebuilt." : "Verify the SSH host fingerprint before trusting it."}</div>
      <textarea id="ovRemotePublicKey" rows="2" readonly placeholder="Generated public SSH key will appear here for you to add to the remote account's authorized_keys"></textarea>
      <div class="btns" style="margin-top:10px">
        <button class="btn primary" id="ovRemoteInstall">Install Greenbone on remote host</button>
        <button class="btn" id="ovRemoteUpdate">Update feed on remote host</button>
        <button class="btn" id="ovRemoteStatus">Check remote install status</button>
        <button class="btn" id="ovRemotePassword">Retrieve generated Greenbone password</button>
        <button class="btn danger sm" id="ovRemoteRemove">Remove remote Greenbone</button>
      </div>
      <div id="ovRemoteInstallStatus" class="hint" style="margin-top:8px">Remote provisioning requires a verified SSH host key, the LanPulse public key in the remote account's authorized_keys, and passwordless sudo for that account.</div>
      <p class="hint">Security: LanPulse uses key-only SSH with strict host-key checking and forwards GMP through an encrypted tunnel. GMP listens on remote loopback only. Do not expose it to your LAN or the internet. Install requires Docker, internet access, about 4 GB RAM and 15 GB free disk on the remote host.</p>
    </div>
    ${(!s.installed || /login doesn't match/.test(s.message || "")) && !installing ? `<div class="upd-staged"><div><b>Install OpenVAS on this server</b>
        <span class="muted">Needs about 4 GB of RAM, 15 GB of disk and internet access. It installs Docker (if missing) and the
        official Greenbone containers, and keeps their web page private to this machine.</span></div>
        <div class="btns"><button class="btn primary" id="ovInstall" ${blocked ? "disabled" : ""}><i class="fa-solid fa-download"></i>Install OpenVAS</button></div></div>` : ""}
    ${s.installed ? `<div class="form chan-fields" style="padding:0;margin-top:10px">
        <label class="chk full"><input type="checkbox" id="ovOn" ${s.enabled ? "checked" : ""}>Use OpenVAS for vulnerability scans</label>
      </div>
      ${!s.remote?.enabled ? `<div class="btns" style="margin-top:12px"><button class="btn danger sm" id="ovRemove" ${blocked || installing ? "disabled" : ""}>Remove OpenVAS</button></div>` : ""}
      <p class="hint" style="margin-top:8px">Only scan devices you own. Scans send many probe packets and can slow fragile or old devices.</p>` : ""}
    ${s.log ? `<details class="upd-log" ${installing || h.state === "failed" ? "open" : ""}><summary>Installer log</summary><pre>${esc(s.log)}</pre></details>` : ""}`;

  let remoteCandidate = "";
  const remoteFields = () => ({
    enabled: $("ovRemoteOn").checked, host: $("ovRemoteHost").value.trim(),
    ssh_user: $("ovRemoteSshUser").value.trim(), ssh_port: Number($("ovRemoteSshPort").value || 22),
    gmp_port: Number($("ovRemoteGmpPort").value || 9390), username: $("ovRemoteGmpUser").value.trim() || "admin",
    ...($("ovRemoteGmpPassword").value ? {password:$("ovRemoteGmpPassword").value} : {})
  });
  const remoteSave = async () => {
    const r = await api("/api/settings", "POST", {openvas:{remote:remoteFields()}});
    if (r) { $("ovRemoteGmpPassword").value = ""; toast("Remote scanner settings saved"); }
    return !!r;
  };
  $("ovRemoteSave")?.addEventListener("click", remoteSave);
  $("ovRemoteKey")?.addEventListener("click", async () => {
    if (!confirm("Generate a dedicated SSH key for LanPulse? The private key stays on this LanPulse host.")) return;
    const r = await api("/api/openvas/remote/key", "POST", {});
    if (r?.public_key) { $("ovRemotePublicKey").value = r.public_key; toast("SSH key generated; add the public key to the remote account's authorized_keys"); }
  });
  $("ovRemoteHostKey")?.addEventListener("click", async () => {
    if (!await remoteSave()) return;
    const r = await api("/api/openvas/remote/host-key", "POST", {remote:remoteFields()});
    if (r?.candidate && r?.fingerprint) {
      remoteCandidate = r.candidate;
      $("ovRemoteFeedback").textContent = "Compare this fingerprint with the one shown directly on the remote host: " + r.fingerprint;
      $("ovRemoteTrust").disabled = false;
      $("ovRemoteTrust").dataset.fingerprint = r.fingerprint;
    }
  });
  $("ovRemoteTrust")?.addEventListener("click", async () => {
    if (!remoteCandidate || !confirm("Have you independently verified this fingerprint on the remote host? Only trust it if the values match exactly.")) return;
    const r = await api("/api/openvas/remote/trust", "POST", {remote:remoteFields(),candidate:remoteCandidate,fingerprint:$("ovRemoteTrust").dataset.fingerprint});
    if (r) { $("ovRemoteTrust").disabled = true; $("ovRemoteFeedback").textContent = "SSH host key trusted."; toast("Remote SSH host key saved"); }
  });
  const remoteProvision = async (action) => {
    const status = $("ovRemoteInstallStatus");
    if (!await remoteSave()) return;
    status.textContent = action === "install" ? "Uploading installer and starting remote Greenbone setup…" : action === "update" ? "Starting the feed update on the remote host…" : "Contacting remote scanner…";
    const r = await api("/api/openvas/remote/provision", "POST", {action});
    if (!r) return;
    if (action === "status") {
      try {
        const state = JSON.parse(r.output || "{}");
        status.textContent = (state.state || "unknown") + ": " + (state.message || r.output || "No status available.");
      } catch { status.textContent = r.output || "Remote status returned no output."; }
    } else {
      status.textContent = action === "install" ? "Remote installation started. Use Check remote install status to follow progress; Greenbone feed synchronization can take 30–90 minutes." :
        action === "update" ? "Remote feed update started. Use Check remote install status to follow progress." : "Remote Greenbone removal requested.";
    }
  };
  $("ovRemoteInstall")?.addEventListener("click", () => {
    if (confirm("Install Greenbone Community Edition on the remote host? This downloads several GB, installs Docker if needed, and uses remote disk space. It does not change the local scanner.")) remoteProvision("install");
  });
  $("ovRemoteUpdate")?.addEventListener("click", () => remoteProvision("update"));
  $("ovRemoteStatus")?.addEventListener("click", () => remoteProvision("status"));
  $("ovRemoteRemove")?.addEventListener("click", () => {
    if (confirm("Permanently remove remote Greenbone and ALL its scan/feed data from the remote host?")) remoteProvision("remove");
  });
  $("ovRemotePassword")?.addEventListener("click", async () => {
    const r = await api("/api/openvas/remote/provision", "POST", {action:"credentials"});
    if (r?.output) {
      $("ovRemoteGmpPassword").value = r.output.trim();
      if (await remoteSave()) $("ovRemoteInstallStatus").textContent = "Generated Greenbone admin password retrieved and saved in LanPulse's protected settings.";
    }
  });
  $("ovRemoteTest")?.addEventListener("click", async () => {
    if (!await remoteSave()) return;
    const r = await api("/api/openvas/remote/test", "POST", {});
    if (r) $("ovRemoteFeedback").textContent = r.ok ? "Connection successful. Greenbone is ready." : "Connection failed: " + (r.message || "Not ready");
  });
  $("ovToLogin")?.addEventListener("click", () => { setTab = "account"; renderSettings(); });
  $("ovInstall")?.addEventListener("click", async () => {
    if (!confirm("Install OpenVAS? This downloads several GB, installs Docker if needed, and runs the official Greenbone containers on this server.")) return;
    const r = await api("/api/openvas/install", "POST", {action: "install"});
    if (r) { toast("Installing OpenVAS in the background"); renderScanner(body); }
  });
  $("ovFeedUpdate")?.addEventListener("click", async () => {
    $("ovFeedUpdate").disabled = true;
    const r = await api("/api/openvas/install", "POST", {action: "update"});
    if (r) toast("Updating the vulnerability feed in the background");
    renderScanner(body);
  });
  $("ovRemove")?.addEventListener("click", async () => {
    if (!confirm("Remove OpenVAS and all of its data from this server?")) return;
    const r = await api("/api/openvas/install", "POST", {action: "remove"});
    if (r) { toast("Removing OpenVAS"); renderScanner(body); }
  });
  const save = async () => {
    await api("/api/settings", "POST", {openvas: {enabled: $("ovOn").checked}});
    renderScanner(body);
  };
  $("ovOn")?.addEventListener("change", save);
}


/* Vulnerabilities > OpenVAS: target selection and scan queue live here, not in Settings. */
let ovWorkspacePoll = null;
function vulnSubtabOpen() {
  return view === "vulns" && $("openvasWorkspace") && !$("openvasWorkspace").classList.contains("hidden");
}
function setVulnSubtab(which) {
  const findings = $("vulnFindingsPanel"), workspace = $("openvasWorkspace"), feed = $("xfeedPanel");
  if (!findings || !workspace) return;
  if (!["findings", "openvas", "newx"].includes(which) || (which === "newx" && !feed)) which = "findings";
  findings.classList.toggle("hidden", which !== "findings");
  workspace.classList.toggle("hidden", which !== "openvas");
  feed?.classList.toggle("hidden", which !== "newx");
  document.querySelectorAll("[data-vuln-subtab]").forEach((b) => {
    const active = b.dataset.vulnSubtab === which;
    b.classList.toggle("on", active);
    b.setAttribute("aria-selected", active ? "true" : "false");
  });
  if (which !== "openvas") clearInterval(ovWorkspacePoll);
  if (which === "openvas") renderOpenvasWorkspace();
  else if (which === "newx") { if (typeof loadXfeed === "function") loadXfeed(); }
  else if (typeof loadVulns === "function") loadVulns();
}
function ovCaptureScroll(el) {
  const nodes = [];
  for (let n = el; n; n = n.parentElement) {
    if (n.scrollHeight > n.clientHeight + 1) nodes.push([n, n.scrollTop]);
  }
  return {nodes, windowY: window.scrollY};
}
function ovRestoreScroll(snapshot) {
  requestAnimationFrame(() => {
    snapshot.nodes.forEach(([node, top]) => { if (node.isConnected) node.scrollTop = top; });
    window.scrollTo(0, snapshot.windowY);
  });
}
async function renderOpenvasWorkspace(silent = false) {
  const body = $("openvasWorkspace");
  if (!body) return;
  if (!vulnSubtabOpen()) { clearInterval(ovWorkspacePoll); return; }
  clearInterval(ovWorkspacePoll);
  const scrollSnapshot = ovCaptureScroll(body);
  if (!silent) body.innerHTML = '<div class="loading-line"><i class="fa-solid fa-spinner fa-spin"></i>Loading scanner and targets…</div>';
  const s = await api("/api/openvas", "GET");
  if (!vulnSubtabOpen()) return;
  if (!s) { body.innerHTML = '<p class="hint">OpenVAS status is unavailable. Check the LanPulse service and try again.</p>'; return; }
  const devs = [...devices.values()].filter((d) => d.ip && d.online && !d.is_self).sort((a,b) => String(a.name || a.ip).localeCompare(String(b.name || b.ip)));
  const scanOf = Object.fromEntries((s.scans || []).map((x) => [x.ip, x]));
  const running = (x) => x && ["Requested", "Queued", "Running", "New"].includes(x.status);
  const rows = devs.map((d) => {
    const x = scanOf[d.ip], busy = running(x);
    const state = !x ? "Not scanned yet" : busy ? x.status + " · " + Number(x.progress || 0) + "%" :
      x.error ? x.error : x.finished ? Number(x.count || 0) + " findings · " + ago(x.finished) : x.status || "Not scanned";
    return '<div class="ov-row"><span class="ov-target"><b>' + esc(d.name || d.hostname || d.ip) + '</b> <span class="muted">' + esc(d.ip) +
      '</span></span><span class="muted ov-state">' + esc(state) + '</span><span class="ov-actions">' +
      (busy ? '<button class="btn sm danger" data-ov-stop="' + esc(d.ip) + '" title="Stop this scan and release the target">Stop / reset</button>' : '') +
      '<button class="btn sm" data-ov-workscan="' + esc(d.ip) +
      '" ' + (!s.ready || !s.enabled || busy ? "disabled" : "") + '>Scan</button></span></div>';
  }).join("");
  const history = (s.scans || []).slice().sort((a,b) => Number(b.started || 0)-Number(a.started || 0)).slice(0,100);
  body.innerHTML = '<div class="upd-head"><i class="fa-solid fa-shield-halved"></i><div><b>OpenVAS scan workspace</b><span>' +
    (s.ready ? "Scanner ready" : s.installed ? "Installed · waiting for feed/readiness" : "Not installed") + '</span></div></div>' +
    '<p class="hint">Choose specific online devices or queue all eligible devices. Scans run one at a time. Findings are imported into the existing Vulnerabilities dashboard.</p>' +
    (!s.installed ? '<div class="upd-note warn"><i class="fa-solid fa-circle-info"></i><div>OpenVAS is not installed on this LanPulse host. Configure or install a scanner in <button class="linkbtn" type="button" id="ovWorkspaceSettings">Settings → Scanner</button>.</div></div>' :
    !s.ready ? '<div class="upd-note warn"><i class="fa-solid fa-circle-info"></i><div><b>Scanner is not ready.</b> ' + esc(s.message || "Check the scanner connection in Settings.") + '</div></div>' : '') +
    (!s.enabled ? '<div class="upd-note warn"><i class="fa-solid fa-circle-info"></i><div>Enable OpenVAS in Settings → Scanner before launching scans.</div></div>' : '') +
    '<div class="form chan-fields" style="padding:8px 0"><label class="chk full"><input type="checkbox" id="ovWorkspaceAuto" ' + (s.auto ? "checked" : "") + '>Weekly automatic rescans (one device at a time)</label></div>' +
    '<div class="btns"><button class="btn primary" id="ovWorkspaceAll" ' + (s.ready && s.enabled && devs.length ? "" : "disabled") +
    '><i class="fa-solid fa-shield-halved"></i>Queue all online devices (' + devs.length + ')</button><button class="btn" id="ovWorkspaceRefresh"><i class="fa-solid fa-rotate"></i>Refresh</button></div>' +
    '<h4 style="margin:16px 0 6px">Targets</h4><div class="ov-list">' + (rows || '<p class="hint">No online devices are currently eligible to scan.</p>') + '</div>' +
    '<h4 style="margin:18px 0 6px">Recent scan history</h4><div class="ov-list">' +
    (history.map((x) => '<div class="ov-row"><span><b>' + esc(x.name || x.ip) + '</b> <span class="muted">' + esc(x.ip) +
      '</span></span><span class="muted">' + esc(x.status || "Unknown") + (running(x) ? " · " + Number(x.progress || 0) + "%" :
      x.finished ? " · " + ago(x.finished) : "") + (x.error ? " · " + esc(x.error) : "") + '</span><span class="muted">' +
      (x.finished ? Number(x.count || 0) + " findings" : "") + '</span></div>').join("") || '<p class="hint">No OpenVAS scans have been run yet.</p>') +
    '</div><p class="hint">Only scan devices you own or are authorized to assess. OpenVAS can generate substantial network and scanner load.</p>';
  if (silent) ovRestoreScroll(scrollSnapshot);
  $("ovWorkspaceSettings")?.addEventListener("click", () => { setTab = "scanner"; renderSettings(); });
  $("ovWorkspaceRefresh")?.addEventListener("click", renderOpenvasWorkspace);
  $("ovWorkspaceAuto")?.addEventListener("change", async (e) => {
    const r = await api("/api/settings", "POST", {openvas:{auto:e.target.checked}});
    if (!r) e.target.checked = !e.target.checked;
    else toast("Weekly OpenVAS schedule saved");
  });
  $("ovWorkspaceAll")?.addEventListener("click", async () => {
    const b = $("ovWorkspaceAll"); b.disabled = true;
    const r = await api("/api/openvas/scan", "POST", {all:true});
    if (r) toast("Queued " + r.queued + " scan(s)" + (r.skipped ? " · " + r.skipped + " skipped" : ""));
    await renderOpenvasWorkspace();
  });
  body.querySelectorAll("[data-ov-stop]").forEach((b) => b.addEventListener("click", async () => {
    const ip = b.dataset.ovStop;
    if (!confirm("Stop/reset the OpenVAS scan for " + ip + "? This will stop an active Greenbone task or remove it from the queue so it can be retried.")) return;
    b.disabled = true;
    const r = await api("/api/openvas/stop", "POST", {ip});
    if (r) toast("Scan stopped; target is ready to retry");
    await renderOpenvasWorkspace();
  }));
  body.querySelectorAll("[data-ov-workscan]").forEach((b) => b.addEventListener("click", async () => {
    b.disabled = true;
    const r = await api("/api/openvas/scan", "POST", {ip:b.dataset.ovWorkscan});
    if (r) toast("Scan queued");
    await renderOpenvasWorkspace();
  }));
  if ((s.scans || []).some((x) => running(x))) ovWorkspacePoll = setInterval(() => renderOpenvasWorkspace(true), 8000);
}
document.addEventListener("click", (e) => {
  const b = e.target.closest("[data-vuln-subtab]");
  if (b) setVulnSubtab(b.dataset.vulnSubtab);
});

/* Settings > YARA: install/repair the engine and manage the verified Forge Core rule feed. */
let yaraSettingsPoll = null;
function yaraSettingsOpen() {
  return !$("settings").classList.contains("hidden") && setTab === "yara";
}
async function renderYaraSettings(body) {
  clearInterval(yaraSettingsPoll);
  body.innerHTML = `<div class="loading-line"><i class="fa-solid fa-spinner fa-spin"></i>Checking YARA…</div>`;
  const [engine, task] = await Promise.all([
    api("/api/honeypot/yara/status", "GET"),
    api("/api/yara/manage/status", "GET")
  ]);
  if (!yaraSettingsOpen()) return;
  if (!engine || !task) {
    body.innerHTML = `<p class="hint">Couldn't retrieve YARA status. Check the LanPulse service and try again.</p>`;
    return;
  }
  drawYaraSettings(body, engine, task);
}
function drawYaraSettings(body, engine, task) {
  const running = ["queued", "installing"].includes(task.state);
  const available = !!engine.available;
  const helper = !!task.helper_installed;
  const login = !!task.login;
  const schedule = !!task.schedule_enabled;
  const managed = engine.managed || {};
  const errors = [...(engine.errors || [])];
  if (managed.last_error) errors.push(managed.last_error);
  const stamp = (v) => v ? esc(v.replace("T", " ").replace("Z", " UTC")) : "Not available";
  body.innerHTML = `
    <div class="upd-head"><i class="fa-solid fa-dna"></i><div><b>YARA malware rule scanner</b>
      <span>${available ? "engine available" : "engine unavailable"} · ${Number(engine.loaded || 0).toLocaleString()} rule files loaded</span></div></div>
    <p class="hint">YARA statically checks captured honeypot files against detection rules. LanPulse never executes captured samples.
      New installations install the engine and managed YARA Forge Core rules automatically. Use these controls to install, repair, or update them later.</p>
    ${!helper ? `<div class="upd-note warn"><i class="fa-solid fa-circle-info"></i><div><b>Settings management helper not installed.</b>
      Run <code>sudo ./install.sh --upgrade</code> on the LanPulse server once. This installs the restricted root helper and systemd watcher.</div></div>` : ""}
    ${!login ? `<div class="upd-note warn"><i class="fa-solid fa-lock"></i><div><b>Set a dashboard login first.</b>
      YARA setup changes system packages and services. These administrator actions are available only when LanPulse has a password-protected dashboard.</div></div>` : ""}
    ${task.message ? `<div class="upd-note ${task.state === "failed" ? "bad" : task.state === "done" ? "ok" : "busy"}"><i class="fa-solid fa-circle-info"></i><div><b>${esc(task.message)}</b></div></div>` : ""}
    <div class="chan"><div class="chan-head"><i class="fa-solid fa-shield-halved ci"></i><div class="txt"><b>Engine and managed rules</b>
      <small>${esc(managed.package || "YARA Forge Core")} · ${esc(managed.version || "not installed")}</small></div></div>
      <div class="chan-fields">
        <div><b>Engine</b><div class="muted">${available ? "Available" : "Not available"}</div></div>
        <div><b>Rules loaded</b><div class="muted">${Number(engine.loaded || 0).toLocaleString()} files · ${Number(managed.rule_count || 0).toLocaleString()} rules in package</div></div>
        <div><b>Rule files</b><div class="muted">${Number(engine.managed_files || 0)} managed · ${Number(engine.custom_files || 0)} custom</div></div>
        <div><b>Last updated</b><div class="muted">${stamp(managed.updated_at)}</div></div>
        <div><b>Last checked</b><div class="muted">${stamp(managed.checked_at)}</div></div>
        <div><b>Weekly updates</b><div class="muted">${schedule ? "Enabled" : "Disabled"}</div></div>
      </div>
      ${errors.length ? `<div class="upd-note bad" style="margin-top:10px"><b>Reported issues</b><div>${errors.map(esc).join("<br>")}</div></div>` : `<div class="upd-note ok" style="margin-top:10px"><i class="fa-solid fa-circle-check"></i><b>No YARA loading errors reported.</b></div>`}
      <div class="btns" style="margin-top:12px">
        <button class="btn primary" id="yaraInstall" ${!helper || !login || running ? "disabled" : ""}><i class="fa-solid fa-screwdriver-wrench"></i>Install / Repair</button>
        <button class="btn" id="yaraUpdate" ${!helper || !login || running || !available ? "disabled" : ""}><i class="fa-solid fa-rotate"></i>Update rules now</button>
      </div>
    </div>
    <div class="chan"><div class="chan-head"><i class="fa-solid fa-calendar-week ci"></i><div class="txt"><b>Automatic rule updates</b>
      <small>Managed YARA Forge Core rules are checked weekly by a systemd timer.</small></div></div>
      <div class="btns"><button class="btn" id="yaraSchedule" ${!helper || !login || running ? "disabled" : ""}>
        ${schedule ? "Disable weekly updates" : "Enable weekly updates"}</button></div>
    </div>
    ${task.log ? `<details class="upd-log" ${task.state === "failed" ? "open" : ""}><summary>YARA setup log</summary><pre>${esc(task.log)}</pre></details>` : ""}
    <p class="hint">Custom rules are kept separately under <code>/opt/lanpulse/data/yara-rules/</code>. Repairing or updating managed rules does not replace custom rules or the last known-good managed package if validation fails.</p>
  `;
  const send = async (action, prompt) => {
    if (prompt && !confirm(prompt)) return;
    const result = await api("/api/yara/manage", "POST", {action});
    if (result) {
      toast("YARA task queued");
      renderYaraSettings(body);
    }
  };
  $("yaraInstall")?.addEventListener("click", () => send("install",
    "Install or repair yara-python, validate the managed YARA Forge Core rules, and enable weekly updates?"));
  $("yaraUpdate")?.addEventListener("click", () => send("update",
    "Download and validate the latest YARA Forge Core rule package now?"));
  $("yaraSchedule")?.addEventListener("click", () => send(schedule ? "schedule_off" : "schedule_on",
    schedule ? "Disable automatic weekly YARA rule updates?" : "Enable automatic weekly YARA rule updates?"));
  if (running) yaraSettingsPoll = setInterval(() => {
    if (yaraSettingsOpen()) renderYaraSettings(body);
    else clearInterval(yaraSettingsPoll);
  }, 5000);
}

/* Settings > Ghidra: optional deep analysis of captured programs. Off until installed here. */
let ghidraSettingsPoll = null;
function ghidraSettingsOpen() {
  return !$("settings").classList.contains("hidden") && setTab === "ghidra";
}
async function renderGhidraSettings(body) {
  clearInterval(ghidraSettingsPoll);
  body.innerHTML = `<div class="loading-line"><i class="fa-solid fa-spinner fa-spin"></i>Checking Ghidra…</div>`;
  const st = await api("/api/ghidra/status", "GET");
  if (!ghidraSettingsOpen()) return;
  if (!st) {
    body.innerHTML = `<p class="hint">Couldn't retrieve Ghidra status. Check the LanPulse service and try again.</p>`;
    return;
  }
  const task = st.task || {};
  const running = ["queued", "installing"].includes(task.state);
  const helper = !!st.helper_installed, login = !!st.login, installed = !!st.installed;
  const gb = (mb) => (Number(mb || 0) / 1024).toFixed(1) + " GB";
  const blocked = !helper || !login || running;
  body.innerHTML = `
    <div class="upd-head"><i class="fa-solid fa-microscope"></i><div><b>Ghidra deep analysis</b>
      <span>${installed ? "installed · Ghidra " + esc(st.version || "") : "not installed"}${st.running ? " · analyzing a file now" : ""}${st.queue ? " · " + Number(st.queue) + " waiting" : ""}</span></div></div>
    <p class="hint">Ghidra is the NSA's open-source reverse-engineering tool. LanPulse can run it on programs your honeypot captures to list
      their functions, the text and addresses they use, direct kernel calls, and decompiled C for the most suspicious parts. It reads the file and never runs it.
      Each analysis runs in a locked-down service with no network, a 3 GB memory cap and a 20-minute limit.</p>
    <p class="hint">Installing downloads about 450 MB (Ghidra and, if needed, Java 21) and uses about 2 GB of disk. Ghidra needs about 4 GB of memory, so it is not offered on small boards like a Pi Zero.</p>
    ${!helper ? `<div class="upd-note warn"><i class="fa-solid fa-circle-info"></i><div><b>Settings helper not installed.</b>
      Run <code>sudo ./install.sh --upgrade</code> on the LanPulse server once.</div></div>` : ""}
    ${!login ? `<div class="upd-note warn"><i class="fa-solid fa-lock"></i><div><b>Set a dashboard login first.</b>
      Installing Ghidra adds system packages, so it is available only with a password-protected dashboard.</div></div>` : ""}
    ${!st.ram_ok ? `<div class="upd-note warn"><i class="fa-solid fa-memory"></i><div><b>Not enough memory.</b>
      This machine has ${gb(st.ram_mb)}; Ghidra needs about 4 GB.</div></div>` : ""}
    ${task.message ? `<div class="upd-note ${task.state === "failed" ? "bad" : task.state === "done" ? "ok" : "busy"}"><i class="fa-solid fa-circle-info"></i><div><b>${esc(task.message)}</b></div></div>` : ""}
    <div class="chan"><div class="chan-head"><i class="fa-solid fa-box-open ci"></i><div class="txt"><b>Ghidra</b>
      <small>${installed ? "Ghidra " + esc(st.version) + " · Java at " + esc(st.java || "?") : "Not installed"} · ${gb(st.ram_mb)} memory</small></div></div>
      <div class="btns">
        ${installed
          ? `<button class="btn" id="ghidraInstall" ${blocked ? "disabled" : ""}><i class="fa-solid fa-screwdriver-wrench"></i>Repair</button>
             <button class="btn ghost" id="ghidraRemove" ${blocked ? "disabled" : ""}><i class="fa-solid fa-trash"></i>Remove Ghidra</button>`
          : `<button class="btn primary" id="ghidraInstall" ${blocked || !st.ram_ok ? "disabled" : ""}><i class="fa-solid fa-download"></i>Install Ghidra</button>`}
      </div>
    </div>
    <div class="chan"><div class="chan-head"><i class="fa-solid fa-robot ci"></i><div class="txt"><b>Analyze new programs automatically</b>
      <small>When on, every new Linux or Windows program the honeypot captures is queued for Ghidra. One file is analyzed at a time.</small></div></div>
      <div class="btns"><button class="btn" id="ghidraAuto" ${!installed ? "disabled" : ""}>${st.auto ? "Turn off" : "Turn on"}</button></div>
    </div>
    ${task.log ? `<details class="upd-log" ${task.state === "failed" ? "open" : ""}><summary>Ghidra setup log</summary><pre>${esc(task.log)}</pre></details>` : ""}
  `;
  const send = async (action, prompt) => {
    if (prompt && !confirm(prompt)) return;
    const result = await api("/api/ghidra/manage", "POST", {action});
    if (result) {
      toast(action.startsWith("auto") ? "Saved" : "Ghidra task queued");
      renderGhidraSettings(body);
    }
  };
  $("ghidraInstall")?.addEventListener("click", () => send("install",
    "Download Ghidra (about 450 MB, checked against a pinned checksum) and Java 21 if needed, and install them on this server?"));
  $("ghidraRemove")?.addEventListener("click", () => send("remove", "Remove Ghidra from this server? Saved reports are kept."));
  $("ghidraAuto")?.addEventListener("click", () => send(st.auto ? "auto_off" : "auto_on"));
  if (running) ghidraSettingsPoll = setInterval(() => {
    if (ghidraSettingsOpen()) renderGhidraSettings(body);
    else clearInterval(ghidraSettingsPoll);
  }, 5000);
}
