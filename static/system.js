// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 The LanPulse authors
"use strict";
/* Settings > System: network, scanning and web server options (formerly /etc/default/lanpulse). */

const SYS_LABEL = {iface: "network interface", subnet: "subnet", workers: "parallel scans", port: "port", https: "HTTPS", host: "listen address", certificate: "HTTPS certificate"};

async function renderSystem(body) {
  body.innerHTML = `<div class="loading-line"><i class="fa-solid fa-spinner fa-spin"></i>Loading…</div>`;
  const v = await api("/api/system", "GET");
  if (setTab !== "system") return;
  if (!v) { body.innerHTML = `<p class="hint">Couldn't load system settings.</p>`; return; }
  drawSystem(body, v);
}

function drawSystem(body, v, note = "") {
  const s = v.system, run = v.running;
  const detected = v.network_inventory?.managed_networks || v.network_inventory?.networks || [];
  const conflicts = v.network_inventory?.conflicts || [];
  const networkRows = detected.map((n) => {
    const manual = n.source === "manual";
    const method = n.kind === "direct" ? "Direct · ARP" : n.kind === "routed" ? "Routed · IP scan" : "Manual · route required";
    return "<div class='chan-fields' style='padding:9px 0;border-bottom:1px solid var(--line)' data-net-id='" + esc(n.id || "") +
      "' data-net-source='" + esc(n.source || "") + "' data-net-cidr='" + esc(n.cidr || "") + "' data-net-iface='" + esc(n.iface || "") + "'>" +
      "<div class='full' style='display:flex;justify-content:space-between;gap:12px;align-items:center'><span><b>" + esc(n.name || n.cidr) +
      "</b><small class='muted' style='display:block'>" + esc(n.iface || "Route selected automatically") + " · " + esc(n.gateway || n.local_ip || "No gateway reported") +
      " · " + esc(n.source || n.kind || "manual") + "</small></span><span class='muted' style='text-align:right;font-size:12px'>" + esc(n.cidr) +
      "<small style='display:block'>" + method + "</small></span></div>" +
      "<div class='full' style='display:flex;gap:16px;flex-wrap:wrap;margin-top:6px'>" +
      "<label class='chk'><input type='checkbox' data-net-approved " + (n.approved ? "checked" : "") + ">Approve network</label>" +
      "<label class='chk'><input type='checkbox' data-net-enabled " + (n.enabled ? "checked" : "") + (n.approved ? "" : " disabled") + ">Enable scanning</label>" +
      "<label class='chk'><input type='checkbox' data-net-overlap " + (n.overlap_confirmed ? "checked" : "") + ">Confirm overlap (if applicable)</label>" +
      (manual || n.status === "unavailable" ? "<button class='btn sm danger' type='button' data-net-remove>Remove</button>" : "") +
      "</div><small class='muted'>" + esc(n.status === "approval-required" ? "Newly discovered: review and approve before scanning." :
        n.status === "manual-review-required" ? "Manual range: verify a matching route, then approve and enable scanning." :
        n.reason || ("Status: " + (n.status || "detected"))) +
      "</small>" + (() => { const d = n.scan; if (!d) return ""; const when = d.last_successful_scan ? new Date(d.last_successful_scan * 1000).toLocaleString() : "Never"; const details = d.last_successful_scan ? "Last success " + when + " · " + Number(d.devices_found || 0) + " devices · " + Number(d.duration_ms || 0) + " ms" : "No successful scan recorded yet"; const route = [d.iface || n.iface, d.gateway ? "next hop " + d.gateway : ""].filter(Boolean).join(" · "); const issue = d.status === "error" ? " · Last error: " + (d.last_error || d.reason || "unknown error") : d.status === "paused" ? " · Paused: " + (d.reason || "route unavailable") : ""; return "<small class='muted' style='display:block;margin-top:5px'>" + esc(details) + (route ? " · " + esc(route) : "") + esc(issue) + "</small>"; })() +
      "</div>";
  }).join("");
  const conflictHtml = conflicts.length ? "<div class='upd-note warn' style='margin-top:8px'><i class='fa-solid fa-triangle-exclamation'></i><div><b>Overlapping network ranges</b>" +
    conflicts.map((c) => "<div style='font-size:12px;margin-top:4px'>" + esc(c.cidrs.join(" ↔ ")) + " · " + esc(c.interfaces.join(" / ")) + "</div>").join("") +
    "</div></div>" : "";
  const opt = (val, label, cur) => `<option value="${esc(val)}" ${String(cur) === String(val) ? "selected" : ""}>${esc(label)}</option>`;
  const portsList = [[100, "Top 100 (fastest)"], [200, "Top 200"], [1000, "Top 1000 (recommended)"], [5000, "Top 5000"]];
  if (!portsList.some(([n]) => n === +s.top_ports)) portsList.push([+s.top_ports, `Top ${s.top_ports}`]);
  body.innerHTML = `
    <p class="hint">These used to live in <code>/etc/default/lanpulse</code>. Scanning changes apply right away; network and
      web server changes apply when LanPulse restarts.</p>
    ${note ? `<div class="upd-note bad"><i class="fa-solid fa-triangle-exclamation"></i><div>${esc(note)}</div></div>` : ""}
    ${v.pending.length ? `<div class="upd-note warn"><i class="fa-solid fa-rotate"></i><div><b>Restart LanPulse to apply:</b>
      ${v.pending.map((k) => esc(SYS_LABEL[k] || k)).join(", ")}.
      <div class="btns" style="margin-top:8px"><button class="btn primary sm" id="sysRestart"><i class="fa-solid fa-power-off"></i>Restart now</button></div></div></div>` : ""}
    ${caBlock(v.ca)}

    <div class="chan"><div class="chan-head"><i class="fa-solid fa-satellite-dish ci"></i><div class="txt"><b>Scanning</b>
      <small>Applies right away.</small></div></div>
      <div class="chan-fields">
        <label>Check which devices are online every<select id="sy_interval">${[[5, "5 seconds"], [10, "10 seconds"], [20, "20 seconds"], [30, "30 seconds"], [60, "minute"]]
          .map(([n, l]) => opt(n, l, s.interval)).join("")}${[5, 10, 20, 30, 60].includes(+s.interval) ? "" : opt(s.interval, `${s.interval} seconds`, s.interval)}</select></label>
        <label>Mark a device offline after<select id="sy_offline">${[[0, "Automatic"], [60, "1 minute"], [180, "3 minutes"], [600, "10 minutes"], [1800, "30 minutes"]]
          .map(([n, l]) => opt(n, l, s.offline_after)).join("")}${[0, 60, 180, 600, 1800].includes(+s.offline_after) ? "" : opt(s.offline_after, `${s.offline_after} seconds`, s.offline_after)}</select></label>
        <label class="full chk-line"><input type="checkbox" id="sy_deep" ${s.deep ? "checked" : ""}> Port and OS scans (nmap). Needed for security checks and vulnerabilities.</label>
        <label>Ports in a quick scan<select id="sy_ports">${portsList.map(([n, l]) => opt(n, l, s.top_ports)).join("")}</select></label>
        <label>Re-scan each device every<select id="sy_rescan">${[[30, "30 minutes"], [60, "hour"], [360, "6 hours"], [1440, "day"]]
          .map(([n, l]) => opt(n, l, s.rescan)).join("")}${[30, 60, 360, 1440].includes(+s.rescan) ? "" : opt(s.rescan, `${s.rescan} minutes`, s.rescan)}</select></label>
        <label>Scans at the same time <span class="muted">(restart)</span><select id="sy_workers">${[1, 2, 3, 4].map((n) => opt(n, n, s.workers)).join("")}</select></label>
        <div class="full muted" style="font-size:12px">Lab machines and servers can get a thorough all-ports scan: open the device and click <b>Thorough scan</b>.</div>
      </div></div>

    <div class="chan"><div class="chan-head"><i class="fa-solid fa-network-wired ci"></i><div class="txt"><b>Network</b>
      <small>Now scanning <b>${esc(run.subnet)}</b> on <b>${esc(run.iface)}</b> (this machine is ${esc(run.my_ip)}, gateway ${esc(run.gateway || "unknown")}). Applies after a restart.</small></div></div>
      <div class="chan-fields">
        <label>Network interface<select id="sy_iface">${opt("", `Automatic (${run.iface})`, s.iface)}${v.interfaces.map((n) => opt(n, n, s.iface)).join("")}</select></label>
        <label>Subnet to scan<input id="sy_subnet" value="${esc(s.subnet)}" placeholder="Automatic (${esc(run.subnet)})"></label>
        <div class="full"><b>Detected networks</b>
          <div class="muted" style="font-size:12px;margin:4px 0 8px">Approve only networks you own or are authorized to scan. ARP is used only on directly attached networks; remote ranges require a current route. Overlapping ranges stay paused until confirmed on both entries.</div>
          ${networkRows || "<div class='muted' style='font-size:12px'>No private LAN networks detected yet.</div>"}
          ${conflictHtml}
          <div class="chan-fields" style="padding:10px 0 0">
            <label>Network name<input id="sy_net_name" maxlength="48" placeholder="Lab VLAN"></label>
            <label>Private IPv4 CIDR<input id="sy_net_cidr" placeholder="10.40.0.0/24"></label>
            <label>Pin to interface (optional)<input id="sy_net_iface" maxlength="32" placeholder="eth0"></label>
            <div class="full"><button class="btn sm" type="button" id="sy_net_add"><i class="fa-solid fa-plus"></i>Add manual network</button></div>
          </div>
        </div>
      </div></div>

    <div class="chan"><div class="chan-head"><i class="fa-solid fa-server ci"></i><div class="txt"><b>Web server</b>
      <small>Now at <b>${run.https ? "https" : "http"}://${esc(location.hostname)}:${esc(run.port)}</b>. Applies after a restart.</small></div></div>
      <div class="chan-fields">
        <label>Port<input id="sy_port" type="number" min="1" max="65535" value="${esc(s.port)}"></label>
        <label>Listen on<select id="sy_host">${opt("0.0.0.0", "All network addresses", s.host)}${opt("::", "All addresses (IPv4 + IPv6)", s.host)}${opt("127.0.0.1", "This machine only", s.host)}</select></label>
        <label class="full chk-line"><input type="checkbox" id="sy_https" ${s.https ? "checked" : ""}> HTTPS with LanPulse's own certificate (recommended: keeps your password private on the network)</label>
        <label class="full">Extra host names <span class="muted">(only needed without a login, e.g. lanpulse.mydomain.com)</span>
          <input id="sy_hosts" value="${esc((s.allow_hosts || []).join(", "))}" placeholder="none"></label>
        <div class="full muted" style="font-size:12px" id="sy_warn"></div>
      </div></div>

    <p class="hint" style="font-size:12px">Locked out after changing the port or HTTPS? On the LanPulse machine run
      <code>sudo /opt/lanpulse/venv/bin/python /opt/lanpulse/app.py --data-dir /opt/lanpulse/data --reset-web</code> then
      <code>sudo systemctl restart lanpulse</code>.</p>
    <div class="modal-foot"><span class="test-res" id="syRes"></span>
      <button class="btn primary" id="sySave"><i class="fa-solid fa-floppy-disk"></i>Save</button></div>`;

  const warn = () => {
    const port = +$("sy_port").value, https = $("sy_https").checked, host = $("sy_host").value;
    const msgs = [];
    if (port !== +run.port && v.ufw) msgs.push(`The ufw firewall is on. Allow the new port first, or you won't be able to connect:
      <code>sudo ufw allow from 192.168.0.0/16 to any port ${port} proto tcp</code>`);
    if (port !== +run.port || https !== run.https) msgs.push(`After restarting, LanPulse will be at <b>${https ? "https" : "http"}://${esc(location.hostname)}:${port}</b>.`);
    if (https && !run.https) msgs.push("Your browser will warn about the certificate the first time; choose to continue, then download the CA certificate here so the warning goes away.");
    if (host === "127.0.0.1") msgs.push(`<span style="color:#fca5a5">"This machine only" means you can't open LanPulse from other computers.</span>`);
    $("sy_warn").innerHTML = msgs.join("<br>");
  };
  ["sy_port", "sy_https", "sy_host"].forEach((id) => $(id).addEventListener("input", warn));
  warn();

  body.querySelectorAll("[data-net-approved]").forEach((el) => el.addEventListener("change", () => {
    const enabled = el.closest("[data-net-id]")?.querySelector("[data-net-enabled]");
    if (enabled) { enabled.disabled = !el.checked; if (!el.checked) enabled.checked = false; }
  }));
  body.querySelectorAll("[data-net-remove]").forEach((el) => el.addEventListener("click", () => {
    const id = el.closest("[data-net-id]")?.dataset.netId;
    v.network_inventory.managed_networks = (v.network_inventory.managed_networks || []).filter((n) => n.id !== id);
    drawSystem(body, v);
  }));
  if ($("sy_net_add")) $("sy_net_add").onclick = () => {
    const cidr = $("sy_net_cidr").value.trim(), name = $("sy_net_name").value.trim() || cidr, iface = $("sy_net_iface").value.trim();
    if (!cidr) { toast("Enter a private IPv4 CIDR first."); return; }
    v.network_inventory.managed_networks = v.network_inventory.managed_networks || [];
    v.network_inventory.managed_networks.push({id: "manual-draft-" + Date.now(), source: "manual", kind: "manual",
      cidr, name, iface, approved: false, enabled: false, overlap_confirmed: false, status: "manual-review-required"});
    drawSystem(body, v);
  };

  $("sySave").onclick = async () => {
    const payload = {interval: +$("sy_interval").value, offline_after: +$("sy_offline").value, deep: $("sy_deep").checked,
      top_ports: +$("sy_ports").value, rescan: +$("sy_rescan").value, workers: +$("sy_workers").value,
      iface: $("sy_iface").value, subnet: $("sy_subnet").value.trim(),
      networks: [...body.querySelectorAll("[data-net-id]")].map((row) => ({
        id: row.dataset.netId, source: row.dataset.netSource, cidr: row.dataset.netCidr, iface: row.dataset.netIface,
        name: row.querySelector("[data-net-name]")?.value || row.querySelector("b")?.textContent || row.dataset.netCidr,
        approved: !!row.querySelector("[data-net-approved]")?.checked,
        enabled: !!row.querySelector("[data-net-enabled]")?.checked,
        overlap_confirmed: !!row.querySelector("[data-net-overlap]")?.checked
      })),
      port: +$("sy_port").value, host: $("sy_host").value,
      https: $("sy_https").checked, allow_hosts: $("sy_hosts").value.split(/[\s,]+/).filter(Boolean)};
    const r = await api("/api/system", "POST", payload, true);
    if (!r || r.error) { $("syRes").className = "test-res bad"; $("syRes").textContent = r?.error || "Couldn't save."; toast(r?.error || "Couldn't save."); return; }
    drawSystem(body, r);
    toast(r.pending.length ? "Saved. Restart LanPulse to apply the network and web server changes." : "Saved and applied");
  };
  if ($("sysRestart")) $("sysRestart").onclick = () => restartLanPulse(v);
  wireCaBlock();
}

// Settings > System > HTTPS certificate authority: download LanPulse's CA certificate (public part only).
function caBlock(ca) {
  if (!ca) return "";
  const head = (small) => `<div class="chan" id="sy_ca"><div class="chan-head"><i class="fa-solid fa-certificate ci"></i><div class="txt">
    <b>HTTPS certificate authority</b><small>${small}</small></div></div>`;
  const err = ca.error ? `<div class="full upd-note bad"><i class="fa-solid fa-triangle-exclamation"></i><div>LanPulse couldn't make its certificate authority: ${esc(ca.error)}</div></div>` : "";
  if (ca.status === "off" && ca.error) return head("HTTPS is on but LanPulse couldn't make its certificate.") + `<div class="chan-fields ca-box">${err}</div></div>`;
  if (ca.status === "off") return head("LanPulse is on plain HTTP, so there is no certificate to install yet. Turn on HTTPS: LanPulse makes its own certificate authority straight away, you download and install it here, then restart.") + `
    <div class="chan-fields ca-box"><div class="full btns"><button class="btn primary sm" id="sy_ca_on"><i class="fa-solid fa-lock"></i>Turn on HTTPS</button></div></div></div>`;
  if (ca.status === "custom") return head(`LanPulse is serving <code>${esc(ca.cert || "")}</code>, which it didn't make, so there's no LanPulse CA to download yet.`) + `
    <div class="chan-fields ca-box">${err}
      <div class="full muted" style="font-size:12px">If that certificate came from your own certificate authority, keep it and install that CA instead.
        Otherwise switch to LanPulse's own: it makes the CA now, you download and install it here, then restart.
        ${ca.in_data ? "The current certificate and key are kept next to it as <code>cert.pem.replaced-&lt;date&gt;</code>." : "Your certificate file isn't touched; LanPulse just stops using it."}</div>
      <div class="full btns"><button class="btn primary sm" id="sy_ca_adopt"><i class="fa-solid fa-certificate"></i>Use LanPulse's own certificate authority</button></div>
    </div></div>`;
  const dir = String(ca.path || "/opt/lanpulse/data/lanpulse-ca.pem");
  const lead = ca.status === "pending"
    ? "HTTPS starts when LanPulse restarts (button above). Install this first and the browser won't warn at all after the restart."
    : "Install this on a device once and the browser warning goes away, also after LanPulse renews its server certificate.";
  return head(lead) + `
    <div class="chan-fields ca-box">
      <div class="full btns">
        <a class="btn primary sm" id="sy_ca_dl" href="/api/system/ca.crt" download="lanpulse-ca.crt"><i class="fa-solid fa-download"></i>Download the CA certificate</a>
        <a class="btn ghost sm" href="/api/system/ca.crt?format=der" download="lanpulse-ca.cer" title="Same certificate in binary (DER) form, for devices that won't take the .crt">.cer (DER)</a>
      </div>
      <div class="full ca-fp"><span class="muted">SHA-256 fingerprint</span>
        <code id="sy_ca_fp">${esc(ca.fingerprint_sha256)}</code>
        <button class="btn ghost sm" id="sy_ca_copy" title="Copy the fingerprint"><i class="fa-regular fa-copy"></i></button></div>
      <div class="full muted" style="font-size:12px">${esc(ca.subject || "")}${ca.not_after ? ` · valid until ${esc(ca.not_after)}` : ""}</div>
      <div class="full muted" style="font-size:12px">Before trusting it, check the fingerprint matches on the LanPulse machine:
        <code>sudo openssl x509 -in ${esc(dir)} -noout -fingerprint -sha256</code></div>
      <details class="full ca-how"><summary>How to install it</summary><ul>
        <li><b>Windows</b> (Chrome, Edge): open the file, <i>Install Certificate</i>, <i>Local Machine</i>, place it in <i>Trusted Root Certification Authorities</i>.</li>
        <li><b>macOS</b>: open the file to add it to Keychain Access (System), double-click it, <i>Trust</i>, <i>When using this certificate: Always Trust</i>.</li>
        <li><b>iPhone / iPad</b>: download it in Safari, install it in <i>Settings, Profile Downloaded</i>, then turn it on in <i>Settings, General, About, Certificate Trust Settings</i>.</li>
        <li><b>Android</b>: <i>Settings, Security, Encryption &amp; credentials, Install a certificate, CA certificate</i>.</li>
        <li><b>Firefox</b> (its own list on every system): <i>Settings, Privacy &amp; Security, Certificates, View Certificates, Authorities, Import</i>, tick <i>Trust this CA to identify websites</i>.</li>
        <li><b>Linux</b>: <code>sudo cp lanpulse-ca.crt /usr/local/share/ca-certificates/ &amp;&amp; sudo update-ca-certificates</code> (Chrome on Linux: <i>chrome://certificate-manager</i>, <i>Custom</i>, import).</li>
      </ul>
      <p class="muted" style="font-size:12px">This CA can only vouch for local names (<code>localhost</code>, <code>.local</code>, <code>.lan</code>, <code>.home.arpa</code>, <code>.internal</code>, this machine's name) and private addresses, so even a stolen copy of its key couldn't impersonate a real web site. Its key never leaves the LanPulse machine. Restart your browser after installing.</p></details>
    </div></div>`;
}

function wireCaBlock() {
  const on = $("sy_ca_on");
  if (on) on.onclick = () => { $("sy_https").checked = true; $("sy_https").dispatchEvent(new Event("input")); $("sySave").click(); };
  const ad = $("sy_ca_adopt");
  if (ad) ad.onclick = async () => {
    if (!confirm("Switch HTTPS to LanPulse's own certificate authority? After the restart browsers warn once until you install the new CA certificate on each device.")) return;
    ad.disabled = true;
    const r = await api("/api/system/ca/adopt", "POST", {}, true);
    if (!r || r.error) { ad.disabled = false; toast(r?.error || "Couldn't switch the certificate."); return; }
    drawSystem($("setBody"), r);
    toast("CA ready. Download and install it, then restart LanPulse.");
  };
  const b = $("sy_ca_copy");
  if (!b) return;
  b.onclick = async () => {
    try { await navigator.clipboard.writeText($("sy_ca_fp").textContent.trim()); toast("Fingerprint copied"); }
    catch (_) { toast("Select the fingerprint and copy it"); }
  };
}

async function restartLanPulse(v) {
  const s = v.system;
  const target = `${s.https ? "https" : "http"}://${location.hostname}:${s.port}/`;
  const same = target === `${location.protocol}//${location.host}/`;
  if (!confirm(same ? "Restart LanPulse now? The dashboard will be back in a few seconds."
    : `Restart LanPulse now? It will move to ${target}`)) return;
  const r = await api("/api/system/restart", "POST");
  if (!r) return;
  closeSettings();
  const bar = document.createElement("div");
  bar.className = "updated-bar";
  bar.innerHTML = `<i class="fa-solid fa-spinner fa-spin"></i><span>Restarting LanPulse…${same ? "" : ` Moving to <a href="${esc(target)}">${esc(target)}</a>`}</span>`;
  document.body.appendChild(bar);
  if (!same) { setTimeout(() => { location.href = target; }, 9000); return; }
  await new Promise((res) => setTimeout(res, 4000));
  for (let i = 0; i < 60; i++) {
    try { const x = await fetch("/api/system"); if (x.ok || x.status === 401) { location.reload(); return; } } catch (_) {}
    await new Promise((res) => setTimeout(res, 2000));
  }
  bar.querySelector("span").textContent = "LanPulse is taking a while to come back. Check it with: sudo systemctl status lanpulse";
}
