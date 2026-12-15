// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 The LanPulse authors
"use strict";
/* Settings > See all traffic. On a switched network LanPulse only sees traffic sent to itself, so an attack from one
   device to another never reaches it. This page always says whether LanPulse is blind, works out what kind of network
   it is on, and gives the steps to fix it: a one-click port mirror for UniFi switches (preview, confirm, undo),
   Proxmox, other managed switches, and networks without a managed switch. */

let saMethod = "", saPorts = null, saPreview = null, saPoll = null;

const SA_METHODS = [
  ["unifi", "fa-network-wired", "UniFi switch"],
  ["proxmox", "fa-server", "Proxmox / VMs"],
  ["managed", "fa-sitemap", "Other managed switch"],
  ["none", "fa-plug-circle-xmark", "No managed switch"],
];

const SA_VENDORS = [
  ["Cisco IOS / Catalyst", "monitor session 1 source interface Gi0/1 both\nmonitor session 1 destination interface Gi0/8"],
  ["Ubiquiti EdgeSwitch", "monitor session 1 source interface 0/1\nmonitor session 1 destination interface 0/8\nmonitor session 1 mode"],
  ["MikroTik CRS / hEX (switch chip)", "/interface ethernet switch set switch1 mirror-source=ether1 mirror-target=ether8"],
  ["Netgear Smart / Plus", "Web UI: System > Monitoring > Mirroring (or Port Mirroring): source port 1, destination port 8, enable."],
  ["TP-Link Easy Smart / Omada", "Web UI: Monitoring > Port Mirror (Easy Smart), or the switch's Ports > Port Mirroring in Omada."],
  ["HPE / Aruba", "Web UI: Troubleshooting or Port Mirroring. CLI on ProCurve: mirror-port 8, then interface 1 monitor."],
];

function saSightHtml(st) {
  const s = st.sight || {};
  if (s.seeing) {
    return `<div class="sa-sight on"><i class="fa-solid fa-eye"></i><div><b>LanPulse sees traffic between your other devices.</b>
      ${fmtN(s.foreign)} packets between other devices have been checked so far${s.capture_iface ? ` (mirror card <code>${esc(s.capture_iface)}</code>)` : ""}.
      Exploit attempts from one device to another show in Threats &gt; Exploits and floods.</div></div>`;
  }
  const why = !s.inspecting ? `Packet inspection isn't running${s.error ? `: ${esc(s.error)}` : ""}, so LanPulse can't check either way.`
    : s.capture_iface && !s.capture_running ? `The mirror card <code>${esc(s.capture_iface)}</code> isn't capturing${s.capture_error ? `: ${esc(s.capture_error)}` : ""}.`
    : s.capture_iface ? `Listening on <code>${esc(s.capture_iface)}</code>, but no traffic between other devices has arrived yet. If you just set the mirror up, give it a minute.`
    : "Only traffic to this server, traffic that crosses your router, and your router's IPS reach LanPulse.";
  return `<div class="sa-sight off"><i class="fa-solid fa-eye-slash"></i><div><b>LanPulse can't see attacks between your other devices.</b>
    A switch only sends each device its own traffic, so an exploit from one device to another (say a Kali VM against a
    Windows VM) goes straight through the switch and never reaches LanPulse. ${why}</div></div>`;
}

function saFactsHtml(st) {
  const chip = (on, icon, txt) => `<span class="chip ${on ? "" : "sa-off"}"><i class="fa-solid ${icon}"></i>${txt}</span>`;
  const ready = (st.cards || []).filter((c) => c.ready);
  return `<div class="sa-facts">
    ${chip(st.unifi, "fa-network-wired", st.unifi ? "UniFi connected" : "No UniFi controller")}
    ${st.vm ? chip(true, "fa-server", `LanPulse runs in a ${esc(st.vm)} VM`) : ""}
    ${st.snmp ? chip(true, "fa-sitemap", `${st.snmp} SNMP switch${st.snmp > 1 ? "es" : ""}`) : ""}
    ${chip(true, "fa-ethernet", `Main card <code>${esc(st.main_iface || "?")}</code>`)}
    ${chip(ready.length, "fa-ethernet", ready.length ? `Spare card${ready.length > 1 ? "s" : ""}: ${ready.map((c) => `<code>${esc(c.name)}</code>`).join(" ")}` : "No spare network card")}
  </div>`;
}

function saCardHtml(st) {
  const cur = (st.sight || {}).capture_iface || "";
  const cards = st.cards || [];
  const opts = [`<option value="">Only the main card (${esc(st.main_iface || "")})</option>`].concat(cards.map((c) =>
    `<option value="${esc(c.name)}" ${c.name === cur ? "selected" : ""}>${esc(c.name)} · ${c.ready ? "plugged in, no IP: ready" :
      c.has_ip ? "has an IP address (carries normal traffic)" : c.wireless ? "Wi-Fi (can't receive a mirror)" : "not plugged in"}</option>`));
  return `<div class="chan"><div class="chan-head"><i class="fa-solid fa-ethernet ci"></i>
      <div class="txt"><b>Card that receives the mirrored traffic</b><small>The switch sends its copies to a spare port. Plug a second
      network card of this machine into that port (a USB Ethernet adapter works) and pick it here. LanPulse brings it up
      without an IP address and checks it the same way as the main card.</small></div></div>
    <div class="chan-fields" style="padding:12px">
      <label class="full">Mirror card<select id="saCard">${opts.join("")}</select></label>
      ${cards.length ? "" : `<div class="full muted" style="font-size:12px">This machine has only one network card. For a switch mirror add a second one; for a VM, add a second network card to the VM (see the Proxmox steps).</div>`}
      <div class="full btns"><button class="btn" id="saCardSave"><i class="fa-solid fa-floppy-disk"></i>Use this card</button><span class="test-res" id="saCardRes"></span></div>
    </div></div>`;
}

function saUnifiHtml(st) {
  if (!st.unifi) {
    return `<p>LanPulse can set up the mirror port on your UniFi switch for you, with one click and an Undo button.
      Connect your UniFi controller first.</p>
      <div class="btns"><button class="btn primary" data-sago="unifi"><i class="fa-solid fa-plug"></i>Connect UniFi</button></div>`;
  }
  const m = st.mirror;
  if (m) {
    return `<div class="sa-current"><i class="fa-solid fa-clone"></i><div><b>Mirror on:</b> ${esc(m.switch_name)} copies
      <b>${esc(m.src_name)}</b> to <b>${esc(m.dst_name)}</b>. Set up by LanPulse ${ago(m.t)}${m.verified === false ? ", but UniFi didn't show the change when LanPulse read it back" : ""}.
      <span class="muted">Undo puts ${esc(m.dst_name)} back exactly as it was.</span>
      ${(st.sight || {}).capture_iface || st.demo ? "" : `<span class="sa-warn">Next: pick the card plugged into ${esc(m.dst_name)} under "Card that receives the mirrored traffic" below.</span>`}</div>
      <button class="btn" id="saUndo"><i class="fa-solid fa-rotate-left"></i>Undo</button></div>
      <span class="test-res" id="saRes"></span>`;
  }
  return `<p>Pick the port to watch, and the spare port where this machine's mirror card is plugged in. LanPulse shows you
    the change before it sends anything, changes only that one port, and can undo it.</p>
    <div id="saPorts" class="muted">Reading your switches…</div>`;
}

function saPortsHtml(swMac) {
  if (!saPorts) return "";
  if (saPorts.error) return `<div class="test-res bad">${esc(saPorts.error)}</div>`;
  const sws = saPorts.switches || [];
  if (!sws.length) return `<p class="muted">UniFi didn't report any UniFi switches. Mirroring needs a UniFi switch (USW); the gateway's own ports can't be set up from here.</p>`;
  const sw = sws.find((s) => s.mac === swMac) || sws[0];
  const label = (p) => `${esc(p.name)}${p.name !== `Port ${p.idx}` ? ` (port ${p.idx})` : ""}`;
  const what = (p) => p.uplink ? "uplink: everything between this switch and the rest of the network"
    : [...p.devices, ...p.who].slice(0, 3).join(", ") || (p.up ? "nothing known" : "empty");
  const srcs = sw.ports.filter((p) => p.src_ok).sort((a, b) => b.suggest - a.suggest);
  const dsts = sw.ports.filter((p) => p.dst_ok);
  const blocked = sw.ports.filter((p) => !p.dst_ok);
  return `<div class="chan-fields sa-pick">
      ${sws.length > 1 ? `<label class="full">Switch<select id="saSw">${sws.map((s) => `<option value="${esc(s.mac)}" ${s.mac === sw.mac ? "selected" : ""}>${esc(s.name)} ${esc(s.model)}</option>`).join("")}</select></label>` : ""}
      <label class="full">Watch this port<select id="saSrc">${srcs.map((p, i) => `<option value="${p.idx}">${label(p)} · ${esc(what(p))}${i === 0 && p.uplink ? " (suggested)" : ""}</option>`).join("")}</select></label>
      <label class="full">Send the copy to (spare port with the mirror card)<select id="saDst" ${dsts.length ? "" : "disabled"}>${dsts.length
        ? dsts.map((p) => `<option value="${p.idx}">${label(p)} · plugged in, nothing else on it</option>`).join("")
        : `<option>No spare port is ready</option>`}</select></label>
      ${dsts.length ? "" : `<div class="full sa-warn">No port on ${esc(sw.name)} can safely receive the copy. Plug this machine's spare network card into a free port, then press Refresh.</div>`}
      <div class="full btns"><button class="btn primary" id="saPrev" ${dsts.length ? "" : "disabled"}><i class="fa-solid fa-eye"></i>Preview the change</button>
        <button class="btn" id="saRefresh"><i class="fa-solid fa-rotate"></i>Refresh</button><span class="test-res" id="saRes"></span></div>
      <details class="full sa-why"><summary>Why can't I pick other ports?</summary>
        <p class="muted">The port that receives a mirror stops carrying normal traffic, so LanPulse only offers a port that is plugged in and
        has nothing else on it.</p>
        <ul>${blocked.map((p) => `<li><b>${label(p)}</b>: ${esc(p.dst_why)}</li>`).join("")}</ul></details>
      <div class="full" id="saPrevBox"></div>
    </div>
    <p class="muted" style="font-size:12px">Watching the uplink shows every conversation that crosses this switch to your router and
    other switches. To catch two devices on the <i>same</i> switch talking to each other, watch one of their ports instead
    (for example the Proxmox host's port). UniFi mirrors one port per switch.</p>`;
}

function saPreviewHtml(p) {
  const row = (k, a, b) => `<tr><td>${k}</td><td>${esc(a ?? "default")}</td><td><b>${esc(b ?? "default")}</b></td></tr>`;
  const b = p.before || {}, a = p.after || {};
  return `<div class="sa-preview"><b><i class="fa-solid fa-triangle-exclamation"></i>${esc(p.summary)}</b>
    <table class="sa-diff"><tr><th>${esc(p.dst_name)}</th><th>Now</th><th>After</th></tr>
      ${row("Operation", b.op_mode || "switching", "mirroring")}
      ${row("Copy of", b.mirror_port_idx ? `port ${b.mirror_port_idx}` : "—", p.src_name === `Port ${p.src}` ? p.src_name : `${p.src_name} (port ${p.src})`)}</table>
    <p class="muted">Watching ${esc(p.src_name)}: ${esc(p.watching)}. ${esc(p.dst_name)} will stop carrying normal traffic, which is
    fine because only the mirror card is on it. Every other port and setting on ${esc(p.switch_name)} is sent back unchanged.</p>
    <div class="btns"><button class="btn primary" id="saApply"><i class="fa-solid fa-check"></i>Apply in UniFi</button>
      <button class="btn" id="saCancel">Cancel</button></div></div>`;
}

function saProxmoxHtml(st) {
  return `<div class="t-setup"><h3><i class="fa-solid fa-server"></i>Attacks between VMs on the same Proxmox host</h3>
      <p>Traffic between two VMs on one Proxmox bridge never leaves the host, so no switch can mirror it. On the Proxmox host run:</p>
      <pre class="code">sh proxmox-mirror.sh start &lt;LanPulse VM ID&gt;    # copies every VM's traffic to LanPulse
sh proxmox-mirror.sh status
sh proxmox-mirror.sh stop  &lt;LanPulse VM ID&gt;    # undo</pre>
      <p>The script is in LanPulse's <code>tools/</code> folder. It only copies packets; nothing is redirected. Run start again
      after starting new VMs. It doesn't survive a reboot of the host. Keep the mirror card below on "Only the main card".</p></div>
    <div class="t-setup" style="margin-top:10px"><h3><i class="fa-solid fa-network-wired"></i>A switch mirror into a LanPulse VM</h3><ol>
      <li>Plug a spare network port of the Proxmox host into the switch's mirror port.</li>
      <li>On the host, make a bridge for it with no IP that forwards everything (a normal bridge drops mirrored packets):
        <pre class="code">auto vmbr9
iface vmbr9 inet manual
    bridge-ports eno2
    bridge-stp off
    bridge-fd 0
    bridge-ageing 0</pre>
        in <code>/etc/network/interfaces</code> (use your spare port's name instead of <code>eno2</code>), then <code>ifreload -a</code>.</li>
      <li>Add a second network card to the LanPulse VM on <code>vmbr9</code> (Hardware &gt; Add &gt; Network Device, untick Firewall).</li>
      <li>In the VM it shows up as a new card. Pick it below as the mirror card.</li>
      ${st.unifi ? "<li>Set up the mirror itself on the UniFi tab.</li>" : "<li>Set up the mirror on your switch (see Other managed switch).</li>"}</ol></div>`;
}

function saManagedHtml() {
  const V = SA_VENDORS;
  return `<div class="t-setup"><h3><i class="fa-solid fa-sitemap"></i>Mirror a port on your switch</h3><ol>
      <li>Plug this machine's spare network card into a free port on the switch (port 8 in the examples) and pick it below.</li>
      <li>In the switch's settings, look for <b>Port Mirroring</b>, <b>Monitor session</b> or <b>SPAN</b>. Set the <b>source</b> to the
        port you want to watch (the uplink to your router sees the most) and the <b>destination</b> to the port from step 1.</li>
      <li>Come back here: the banner at the top turns green once mirrored traffic arrives.</li></ol>
      <div class="rules-tabs" id="saVend">${V.map(([n], i) => `<button data-i="${i}" class="${i ? "" : "on"}">${esc(n)}</button>`).join("")}</div>
      <pre class="code" id="saVendTxt">${esc(V[0][1])}</pre>
      <p>The destination port stops carrying normal traffic on most switches. Don't pick the port LanPulse's main card uses.</p></div>`;
}

function saNoneHtml() {
  return `<div class="t-setup"><h3><i class="fa-solid fa-plug-circle-xmark"></i>No managed switch</h3>
    <p>A plain (unmanaged) switch can't send copies anywhere. Two ways to fix that:</p><ol>
      <li><b>A small managed switch with port mirroring.</b> Many cost about as much as a meal out (for example a 5- or 8-port
        "Easy Smart" or "Plus" switch). Put it between your router and your main switch, mirror the uplink port, and follow the
        Other managed switch steps.</li>
      <li><b>A network tap</b> between your router and the switch, with its monitor port on this machine's spare card.</li></ol>
    <p>Until then LanPulse still catches attacks on itself, everything that crosses your router (send its log, Settings &gt; Threats)
    and what your router's IPS blocks. A small sensor program that watches from a second machine is on the roadmap.</p></div>`;
}

async function renderSeeAllSettings(body) {
  clearInterval(saPoll);
  body.innerHTML = `<p class="hint">Loading…</p>`;
  const st = await api("/api/mirror/status", "GET");
  if (!st) { body.innerHTML = `<p class="hint">Couldn't read the status.</p>`; return; }
  if (!saMethod) saMethod = st.kind === "unknown" ? (st.vm ? "proxmox" : "managed") : st.kind;
  const pane = saMethod === "unifi" ? saUnifiHtml(st) : saMethod === "proxmox" ? saProxmoxHtml(st)
    : saMethod === "managed" ? saManagedHtml() : saNoneHtml();
  body.innerHTML = `<p class="hint">Can LanPulse see attacks between your other devices? It needs a copy of their traffic from your switch (a mirror port).</p>
    <div id="saSight">${saSightHtml(st)}</div>
    ${saFactsHtml(st)}
    <div class="rules-tabs sa-tabs">${SA_METHODS.map(([k, i, n]) => `<button data-m="${k}" class="${k === saMethod ? "on" : ""}"><i class="fa-solid ${i}"></i> ${n}${k === st.kind ? " ·&nbsp;detected" : ""}</button>`).join("")}</div>
    <div class="sa-pane">${pane}</div>
    ${saCardHtml(st)}`;
  body.querySelectorAll(".sa-tabs button").forEach((b) => b.onclick = () => { saMethod = b.dataset.m; renderSeeAllSettings(body); });
  body.querySelectorAll("[data-sago]").forEach((b) => b.onclick = () => { setTab = b.dataset.sago; renderSettings(); });
  const vend = $("saVend");
  if (vend) vend.querySelectorAll("button").forEach((b) => b.onclick = () => {
    vend.querySelectorAll("button").forEach((x) => x.classList.toggle("on", x === b));
    $("saVendTxt").textContent = SA_VENDORS[Number(b.dataset.i)][1];
  });
  $("saCardSave").onclick = async () => {
    const r = await api("/api/mirror/capture", "POST", {iface: $("saCard").value}, true);
    const res = $("saCardRes");
    const cap = r && r.capture;
    if (cap && settings && settings.exploits) settings.exploits.capture_iface = cap.iface || "";
    res.className = `test-res ${cap && !cap.error ? "ok" : "bad"}`;
    res.textContent = !r ? "No response" : r.error ? r.error : cap.error ? `Failed: ${cap.error}` : cap.iface ? `Listening on ${cap.iface}.` : "Using the main card only.";
    if (r && r.status) $("saSight").innerHTML = saSightHtml(r.status);
  };
  if ($("saUndo")) $("saUndo").onclick = async () => {
    $("saUndo").disabled = true;
    const r = await api("/api/mirror/unifi/undo", "POST", {}, true);
    if (r && r.undone) { toast("Mirror removed. The port is back as it was."); renderSeeAllSettings(body); }
    else { const res = $("saRes"); res.className = "test-res bad"; res.textContent = (r && r.error) || "No response"; $("saUndo").disabled = false; }
  };
  if (saMethod === "unifi" && st.unifi && !st.mirror) await saLoadPorts(body);
  saPoll = setInterval(async () => {
    if (setTab !== "seeall" || $("settings").classList.contains("hidden")) { clearInterval(saPoll); return; }
    const s2 = await api("/api/mirror/status", "GET", null, true);
    if (s2 && s2.sight && $("saSight")) $("saSight").innerHTML = saSightHtml(s2);
  }, 10000);
}


async function saLoadPorts(body, keepSw) {
  const r = await api("/api/mirror/unifi/ports", "GET", null, true);
  saPorts = r || {error: "No response from LanPulse."};
  saPreview = null;
  const box = $("saPorts");
  if (!box) return;
  box.classList.remove("muted");
  box.innerHTML = saPortsHtml(keepSw);
  const wire = () => {
    if ($("saSw")) $("saSw").onchange = () => { box.innerHTML = saPortsHtml($("saSw").value); wire(); };
    if ($("saRefresh")) $("saRefresh").onclick = () => saLoadPorts(body, $("saSw")?.value);
    if ($("saPrev")) $("saPrev").onclick = async () => {
      const sw = $("saSw")?.value || saPorts.switches[0].mac;
      const q = {switch: sw, src: Number($("saSrc").value), dst: Number($("saDst").value)};
      const p = await api("/api/mirror/unifi/preview", "POST", q, true);
      const res = $("saRes");
      if (!p || p.error) { res.className = "test-res bad"; res.textContent = (p && p.error) || "No response"; return; }
      res.textContent = "";
      saPreview = p;
      $("saPrevBox").innerHTML = saPreviewHtml(p);
      $("saCancel").onclick = () => { saPreview = null; $("saPrevBox").innerHTML = ""; };
      $("saApply").onclick = async () => {
        $("saApply").disabled = true;
        const a = await api("/api/mirror/unifi/apply", "POST", {...q, token: p.token}, true);
        if (!a || a.error) {
          $("saApply").disabled = false;
          res.className = "test-res bad"; res.textContent = (a && a.error) || "No response";
          return;
        }
        toast(`Mirror on: ${a.src_name} → ${a.dst_name}`);
        renderSeeAllSettings(body);
      };
    };
  };
  wire();
}

/* For the first-run guide: one short status line and the detected setup. */
async function seeAllWizardFill(el) {
  const st = await api("/api/mirror/status", "GET", null, true);
  if (!el || !st) return;
  const how = st.kind === "unifi" ? "LanPulse can set up the mirror port on your UniFi switch for you, with Undo."
    : st.vm === "Proxmox" ? "LanPulse runs in a Proxmox VM: one script on the host lets it see traffic between your VMs."
    : st.kind === "managed" ? "Your switch can mirror a port to LanPulse. Settings has the steps for common brands."
    : "If your switch is managed, it can mirror a port to LanPulse. Settings has the steps.";
  el.innerHTML = `${saSightHtml(st)}${saFactsHtml(st)}<p class="wiz-how">${how}</p>`;
}
