// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 The LanPulse authors
"use strict";
/* Vulns > New exploits: exploits and exploited flaws published in the last day, week or month (Metasploit,
   Exploit-DB, CISA KEV, NVD), downloaded daily, with the devices on this network each one could affect. */

let xfData = null, xfDays = 7, xfSrc = "", xfPoll = null;
const XF_SRC = {metasploit: "Metasploit", exploitdb: "Exploit-DB", kev: "CISA KEV", nvd: "NVD"};
const XF_LEVEL = {
  affected: ["bad", "affects", "The vulnerability check already lists this CVE for the device"],
  runs: ["msf", "runs it", "NVD or CISA lists this flaw for software the device runs; its version may already be fixed"],
  targets: ["edb", "targets", "The exploit names the Windows version this device runs"],
  mentions: ["", "mentions", "The title names software this device runs. A hint, not a finding"],
};

function xfOpen() { return view === "vulns" && $("xfeedPanel") && !$("xfeedPanel").classList.contains("hidden"); }

async function loadXfeed() {
  const q = new URLSearchParams({days: xfDays, mine: $("xfMine")?.checked ? "true" : "false", src: xfSrc});
  const r = await api(`/api/exploits/feed?${q}`, "GET");
  if (!r) return;
  xfData = r;
  renderXfeed();
  clearInterval(xfPoll);
  if (r.state === "refreshing") xfPoll = setInterval(() => { if (xfOpen()) loadXfeed(); else clearInterval(xfPoll); }, 5000);
}

function xfSourceLine(s) {
  return Object.entries(XF_SRC).map(([k, name]) => {
    const x = (s.sources || {})[k] || {};
    if (x.error) return `<span style="color:#fca5a5" title="${esc(x.error)}"><i class="fa-solid fa-triangle-exclamation"></i> ${name}: ${esc(x.error.slice(0, 80))}</span>`;
    if (x.ok) return `<span class="muted"><i class="fa-solid fa-circle-check" style="color:#86efac"></i> ${name} ${ago(x.ok)}</span>`;
    return `<span class="muted"><i class="fa-regular fa-circle"></i> ${name} not downloaded yet</span>`;
  }).join(" &nbsp; ");
}

function xfRow(e) {
  const best = e.best || 0;
  const cves = (e.cves || []).map((c) => `<a href="https://nvd.nist.gov/vuln/detail/${encodeURIComponent(c)}" target="_blank" rel="noopener">${esc(c)}</a>`).join(", ");
  const bits = [];
  if (e.src === "metasploit") {
    bits.push(`<code>${esc(e.module)}</code>`);
    if (e.how === "added or updated") bits.push(`<span title="LanPulse's first download can't tell new modules from changed ones; from the next day on, only new modules are listed">added or updated ${esc(e.date)}</span>`);
    if (e.disclosed) bits.push(`disclosed ${esc(e.disclosed)}`);
    if (e.check) bits.push(`<span title="The module has a check method: it can test whether a target is vulnerable without exploiting it">has check</span>`);
  } else if (e.src === "exploitdb") {
    bits.push(`EDB-${esc(e.id.split(":")[1])}`, esc(e.type || ""), esc(e.platform || ""));
    if (e.verified) bits.push(`<span title="Exploit-DB verified this exploit">verified ✓</span>`);
  } else if (e.src === "kev") {
    bits.push(esc(`${e.vendor} ${e.product}`));
    if (e.due) bits.push(`CISA fix-by ${esc(e.due)}`);
  } else if (e.src === "nvd") {
    bits.push(...(e.exploit_refs || []).slice(0, 2).map((u) => {
      let host = ""; try { host = new URL(u).host; } catch (_) { return ""; }
      return `<a href="${esc(u)}" target="_blank" rel="noopener noreferrer" title="${esc(u)}">exploit: ${esc(host)}</a>`;
    }));
  }
  if (cves) bits.push(cves);
  const score = e.score != null ? `<span class="score-chip ${sevOf(e.score)}" style="height:20px;min-width:32px;font-size:11px">${e.score.toFixed(1)}</span> ` : "";
  const hits = (e.matches || []).map((m) => {
    const [cls, word, tip] = XF_LEVEL[m.level] || XF_LEVEL.mentions;
    return `<button class="xf-hit" type="button" data-dev-id="${esc(m.id)}" title="${esc(tip)}. ${esc(m.why || "")}">
      <span class="tagchip ${cls}">${word}</span>${esc(m.name)} <span class="muted">${esc(m.ip)}${m.port ? `:${m.port}` : ""}</span></button>`;
  }).join("");
  const desc = e.desc && e.desc !== e.title ? `<div class="cve-desc">${esc(e.desc.length > 260 ? e.desc.slice(0, 257).replace(/\s+\S*$/, "") + "…" : e.desc)}</div>` : "";
  const title = e.url ? `<a class="xf-title" href="${esc(e.url)}" target="_blank" rel="noopener noreferrer">${esc(e.title || e.id)}</a>` : `<b>${esc(e.title || e.id)}</b>`;
  return `<div class="xf hit${best}">
    <span class="xf-src ${esc(e.src)}">${XF_SRC[e.src] || esc(e.src)}</span>
    <div class="xf-main">${score}${title}${e.ransomware ? ' <span class="tagchip bad">ransomware</span>' : ""}
      <div class="xf-meta">${bits.filter(Boolean).join(" · ")}</div>${desc}
      ${hits ? `<div class="xf-hits">${hits}</div>` : ""}</div></div>`;
}

function renderXfeed() {
  const s = xfData;
  if (!s) return;
  const badge = $("xfeedBadge");
  if (badge) { badge.textContent = s.matched || ""; badge.classList.toggle("hidden", !s.matched); }
  const parts = [];
  if (s.demo) parts.push(`<i class="fa-solid fa-circle-info"></i> The demo doesn't download exploit lists. On a real install this tab fills in daily.`);
  else if (!s.enabled) parts.push(`<b>The New exploits feed is off.</b> Turn it on in Vulns &gt; Settings.`);
  else if (s.state === "refreshing") parts.push(`<i class="fa-solid fa-spinner fa-spin"></i> Downloading the exploit lists…`);
  else if (s.last_run) parts.push(`Refreshed ${ago(s.last_run)}, next refresh about a day later. ${s.total} entr${s.total === 1 ? "y" : "ies"} since ${esc(s.since)}`
    + (s.matched ? `, <b style="color:#fca5a5">${s.matched} ${s.matched === 1 ? "matches" : "match"} your devices</b>.` : ", none match your devices."));
  else parts.push(`<i class="fa-solid fa-hourglass-half"></i> The first download starts about a minute after LanPulse starts.`);
  if (!s.demo && s.enabled) parts.push(xfSourceLine(s));
  if (s.first_baseline) parts.push(`<span class="muted">Metasploit's list has no "added" date, so the first download shows modules added <i>or updated</i> in the last 30 days. From tomorrow on, only modules that are new since then are listed.</span>`);
  if (s.sources?.nvd?.error && !s.has_key) parts.push(`<span class="muted">A free NVD API key (Settings &gt; API Keys) avoids NVD's rate limit.</span>`);
  $("xfStatus").innerHTML = `<div>${parts.join("<br>")}</div>`;

  const q = ($("xfSearch")?.value || "").trim().toLowerCase();
  const rows = (s.entries || []).filter((e) => !q || [e.title, e.module, e.desc, e.vendor, e.product, e.platform, ...(e.cves || []),
    ...(e.matches || []).map((m) => `${m.name} ${m.ip}`)].join(" ").toLowerCase().includes(q));
  if (!rows.length) {
    $("xfList").innerHTML = `<div class="xf-empty">${s.total && q ? "Nothing matches that filter." :
      $("xfMine")?.checked ? "No new exploits in this window match your devices." : s.last_run ? "Nothing new in this window." : "No entries yet."}</div>`;
    return;
  }
  let html = "", day = "";
  for (const e of rows.slice(0, 600)) {
    if (e.date !== day) { day = e.date; html += `<div class="xf-day">${esc(day)}</div>`; }
    html += xfRow(e);
  }
  if (rows.length > 600) html += `<div class="xf-empty">${rows.length - 600} more. Narrow the window or filter.</div>`;
  $("xfList").innerHTML = html;
}

(function initXfeed() {
  if (!$("xfeedPanel")) return;
  const seg = (id, attr, set) => $(id).addEventListener("click", (e) => {
    const b = e.target.closest("button"); if (!b) return;
    $(id).querySelectorAll("button").forEach((x) => x.classList.toggle("on", x === b));
    set(b.dataset[attr]); loadXfeed();
  });
  seg("xfDays", "days", (v) => { xfDays = +v || 7; });
  seg("xfSrc", "src", (v) => { xfSrc = v || ""; });
  $("xfMine").addEventListener("change", loadXfeed);
  $("xfSearch").addEventListener("input", renderXfeed);
  $("xfRefresh").onclick = async () => {
    if (await api("/api/exploits/feed/refresh", "POST")) { toast("Downloading the exploit lists"); setTimeout(loadXfeed, 1500); }
  };
  $("xfList").addEventListener("click", (e) => {
    const d = e.target.closest("[data-dev-id]"); if (d) goDevice(d.dataset.devId);
  });
  // badge on the sub-tab: how many new entries match a device (loaded once shortly after start)
  setTimeout(async () => { const r = await api("/api/exploits/feed?days=7", "GET", null, true); if (r && !r.error) { xfData = r; renderXfeed(); } }, 6000);
})();
