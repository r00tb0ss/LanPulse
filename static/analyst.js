/* AI Security Analyst drawer: read-only Q&A over LanPulse's own data. Providers: Ollama, OpenAI-compatible, Anthropic. */

/* Model picker shared by the analyst drawer, the attacker panel and the sample panel. */
window.lpAiModels = [];
window.lpAiModelDefault = "";
const MODEL_KEY = "lp_ai_model";
window.lpAiModelChoice = () => { try { return localStorage.getItem(MODEL_KEY) || ""; } catch (e) { return ""; } };
window.lpAiModelSelectHtml = (id) => {
  if (!window.lpAiModels.length) return "";
  const pick = window.lpAiModelChoice();
  return '<label class="muted" style="display:block;font-size:11px;margin:6px 0 3px" for="' + id + '">AI model</label>' +
    '<select id="' + id + '" class="ai-model-pick" style="width:100%;margin-bottom:6px"><option value="">Default (' +
    esc(window.lpAiModelDefault || "configured model") + ')</option>' +
    window.lpAiModels.map((m) => '<option value="' + esc(m) + '"' + (m === pick ? " selected" : "") + '>' + esc(m) + '</option>').join("") + '</select>';
};
window.lpAiModelValue = (id) => { const el = document.getElementById(id); return el ? el.value : window.lpAiModelChoice(); };
window.lpAiRememberModel = (value) => { try { localStorage.setItem(MODEL_KEY, value || ""); } catch (e) { /* private mode */ } };
window.lpLoadAiModels = async () => {
  const r = await api("/api/ai/models", "GET", null, true);
  if (!r || r.error) return;
  window.lpAiModels = r.models || []; window.lpAiModelDefault = r.current || "";
};
window.lpLoadAiModels();            // ready before the first attacker or sample panel opens
document.addEventListener("change", (e) => {
  if (e.target.classList && e.target.classList.contains("ai-model-pick")) window.lpAiRememberModel(e.target.value);
});

(() => {
  let st = null, busy = false;
  const PROV = {
    ollama: ["Ollama (local)", "http://localhost:11434", "llama3.1"],
    openai: ["OpenAI-compatible (LM Studio, Groq, OpenRouter, OpenAI…)", "http://localhost:1234/v1", "gpt-4o-mini"],
    anthropic: ["Anthropic (Claude)", "https://api.anthropic.com", "claude-sonnet-5-5"],
  };
  const open = () => $("aiDrawer").classList.contains("hidden") === false;

  const SUGG_KEY = "lp_ai_sugg";           // suggested questions are hidden until asked for
  const suggOpen = () => { try { return localStorage.getItem(SUGG_KEY) === "1"; } catch (e) { return false; } };
  function renderSugg() {
    const box = $("aiSugg");
    if (!st || !st.enabled) { box.innerHTML = ""; return; }
    const on = suggOpen();
    box.innerHTML = `<button type="button" class="ai-chip" id="aiSuggTog">${on ? "Hide" : "Show"} suggested questions</button>`
      + (on ? (st.suggested || []).map(q => `<button type="button" class="ai-chip ai-q">${esc(q)}</button>`).join("") : "");
    $("aiSuggTog").onclick = () => { try { localStorage.setItem(SUGG_KEY, on ? "0" : "1"); } catch (e) { /* private mode */ } renderSugg(); };
    box.querySelectorAll(".ai-q").forEach(b => b.onclick = () => ask(b.textContent));
  }

  async function refresh() {
    st = await api("/api/ai", "GET");
    if (!st) return;
    if (st.enabled && !window.lpAiModels.length) window.lpLoadAiModels();
    $("aiSub").textContent = st.enabled ? `${st.model} · ${st.local ? "runs on your network" : st.cloud_evidence_consent ? "hosted provider · raw evidence sharing approved" : "hosted provider · approval required before evidence is sent"}`
                                        : "explains your network — never changes anything";
    renderSugg();
    if (!st.enabled) { showSetup(); if (!$("aiLog").children.length) note("The analyst is off. Choose a provider above to turn it on."); }
  }

  function note(text, cls) {
    const d = document.createElement("div"); d.className = "ai-msg " + (cls || "sys"); d.textContent = text;
    $("aiLog").appendChild(d); $("aiLog").scrollTop = $("aiLog").scrollHeight; return d;
  }

  // Shared with the captured-sample AI action. The server independently enforces this consent.
  window.lpEnsureCloudEvidenceConsent = async function() {
    await refresh();
    if (!st || !st.cloud_consent_required) return true;
    const accepted = window.confirm(
      "Send complete retained LanPulse evidence to the hosted " + st.provider + " provider?\n\n" +
      "This can include attempted honeypot usernames and passwords, raw honeypot sessions and commands, " +
      "raw threat-event history, LAN device names/IPs, captured-sample analysis, YARA matches, and runtime telemetry. " +
      "This is not redacted. The provider will receive the evidence needed to answer your question.\n\n" +
      "Choose OK to save one-time permission, or Cancel to send nothing."
    );
    if (!accepted) return false;
    const saved = await api("/api/settings", "POST", {ai: {cloud_evidence_consent: true}}, true);
    if (!saved) return false;
    await refresh();
    return !!(st && st.cloud_evidence_consent);
  };

  async function ask(q) {
    q = (q || "").trim();
    if (!q || busy) return;
    if (!st || !st.enabled) { showSetup(); return; }
    if (window.lpEnsureCloudEvidenceConsent && !(await window.lpEnsureCloudEvidenceConsent())) {
      note("No evidence was sent. Cloud evidence sharing was not approved.", "sys"); return;
    }
    busy = true; $("aiSend").disabled = true; $("aiQ").value = "";
    note(q, "me");
    const wait = note("Thinking…", "sys wait");
    const r = await api("/api/ai/ask", "POST", {question: q, model: window.lpAiModelChoice()}, true);
    wait.remove();
    if (r && r.answer) {
      const m = note(r.answer, "bot");
      const f = document.createElement("div"); f.className = "ai-foot";
      f.textContent = `${r.model} · ${r.local ? "answered on your network" : "full requested evidence was sent to " + r.provider} · read-only`;
      m.appendChild(f);
    } else note((r && r.error) || "No answer.", "err");
    busy = false; $("aiSend").disabled = false; $("aiQ").focus();
  }

  function showSetup() {
    const box = $("aiSetup"); box.classList.remove("hidden");
    const cur = (st && st.provider) || "ollama";
    box.innerHTML = `
      <label>Provider<select id="aiProv">${Object.entries(PROV).map(([k, v]) => `<option value="${k}" ${k === cur ? "selected" : ""}>${esc(v[0])}</option>`).join("")}</select></label>
      <label>Server address<input id="aiBase" placeholder=""></label>
      <label>Model<input id="aiModel" placeholder="" list="aiModelList" autocomplete="off"><datalist id="aiModelList">${(window.lpAiModels || []).map((m) => `<option value="${esc(m)}">`).join("")}</datalist></label>
      <label id="aiCtxRow">Context size (Ollama)<select id="aiCtx">${[[0, "Default (32k tokens)"], [8192, "8k tokens"], [16384, "16k tokens"], [32768, "32k tokens"], [65536, "64k tokens"], [131072, "128k tokens"], [262144, "256k tokens"]].map(([v, t]) => `<option value="${v}" ${st && st.context_setting === v ? "selected" : ""}>${t}</option>`).join("")}</select></label>
      <div class="muted" id="aiCtxHint" style="font-size:12px">How much evidence the model can read at once. Larger needs more GPU memory and runs slower; the model must support it.</div>
       <div class="muted" style="font-size:12px">Cloud provider API keys are managed in Settings &gt; API Keys. Local Ollama does not need a key.</div>
      <div class="ai-warn" id="aiWarn"></div>
      <div class="btns"><button class="btn" id="aiTest" type="button">Test</button>
        <button class="btn primary" id="aiSave" type="button">Save &amp; enable</button>
        <button class="btn" id="aiOff" type="button">Turn off</button></div>
      ${st && st.cloud_evidence_consent ? '<button class="btn" id="aiRevokeCloud" type="button">Revoke cloud evidence permission</button>' : ""}
      <div class="muted" id="aiMsg" style="font-size:12px"></div>`;
    const sync = () => {
      const p = $("aiProv").value, d = PROV[p];
      $("aiBase").placeholder = d[1]; $("aiModel").placeholder = d[2];
      $("aiCtxRow").style.display = $("aiCtxHint").style.display = p === "ollama" ? "" : "none";
      $("aiWarn").innerHTML = p === "anthropic"
        ? `<i class="fa-solid fa-triangle-exclamation"></i> Hosted Anthropic receives complete retained evidence—including attempted passwords, raw sessions/events, and LAN device details—only after a separate one-time confirmation. Local endpoints stay local.`
        : p === "openai" ? `<i class="fa-solid fa-circle-info"></i> A hosted OpenAI-compatible service receives complete retained evidence only after a separate one-time confirmation. Local endpoints stay local.`
        : `<i class="fa-solid fa-lock"></i> Local Ollama keeps evidence on your network.`;
    };
    $("aiProv").onchange = () => { $("aiBase").value = ""; $("aiModel").value = ""; sync(); };
    sync();
    const form = () => ({provider: $("aiProv").value, base_url: $("aiBase").value.trim(), model: $("aiModel").value.trim(), context: Number($("aiCtx").value) || 0});
    $("aiTest").onclick = async () => {
      $("aiMsg").textContent = "Testing…";
      const r = await api("/api/ai/test", "POST", form(), true);
      $("aiMsg").textContent = r ? r.message : "Test failed."; $("aiMsg").style.color = r && r.ok ? "var(--green)" : "var(--red)";
    };
    $("aiSave").onclick = async () => {
      if (await api("/api/settings", "POST", {ai: {...form(), enabled: true}})) { toast("Analyst enabled"); box.classList.add("hidden"); $("aiLog").innerHTML = ""; refresh(); }
    };
    const revoke = $("aiRevokeCloud");
    if (revoke) revoke.onclick = async () => {
      if (await api("/api/settings", "POST", {ai: {cloud_evidence_consent: false}}, true)) {
        toast("Cloud evidence permission revoked"); await refresh(); showSetup();
      }
    };
    $("aiOff").onclick = async () => {
      if (await api("/api/settings", "POST", {ai: {enabled: false}})) { toast("Analyst turned off"); refresh(); }
    };
  }

  function toggle(force) {
    const d = $("aiDrawer"), show = force === undefined ? d.classList.contains("hidden") : force;
    d.classList.toggle("hidden", !show); d.setAttribute("aria-hidden", String(!show));
    if (show) { refresh().then(() => $("aiQ").focus()); }
  }
  document.addEventListener("DOMContentLoaded", () => {
    $("btnAi").onclick = () => toggle();
    $("aiClose").onclick = () => toggle(false);
    $("aiCfgBtn").onclick = () => { $("aiSetup").classList.contains("hidden") ? showSetup() : $("aiSetup").classList.add("hidden"); };
    $("aiForm").onsubmit = (e) => { e.preventDefault(); ask($("aiQ").value); };
    $("aiQ").onkeydown = (e) => { if (e.key === "Enter" && !e.shiftKey) { e.preventDefault(); ask($("aiQ").value); } };
    document.addEventListener("keydown", (e) => { if (e.key === "Escape" && open()) toggle(false); });
  });
})();
