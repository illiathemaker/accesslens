const BACKEND = "http://127.0.0.1:8000";
const $ = (id) => document.getElementById(id);
let tab = null, origin = null, state = { recording: false };

const send = (msg) => chrome.runtime.sendMessage(msg);
const role = () => ($("role").value === "__custom" ? $("custom-role").value.trim() : $("role").value);
const setMsg = (t) => { $("msg").textContent = t || ""; };

function render() {
  $("target").textContent = state.recording ? state.origin.replace(/^https?:\/\//, "") : origin ? origin.replace(/^https?:\/\//, "") : "unsupported page";
  $("status").textContent = state.recording ? "RECORDING" : "IDLE";
  $("status").className = state.recording ? "recording" : "idle";
  $("count").textContent = state.recording ? state.count : 0;
  $("start").hidden = state.recording; $("stop").hidden = !state.recording;
  for (const id of ["assessment", "role", "custom-role", "actor"]) $(id).disabled = state.recording;
  if (state.recording) { $("assessment").value = state.assessment; $("actor").value = state.actor || ""; }
  $("start").disabled = !origin;
  if (state.pending > 0) setMsg(`${state.pending} events waiting for the backend…`);
}
async function refresh() { const r = await send({ type: "GET_STATE" }); if (r && r.ok) { state = r; render(); } }

$("role").addEventListener("change", () => { $("custom-role").hidden = $("role").value !== "__custom"; });

$("start").addEventListener("click", async () => {
  setMsg("");
  const name = $("assessment").value.trim(), r = role();
  if (!name || !r) return setMsg("Enter an assessment name and a role.");
  // Must be requested directly from the click: grants access to this one origin only.
  let granted = false;
  try { granted = await chrome.permissions.request({ origins: [origin + "/*"] }); } catch (e) { return setMsg(e.message); }
  if (!granted) return setMsg("Permission denied. Recording needs access to this site only.");
  const res = await send({ type: "START", tabId: tab.id, origin, role: r, actor: $("actor").value.trim(), assessment: name });
  if (!res.ok) return setMsg(res.error);
  state = res; setMsg("Recording. Use the application normally; reload is fine."); render();
});

$("stop").addEventListener("click", async () => {
  $("stop").disabled = true; setMsg("Flushing and finalizing…");
  const res = await send({ type: "STOP" });
  $("stop").disabled = false;
  if (!res.ok) return setMsg(res.error);
  state = { recording: false }; render();
  chrome.tabs.create({ url: `${BACKEND}/?assessment=${encodeURIComponent(res.assessment)}&autorun=1` });
});

(async function init() {
  [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  try { const u = new URL(tab.url); if (/^https?:$/.test(u.protocol)) origin = u.origin; } catch (_) { /* chrome:// etc. */ }
  const hb = await send({ type: "HEARTBEAT" });
  $("backend").textContent = hb && hb.backend ? "online" : "offline (start app.py)";
  $("backend").className = hb && hb.backend ? "ok" : "bad";
  await refresh(); setInterval(refresh, 1000);
})();
