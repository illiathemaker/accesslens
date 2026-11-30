/* AccessLens - MV3 service worker. Owns recording state, buffers events in chrome.storage.local and
 * ships them in batches to the local backend. All state mutations are serialised through one queue. */
const BACKEND = "http://127.0.0.1:8000";
const VERSION = chrome.runtime.getManifest().version;
const KEY_REC = "accesslens_recording", KEY_BUF = "accesslens_buffer";
const BATCH = 20, FLUSH_MS = 2000, SCRIPT_IDS = ["accesslens-bridge", "accesslens-main"];

let chain = Promise.resolve(), flushTimer = null;
const enqueue = (fn) => { const p = chain.then(fn); chain = p.catch((e) => console.warn("AccessLens:", e)); return p; };
const getRec = async () => (await chrome.storage.local.get(KEY_REC))[KEY_REC] || null;
const setRec = (rec) => (rec ? chrome.storage.local.set({ [KEY_REC]: rec }) : chrome.storage.local.remove(KEY_REC));
const getBuf = async () => (await chrome.storage.local.get(KEY_BUF))[KEY_BUF] || [];

async function api(path, method, body) {
  const res = await fetch(BACKEND + path, { method, headers: { "Content-Type": "application/json" }, body: body ? JSON.stringify(body) : undefined });
  if (!res.ok) { let d = ""; try { d = (await res.json()).detail; } catch (_) { /* ignore */ } throw new Error(d || `HTTP ${res.status}`); }
  return res.json();
}
async function heartbeat() {
  try { await api("/api/extension/heartbeat", "POST", { version: VERSION, recording: !!(await getRec()) }); return true; } catch (_) { return false; }
}
function badge(on) { chrome.action.setBadgeText({ text: on ? "REC" : "" }); chrome.action.setBadgeBackgroundColor({ color: "#FF0055" }); }

/* Send buffered events (called inside the queue). Events stay buffered until the backend accepts them. */
async function flushNow() {
  const rec = await getRec(); if (!rec) return;
  for (;;) {
    const buf = await getBuf(); if (!buf.length) return;
    const chunk = buf.slice(0, 200);
    try { await api(`/api/sessions/${rec.sessionId}/events`, "POST", { events: chunk }); }
    catch (e) { rec.lastError = String(e.message || e); await setRec(rec); return; }
    await chrome.storage.local.set({ [KEY_BUF]: (await getBuf()).slice(chunk.length) });
    if (rec.lastError) { delete rec.lastError; await setRec(rec); }
  }
}
const scheduleFlush = () => { if (!flushTimer) flushTimer = setTimeout(() => { flushTimer = null; enqueue(flushNow); }, FLUSH_MS); };

async function setPageActive(origin, active) {
  const tabs = await chrome.tabs.query({ url: origin + "/*" }).catch(() => []);
  for (const t of tabs) {
    await chrome.scripting.executeScript({ target: { tabId: t.id }, world: "MAIN", func: (a) => { window.__accesslensActive = a; }, args: [active] }).catch(() => {});
  }
}

async function start({ tabId, origin, role, actor, assessment }) {
  if (await getRec()) throw new Error("A recording is already running. Stop it first.");
  if (!/^https?:\/\/[^/]+$/.test(origin)) throw new Error("Unsupported page. Open the target site in a normal http(s) tab.");
  if (origin === BACKEND || origin === "http://localhost:8000") throw new Error("Refusing to record the AccessLens dashboard itself.");
  if (!(await chrome.permissions.contains({ origins: [origin + "/*"] }))) throw new Error("Permission for this origin was not granted.");
  const session = await api("/api/sessions", "POST", { assessment, role, actor: actor || null, target: origin });
  await chrome.storage.local.set({ [KEY_BUF]: [] });
  await setRec({ sessionId: session.id, origin, role, actor: session.actor, assessment, count: 0, startedAt: Date.now() });
  await chrome.scripting.unregisterContentScripts({ ids: SCRIPT_IDS }).catch(() => {});
  await chrome.scripting.registerContentScripts([
    { id: SCRIPT_IDS[0], matches: [origin + "/*"], js: ["content_bridge.js"], runAt: "document_start", persistAcrossSessions: false },
    { id: SCRIPT_IDS[1], matches: [origin + "/*"], js: ["main_world_capture.js"], runAt: "document_start", world: "MAIN", persistAcrossSessions: false }]);
  await chrome.scripting.executeScript({ target: { tabId }, files: ["content_bridge.js"] });
  await chrome.scripting.executeScript({ target: { tabId }, files: ["main_world_capture.js"], world: "MAIN" });
  badge(true); heartbeat();
  return getState();
}

async function stop() {
  const rec = await getRec(); if (!rec) throw new Error("Not recording.");
  await setPageActive(rec.origin, false);
  await chrome.scripting.unregisterContentScripts({ ids: SCRIPT_IDS }).catch(() => {});
  await flushNow();
  const pending = (await getBuf()).length;
  if (pending) throw new Error(`${pending} events could not be delivered to ${BACKEND}. Start the backend and press Stop again.`);
  await api(`/api/sessions/${rec.sessionId}/stop`, "POST");
  await setRec(null); await chrome.storage.local.set({ [KEY_BUF]: [] }); badge(false); heartbeat();
  return { stopped: true, assessment: rec.assessment, sessionId: rec.sessionId, count: rec.count };
}

async function getState() {
  const rec = await getRec();
  return { recording: !!rec, ...(rec || {}), pending: (await getBuf()).length };
}

chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {
  const done = (p) => p.then((r) => sendResponse({ ok: true, ...r }), (e) => sendResponse({ ok: false, error: String(e.message || e) }));
  switch (msg && msg.type) {
    case "GET_CONFIG": // from content scripts: only answer for the approved origin
      done(enqueue(async () => {
        const rec = await getRec(); let from = ""; try { from = new URL(sender.url).origin; } catch (_) { /* ignore */ }
        return rec && from === rec.origin ? { active: true, origin: rec.origin, role: rec.role } : { active: false };
      })); return true;
    case "EVENT":
      enqueue(async () => {
        const rec = await getRec(); let from = ""; try { from = new URL(sender.url).origin; } catch (_) { /* ignore */ }
        if (!rec || from !== rec.origin || !msg.event) return;
        const buf = await getBuf(); buf.push(msg.event); rec.count += 1;
        await chrome.storage.local.set({ [KEY_BUF]: buf }); await setRec(rec);
        if (buf.length >= BATCH) await flushNow(); else scheduleFlush();
      }).catch(() => {});
      return false;
    case "START": done(enqueue(() => start(msg))); return true;
    case "STOP": done(enqueue(stop)); return true;
    case "GET_STATE": done(enqueue(getState)); return true;
    case "HEARTBEAT": done(heartbeat().then((ok) => ({ backend: ok }))); return true;
    default: return false;
  }
});

chrome.runtime.onInstalled.addListener(() => { chrome.alarms.create("accesslens-tick", { periodInMinutes: 0.5 }); badge(false); });
chrome.runtime.onStartup.addListener(async () => { chrome.alarms.create("accesslens-tick", { periodInMinutes: 0.5 }); badge(!!(await getRec())); });
chrome.alarms.onAlarm.addListener((a) => { if (a.name === "accesslens-tick") { heartbeat(); enqueue(flushNow); } });
