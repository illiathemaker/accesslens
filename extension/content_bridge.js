/* AccessLens - isolated-world bridge. Receives events from the MAIN-world script, redacts them (second layer
 * of defence besides the backend), verifies the approved origin and forwards them to the service worker. */
(() => {
  "use strict";
  if (window.__accesslensBridge) return;
  window.__accesslensBridge = true;

  const REDACTED = "[REDACTED]", MAX_BODY = 4096;
  const SAFE_HEADERS = new Set(["content-security-policy", "x-content-type-options", "x-frame-options",
    "strict-transport-security", "access-control-allow-origin", "access-control-allow-credentials", "referrer-policy"]);
  const filterHeaders = (h) => { const o = {}; if (h) for (const [k, v] of Object.entries(h)) if (SAFE_HEADERS.has(k.toLowerCase())) o[k.toLowerCase()] = String(v).slice(0, 300); return o; };
  const SENSITIVE = /passw(or)?d|pwd|secret|token|api[-_]?key|authorization|auth(?!or)|cookie|session|csrf|xsrf|jwt|bearer|credential|private[-_]?key|access[-_]?key|signature|otp|^sid$/i;
  const JWT = /eyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]*/g;
  const BEARER = /\b(bearer|basic)\s+[A-Za-z0-9._~+/=-]{8,}/gi;
  const SK = /\bsk-[A-Za-z0-9_-]{16,}/g;
  const KV = /\b(passw(?:or)?d|pwd|secret|token|api[_-]?key|session\w*|csrf\w*|xsrf\w*)=([^&\s"']+)/gi;
  const BINARY = /image\/|audio\/|video\/|font\/|octet-stream|zip|pdf|multipart\//i;

  const scrub = (s) => s.replace(JWT, REDACTED).replace(BEARER, (m, a) => `${a} ${REDACTED}`).replace(SK, REDACTED).replace(KV, (m, k) => `${k}=${REDACTED}`);
  const redactJson = (v, depth = 0) => {
    if (depth > 12) return REDACTED;
    if (Array.isArray(v)) return v.slice(0, 200).map((x) => redactJson(x, depth + 1));
    if (v && typeof v === "object") { const o = {}; for (const [k, x] of Object.entries(v)) o[k] = SENSITIVE.test(k) ? REDACTED : redactJson(x, depth + 1); return o; }
    return typeof v === "string" ? scrub(v) : v;
  };
  function redactUrl(href) {
    try {
      const u = new URL(href); u.username = ""; u.password = ""; u.hash = "";
      const q = u.search.replace(/^\?/, "");
      const parts = q ? q.split("&").map((c) => { const i = c.indexOf("="); return i > 0 && SENSITIVE.test(c.slice(0, i)) ? `${c.slice(0, i)}=${REDACTED}` : scrub(c); }) : [];
      return u.origin + u.pathname + (parts.length ? "?" + parts.join("&") : "");
    } catch (_) { return REDACTED; }
  }
  function redactBody(text, ct) {
    if (text == null) return null;
    if (ct && BINARY.test(ct)) return "[binary body omitted]";
    let out = null;
    if (/^\s*[\[{]/.test(text)) { try { out = JSON.stringify(redactJson(JSON.parse(text))); } catch (_) { out = null; } }
    if (out === null && ct && /x-www-form-urlencoded/i.test(ct)) {
      out = text.split("&").map((c) => { const i = c.indexOf("="); return i > 0 && SENSITIVE.test(decodeURIComponent(c.slice(0, i))) ? `${c.slice(0, i)}=${REDACTED}` : scrub(c); }).join("&");
    }
    if (out === null) out = scrub(text);
    return out.length > MAX_BODY ? out.slice(0, MAX_BODY) + "…[truncated]" : out;
  }

  let config = null;
  const ready = chrome.runtime.sendMessage({ type: "GET_CONFIG" }).then((c) => { config = c && c.active ? c : null; }).catch(() => { config = null; });

  window.addEventListener("message", async (e) => {
    if (e.source !== window || !e.data || e.data.source !== "accesslens-main" || e.data.type !== "EVENT") return;
    await ready;
    if (!config || location.origin !== config.origin) return;         // approved origin only
    const ev = e.data.event || {};
    try {
      if (new URL(ev.url).origin !== config.origin) return;
      chrome.runtime.sendMessage({ type: "EVENT", event: {
        ts: Number(ev.ts) || Date.now(), method: String(ev.method || "GET").toUpperCase().slice(0, 10), url: redactUrl(ev.url),
        status: Number(ev.status) || 0, req_content_type: ev.req_content_type ? String(ev.req_content_type).slice(0, 200) : null,
        res_content_type: ev.res_content_type ? String(ev.res_content_type).slice(0, 200) : null,
        req_body: redactBody(typeof ev.req_body === "string" ? ev.req_body : null, ev.req_content_type),
        res_body: redactBody(typeof ev.res_body === "string" ? ev.res_body : null, ev.res_content_type),
        duration_ms: Number.isFinite(ev.duration_ms) ? Math.max(0, Math.round(ev.duration_ms)) : null,
        res_headers: filterHeaders(ev.res_headers) } });
    } catch (_) { /* extension reloaded or malformed event: drop it */ }
  });
})();
