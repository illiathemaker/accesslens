/* AccessLens - MAIN-world instrumentation. Injected only after the user starts recording.
 * Observes window.fetch and XMLHttpRequest of the page. It never alters arguments, responses or timing
 * (response bodies are read from clones) and never issues requests of its own.
 * Not covered: navigations, form posts, workers, WebSockets, EventSource, sendBeacon, cross-origin calls. */
(() => {
  "use strict";
  window.__accesslensActive = true;                 // (re)activate on every injection
  if (window.__accesslensInstalled) return;         // patch only once per page
  window.__accesslensInstalled = true;

  const SRC = "accesslens-main", MAX_RAW = 8192, TEXTUAL = /json|text|xml|javascript|x-www-form-urlencoded|graphql/i;
  // A small, explicit allow-list of response headers worth capturing for configuration checks. Deliberately
  // excludes Set-Cookie, Authorization, and anything else that could carry a credential - the bridge and backend
  // both re-apply this same allow-list, so nothing outside it ever leaves the page either way.
  const SAFE_HEADERS = ["content-security-policy", "x-content-type-options", "x-frame-options",
    "strict-transport-security", "access-control-allow-origin", "access-control-allow-credentials", "referrer-policy"];
  const safeHeaders = (getter) => { const o = {}; for (const n of SAFE_HEADERS) { const v = getter(n); if (v) o[n] = v; } return o; };
  const sameOrigin = (u) => { try { return new URL(u, location.href).origin === location.origin; } catch (_) { return false; } };
  const post = (event) => { try { window.postMessage({ source: SRC, type: "EVENT", event }, location.origin); } catch (_) { /* ignore */ } };
  const headerGet = (h, name) => {
    try {
      if (!h) return null;
      if (h instanceof Headers) return h.get(name);
      if (Array.isArray(h)) { const p = h.find((x) => String(x[0]).toLowerCase() === name); return p ? p[1] : null; }
      const k = Object.keys(h).find((x) => x.toLowerCase() === name); return k ? h[k] : null;
    } catch (_) { return null; }
  };
  const bodyToString = (b) => {
    if (b == null) return null;
    if (typeof b === "string") return b.slice(0, MAX_RAW);
    if (b instanceof URLSearchParams) return b.toString().slice(0, MAX_RAW);
    if (b instanceof FormData) return "[form-data omitted]";
    return "[binary body omitted]";
  };

  const origFetch = window.fetch;
  window.fetch = function (input, init) {
    let method = "GET", url = "", reqCT = null, reqBody = Promise.resolve(null);
    try {
      if (typeof Request !== "undefined" && input instanceof Request) {
        url = input.url; method = input.method; reqCT = input.headers.get("content-type");
        if (!init || init.body === undefined) {
          if (method !== "GET" && method !== "HEAD") reqBody = input.clone().text().then((t) => t.slice(0, MAX_RAW)).catch(() => null);
        }
      } else { url = String(input); }
      if (init) {
        if (init.method) method = String(init.method).toUpperCase();
        if (init.body !== undefined) reqBody = Promise.resolve(bodyToString(init.body));
        reqCT = headerGet(init.headers, "content-type") || reqCT;
      }
    } catch (_) { /* never break the page */ }
    const t0 = performance.now();
    const promise = origFetch.apply(this, arguments);
    if (window.__accesslensActive && sameOrigin(url)) {
      const base = () => ({ ts: Date.now(), method: method.toUpperCase(), url: new URL(url, location.href).href, req_content_type: reqCT, duration_ms: Math.round(performance.now() - t0) });
      promise.then(async (res) => {
        try {
          const ct = res.headers.get("content-type");
          const text = !ct || TEXTUAL.test(ct) ? (await res.clone().text()).slice(0, MAX_RAW) : "[binary or non-text body omitted]";
          post({ ...base(), status: res.status, res_content_type: ct, req_body: await reqBody, res_body: text,
            res_headers: safeHeaders((n) => res.headers.get(n)) });
        } catch (_) { /* ignore */ }
      }, () => { try { post({ ...base(), status: 0 }); } catch (_) { /* ignore */ } });
    }
    return promise;
  };

  const XO = XMLHttpRequest.prototype.open, XS = XMLHttpRequest.prototype.send, XH = XMLHttpRequest.prototype.setRequestHeader;
  XMLHttpRequest.prototype.open = function (method, url) {
    try { this.__gs = { method: String(method).toUpperCase(), url: String(url), reqCT: null }; } catch (_) { /* ignore */ }
    return XO.apply(this, arguments);
  };
  XMLHttpRequest.prototype.setRequestHeader = function (k, v) {
    try { if (this.__gs && /^content-type$/i.test(k)) this.__gs.reqCT = v; } catch (_) { /* ignore */ }
    return XH.apply(this, arguments);
  };
  XMLHttpRequest.prototype.send = function (body) {
    const g = this.__gs;
    if (g && window.__accesslensActive && sameOrigin(g.url)) {
      const t0 = performance.now(), reqBody = bodyToString(body);
      this.addEventListener("loadend", () => {
        try {
          const ct = this.getResponseHeader("content-type");
          let text;
          if (this.responseType === "" || this.responseType === "text") text = (this.responseText || "").slice(0, MAX_RAW);
          else if (this.responseType === "json") text = JSON.stringify(this.response).slice(0, MAX_RAW);
          else text = "[non-text response omitted]";
          post({ ts: Date.now(), method: g.method, url: new URL(g.url, location.href).href, status: this.status, req_content_type: g.reqCT,
            res_content_type: ct, req_body: reqBody, res_body: text, duration_ms: Math.round(performance.now() - t0),
            res_headers: safeHeaders((n) => this.getResponseHeader(n)) });
        } catch (_) { /* ignore */ }
      });
    }
    return XS.apply(this, arguments);
  };
})();
