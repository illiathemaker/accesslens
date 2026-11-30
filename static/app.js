/* AccessLens dashboard. All server/captured data is rendered with textContent (never innerHTML). */
"use strict";
const $ = (s, r = document) => r.querySelector(s);
const COLORS = { normal: "#00FF66", info: "#FFE600", medium: "#FF6600", high: "#FF6600", critical: "#FF0055" };
const RISK_LABEL = { normal: "NORMAL", info: "INFO", medium: "MEDIUM", high: "HIGH", critical: "CRITICAL" };
const VERIF_LABEL = { observed: "OBSERVED", potential: "POTENTIAL", confirmed: "CONFIRMED", insufficient_evidence: "INSUFFICIENT EVIDENCE" };
const REDUCED = window.matchMedia("(prefers-reduced-motion: reduce)").matches;
const state = { analysis: null, sessions: [], selected: new Set(), config: null, ext: null, filter: "all", suspicious: false,
  view: "overview", net: null, nodes: null, edges: null, pulse: null, maps: { ev: {}, edge: {}, node: {}, finding: {} }, visReady: !!window.vis };

function h(tag, props, ...kids) {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(props || {})) {
    if (v === false || v == null) continue;
    if (k === "class") el.className = v; else if (k.startsWith("on")) el.addEventListener(k.slice(2), v); else el.setAttribute(k, v);
  }
  for (const kid of kids.flat(Infinity)) if (kid != null && kid !== false) el.append(kid.nodeType ? kid : document.createTextNode(String(kid)));
  return el;
}
const clear = (el) => { while (el.firstChild) el.removeChild(el.firstChild); return el; };
async function api(path, { method = "GET", body } = {}) {
  const res = await fetch(path, { method, headers: body ? { "Content-Type": "application/json" } : undefined, body: body ? JSON.stringify(body) : undefined });
  if (!res.ok) {
    let detail = `HTTP ${res.status}`;
    try { const j = await res.json(); detail = typeof j.detail === "string" ? j.detail : JSON.stringify(j.detail); } catch (_) { /* keep default */ }
    throw new Error(detail);
  }
  return res.json();
}
function toast(msg, err) {
  const t = $("#toast"); t.textContent = msg; t.className = "toast" + (err ? " err" : "");
  clearTimeout(toast.t); toast.t = setTimeout(() => t.classList.add("hidden"), 4500);
}
const badge = (cls, text) => h("span", { class: `badge b-${cls}` }, text);
const fmtTime = (ts) => new Date(ts).toLocaleString();
const resLabel = (key) => { const i = key.lastIndexOf("_"); return key.slice(0, i).replace(/_/g, " ").replace(/^./, (c) => c.toUpperCase()) + " " + key.slice(i + 1); };

/* ------------------------------------------------------------------ navigation */
function showView(name) {
  state.view = name;
  const graphView = name === "overview" || name === "graph";
  for (const v of document.querySelectorAll(".view")) v.classList.add("hidden");
  $(graphView ? "#view-graph" : `#view-${name}`).classList.remove("hidden");
  for (const b of document.querySelectorAll("#nav button")) b.classList.toggle("active", b.dataset.view === name);
  document.body.classList.toggle("graph-full", name === "graph");
  $("#kpis").classList.toggle("hidden", name === "graph");
  $("#overview-findings").classList.toggle("hidden", name === "graph");
  if (graphView && state.net) requestAnimationFrame(() => { state.net.setSize("100%", "100%"); state.net.redraw(); state.net.fit({ animation: !REDUCED }); });
  if (name === "history") loadHistory();
  if (name === "sessions" || name === "capture") refreshSessions();
  if (name === "candidates") renderCandidates();
}
$("#nav").addEventListener("click", (e) => { const b = e.target.closest("button[data-view]"); if (b) showView(b.dataset.view); });

/* ------------------------------------------------------------------ analysis rendering */
function renderAnalysis(a) {
  state.analysis = a;
  const ev = {}, edge = {}, node = {}, finding = {};
  a.events.forEach((e) => (ev[e.id] = e)); a.graph.edges.forEach((e) => (edge[e.id] = e));
  a.graph.nodes.forEach((n) => (node[n.id] = n)); a.findings.forEach((f) => (finding[f.id] = f));
  state.maps = { ev, edge, node, finding };
  const s = a.stats;
  $("#k-status").textContent = "Complete"; $("#k-events").textContent = s.events; $("#k-resources").textContent = s.resources;
  $("#k-roles").textContent = s.roles; $("#k-candidates").textContent = s.candidates;
  $("#k-potential").textContent = s.potential; $("#k-confirmed").textContent = s.confirmed;
  $("#k-time").textContent = `${s.duration_ms} ms`;
  const pill = $("#pill-engine"), llm = a.engine.llm_used;
  pill.textContent = llm ? `engine: rules + external LLM (${a.engine.model})` : "engine: local rules (no LLM called)";
  pill.className = "pill " + (llm ? "pill-llm" : "pill-on"); pill.title = a.engine.label;
  $("#banner-synthetic").classList.toggle("hidden", !a.synthetic);
  const warn = $("#banner-msg");
  warn.classList.toggle("hidden", !a.engine.warnings.length);
  warn.textContent = a.engine.warnings.join(" | ");
  renderGraph(); renderFindings(); renderCandidates(); renderHypotheses();
}

function renderCandidates() {
  const a = state.analysis, body = clear($("#candidates-table tbody"));
  const cands = a ? a.candidates : [];
  $("#candidates-empty").classList.toggle("hidden", cands.length > 0);
  cands.forEach((c) => body.append(h("tr", {},
    h("td", {}, c.label), h("td", {}, c.owner), h("td", { class: "mono" }, `${c.sample_endpoint.split(" ")[0]} ${c.sample_path}`))));

  const aiBody = clear($("#ai-candidates-table tbody"));
  const aiCands = a ? a.ai_candidates : [];
  $("#ai-candidates-empty").classList.toggle("hidden", aiCands.length > 0);
  aiCands.forEach((c) => aiBody.append(h("tr", {},
    h("td", {}, c.actor), h("td", { class: "mono" }, c.field), h("td", { class: "mono" }, c.value_sample),
    h("td", {}, c.resource_type_guess || "—"), h("td", {}, c.reason))));
}

const HYP_VERDICT = { supported: ["confirmed", "SUPPORTED (reproduced)"], untested: ["observed", "UNTESTED"], not_reproduced: ["normal", "NOT REPRODUCED"] };
const HYP_CAT = { client_trusted_value: "client-trusted value", workflow_state: "workflow / state", promo_and_credit: "promo & credit",
  order_and_document_access: "order / document access", api_version_drift: "API version drift", debug_and_environment: "debug / environment",
  role_and_admin_exposure: "role & admin exposure", data_exposure: "data exposure", transport_and_caching: "transport & caching",
  operator_shortcuts: "operator shortcut (name smell)", inconsistent_enforcement: "inconsistent enforcement",
  deploy_regression: "deploy regression (diff)", other: "other" };
function renderHypotheses() {
  const a = state.analysis, list = clear($("#hyp-list")), hyps = a && a.hypotheses ? a.hypotheses : [];
  $("#hyp-empty").classList.toggle("hidden", hyps.length > 0);
  const p = a && a.engine && a.engine.profile;
  const fu = a && a.engine ? a.engine.followups_proposed : 0;
  $("#hyp-meta").textContent = !a ? "" : (p
    ? `Profile sent to the model: ~${p.estimated_tokens} tokens, ${p.endpoints_sent}/${p.endpoints_total} endpoints` + (p.dropped && p.dropped.length ? ` (trimmed to fit the token budget: ${p.dropped.join("; ")})` : "") + (p.attempt > 1 ? " - auto-shrunk after the provider's size limit was hit." : ".")
    : "No LLM call in this analysis; verdicts below were re-evaluated locally against the events you recorded.")
    + (fu ? ` ${fu} follow-up hypothesis${fu > 1 ? "es" : ""} proposed from what just resolved.` : "");
  const byId = Object.fromEntries(hyps.map((x) => [x.id, x]));
  const FOLLOWUP_LABEL = { deepen: "Deepens", retry: "Adjusted retry of" };
  hyps.forEach((x, i) => {
    const [vcls, vlabel] = HYP_VERDICT[x.verdict] || ["observed", x.verdict.toUpperCase()];
    const v = x.verifier;
    const body = h("div", { class: "f-body" },
      h("span", { class: "lbl" }, "Suspected human mistake"), h("p", {}, x.misconfiguration),
      h("span", { class: "lbl" }, "Why the model suspects it"), h("p", {}, x.why_suspected),
      h("span", { class: "lbl" }, "Manual test (one request at a time, with accounts/data you are authorized to use)"),
      h("ol", {}, x.manual_steps.map((st) => h("li", {}, st))),
      h("span", { class: "lbl" }, "A correctly configured app"), h("p", {}, x.safe_signal),
      h("span", { class: "lbl" }, "Suspicious behaviour"), h("p", {}, x.vulnerable_signal),
      h("span", { class: "lbl" }, "How AccessLens will judge it (deterministic, no LLM)"),
      h("p", { class: "mono" }, `${v.kind}: ${v.method} ${v.endpoint}  by: ${v.who}` + (v.field ? `  field: ${v.field}` : "") + (v.observed_endpoint ? "" : "  (endpoint not seen yet)")),
      h("span", { class: "lbl" }, "Latest verdict"), h("p", {}, x.verdict_note || "-"),
      x.verdict_events && x.verdict_events.length ? h("div", {}, x.verdict_events.map((id) => h("span", { class: "mono" }, id + " "))) : null,
      h("span", { class: "lbl" }, "Evidence the model was shown"), h("div", { class: "mono" }, x.evidence_event_ids.join(" ")),
      x.parent_id && byId[x.parent_id] ? [h("span", { class: "lbl" }, FOLLOWUP_LABEL[x.follow_up_kind] || "Follow-up of"), h("p", {}, byId[x.parent_id].title)] : null);
    list.append(h("details", { class: `finding sev-${x.impact === "critical" ? "critical" : x.impact === "high" ? "high" : x.impact === "medium" ? "medium" : "low"}`, open: i === 0 ? "" : null },
      h("summary", {}, badge(vcls, vlabel), badge("observed", (HYP_CAT[x.category] || x.category).toUpperCase()),
        x.parent_id ? badge("potential", FOLLOWUP_LABEL[x.follow_up_kind] ? FOLLOWUP_LABEL[x.follow_up_kind].toUpperCase() : "FOLLOW-UP") : null,
        h("span", { class: "f-title" }, x.title),
        h("span", { class: "mono muted" }, `likelihood ${x.likelihood} · impact ${x.impact}`)), body));
  });
}

function renderFindings() {
  const a = state.analysis, list = clear($("#findings-list")), top = clear($("#top-findings"));
  if (!a || !a.findings.length) {
    const none = a ? "No findings. Every recorded access was either legitimate, denied, or lacked evidence of a problem." : "Run an analysis to see findings.";
    list.append(h("div", { class: "muted" }, none)); top.append(h("div", { class: "muted" }, none));
    $("#findings-meta").textContent = ""; return;
  }
  $("#findings-meta").textContent = `${a.engine.label}. Policy: ${a.policy_applied ? a.policy.name : "none declared (confirmation impossible)"}.`;
  a.findings.forEach((f, i) => { list.append(findingCard(f, i === 0)); if (i < 4) top.append(findingCard(f, false, true)); });
}

function findingCard(f, open, compact) {
  const body = h("div", { class: "f-body" },
    h("p", {}, f.explanation),
    h("span", { class: "lbl" }, "Potential impact"), h("p", {}, f.impact),
    h("span", { class: "lbl" }, "Recommended remediation"), h("p", {}, f.remediation),
    f.ai_explanation && f.ai_explanation !== f.explanation ? [h("span", { class: "lbl" }, "External LLM commentary (advisory)"), h("p", {}, f.ai_explanation)] : null,
    h("span", { class: "lbl" }, "Evidence events"),
    h("div", {}, f.evidence_event_ids.map((id) => h("button", { class: "link", onclick: () => focusFinding(f), title: "Show in graph" }, id + " "))),
    h("div", { class: "mt" }, h("button", { class: "btn btn-ghost", onclick: () => focusFinding(f) }, "Show in graph")));
  const typeLabel = f.type === "CROSS_ACCOUNT_DATA_LEAK" ? "CROSS-ACCOUNT LEAK" : f.type.replace(/_/g, " ");
  return h("details", { class: `finding sev-${f.severity}`, open: open && !compact ? "" : null },
    h("summary", {}, badge(f.severity, f.severity.toUpperCase()), badge(f.status, VERIF_LABEL[f.status]),
      h("span", { class: "f-title" }, f.title),
      h("span", { class: "mono muted" }, `${typeLabel} · ${f.actor} → ${f.resource}  ${Math.round(f.confidence * 100)}%`)),
    body);
}
function focusFinding(f) {
  showView("overview"); state.filter = "all"; state.suspicious = false; syncFilterUi(); applyFilter();
  const id = (f.edge_ids || [])[0];
  if (id && state.net) { state.net.selectEdges([id]); showEdge(id); state.net.fit({ nodes: [state.maps.edge[id].from, state.maps.edge[id].to], animation: !REDUCED }); }
}

/* ------------------------------------------------------------------ graph */
function tip(text) { return h("div", { style: "font-family:monospace;font-size:12px;padding:2px 4px" }, text); }
function nodeOptions(n) {
  const c = COLORS[n.risk] || COLORS.normal;
  const base = { id: n.id, color: { background: "#0F172A", border: c, highlight: { background: "#18233B", border: c }, hover: { background: "#18233B", border: c } },
    borderWidth: 2, font: { color: "#E5E7EB", face: "JetBrains Mono, monospace", size: 13 }, shadow: { enabled: true, color: c, size: 16, x: 0, y: 0 } };
  if (n.kind === "actor") return { ...base, label: `${n.label}\n${n.role}`, shape: "hexagon", size: 26 };
  if (n.kind === "resource") return { ...base, label: n.label, shape: "database", margin: 10 };
  return { ...base, label: n.label, shape: "box", margin: 6, borderWidth: 1, shadow: { enabled: false }, font: { color: "#94A3B8", face: "JetBrains Mono, monospace", size: 10 } };
}
function edgeOptions(e, idx) {
  const smooth = { enabled: true, type: idx % 2 ? "curvedCW" : "curvedCCW", roundness: 0.14 + 0.12 * Math.floor(idx / 2) };
  if (e.kind === "structure") return { id: e.id, from: e.from, to: e.to, dashes: [3, 5], width: 1, arrows: "", color: { color: "#334155", highlight: "#64748B" }, smooth: false, length: 90 };
  if (e.kind === "ownership") return { id: e.id, from: e.from, to: e.to, dashes: [2, 7], width: 1, arrows: { to: { enabled: true, scaleFactor: 0.5 } }, label: "owns",
    color: { color: "rgba(0,255,102,.45)", highlight: "#00FF66" }, font: { size: 9, color: "#4ADE80", strokeWidth: 0, face: "JetBrains Mono, monospace" }, smooth };
  const c = COLORS[e.risk] || COLORS.normal;
  return { id: e.id, from: e.from, to: e.to, label: e.label, width: e.risk === "critical" ? 3 : 2, arrows: { to: { enabled: true, scaleFactor: 0.7 } },
    color: { color: c, highlight: c, hover: c, opacity: 0.95 }, font: { size: 11, color: c, strokeWidth: 4, strokeColor: "#0B0F19", face: "JetBrains Mono, monospace", align: "middle" },
    shadow: { enabled: true, color: c, size: 8, x: 0, y: 0 }, smooth, title: tip(`${e.method} ${e.status} | ${e.risk} | ${VERIF_LABEL[e.verification]}`) };
}
function renderGraph() {
  const a = state.analysis;
  $("#graph-empty").classList.toggle("hidden", !!a && a.graph.nodes.length > 0);
  if (!a || !state.visReady || !a.graph.nodes.length) return;
  if (state.net) { state.net.destroy(); state.net = null; }
  clearInterval(state.pulse);
  const seen = {};
  const edgeList = a.graph.edges.map((e) => { const k = [e.from, e.to].sort().join("|"); seen[k] = (seen[k] || 0); return edgeOptions(e, seen[k]++); });
  state.nodes = new vis.DataSet(a.graph.nodes.map(nodeOptions)); state.edges = new vis.DataSet(edgeList);
  state.net = new vis.Network($("#graph"), { nodes: state.nodes, edges: state.edges }, {
    autoResize: true, layout: { improvedLayout: false, randomSeed: 7 },
    physics: { solver: "barnesHut", barnesHut: { gravitationalConstant: -7500, centralGravity: 0.25, springLength: 170, springConstant: 0.04, damping: 0.35, avoidOverlap: 0.4 }, stabilization: false },
    interaction: { hover: true, tooltipDelay: 150, zoomView: true, dragView: true }, edges: { selectionWidth: 2, hoverWidth: 1.5 } });
  let settled = false;
  const settle = () => { if (settled || !state.net) return; settled = true; state.net.setOptions({ physics: { enabled: false } }); state.net.fit({ animation: !REDUCED ? { duration: 600 } : false }); };
  state.net.once("stabilized", settle); setTimeout(settle, 6500);
  state.net.on("click", (p) => {
    if (p.nodes.length) showNode(p.nodes[0]); else if (p.edges.length) showEdge(p.edges[0]); else showDetailEmpty();
  });
  const crit = a.graph.edges.filter((e) => e.kind === "interaction" && e.risk === "critical").map((e) => e.id);
  if (crit.length && !REDUCED) {
    state.pulse = setInterval(() => {
      if (state.view !== "overview" && state.view !== "graph" || !state.edges) return;
      const t = Date.now() / 320, w = 3.2 + 1.4 * Math.sin(t), g = 8 + 7 * (0.5 + 0.5 * Math.sin(t));
      state.edges.update(crit.map((id) => ({ id, width: w, shadow: { enabled: true, color: COLORS.critical, size: g, x: 0, y: 0 } })));
    }, 90);
  }
  applyFilter();
}
const bucket = (r) => (r === "high" ? "medium" : r);
const suspicious = (e) => ["medium", "high", "critical"].includes(e.risk) || ["potential", "confirmed", "insufficient_evidence"].includes(e.verification);
function applyFilter() {
  const a = state.analysis; if (!a || !state.edges) return;
  const visE = new Set(), visN = new Set(), all = state.filter === "all" && !state.suspicious;
  for (const e of a.graph.edges) {
    if (e.kind !== "interaction") continue;
    if ((state.filter === "all" || bucket(e.risk) === state.filter) && (!state.suspicious || suspicious(e))) { visE.add(e.id); visN.add(e.from); visN.add(e.to); }
  }
  for (const e of a.graph.edges) if (e.kind !== "interaction" && all) { visE.add(e.id); visN.add(e.from); visN.add(e.to); }
  state.nodes.update(a.graph.nodes.map((n) => ({ id: n.id, hidden: !visN.has(n.id) })));
  state.edges.update(a.graph.edges.map((e) => ({ id: e.id, hidden: !visE.has(e.id) })));
}
function syncFilterUi() {
  for (const c of document.querySelectorAll("#filters .chip")) c.classList.toggle("active", c.dataset.filter === state.filter);
  $("#only-suspicious").checked = state.suspicious;
}
$("#filters").addEventListener("click", (e) => { const c = e.target.closest(".chip"); if (c) { state.filter = c.dataset.filter; syncFilterUi(); applyFilter(); } });
$("#only-suspicious").addEventListener("change", (e) => { state.suspicious = e.target.checked; applyFilter(); });
$("#btn-fit").addEventListener("click", () => state.net && state.net.fit({ animation: !REDUCED }));

/* ------------------------------------------------------------------ detail sidebar */
function showDetailEmpty() { clear($("#detail")).append(h("div", { class: "detail-empty" }, "Select an edge to see the HTTP operation and its evidence, or a node to see its connections.")); }
function evidenceBlock(id) {
  const e = state.maps.ev[id]; if (!e) return null;
  const txt = [`${e.method} ${e.path}  ->  HTTP ${e.status}`, `actor: ${e.actor} (${e.role})   time: ${fmtTime(e.ts)}`,
    "request:  " + (e.req_sample ?? "(none recorded)"), "response: " + (e.res_sample ?? "(none recorded)")].join("\n");
  return h("details", { class: "evidence" }, h("summary", {}, `${e.id}  ${e.method} ${e.status}`), h("pre", {}, txt));
}
function showEdge(id) {
  const e = state.maps.edge[id], d = clear($("#detail")); if (!e) return;
  const from = state.maps.node[e.from], to = state.maps.node[e.to];
  if (e.kind !== "interaction") {
    d.append(h("div", { class: "d-title" }, e.kind === "ownership" ? "Ownership evidence" : "Resource exposure"),
      h("div", { class: "d-sub" }, `${from.label}  →  ${to.label}`),
      h("p", { class: "muted" }, e.kind === "ownership" ? `Ownership is established by ${e.source === "policy" ? "the declared policy" : "owner fields in recorded responses"}.` : "This resource was reached through this endpoint pattern."),
      h("div", { class: "d-h" }, "Evidence"), (e.event_ids || []).slice(0, 8).map(evidenceBlock));
    return;
  }
  const fs = e.finding_ids.map((i) => state.maps.finding[i]).filter(Boolean);
  const shown = new Set(e.event_ids), extra = [];
  fs.forEach((f) => f.evidence_event_ids.forEach((i) => { if (!shown.has(i)) { shown.add(i); extra.push(i); } }));
  d.append(h("div", { class: "d-title" }, `${e.method} ${e.status}`), h("div", { class: "d-sub" }, `${e.actor} (${e.role})  →  ${to.label}`),
    h("div", {}, badge(e.risk, RISK_LABEL[e.risk]), badge(e.verification, VERIF_LABEL[e.verification])),
    h("div", { class: "d-h" }, "Operation"),
    h("dl", { class: "kv" }, h("dt", {}, "HTTP operation"), h("dd", {}, e.endpoint), h("dt", {}, "Actor / role"), h("dd", {}, `${e.actor} / ${e.role}`),
      h("dt", {}, "Target resource"), h("dd", {}, e.resource ? resLabel(e.resource) : "(endpoint only)"), h("dt", {}, "HTTP status"), h("dd", {}, e.status),
      h("dt", {}, "Requests"), h("dd", {}, e.event_ids.length)),
    h("div", { class: "d-h" }, a_expl_title()),
    fs.length ? fs.map((f) => h("div", {}, h("div", { class: "mono" }, f.title), h("p", { class: "muted" }, f.explanation),
      f.ai_explanation && f.ai_explanation !== f.explanation ? h("p", { class: "muted" }, "External LLM: " + f.ai_explanation) : null))
      : e.reasons.map((r) => h("p", { class: "muted" }, r)),
    fs.length ? [h("div", { class: "d-h" }, "Recommended remediation"), fs.map((f) => h("p", { class: "muted" }, f.remediation))] : null,
    h("div", { class: "d-h" }, "Evidence from session logs"), e.event_ids.slice(0, 12).map(evidenceBlock),
    extra.length ? [h("div", { class: "d-h" }, "Supporting evidence (ownership, prior state)"), extra.slice(0, 8).map(evidenceBlock)] : null);
}
function a_expl_title() { return state.analysis.engine.llm_used ? "Explanation (rules, with LLM commentary)" : "Explanation (rule-based)"; }
function showNode(id) {
  const n = state.maps.node[id], d = clear($("#detail")); if (!n) return;
  const edges = state.analysis.graph.edges.filter((e) => e.from === id || e.to === id);
  const inter = edges.filter((e) => e.kind === "interaction");
  const ops = {}; inter.forEach((e) => { const k = `${e.method} ${e.status}`; ops[k] = (ops[k] || 0) + e.event_ids.length; });
  d.append(h("div", { class: "d-title" }, n.label), h("div", { class: "d-sub" }, `${n.kind}${n.role ? " / " + n.role : ""}${n.owner ? " / owner: " + n.owner : ""}`),
    h("div", {}, badge(n.risk, RISK_LABEL[n.risk])),
    h("div", { class: "d-h" }, "Operations"), h("dl", { class: "kv" }, Object.entries(ops).map(([k, v]) => [h("dt", {}, k), h("dd", {}, `${v} request${v > 1 ? "s" : ""}`)])),
    h("div", { class: "d-h" }, "Connections"),
    edges.map((e) => {
      const other = state.maps.node[e.from === id ? e.to : e.from];
      return h("button", { class: "list-btn", style: `border-left:3px solid ${COLORS[e.risk] || "#334155"}`, onclick: () => { state.net.selectEdges([e.id]); showEdge(e.id); } },
        `${e.label}  ${e.from === id ? "→" : "←"}  ${other.label}`);
    }));
}

/* ------------------------------------------------------------------ sessions / capture */
async function refreshSessions() {
  try { state.sessions = await api("/api/sessions"); } catch (_) { return; }
  const body = clear($("#sessions-table tbody"));
  $("#sessions-empty").classList.toggle("hidden", state.sessions.length > 0);
  for (const s of state.sessions) {
    const cb = h("input", { type: "checkbox", "aria-label": `Select ${s.id}` }); cb.checked = state.selected.has(s.id);
    cb.addEventListener("change", () => (cb.checked ? state.selected.add(s.id) : state.selected.delete(s.id)));
    body.append(h("tr", {}, h("td", {}, cb), h("td", {}, `${s.actor}${s.synthetic ? " (synthetic)" : ""}`), h("td", {}, s.role), h("td", {}, s.assessment),
      h("td", {}, s.event_count), h("td", {}, h("span", { class: s.status === "recording" ? "badge b-critical" : "badge b-normal" }, s.status === "recording" ? "Recording" : "Completed"))));
  }
  const rec = state.sessions.filter((s) => s.status === "recording");
  const last = rec[0];
  $("#cap-state").textContent = rec.length ? "RECORDING" : "IDLE";
  $("#cap-target").textContent = last ? last.target.replace(/^https?:\/\//, "") : "-";
  $("#cap-assessment").textContent = last ? last.assessment : "-";
  $("#cap-role").textContent = last ? `${last.role} (${last.actor})` : "-";
  $("#cap-count").textContent = rec.reduce((n, s) => n + s.event_count, 0);
  $("#cap-duration").textContent = last ? `${Math.max(0, Math.floor((Date.now() - last.started_at) / 1000))} s` : "-";
}
async function refreshFeed() {
  try {
    const rows = await api("/api/events/recent?limit=40"), feed = clear($("#feed"));
    if (!rows.length) { feed.append(h("div", { class: "muted" }, "Waiting for events…")); return; }
    rows.forEach((r) => feed.append(h("div", { class: "feed-row" }, h("span", { class: "muted" }, new Date(r.ts).toLocaleTimeString()), h("span", { class: `m-${r.method}` }, r.method),
      h("span", {}, r.path), h("span", {}, r.status), h("span", { class: "muted" }, `${r.actor} (${r.role})`))));
  } catch (_) { /* backend restarting */ }
}
async function refreshExt() {
  try { state.ext = await api("/api/extension/status"); } catch (_) { state.ext = { connected: false }; }
  const p = $("#pill-ext"), on = state.ext.connected;
  p.textContent = on ? `extension: connected${state.ext.recording ? " (recording)" : ""}` : "extension: disconnected";
  p.className = "pill " + (on ? "pill-on" : "pill-off");
  $("#cap-ext").textContent = on ? `connected (v${state.ext.version})` : "disconnected";
}
$("#btn-start").addEventListener("click", () => {
  const msg = state.ext && state.ext.connected
    ? "Recording is controlled by the extension: open its popup on the target tab, pick a role and press START LOGGING HTTP ACTIVITY."
    : "The AccessLens Chrome extension is not connected, so nothing can be recorded. Load it from chrome://extensions (Developer mode > Load unpacked > extension/) and open its popup once.";
  $("#cap-note").textContent = msg; toast(msg, !(state.ext && state.ext.connected));
});
$("#btn-stop").addEventListener("click", async () => {
  try {
    await refreshSessions();
    const rec = state.sessions.filter((s) => s.status === "recording");
    for (const s of rec) await api(`/api/sessions/${s.id}/stop`, { method: "POST" });
    const name = (rec[0] || state.sessions.find((s) => !s.synthetic) || {}).assessment;
    if (!name) return toast("No sessions to analyze yet. Record one with the extension first.", true);
    await runAnalysis({ assessment: name });
  } catch (e) { toast(e.message, true); }
});

/* ------------------------------------------------------------------ analysis actions */
function currentPolicy() {
  if (!$("#policy-on").checked) return null;
  try { return JSON.parse($("#policy-text").value); } catch (e) { throw new Error("Policy JSON is invalid: " + e.message); }
}
async function runAnalysis(body) {
  $("#k-status").textContent = "Analyzing…";
  try {
    const useLlm = $("#use-llm").checked;
    if (useLlm && !confirm(`A sanitized site profile (field names, shapes and a few identifiers; no raw bodies, headers, cookies or tokens) will be sent to ${state.config.llm.endpoint}. Continue?`)) { $("#k-status").textContent = "Idle"; return; }
    const baselineId = $("#baseline-select").value || undefined;
    const res = await api("/api/analyze", { method: "POST", body: { ...body, policy: currentPolicy(), use_llm: useLlm, baseline_id: baselineId } });
    showView("overview"); renderAnalysis(res); toast(`Analysis complete: ${res.stats.confirmed} confirmed, ${res.stats.potential} potential`);
  } catch (e) { $("#k-status").textContent = "Failed"; toast(e.message, true); $("#analyze-msg").textContent = e.message; }
}
async function runDemo() {
  $("#k-status").textContent = "Analyzing…";
  try { const res = await api("/api/demo/run", { method: "POST" }); showView("overview"); renderAnalysis(res); refreshSessions(); toast("Synthetic demo analyzed with the local rules engine"); }
  catch (e) { $("#k-status").textContent = "Failed"; toast(e.message, true); }
}
$("#btn-demo").addEventListener("click", runDemo); $("#btn-demo-2").addEventListener("click", runDemo);
$("#btn-analyze").addEventListener("click", () => {
  const ids = [...state.selected];
  if (!ids.length) { $("#analyze-msg").textContent = "Select at least one session."; return; }
  $("#analyze-msg").textContent = ""; runAnalysis({ session_ids: ids });
});
$("#btn-policy-template").addEventListener("click", async () => { try { $("#policy-text").value = JSON.stringify(await api("/api/policy/template"), null, 2); persistSetup(); } catch (e) { toast(e.message, true); } });

async function refreshBaselines() {
  const name = $("#baseline-assessment").value.trim();
  const sel = $("#baseline-select"); const keep = sel.value;
  clear(sel); sel.append(h("option", { value: "" }, "No baseline (plain analysis)"));
  if (!name) return;
  try {
    const rows = await api(`/api/baselines?assessment=${encodeURIComponent(name)}`);
    rows.forEach((b) => sel.append(h("option", { value: b.id }, `${b.label} (${new Date(b.created_at).toLocaleString()})`)));
    if ([...sel.options].some((o) => o.value === keep)) sel.value = keep;
  } catch (e) { toast(e.message, true); }
}
$("#btn-refresh-baselines").addEventListener("click", refreshBaselines);
$("#btn-save-baseline").addEventListener("click", async () => {
  const assessment = $("#baseline-assessment").value.trim();
  if (!assessment) return toast("Enter the assessment name this baseline belongs to.", true);
  const label = prompt("Label for this baseline (e.g. \"before deploy 2026-11-14\"):");
  if (!label) return;
  const ids = [...state.selected];
  try {
    await api("/api/baselines", { method: "POST", body: { assessment, label, session_ids: ids.length ? ids : undefined } });
    toast("Baseline saved."); await refreshBaselines();
  } catch (e) { toast(e.message, true); }
});
function persistSetup() {
  localStorage.setItem("gs_policy_text", $("#policy-text").value); localStorage.setItem("gs_policy_on", $("#policy-on").checked ? "1" : "0");
  localStorage.setItem("gs_use_llm", $("#use-llm").checked ? "1" : "0");
}
["#policy-text", "#policy-on", "#use-llm"].forEach((s) => $(s).addEventListener("change", persistSetup));

async function loadHistory() {
  try {
    const rows = await api("/api/analyses"), body = clear($("#history-table tbody"));
    $("#history-empty").classList.toggle("hidden", rows.length > 0);
    rows.forEach((r) => body.append(h("tr", {}, h("td", {}, fmtTime(r.created_at)), h("td", {}, r.assessment + (r.synthetic ? " (synthetic)" : "")),
      h("td", {}, r.llm_used ? "rules + LLM" : "local rules"), h("td", {}, r.stats.events), h("td", {}, r.stats.confirmed), h("td", {}, r.stats.potential),
      h("td", {}, h("button", { class: "link", onclick: async () => { try { const a = await api(`/api/analyses/${r.id}`); showView("overview"); renderAnalysis(a); } catch (e) { toast(e.message, true); } } }, "Open")))));
  } catch (e) { toast(e.message, true); }
}
function renderConfig() {
  const l = state.config.llm, dl = clear($("#cfg-engine"));
  const rows = [
    ["Always-on checks", "5 deterministic single-session rules + cross-account matching + hypothesis verifiers (no LLM needed)"],
    ["Hypothesis engine", "optional, LLM: proposes human-misconfiguration hypotheses from a compact site profile; verdicts are judged deterministically on fresh traffic"],
    ["LLM token budget", l.prompt_tokens ? `profile ~${l.prompt_tokens} + answer ${l.max_tokens} tokens (auto-shrinks on a provider size limit)` : "-"],
    ["Provider", l.provider ? l.provider : "none configured"],
    ["External LLM key", l.configured ? "configured on server" : "not configured"],
    ["External AI allowed", l.external_allowed ? "yes (ACCESSLENS_ALLOW_EXTERNAL_AI)" : "no"],
    ["Model", l.provider ? l.model : "-"], ["Endpoint", l.provider ? l.endpoint : "-"],
    ["LLM usable now", l.usable ? "yes" : `no: ${l.reason}`],
  ];
  rows.forEach(([k, v]) => dl.append(h("dt", {}, k), h("dd", {}, v)));
  const cb = $("#use-llm"); cb.disabled = !l.usable; if (!l.usable) cb.checked = false;
  $("#llm-note").textContent = l.usable
    ? `Sanitized evidence will be sent to ${l.endpoint} (${l.provider}: ${l.model}) (site profile only, no raw bodies).`
    : `Hypothesis engine unavailable: ${l.reason}. Every deterministic check still runs locally.`;
}

/* ------------------------------------------------------------------ boot */
window.addEventListener("vis-ready", () => { state.visReady = true; if (state.analysis) renderGraph(); });
window.addEventListener("vis-failed", () => {
  const b = $("#banner-msg"); b.classList.remove("hidden"); b.classList.add("banner-err");
  b.textContent = "Could not load vis-network from the CDN. Download vis-network.min.js (v9.1.9, standalone UMD build) into static/vendor/ for offline use.";
});
(async function boot() {
  try { state.config = await api("/api/config"); renderConfig(); } catch (e) { toast("Backend not reachable: " + e.message, true); }
  const saved = localStorage.getItem("gs_policy_text");
  try { $("#policy-text").value = saved || JSON.stringify(await api("/api/policy/template"), null, 2); } catch (_) { /* ignore */ }
  $("#policy-on").checked = localStorage.getItem("gs_policy_on") === "1";
  if (state.config && state.config.llm.usable) {
    const stored = localStorage.getItem("gs_use_llm");
    $("#use-llm").checked = stored === null ? true : stored === "1";  // on by default once a provider is usable
  }
  refreshExt(); refreshSessions(); refreshFeed();
  setInterval(() => { refreshExt(); if (state.view === "capture") { refreshSessions(); refreshFeed(); } }, 2000);
  const q = new URLSearchParams(location.search);
  if (q.get("assessment") && q.get("autorun") === "1") { history.replaceState(null, "", "/"); await runAnalysis({ assessment: q.get("assessment") }); }
  else showView("overview");
})();
