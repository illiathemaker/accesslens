"use strict";
const $ = (id) => document.getElementById(id);
let token = sessionStorage.getItem("lab_token");
let user = sessionStorage.getItem("lab_user");
const show = () => { $("who").textContent = user ? `signed in as ${user}` : "not signed in"; };
show();

async function call(method, path, body) {
  const headers = { "Content-Type": "application/json" };
  if (token) headers.Authorization = "Bearer " + token;
  const res = await fetch(path, { method, headers, body: body ? JSON.stringify(body) : undefined });
  const text = await res.text();
  $("out").textContent = `${method} ${path}  ->  HTTP ${res.status}\n${text}`;
  try { return JSON.parse(text); } catch (_) { return null; }
}
document.querySelectorAll("[data-user]").forEach((b) => b.addEventListener("click", async () => {
  const r = await call("POST", "/api/login", { user: b.dataset.user });
  if (r && r.token) { token = r.token; user = r.user; sessionStorage.setItem("lab_token", token); sessionStorage.setItem("lab_user", user); show(); }
}));
$("list").addEventListener("click", async () => {
  const r = await call("GET", "/api/invoices"); const ul = $("mine"); ul.textContent = "";
  (Array.isArray(r) ? r : []).forEach((i) => { const li = document.createElement("li"); li.textContent = `Invoice ${i.id}: amount ${i.amount} (owner ${i.owner_id})`; ul.append(li); });
});
const base = () => `/api/${$("mode").value}/invoices/${encodeURIComponent($("iid").value)}`;
$("view").addEventListener("click", () => call("GET", base()));
$("edit").addEventListener("click", () => call("PUT", base(), { amount: Number($("amount").value) }));
$("doc").addEventListener("click", () => call("GET", "/api/vuln/documents/50"));
$("adm").addEventListener("click", () => call("GET", "/api/admin/users"));
$("reset").addEventListener("click", () => call("POST", "/api/reset"));
