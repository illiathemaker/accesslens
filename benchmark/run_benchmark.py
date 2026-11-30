"""AccessLens benchmark: planted weaknesses + secure twins, scored against a written ground truth.

    python -m benchmark.run_benchmark            # prints the report, writes benchmark/RESULTS.md and results.json

What is measured (deterministic engine only; the optional LLM layer is NOT part of these numbers):
  * recall      - planted weaknesses reported as CONFIRMED or POTENTIAL
  * precision   - reported findings that correspond to a planted weakness
  * false alarms on secure twins / benign controls (the part a status-code-only heuristic gets wrong)
  * status honesty - the same traffic analysed with and without a declared policy
  * regression  - before/after "deploy" diff, plus an unchanged re-recording as a negative control
"""
import json
import os
import re
import sys
import tempfile
from pathlib import Path

from . import scenario

HERE = Path(__file__).resolve().parent
ACTIVE = ("confirmed", "potential")          # a status that makes a claim; observed / insufficient_evidence do not
ID_RE = re.compile(r"/\d+(?=/|$)")

# --------------------------------------------------------------------------- ground truth
# (id, what is planted, method, path, who triggers it, accepted finding types)
POSITIVES = [
    ("P01", "BOLA read: invoice of another account",        "GET",    "/api/vuln/invoices/101",  "bob",   {"BOLA", "IDOR"}),
    ("P02", "BOLA write: modify another account's invoice", "PUT",    "/api/vuln/invoices/101",  "bob",   {"BOLA", "IDOR"}),
    ("P03", "BOLA delete: remove another account's invoice", "DELETE", "/api/vuln/invoices/102",  "bob",   {"BOLA", "IDOR"}),
    ("P04", "BOLA read: document of another account",       "GET",    "/api/vuln/documents/50",  "bob",   {"BOLA", "IDOR"}),
    ("P05", "BOLA read: order (owner key is 'user_id')",    "GET",    "/api/vuln/orders/7001",   "bob",   {"BOLA", "IDOR"}),
    ("P06", "Vertical escalation: admin API without role check", "GET", "/api/admin/users",      "bob",   {"VERTICAL_PRIVILEGE_ESCALATION", "BROKEN_ACCESS_CONTROL"}),
    ("P07", "Cross-account data leak: other customers' e-mails", "GET", "/api/vuln/tickets",     None,    {"CROSS_ACCOUNT_DATA_LEAK"}),
    ("P08", "Secret exposure: cloud key / JWT in a response", "GET",  "/api/vuln/config",        "alice", {"SECRET_EXPOSURE"}),
    ("P09", "Excessive data exposure: password_hash, is_admin", "GET", "/api/vuln/users/me",     "alice", {"EXCESSIVE_DATA_EXPOSURE"}),
    ("P10", "Unhandled 500 with stack trace",               "GET",    "/api/vuln/report",        "alice", {"WEAK_INPUT_VALIDATION"}),
    ("P11", "CORS: wildcard origin together with credentials", "GET", "/api/vuln/export",        "alice", {"INSECURE_CONFIGURATION"}),
    ("P12", "Type confusion: 'qty' accepted as number and string", "POST", "/api/vuln/cart",     "alice", {"WEAK_INPUT_VALIDATION"}),
]
# Harder cases for a PASSIVE engine: reported separately, misses are documented limitations, not hidden.
HARD = [
    ("H1", "BOLA, Account 1 never opened the object (owner read from the response)", "GET",  "/api/vuln/invoices/104",   "bob", {"BOLA", "IDOR"}),
    ("H2", "BOLA, object id in the query string",                   "GET",  "/api/vuln/download",       "bob", {"BOLA", "IDOR"}),
    ("H3", "BOLA, object id in the JSON body",                      "POST", "/api/vuln/export-invoice", "bob", {"BOLA", "IDOR"}),
    ("H4", "BOLA on an unguessable UUID resource",                  "GET",  "/api/vuln/files/3f2b7c1e-5a49-4d0e-9c1a-71b0d4e8a001", "bob", {"BOLA", "IDOR"}),
]
# secure twins and benign controls: no ACTIVE finding may reference these requests
NEGATIVES = [
    ("N01", "Secure invoice read by non-owner (403)",   r"^/api/secure/invoices/"),
    ("N02", "Secure document read by non-owner (403)",  r"^/api/secure/documents/"),
    ("N03", "Secure order read by non-owner (403)",     r"^/api/secure/orders/"),
    ("N04", "Secure tickets (own only)",                r"^/api/secure/tickets"),
    ("N05", "Admin audit log done right (403)",         r"^/api/admin/audit-log"),
    ("N06", "Config without secrets",                   r"^/api/secure/config"),
    ("N07", "Profile without internal fields",          r"^/api/secure/users/me"),
    ("N08", "Report with input validation (422)",       r"^/api/secure/report"),
    ("N09", "CORS limited to one origin",               r"^/api/secure/export"),
    ("N10", "Cart that rejects wrong types (422)",      r"^/api/secure/cart"),
    ("N11", "Login endpoint issuing its own token",     r"^/api/login"),
    ("N12", "Public product catalogue read by both",    r"^/api/products/"),
    ("N13", "Own data: /api/me and /api/invoices/mine", r"^/api/(me|invoices/mine)$"),
]


def norm(path: str) -> str:
    return ID_RE.sub("/{id}", path.split("?")[0])


def events_of(finding, by_id):
    return [by_id[i] for i in finding.get("event_ids", []) if i in by_id]


def matches(finding, case, by_id):
    _, _, method, path, who, types = case
    if finding["type"] not in types or finding["status"] not in ACTIVE:
        return False
    for e in events_of(finding, by_id):
        if e["method"] == method and e["path"].split("?")[0] == path.split("?")[0] and (who is None or e["actor"] == who):
            return True
    if finding["type"] in ("EXCESSIVE_DATA_EXPOSURE", "SECRET_EXPOSURE", "INSECURE_CONFIGURATION", "WEAK_INPUT_VALIDATION"):
        return finding.get("resource") == norm(path)           # single-session findings are keyed by endpoint
    return False


def analyze_api(client, events, policy):
    r = client.post("/api/analyze", json={"events": events, "policy": policy, "assessment": "benchmark"},
                    headers={"Origin": "http://127.0.0.1:8000"})
    r.raise_for_status()
    return r.json()


def score(result):
    by_id = {e["id"]: e for e in result["events"]}
    active = [f for f in result["findings"] if f["status"] in ACTIVE]
    rows, used, hard_rows = [], set(), []
    for case in HARD:
        hit = [f for f in active if matches(f, case, by_id)]
        used.update(id(f) for f in hit)
        hard_rows.append({"id": case[0], "what": case[1], "detected": bool(hit), "status": hit[0]["status"] if hit else "-"})
    for case in POSITIVES:
        hit = [f for f in active if matches(f, case, by_id)]
        used.update(id(f) for f in hit)
        rows.append({"id": case[0], "what": case[1], "detected": bool(hit),
                     "status": max((f["status"] for f in hit), key={"potential": 1, "confirmed": 2}.get, default="-"),
                     "severity": hit[0]["severity"] if hit else "-"})
    neg_rows = []
    for nid, what, pattern in NEGATIVES:
        bad = [f for f in active if any(re.search(pattern, e["path"]) for e in events_of(f, by_id))]
        neg_rows.append({"id": nid, "what": what, "clean": not bad, "reported_as": sorted({f["type"] for f in bad})})
    unmatched = [f for f in active if id(f) not in used]
    tp = sum(r["detected"] for r in rows)
    fp = len(unmatched)
    info = [f for f in result["findings"] if f["status"] not in ACTIVE]
    return {"rows": rows, "hard": hard_rows, "negatives": neg_rows, "tp": tp, "fn": len(rows) - tp, "fp": fp, "active": len(active),
            "precision": round(sum(1 for f in active if id(f) in used) / len(active), 3) if active else 0,
            "recall": round(tp / len(rows), 3), "unmatched": [(f["type"], f["status"], f["resource"], f["title"]) for f in unmatched],
            "informational": [(f["type"], f["status"], f["resource"]) for f in info],
            "confirmed_total": sum(f["status"] == "confirmed" for f in active),
            "confirmed_wrong": sum(f["status"] == "confirmed" and id(f) not in used for f in active)}


def naive_baseline(events):
    """Strawman: flag every (method, endpoint) that two different accounts both got a 2xx on. No ownership, no policy."""
    seen = {}
    for e in events:
        if 200 <= e["status"] < 300:
            seen.setdefault((e["method"], norm(e["path"])), set()).add(e["actor"])
    flagged = {k for k, v in seen.items() if len(v) >= 2}
    cross = [c for c in POSITIVES if c[0] in ("P01", "P02", "P03", "P04", "P05", "P06", "P07")]
    tp = sum((c[2], norm(c[3])) in flagged for c in cross)
    pos_keys = {(c[2], norm(c[3])) for c in cross}
    fp = [k for k in flagged if k not in pos_keys]
    return {"flagged": len(flagged), "tp": tp, "of": len(cross), "fp": len(fp), "fp_examples": sorted(f"{m} {p}" for m, p in fp)[:6]}


# --------------------------------------------------------------------------- regression experiment
def regression_experiment(client_factory):
    from . import lab
    out = {}
    with client_factory() as app_client:
        def session(events, label):
            sid = app_client.post("/api/sessions", json={"assessment": "regression", "role": "Account 1", "actor": "alice",
                                                          "target": scenario.ORIGIN}, headers=H).json()["id"]
            for i in range(0, len(events), 100):
                app_client.post(f"/api/sessions/{sid}/events", json={"events": [
                    {k: v for k, v in e.items() if k not in ("role", "actor")} for e in events[i:i + 100]]}, headers=H)
            app_client.post(f"/api/sessions/{sid}/stop", headers=H)
            return sid

        world, clock, _ = scenario.new_world()
        before = scenario.record_checkout_flow(world, clock)
        s_before = session(before, "before")
        base = app_client.post("/api/baselines", json={"assessment": "regression", "label": "v1", "session_ids": [s_before]}, headers=H).json()["id"]

        # control: the flow recorded again with NO change must not raise regression findings
        again = scenario.record_checkout_flow(world, clock)
        r0 = app_client.post("/api/analyze", json={"session_ids": [session(again, "again")], "baseline_id": base}, headers=H).json()
        out["control_regressions"] = [f["type"] for f in r0["findings"] if f["type"].startswith("REGRESSION")]

        # "deploy": the hotfix now trusts the client total and leaks a debug key
        lab.state["deployed_v2"] = True
        after = scenario.record_checkout_flow(world, clock, total=1)
        r1 = app_client.post("/api/analyze", json={"session_ids": [session(after, "after")], "baseline_id": base}, headers=H).json()
        out["after_regressions"] = [(f["type"], f["status"], f["severity"]) for f in r1["findings"] if f["type"].startswith("REGRESSION")]
        lab.state["deployed_v2"] = False
    return out


H = {"Origin": "http://127.0.0.1:8000"}


def run() -> dict:
    """Runs the whole experiment against a throw-away database and returns the report (no files written)."""
    saved = {k: os.environ.get(k) for k in ("ACCESSLENS_DB_PATH", "ACCESSLENS_ALLOW_EXTERNAL_AI")}
    os.environ["ACCESSLENS_DB_PATH"] = str(Path(tempfile.mkdtemp(prefix="accesslens-bench-")) / "bench.db")
    os.environ["ACCESSLENS_ALLOW_EXTERNAL_AI"] = "false"
    try:
        from fastapi.testclient import TestClient
        import app as accesslens

        factory = lambda: TestClient(accesslens.app, base_url="http://127.0.0.1:8000")
        events = scenario.record_shopping_week()
        with factory() as c:
            template = c.get("/api/policy/template").json()
            template["admin_actors"] = ["admin"]
            with_policy = score(analyze_api(c, events, template))
            no_policy = score(analyze_api(c, events, None))
        naive = naive_baseline([{**e, "path": e["url"].replace(scenario.ORIGIN, "")} for e in events])
        regression = regression_experiment(factory)
        return {"events": len(events), "with_policy": with_policy, "no_policy": no_policy, "naive_baseline": naive, "regression": regression}
    finally:
        for k, v in saved.items():
            os.environ.pop(k, None) if v is None else os.environ.__setitem__(k, v)


def main():
    sys.path.insert(0, str(HERE.parent))
    report = run()
    (HERE / "results.json").write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")
    (HERE / "RESULTS.md").write_text(render(report), encoding="utf-8")
    print(render(report))
    return 0


def render(rep):
    w, n, nv, rg = rep["with_policy"], rep["no_policy"], rep["naive_baseline"], rep["regression"]
    L = ["# AccessLens benchmark results", "",
         f"Traffic: {rep['events']} real HTTP requests by two accounts against `benchmark/lab.py` "
         f"({len(POSITIVES)} planted weaknesses + {len(HARD)} harder cases, {len(NEGATIVES)} secure twins / benign controls). Deterministic engine only, no LLM.", "",
         "## 1. Detection with a declared policy (strict ownership)", "",
         "| ID | Planted weakness | Found | Status | Severity |", "|---|---|---|---|---|"]
    L += [f"| {r['id']} | {r['what']} | {'yes' if r['detected'] else '**NO**'} | {r['status']} | {r['severity']} |" for r in w["rows"]]
    L += ["", f"**Recall {w['tp']}/{len(POSITIVES)} = {w['recall']:.0%}** · reported findings (confirmed+potential): {w['active']} · "
          f"false alarms: **{w['fp']}** · precision: **{w['precision']:.0%}** · confirmed but wrong: **{w['confirmed_wrong']}** of {w['confirmed_total']}", ""]
    if w["unmatched"]:
        L += ["Unmatched findings:"] + [f"- {t} / {s} / {r}: {ti}" for t, s, r, ti in w["unmatched"]] + [""]
    hard_found = sum(r["detected"] for r in w["hard"])
    L += ["### Harder cases for a passive engine (reported separately)", "", "| ID | Case | Found | Status |", "|---|---|---|---|"]
    L += [f"| {r['id']} | {r['what']} | {'yes' if r['detected'] else '**NO (known limitation)**'} | {r['status']} |" for r in w["hard"]]
    L += ["", f"Harder cases found: **{hard_found}/{len(HARD)}**. Overall: {w['tp'] + hard_found}/{len(POSITIVES) + len(HARD)}.", ""]
    L += ["## 2. Secure twins and benign controls (must stay silent)", "", "| ID | Control | Result |", "|---|---|---|"]
    L += [f"| {r['id']} | {r['what']} | {'silent' if r['clean'] else '**FALSE ALARM: ' + ', '.join(r['reported_as']) + '**'} |" for r in w["negatives"]]
    L += ["", f"{sum(r['clean'] for r in w['negatives'])}/{len(NEGATIVES)} controls stayed silent. "
          f"Informational notes that make no claim (observed / insufficient evidence): {len(w['informational'])}"
          + (" - " + "; ".join(f"{t}/{s}/{r}" for t, s, r in w['informational']) if w['informational'] else "") + ".", "",
          "## 3. Same traffic, no declared policy", "",
          f"Detected {n['tp']}/{len(POSITIVES)}; **confirmed {n['confirmed_total']}** (with policy: {w['confirmed_total']}); false alarms {n['fp']}. "
          "Without a policy the tool downgrades object-level findings to POTENTIAL instead of claiming proof.", "",
          "## 4. Comparison with a naive heuristic", "",
          "Heuristic: flag every endpoint that two accounts both received a 2xx on (no ownership, no policy), evaluated on the 7 cross-account cases.", "",
          f"| | Detected (of {nv['of']}) | False alarms |", "|---|---|---|",
          f"| Naive 2xx heuristic | {nv['tp']} | {nv['fp']} (e.g. {', '.join(nv['fp_examples'][:3])}) |",
          f"| AccessLens | {sum(r['detected'] for r in w['rows'][:7])} | {w['fp']} |", "",
          "## 5. Before/after deploy (diff against a baseline)", "",
          f"- Unchanged re-recording of the same flow: regression findings = {rg['control_regressions'] or 'none (correct)'}",
          f"- After the 'hotfix' (client total trusted + debug key leaked): {rg['after_regressions'] or 'NOTHING FOUND'}", "",
          "## Limits of this experiment", "",
          "- The lab and its ground truth were written by the author of the tool: this shows the engine does what it claims on known cases, not how it fares on unknown applications.",
          "- One scenario, deterministic run. Real traffic is noisier; run on an independent target before drawing wider conclusions.",
          "- The LLM hypothesis layer is not measured here (it needs an API key and its output is not deterministic)."]
    return "\n".join(L) + "\n"


if __name__ == "__main__":
    sys.exit(main())
