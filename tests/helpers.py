"""Small builders shared by the tests."""
import json
from itertools import count

from backend.analyzer import analyze, analyze_rules
from backend.redaction import detect_secret_kinds, filter_response_headers

_ids = count(1)
POLICY = {
    "name": "Test policy",
    "resource_types": {"invoice": {"owner": ["read", "write", "delete"], "admin": ["read", "write", "delete"], "other": []}},
    "admin_only_prefixes": ["/api/admin"],
}


def ev(actor, method, path, status, req=None, res=None, role=None, ts=None, res_headers=None):
    """Builds a raw event the way the real capture pipeline hands one to analyze(): secret-pattern KINDS and
    allow-listed response headers are derived here, BEFORE the body text would be redacted in production."""
    n = next(_ids)
    req_body = json.dumps(req) if req is not None else None
    res_body = json.dumps(res) if res is not None else None
    return {"id": f"event_{n:03d}", "ts": ts if ts is not None else n * 1000, "method": method,
            "url": f"http://127.0.0.1:8001{path}", "status": status, "role": role or actor.title(), "actor": actor,
            "req_body": req_body, "res_body": res_body, "duration_ms": 5,
            "req_secret_kinds": detect_secret_kinds(req_body), "res_secret_kinds": detect_secret_kinds(res_body),
            "res_headers": filter_response_headers(res_headers)}


def invoice(amount, owner="alice", iid=101):
    return {"id": iid, "owner_id": owner, "amount": amount}


def base_story():
    """Alice reads/edits her invoice; returns events so tests can append Bob's behaviour."""
    return [ev("alice", "GET", "/api/vuln/invoices/101", 200, res=invoice(500)),
            ev("alice", "PUT", "/api/vuln/invoices/101", 200, req={"amount": 550}, res=invoice(550))]


def run(events, policy=POLICY):
    return analyze(events, policy=policy)


def finding_for(result, actor, resource=None):
    return [f for f in result["findings"] if f["actor"] == actor and (resource is None or f["resource"] == resource)]
