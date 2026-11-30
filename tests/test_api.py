"""End-to-end API tests (FastAPI TestClient). Run with: python -m pytest"""
import json

import pytest
from fastapi.testclient import TestClient


@pytest.fixture()
def client(tmp_path, monkeypatch):
    monkeypatch.setenv("ACCESSLENS_DB_PATH", str(tmp_path / "test.db"))
    monkeypatch.delenv("OPENAI_API_KEY", raising=False)
    monkeypatch.delenv("ANTHROPIC_API_KEY", raising=False)
    monkeypatch.delenv("LLM_PROVIDER", raising=False)
    monkeypatch.setenv("ACCESSLENS_ALLOW_EXTERNAL_AI", "false")
    import app as app_module
    with TestClient(app_module.app) as c:
        yield c


def _event(method, path, status, req=None, res=None):
    return {"method": method, "url": f"http://127.0.0.1:8001{path}", "status": status,
            "req_content_type": "application/json" if req else None, "res_content_type": "application/json",
            "req_body": json.dumps(req) if req else None, "res_body": json.dumps(res) if res else None}


def _record(client, role, actor, events):
    s = client.post("/api/sessions", json={"assessment": "lab", "role": role, "actor": actor,
                                           "target": "http://127.0.0.1:8001"})
    assert s.status_code == 201
    sid = s.json()["id"]
    r = client.post(f"/api/sessions/{sid}/events", json={"events": events})
    assert r.status_code == 200 and r.json()["accepted"] == len(events)
    assert client.post(f"/api/sessions/{sid}/stop").json()["status"] == "completed"
    return sid


def test_health_and_config_without_key(client):
    assert client.get("/api/health").json()["status"] == "ok"
    llm = client.get("/api/config").json()["llm"]
    assert llm["usable"] is False and llm["configured"] is False


def test_full_capture_to_analysis_flow(client):
    inv = lambda amt: {"id": 101, "owner_id": "alice", "amount": amt}
    a = _record(client, "User A", "alice", [_event("GET", "/api/vuln/invoices/101", 200, res=inv(500)),
                                           _event("PUT", "/api/vuln/invoices/101", 200, {"amount": 550}, inv(550))])
    b = _record(client, "User B", "bob", [_event("PUT", "/api/vuln/invoices/101", 200, {"amount": 0}, inv(0)),
                                         _event("PUT", "/api/secure/invoices/101", 403, {"amount": 0}, {"error": "forbidden"})])
    assert len(client.get("/api/sessions").json()) == 2
    policy = {"name": "t", "resource_types": {"invoice": {"owner": ["read", "write"], "admin": ["read", "write"], "other": []}}}
    r = client.post("/api/analyze", json={"session_ids": [a, b], "policy": policy})
    assert r.status_code == 200
    body = r.json()
    assert body["engine"]["mode"] == "rules" and body["engine"]["llm_used"] is False
    f = [f for f in body["findings"] if f["actor"] == "bob"]
    assert len(f) == 1 and f[0]["status"] == "confirmed" and f[0]["severity"] == "critical"
    # without a declared policy the same behaviour must NOT be confirmed
    nopol = client.post("/api/analyze", json={"session_ids": [a, b]}).json()
    assert nopol["stats"]["confirmed"] == 0
    assert client.get(f"/api/analyses/{body['analysis_id']}").json()["stats"] == body["stats"]
    assert len(client.get("/api/analyses").json()) == 2


def test_demo_run_is_deterministic_and_marked_synthetic(client):
    r1, r2 = client.post("/api/demo/run").json(), client.post("/api/demo/run").json()
    assert r1["synthetic"] is True and r1["stats"]["confirmed"] == 3 and r1["stats"]["potential"] == 1
    assert r1["stats"]["leak_findings"] == 1  # bob's checkout-details response exposes alice's own email
    assert any(c["resource"] == "invoice_202" for c in r1["candidates"])
    assert r1["findings"] == r2["findings"] and r1["graph"] == r2["graph"] and r1["candidates"] == r2["candidates"]
    assert len([s for s in client.get("/api/sessions").json() if s["synthetic"]]) == 3


def test_validation_and_limits(client):
    assert client.get("/api/sessions/nope").status_code == 404
    assert client.post("/api/analyze", json={}).status_code == 400
    assert client.post("/api/analyze", json={"session_ids": ["nope"]}).status_code == 404
    assert client.post("/api/sessions", json={"assessment": "", "role": "x", "target": "http://a"}).status_code == 422
    assert client.post("/api/sessions", json={"assessment": "x", "role": "x", "target": "not-a-url"}).status_code == 400
    sid = _record(client, "User A", "alice", [_event("GET", "/api/x", 200)])
    assert client.post(f"/api/sessions/{sid}/events", json={"events": [_event("GET", "/api/x", 200)]}).status_code == 409
    new = client.post("/api/sessions", json={"assessment": "x", "role": "x", "target": "http://127.0.0.1:8001"}).json()["id"]
    assert client.post(f"/api/sessions/{new}/events", json={"events": [_event("GET", "/a", 200)] * 201}).status_code == 422
    big = client.post(f"/api/sessions/{new}/events", content=b"x" * 2_100_000, headers={"content-type": "application/json"})
    assert big.status_code == 413
    # events from another origin are dropped, secrets never stored
    ev = {"method": "GET", "url": "http://evil.example/api/y?token=abc", "status": 200}
    ok = {"method": "POST", "url": "http://127.0.0.1:8001/api/login?token=abc", "status": 200,
          "req_body": '{"password":"hunter2"}', "req_content_type": "application/json"}
    assert client.post(f"/api/sessions/{new}/events", json={"events": [ev, ok]}).json() == {"accepted": 1, "rejected": 1}
    detail = client.post("/api/analyze", json={"session_ids": [new]}).json()
    assert "hunter2" not in json.dumps(detail) and "abc" not in json.dumps(detail)


def test_single_session_passive_findings_via_the_real_api(client):
    """End-to-end: secret-pattern kinds and allow-listed headers must survive capture -> storage -> analysis,
    while the raw secret value and non-allow-listed headers (Set-Cookie) must never reach the analysis result."""
    login = _event("POST", "/api/login", 200, {"user": "alice"}, {"user": "alice", "token": "abcdef123456"})
    leaky = {**_event("GET", "/api/v2/checkout-details", 200, None, {"cart": 1, "contact_token": "abcdef123456"}),
            "res_headers": {"access-control-allow-origin": "*", "access-control-allow-credentials": "true",
                            "set-cookie": "sid=should-never-appear"}}
    sid = _record(client, "Account 1", "alice", [login, leaky])
    result = client.post("/api/analyze", json={"session_ids": [sid]}).json()
    dump = json.dumps(result)
    assert "abcdef123456" not in dump and "should-never-appear" not in dump
    types = {f["type"] for f in result["findings"]}
    assert "SECRET_EXPOSURE" in types and "INSECURE_CONFIGURATION" in types  # login itself is not flagged
    assert not any(f["type"] == "SECRET_EXPOSURE" and f["resource"] == "GET /api/login" for f in result["findings"])


def test_cross_site_post_is_rejected_and_extension_status(client):
    r = client.post("/api/sessions", json={"assessment": "a", "role": "r", "target": "http://127.0.0.1:8001"},
                    headers={"Origin": "https://evil.example"})
    assert r.status_code == 403
    assert client.get("/api/extension/status").json()["connected"] is False
    client.post("/api/extension/heartbeat", json={"version": "0.1.0", "recording": False})
    assert client.get("/api/extension/status").json()["connected"] is True


def test_baseline_diff_through_the_rest_api(client):
    """Regression: /api/baselines and /api/analyze(baseline_id) used to crash with KeyError('endpoint') because the
    snapshot was built from raw stored events instead of normalised ones."""
    flow_v1 = [_event("POST", "/api/checkout", 200, {"product_id": 1}, {"order": "ok", "price": 29})]
    flow_v2 = [_event("POST", "/api/checkout", 200, {"product_id": 1, "total": 1},
                      {"order": "ok", "total": 1, "debug_key": "AKIAIOSFODNN7EXAMPLE"})]
    before = _record(client, "Account 1", "alice", flow_v1)
    base = client.post("/api/baselines", json={"assessment": "lab", "label": "v1", "session_ids": [before]})
    assert base.status_code == 200 and base.json()["event_count"] == 1
    same = _record(client, "Account 1", "alice", flow_v1)
    unchanged = client.post("/api/analyze", json={"session_ids": [same], "baseline_id": base.json()["id"]}).json()
    assert not [f for f in unchanged["findings"] if f["type"].startswith("REGRESSION")]
    after = _record(client, "Account 1", "alice", flow_v2)
    changed = client.post("/api/analyze", json={"session_ids": [after], "baseline_id": base.json()["id"]}).json()
    assert {f["type"] for f in changed["findings"]} >= {"REGRESSION_SECRET_EXPOSURE", "REGRESSION_TRUST_INCREASE"}
