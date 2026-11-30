"""backend/diff.py: snapshotting a recording, diffing two of them, and the deterministic regression findings
that fall straight out of a diff with no LLM involved - plus the full analyze() integration."""
import json

from helpers import ev
from backend.analyzer import analyze, analyze_rules
from backend.diff import deterministic_regression_findings, diff_snapshots, has_changes
from backend.profile import build_snapshot
from test_hypotheses import settings


def snap(events):
    return build_snapshot(analyze_rules(events, None)["events"])


def test_unchanged_recording_diffs_to_nothing():
    events = [ev("alice", "GET", "/api/v2/cart", 200, res={"total": 10})]
    d = diff_snapshots(snap(events), snap(events))
    assert not has_changes(d) and deterministic_regression_findings(d) == []


def test_new_secret_and_new_trust_are_detected_and_capped_at_potential():
    before = [ev("alice", "POST", "/api/v2/checkout", 200, req={"total": 49.9}, res={"order_ref": "O1", "total": 49.9})]
    after = [ev("alice", "POST", "/api/v2/checkout", 200, req={"total": 49.9, "discount": 0},
               res={"order_ref": "O2", "total": 49.9, "discount": 0, "internal_api_key": "sk_live_x"})]
    d = diff_snapshots(snap(before), snap(after))
    assert has_changes(d)
    c = d["changed"][0]
    assert c["secrets_added"] == ["api_key_field"] and "discount" in c["echo_added"]
    findings = deterministic_regression_findings(d)
    types = {f["type"] for f in findings}
    assert "REGRESSION_SECRET_EXPOSURE" in types and "REGRESSION_TRUST_INCREASE" in types
    assert all(f["status"] == "potential" and f["severity"] in ("medium", "high") for f in findings)
    assert all(f["event_ids"] for f in findings)  # cites a real event from the NEW recording


def test_new_endpoint_and_version_drift_are_reported_without_being_treated_as_findings():
    before = [ev("alice", "GET", "/api/v1/orders/1", 200, res={"id": 1})]
    after = [ev("alice", "GET", "/api/v1/orders/1", 200, res={"id": 1}),
             ev("alice", "GET", "/api/v2/orders/1", 200, res={"id": 1})]
    d = diff_snapshots(snap(before), snap(after))
    assert d["endpoints_added"] == ["GET /api/v2/orders/{id}"]
    assert d["version_drift_added"]  # a version pair exists now that didn't before
    assert deterministic_regression_findings(d) == []  # a new endpoint alone isn't a "regression" on its own


def test_analyze_merges_deterministic_regression_findings_with_no_llm_needed():
    before = [ev("alice", "POST", "/api/v2/checkout", 200, req={"total": 49.9}, res={"order_ref": "O1"})]
    after = [ev("alice", "POST", "/api/v2/checkout", 200, req={"total": 49.9}, res={"order_ref": "O2", "password": "hunter2hunter2"})]
    d = diff_snapshots(snap(before), snap(after))
    r = analyze(after, use_llm=False, diff=d)
    assert any(f["type"] == "REGRESSION_SECRET_EXPOSURE" for f in r["findings"])


def test_analyze_passes_diff_into_the_llm_profile_for_deploy_regression_hypotheses():
    before = [ev("alice", "POST", "/api/v2/checkout", 200, req={"total": 49.9}, res={"order_ref": "O1", "total": 49.9})]
    after = [ev("alice", "POST", "/api/v2/checkout", 200, req={"total": 49.9, "shipping": 0},
               res={"order_ref": "O2", "total": 49.9, "shipping": 0})]
    d = diff_snapshots(snap(before), snap(after))
    seen = {}

    def fake(settings, messages):
        seen["content"] = messages[0]["content"]
        rules = analyze_rules(after, None)
        eid = rules["events"][0]["id"]
        return json.dumps({"findings": [], "candidate_objects": [], "hypotheses": [{
            "category": "deploy_regression", "title": "Shipping may now be client-trusted",
            "misconfiguration": "shipping is newly echoed back by checkout compared to an earlier recording.",
            "why_suspected": "The diff shows shipping newly echoed on /api/v2/checkout.", "evidence_event_ids": [eid],
            "likelihood": "medium", "impact": "high", "manual_steps": ["Send a non-zero shipping value once."],
            "safe_signal": "Server recomputes it.", "vulnerable_signal": "Shipping value is applied as sent.",
            "verifier": {"kind": "value_accepted", "method": "POST", "endpoint": "/api/v2/checkout", "who": "alice", "field": "shipping"}}]})

    r = analyze(after, settings=settings(), use_llm=True, llm_fn=fake, diff=d)
    assert '"diff"' in seen["content"] and "shipping" in seen["content"]
    assert r["hypotheses"] and r["hypotheses"][0]["category"] == "deploy_regression"
