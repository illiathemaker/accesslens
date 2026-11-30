"""Site profile, hypothesis validation, deterministic verifier, ledger lifecycle and the token-budget behaviour."""
import io
import json
import urllib.error

from helpers import ev
from backend.profile import build_profile
from backend import llm_engine
from backend.analyzer import analyze, analyze_rules
from backend.hypotheses import evaluate, validate_hypotheses
from backend.profile import build_profile, estimate_tokens

LATER = 10 ** 9  # timestamps of "the tester ran the suggested test afterwards"


def shop():
    return [
        ev("alice", "GET", "/api/v2/cart", 200, res={"items": [{"sku": "A1", "price": 49.9, "qty": 1}], "currency": "CHF"}),
        ev("alice", "POST", "/api/v2/checkout", 200,
           req={"items": [{"sku": "A1", "price": 49.9, "qty": 1}], "total": 49.9, "coupon": "WELCOME"},
           res={"order_ref": "ORD-1001", "total": 49.9, "status": "pending", "email": "alice@example.com"}),
        ev("alice", "GET", "/api/v1/orders/1001", 200, res={"id": 1001, "owner_id": "alice", "status": "pending"}),
        ev("alice", "GET", "/api/v2/orders/1001", 200, res={"id": 1001, "owner_id": "alice", "status": "pending"}),
    ]


def hypothesis(rules, **over):
    ids = [e["id"] for e in rules["events"] if e["method"] == "POST"]
    h = {"category": "client_trusted_value", "title": "Checkout total may be trusted from the client",
         "misconfiguration": "The server may accept the total the browser sends instead of recomputing it.",
         "why_suspected": "total is sent in the request and echoed back unchanged.", "evidence_event_ids": ids,
         "likelihood": "high", "impact": "high",
         "manual_steps": ["Add an item to the cart.", "Change total in the checkout request to a smaller number once."],
         "safe_signal": "The server recomputes the total or rejects the request.",
         "vulnerable_signal": "The order is created with the smaller total.",
         "verifier": {"kind": "value_accepted", "method": "POST", "endpoint": "/api/v2/checkout", "who": "alice", "field": "total"}}
    h.update(over)
    return h


def settings(**kw):
    class S:
        llm_provider = "openai"
        openai_api_key, allow_external_ai = "k", True
        openai_base_url, openai_model, llm_timeout = "http://x.invalid/v1", "openai/gpt-oss-120b", 5
        llm_max_tokens, llm_prompt_tokens, llm_max_events = 3000, 2800, 100
        anthropic_api_key = ""
    for k, v in kw.items():
        setattr(S, k, v)
    return S()


# ------------------------------------------------------------------ profile
def test_profile_describes_shape_not_bodies():
    rules = analyze_rules(shop(), None)
    prof, info = build_profile(rules["events"], 3000)
    text = json.dumps(prof, ensure_ascii=False)
    by = {e["e"]: e for e in prof["endpoints"]}
    checkout = by["POST /api/v2/checkout"]
    assert "total" in checkout["echo"] and checkout["req"]["total"].startswith("num[49.9]")
    assert checkout["ids"]["order_ref"] == "ORD-1001"
    assert "alice@example.com" not in text and "WELCOME" not in text  # raw values stay out
    assert any(v["endpoint"] == "GET /api/{v}/orders/{id}" for v in prof["version_drift"])
    assert info["estimated_tokens"] <= 3000


def test_profile_respects_budget_and_keeps_high_value_endpoints():
    events = shop() + [ev("alice", "GET", f"/api/static/page{n}/info", 200, res={"title": "t", "n": n}) for n in range(150)]
    rules = analyze_rules(events, None)
    prof, info = build_profile(rules["events"], 1500)
    assert info["estimated_tokens"] <= 1500 and info["dropped"]
    assert "POST /api/v2/checkout" in {e["e"] for e in prof["endpoints"]}
    assert prof["app"]["omitted_endpoints"] > 0


def test_default_request_fits_a_free_8k_tpm_tier_even_for_a_huge_recording():
    events = shop() + [ev("alice", "GET", f"/api/items/{n}/detail", 200, res={"id": n, "price": n, "title": "x" * 80}) for n in range(600)]
    rules = analyze_rules(events, None)
    s = settings()
    messages, _ = llm_engine.build_messages(rules, s.llm_prompt_tokens)
    total = llm_engine.FIXED_OVERHEAD_TOKENS + estimate_tokens(messages[0]["content"]) + s.llm_max_tokens
    assert total <= 8000, total  # the original bug: 32620 requested against a limit of 8000


# ------------------------------------------------------------------ validation
def test_validation_accepts_a_grounded_hypothesis_and_normalises_the_verifier():
    rules = analyze_rules(shop(), None)
    ok, rej = validate_hypotheses([hypothesis(rules, verifier={**hypothesis(rules)["verifier"], "endpoint": "POST /api/v2/checkout?x=1"})], rules["events"])
    assert not rej and ok[0]["verifier"]["endpoint"] == "/api/v2/checkout" and ok[0]["verifier"]["observed_endpoint"] is True
    assert ok[0]["id"].startswith("H-")


def test_validation_rejects_ungrounded_unsafe_or_unverifiable_hypotheses():
    rules = analyze_rules(shop(), None)
    bad = [
        hypothesis(rules, evidence_event_ids=["event_nope"]),
        hypothesis(rules, manual_steps=["Run a brute force loop over all order numbers."]),
        hypothesis(rules, why_suspected="token eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.sig appeared"),
        hypothesis(rules, verifier={"kind": "value_accepted", "method": "POST", "endpoint": "/api/v2/checkout", "who": "*", "field": ""}),
        hypothesis(rules, verifier={"kind": "run_script", "method": "POST", "endpoint": "/x", "who": "*", "field": ""}),
        hypothesis(rules, category="made_up"),
        "not an object",
    ]
    ok, rej = validate_hypotheses(bad, rules["events"])
    assert ok == [] and len(rej) == len(bad)


# ------------------------------------------------------------------ verifier + ledger lifecycle
def test_ledger_lifecycle_untested_then_supported_then_survives_reanalysis():
    base = shop()
    rules = analyze_rules(base, None)
    h = hypothesis(rules)

    def fake(settings, messages):
        return json.dumps({"hypotheses": [h], "findings": [], "candidate_objects": []})
    r1 = analyze(base, settings=settings(), use_llm=True, llm_fn=fake)
    ledger = r1["hypotheses"]
    assert len(ledger) == 1 and ledger[0]["verdict"] == "untested" and r1["stats"]["hypotheses_new"] == 1

    # The tester performs the suggested test: checkout with a different total, accepted.
    tampered = ev("alice", "POST", "/api/v2/checkout", 200, req={"total": 0.01}, res={"order_ref": "ORD-1002", "total": 0.01}, ts=LATER)
    r2 = analyze(base + [tampered], settings=settings(), use_llm=False, prior_hypotheses=ledger)  # NO LLM needed to judge
    assert r2["hypotheses"][0]["verdict"] == "supported" and r2["stats"]["hypotheses_supported"] == 1
    assert r2["hypotheses"][0]["baseline_ts"] == ledger[0]["baseline_ts"]  # identity and baseline preserved


def test_evidence_the_model_saw_can_never_verify_its_own_hypothesis():
    base = shop() + [ev("alice", "POST", "/api/v2/checkout", 200, req={"total": 5}, res={"total": 5})]  # different value already in the log
    rules = analyze_rules(base, None)
    r = analyze(base, settings=settings(), use_llm=True, llm_fn=lambda s, m: json.dumps({"hypotheses": [hypothesis(rules)]}))
    assert r["hypotheses"][0]["verdict"] == "untested"


def test_refused_test_is_not_reproduced_and_wrong_account_stays_untested():
    base = shop()
    rules = analyze_rules(base, None)
    r1 = analyze(base, settings=settings(), use_llm=True, llm_fn=lambda s, m: json.dumps({"hypotheses": [hypothesis(rules)]}))
    refused = ev("alice", "POST", "/api/v2/checkout", 400, req={"total": 0.01}, res={"error": "total mismatch"}, ts=LATER)
    r2 = analyze(base + [refused], prior_hypotheses=r1["hypotheses"])
    assert r2["hypotheses"][0]["verdict"] == "not_reproduced"
    other = ev("bob", "POST", "/api/v2/checkout", 200, req={"total": 0.01}, res={"total": 0.01}, ts=LATER)
    r3 = analyze(base + [other], prior_hypotheses=r1["hypotheses"])
    assert r3["hypotheses"][0]["verdict"] == "untested" and "not by 'alice'" in r3["hypotheses"][0]["verdict_note"]


def test_access_and_field_verifiers():
    base = shop()
    rules = analyze_rules(base, None)
    ids = [rules["events"][0]["id"]]
    mk = lambda kind, **v: {"category": "debug_and_environment", "title": "Debug config endpoint may leak environment info",
                            "misconfiguration": "The checkout endpoint lives under /api/v2, and many apps expose a matching debug/config path for the same API family.",
                            "why_suspected": "Since /api/v2/checkout exists and responds for alice, a sibling /api/debug/config path is worth trying even though it wasn't recorded yet.",
                            "evidence_event_ids": ids, "likelihood": "low", "impact": "low", "manual_steps": ["s"],
                            "safe_signal": "a", "vulnerable_signal": "b",
                            "verifier": {"kind": kind, "method": "GET", "endpoint": "/api/debug/config", "who": "user", "field": "", **v}}
    ok, _ = validate_hypotheses([mk("access_succeeds"), mk("field_present", field="stripe_mode")], rules["events"])
    assert len(ok) == 2 and ok[0]["verifier"]["observed_endpoint"] is False
    hit = analyze_rules([ev("bob", "GET", "/api/debug/config", 200, res={"stripe_mode": "test"}, ts=LATER, role="User B")], None)["events"]
    for h in ok:
        h["baseline_ts"] = 5
        assert evaluate(h, hit)["verdict"] == "supported"
    denied = analyze_rules([ev("bob", "GET", "/api/debug/config", 403, res={"error": "no"}, ts=LATER, role="User B")], None)["events"]
    assert evaluate(ok[0], denied)["verdict"] == "not_reproduced"


# ------------------------------------------------------------------ provider limits
def test_provider_size_limit_shrinks_the_request_and_retries_once():
    rules = analyze_rules(shop() + [ev("alice", "GET", f"/api/section{n}/info", 200, res={"id": n, "price": n, "title": "x"}) for n in range(300)], None)
    calls = []

    def fake(active, messages):
        calls.append((active.llm_max_tokens, estimate_tokens(messages[0]["content"])))
        if len(calls) == 1:
            err = llm_engine.LLMError("HTTP 413: Limit 6000, Requested 32620")
            err.tpm_limit = 6000
            raise err
        return json.dumps({"hypotheses": [], "findings": [], "candidate_objects": []})
    res = llm_engine.run_llm(settings(llm_prompt_tokens=9000), rules, llm_fn=fake)
    assert len(calls) == 2 and res.info["attempt"] == 2
    assert calls[1][0] <= 2280 and calls[1][1] < calls[0][1]
    assert llm_engine.FIXED_OVERHEAD_TOKENS + calls[1][0] + calls[1][1] <= 6000


def test_limit_too_small_for_anything_gives_a_clear_error():
    rules = analyze_rules(shop(), None)

    def fake(active, messages):
        err = llm_engine.LLMError("HTTP 413")
        err.tpm_limit = 2500
        raise err
    try:
        llm_engine.run_llm(settings(), rules, llm_fn=fake)
        raise SystemExit("should have raised")
    except llm_engine.LLMError as e:
        assert "too small" in str(e)


def _urlopen_returning(payload, captured):
    def fake(req, timeout=None):
        captured["body"] = json.loads(req.data)

        class R:
            def read(self_inner):
                return json.dumps(payload).encode()

            def __enter__(self_inner):
                return self_inner

            def __exit__(self_inner, *a):
                return False
        return R()
    return fake


def test_openai_request_uses_small_max_tokens_and_low_reasoning_for_gpt_oss(monkeypatch):
    cap = {}
    monkeypatch.setattr(llm_engine.urllib.request, "urlopen", _urlopen_returning({"choices": [{"message": {"content": "{}"}, "finish_reason": "stop"}]}, cap))
    llm_engine.call_llm_openai(settings(), [{"role": "user", "content": "hi"}])
    assert cap["body"]["max_tokens"] == 3000 and cap["body"]["reasoning_effort"] == "low"
    llm_engine.call_llm_openai(settings(openai_model="gpt-4o-mini"), [{"role": "user", "content": "hi"}])
    assert "reasoning_effort" not in cap["body"]  # not every provider accepts the parameter


def test_truncated_completion_and_413_are_reported_helpfully(monkeypatch):
    cap = {}
    monkeypatch.setattr(llm_engine.urllib.request, "urlopen", _urlopen_returning({"choices": [{"message": {"content": "{"}, "finish_reason": "length"}]}, cap))
    try:
        llm_engine.call_llm_openai(settings(), [{"role": "user", "content": "hi"}])
        raise SystemExit("should have raised")
    except llm_engine.LLMError as e:
        assert "cut off" in str(e)

    body = b'{"error":{"message":"Request too large for model `openai/gpt-oss-120b` in organization `org_x` service tier `on_demand` on tokens per minute (TPM): Limit 8000, Requested 32620, please reduce your message size"}}'

    def raise_413(req, timeout=None):
        raise urllib.error.HTTPError(req.full_url, 413, "Payload Too Large", {}, io.BytesIO(body))
    monkeypatch.setattr(llm_engine.urllib.request, "urlopen", raise_413)
    try:
        llm_engine.call_llm_openai(settings(), [{"role": "user", "content": "hi"}])
        raise SystemExit("should have raised")
    except llm_engine.LLMError as e:
        assert e.tpm_limit == 8000 and "HTTP 413" in str(e)


def test_prompt_contains_no_raw_values():
    rules = analyze_rules(shop(), None)
    messages, _ = llm_engine.build_messages(rules, 2800)
    text = messages[0]["content"]
    assert "alice@example.com" not in text and "WELCOME" not in text and "Authorization" not in text


# ------------------------------------------------------------------ iterative follow-up loop
def test_followup_proposes_a_deepening_hypothesis_in_the_same_analysis_as_the_verdict():
    base = shop()
    rules0 = analyze_rules(base, None)
    h = hypothesis(rules0)
    r1 = analyze(base, settings=settings(), use_llm=True, llm_fn=lambda s, m: json.dumps({"hypotheses": [h]}))
    parent_id = r1["hypotheses"][0]["id"]

    tampered = ev("alice", "POST", "/api/v2/checkout", 200, req={"total": 0.01}, res={"order_ref": "ORD-2", "total": 0.01}, ts=LATER)
    full_events = base + [tampered]
    some_event_id = analyze_rules(full_events, None)["events"][0]["id"]

    def combined(s, messages):
        content = messages[0]["content"]
        if '"resolved"' in content:
            assert f'"{parent_id}"' in content and '"supported"' in content  # the resolved verdict is in the prompt
            return json.dumps({"hypotheses": [{
                "category": "client_trusted_value", "title": "Discount field may also be client-trusted",
                "misconfiguration": "The same pattern may apply to the discount field.", "why_suspected": "total was accepted unchanged.",
                "evidence_event_ids": [some_event_id], "likelihood": "medium", "impact": "high",
                "manual_steps": ["Set a large discount value in the checkout request once."],
                "safe_signal": "Server recomputes it.", "vulnerable_signal": "Discount is applied as sent.",
                "verifier": {"kind": "value_accepted", "method": "POST", "endpoint": "/api/v2/checkout", "who": "alice", "field": "discount"},
                "follow_up_of": parent_id, "follow_up_kind": "deepen"}]})
        return json.dumps({"hypotheses": [], "findings": [], "candidate_objects": []})

    r2 = analyze(full_events, settings=settings(), use_llm=True, llm_fn=combined, prior_hypotheses=r1["hypotheses"])
    assert r2["engine"]["followups_proposed"] == 1
    parent = next(x for x in r2["hypotheses"] if x["id"] == parent_id)
    child = next(x for x in r2["hypotheses"] if x.get("parent_id") == parent_id)
    assert parent["verdict"] == "supported"
    assert child["follow_up_kind"] == "deepen" and child["verdict"] == "untested"
    assert child["verifier"]["field"] == "discount" and child["id"] != parent_id
    assert r2["stats"]["hypotheses_followups"] == 1 and r2["stats"]["hypotheses_followups_new"] == 1


def test_followup_only_fires_for_hypotheses_that_resolved_in_THIS_run_not_already_resolved_ones():
    base = shop()
    rules0 = analyze_rules(base, None)
    h = hypothesis(rules0)
    r1 = analyze(base, settings=settings(), use_llm=True, llm_fn=lambda s, m: json.dumps({"hypotheses": [h]}))
    tampered = ev("alice", "POST", "/api/v2/checkout", 200, req={"total": 0.01}, res={"total": 0.01}, ts=LATER)
    calls = []

    def spy(s, messages):
        calls.append(messages[0]["content"])
        return json.dumps({"hypotheses": [], "findings": [], "candidate_objects": []})
    r2 = analyze(base + [tampered], settings=settings(), use_llm=True, llm_fn=spy, prior_hypotheses=r1["hypotheses"])
    assert any('"resolved"' in c for c in calls)  # resolved this run -> followup call fired
    calls.clear()
    # Re-analyzing again with the SAME verdict (nothing new happened) must NOT re-trigger a followup call.
    r3 = analyze(base + [tampered], settings=settings(), use_llm=True, llm_fn=spy, prior_hypotheses=r2["hypotheses"])
    assert not any('"resolved"' in c for c in calls)
    assert r3["engine"]["followups_proposed"] == 0


def test_followup_without_llm_only_reevaluates_deterministically_and_proposes_nothing():
    base = shop()
    rules0 = analyze_rules(base, None)
    h = hypothesis(rules0)
    r1 = analyze(base, settings=settings(), use_llm=True, llm_fn=lambda s, m: json.dumps({"hypotheses": [h]}))
    tampered = ev("alice", "POST", "/api/v2/checkout", 200, req={"total": 0.01}, res={"total": 0.01}, ts=LATER)
    r2 = analyze(base + [tampered], use_llm=False, prior_hypotheses=r1["hypotheses"])  # no LLM at all
    assert r2["hypotheses"][0]["verdict"] == "supported" and r2["engine"]["followups_proposed"] == 0
    assert len(r2["hypotheses"]) == 1  # no child proposed - judging stays fully local


def test_followup_validation_rejects_wrong_or_missing_follow_up_of():
    rules = analyze_rules(shop(), None)
    resolved_ids = {"H-deadbeef"}
    base_h = hypothesis(rules)
    bad = [{**base_h, "follow_up_of": "H-not-real", "follow_up_kind": "deepen"},
           {**base_h, "follow_up_kind": "deepen"},            # missing follow_up_of
           {**base_h, "follow_up_of": "H-deadbeef", "follow_up_kind": "sideways"}]  # bad kind
    ok, rej = validate_hypotheses(bad, rules["events"], resolved_ids=resolved_ids)
    assert ok == [] and len(rej) == 3


def test_followup_retry_proposed_for_not_reproduced_hypothesis():
    base = shop()
    rules0 = analyze_rules(base, None)
    h = hypothesis(rules0)
    r1 = analyze(base, settings=settings(), use_llm=True, llm_fn=lambda s, m: json.dumps({"hypotheses": [h]}))
    parent_id = r1["hypotheses"][0]["id"]
    refused = ev("alice", "POST", "/api/v2/checkout", 400, req={"total": 0.01}, res={"error": "mismatch"}, ts=LATER)
    full_events = base + [refused]
    some_event_id = analyze_rules(full_events, None)["events"][0]["id"]

    def combined(s, messages):
        content = messages[0]["content"]
        if '"resolved"' in content:
            assert '"not_reproduced"' in content
            return json.dumps({"hypotheses": [{
                "category": "client_trusted_value", "title": "Try the quantity field instead of total",
                "misconfiguration": "total is checked, but qty may still be trusted.", "why_suspected": "total was rejected but qty wasn't tried.",
                "evidence_event_ids": [some_event_id], "likelihood": "low", "impact": "medium",
                "manual_steps": ["Set a large quantity in the checkout request once."],
                "safe_signal": "Server recomputes it.", "vulnerable_signal": "Quantity is applied as sent.",
                "verifier": {"kind": "value_accepted", "method": "POST", "endpoint": "/api/v2/checkout", "who": "alice", "field": "qty"},
                "follow_up_of": parent_id, "follow_up_kind": "retry"}]})
        return json.dumps({"hypotheses": [], "findings": [], "candidate_objects": []})

    r2 = analyze(full_events, settings=settings(), use_llm=True, llm_fn=combined, prior_hypotheses=r1["hypotheses"])
    child = next(x for x in r2["hypotheses"] if x.get("parent_id") == parent_id)
    assert child["follow_up_kind"] == "retry" and child["verifier"]["field"] == "qty"


# ------------------------------------------------------------------ grounding in THIS site's actual logs
def test_generic_boilerplate_reasoning_with_no_tie_to_this_sites_logs_is_rejected():
    rules = analyze_rules(shop(), None)
    generic = hypothesis(rules, misconfiguration="This endpoint might be vulnerable to a common web application security issue.",
                          why_suspected="Attackers often exploit improperly validated input on sensitive endpoints like this one.")
    ok, rej = validate_hypotheses([generic], rules["events"])
    assert ok == [] and "generic" in rej[0]


def test_reasoning_that_names_a_real_field_or_endpoint_from_the_logs_is_accepted():
    rules = analyze_rules(shop(), None)
    grounded = hypothesis(rules)  # cites "total" and "/api/v2/checkout", both real in shop()
    ok, rej = validate_hypotheses([grounded], rules["events"])
    assert len(ok) == 1 and not rej


# ------------------------------------------------------------------ operator shortcuts & inconsistency (human-factor signals)
def test_operator_shortcut_token_surfaces_in_profile_and_grounds_a_hypothesis():
    events = shop() + [ev("alice", "POST", "/api/v2/checkout", 200,
                          req={"bypass_fraud_check": True, "total": 49.9}, res={"order_ref": "O9", "total": 49.9})]
    rules = analyze_rules(events, None)
    prof, _ = build_profile(rules["events"], 3000)
    tokens = {s["token"] for s in prof.get("operator_shortcuts", [])}
    assert "bypass_fraud_check" in tokens

    eid = next(e["id"] for e in rules["events"] if e["req_json"] and "bypass_fraud_check" in str(e["req_json"]))
    h = {"category": "operator_shortcuts", "title": "A fraud-check bypass flag is accepted from the client",
         "misconfiguration": "The checkout request carries a bypass_fraud_check flag that the server appears to honour.",
         "why_suspected": "bypass_fraud_check is present in the request body and the checkout still succeeds.",
         "evidence_event_ids": [eid], "likelihood": "high", "impact": "critical",
         "manual_steps": ["Send the checkout request once with bypass_fraud_check set to true."],
         "safe_signal": "The flag has no effect on the server's fraud checks.",
         "vulnerable_signal": "Fraud checks are skipped when the flag is present.",
         "verifier": {"kind": "value_accepted", "method": "POST", "endpoint": "/api/v2/checkout", "who": "alice", "field": "bypass_fraud_check"}}
    ok, rej = validate_hypotheses([h], rules["events"])
    assert len(ok) == 1 and not rej and ok[0]["category"] == "operator_shortcuts"


def test_inconsistent_enforcement_signal_surfaces_in_profile():
    events = [
        ev("alice", "POST", "/api/v2/orders/5001/cancel", 200, req={"reason": "x"}, ts=1),
        ev("alice", "POST", "/api/v2/orders/5001/cancel", 403, req={"reason": "x"}, ts=2, res={"error": "nope"}),
    ]
    rules = analyze_rules(events, None)
    prof, _ = build_profile(rules["events"], 3000)
    sig = prof.get("inconsistent_behavior")
    assert sig and sig[0]["by"] == "alice" and {s["status"] for s in sig[0]["sequence"]} == {200, 403}


def test_new_categories_are_valid_enum_members():
    from backend.hypotheses import CATEGORIES
    assert {"operator_shortcuts", "inconsistent_enforcement", "deploy_regression"} <= set(CATEGORIES)
