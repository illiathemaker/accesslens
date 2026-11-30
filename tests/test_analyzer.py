import io
import json

from helpers import POLICY, base_story, ev, finding_for, invoice, run
from backend.analyzer import analyze, merge_findings, validate_ai_output, analyze_rules


def test_owner_accessing_own_resource_is_normal():
    r = run(base_story())
    assert r["findings"] == []
    assert all(e["risk"] == "normal" for e in r["events"])


def test_other_user_reading_is_confirmed_only_with_policy_and_data():
    events = base_story() + [ev("bob", "GET", "/api/vuln/invoices/101", 200, res=invoice(550))]
    f = finding_for(run(events), "bob")[0]
    assert (f["status"], f["severity"], f["type"]) == ("confirmed", "high", "BOLA")
    f2 = finding_for(run(events, policy=None), "bob")[0]
    assert f2["status"] == "potential"  # no explicit policy -> cannot be confirmed


def test_other_user_modifying_is_confirmed_critical_with_real_evidence():
    events = base_story() + [ev("bob", "PUT", "/api/vuln/invoices/101", 200, req={"amount": 0}, res=invoice(0))]
    r = run(events)
    f = finding_for(r, "bob")[0]
    ids = {e["id"] for e in r["events"]}
    assert (f["status"], f["severity"]) == ("confirmed", "critical") and f["confidence"] >= 0.9
    assert set(f["evidence_event_ids"]) <= ids and len(f["evidence_event_ids"]) >= 3  # PUT + ownership + prior state
    assert f["owner"] == "alice" and "amount" in f["explanation"]


def test_admin_access_is_legitimate():
    events = base_story() + [ev("root", "GET", "/api/vuln/invoices/101", 200, res=invoice(550), role="Administrator"),
                             ev("root", "PUT", "/api/vuln/invoices/101", 200, req={"amount": 600}, res=invoice(600), role="Administrator")]
    assert finding_for(run(events), "root") == []


def test_http_200_alone_never_confirms():
    # 200 without any body: no data, no ownership evidence for the object
    r = run([ev("bob", "GET", "/api/vuln/invoices/101", 200)])
    assert r["stats"]["confirmed"] == 0
    # ownership known, but the 200 carries no data
    events = base_story() + [ev("bob", "GET", "/api/vuln/invoices/101", 200)]
    f = finding_for(run(events), "bob")[0]
    assert f["status"] == "insufficient_evidence"
    # write accepted but nothing proves a modification
    events = base_story() + [ev("bob", "PUT", "/api/vuln/invoices/101", 200, req={"amount": 0}, res={"ok": True})]
    assert finding_for(run(events), "bob")[0]["status"] == "potential"
    # unknown owner, two users -> insufficient evidence, never confirmed
    r = run([ev("alice", "GET", "/api/x/orders/7", 200, res={"id": 7}), ev("bob", "GET", "/api/x/orders/7", 200, res={"id": 7})])
    assert [f["status"] for f in r["findings"]] == ["insufficient_evidence"]


def test_secure_endpoint_denial_produces_no_finding():
    events = base_story() + [ev("bob", "GET", "/api/secure/invoices/101", 403, res={"error": "forbidden"}),
                             ev("bob", "PUT", "/api/secure/invoices/101", 403, req={"amount": 0}, res={"error": "forbidden"}),
                             ev("bob", "GET", "/api/admin/users", 403, res={"error": "forbidden"})]
    r = run(events)
    assert finding_for(r, "bob") == [] and r["stats"]["confirmed"] == 0
    assert {e["risk"] for e in r["events"] if e["actor"] == "bob"} == {"normal"}


def test_vertical_escalation_requires_policy_to_confirm():
    events = [ev("bob", "GET", "/api/admin/users", 200, res=[{"id": 1, "name": "x"}])]
    assert finding_for(run(events), "bob")[0]["status"] == "confirmed"
    assert finding_for(run(events, policy=None), "bob")[0]["status"] == "potential"


def test_local_mode_works_without_credentials_and_is_labelled():
    class S:  # settings without any provider key configured
        llm_provider = ""
        openai_api_key = anthropic_api_key = ""
        allow_external_ai = False
    r = analyze(base_story(), policy=POLICY, settings=S(), use_llm=True)
    assert r["engine"]["mode"] == "rules" and r["engine"]["llm_used"] is False
    assert "no LLM" in r["engine"]["label"] and r["engine"]["warnings"]


def test_invalid_ai_output_is_rejected_and_cannot_confirm():
    rules = analyze_rules(base_story() + [ev("bob", "GET", "/api/vuln/invoices/101", 200, res=invoice(550))], POLICY)
    events, own = rules["events"], rules["ownership"]
    good_ids = [e["id"] for e in events if e["actor"] == "bob"]
    base = {"type": "BOLA", "title": "t", "severity": "high", "status": "confirmed", "confidence": 0.9, "actor": "bob",
            "resource": "invoice_101", "evidence_event_ids": good_ids, "explanation": "e", "impact": "i", "remediation": "r"}
    bad = [dict(base, evidence_event_ids=["event_999"]), dict(base, actor="mallory"), dict(base, resource="invoice_999"),
           dict(base, severity="apocalyptic"), dict(base, confidence=7), dict(base, evidence_event_ids=[]),
           dict(base, actor="alice", evidence_event_ids=[e["id"] for e in events if e["actor"] == "alice"][:1]),
           {"type": "BOLA"}, "junk"]
    accepted, rejected = validate_ai_output({"findings": bad}, events, own)
    assert accepted == [] and len(rejected) == len(bad)
    assert validate_ai_output("not json", events)[0] == [] and validate_ai_output({"findings": "x"}, events)[0] == []
    # a valid AI finding about an unknown-to-rules resource is downgraded from confirmed
    accepted, _ = validate_ai_output({"findings": [base]}, events, own)
    merged, notes = merge_findings([], accepted)
    assert merged[0]["status"] == "potential" and merged[0]["source"] == "llm" and notes


def test_llm_path_uses_injected_client_and_keeps_rules_authoritative():
    class S:
        llm_provider = "openai"
        openai_api_key, allow_external_ai = "k", True
        openai_base_url, openai_model, llm_max_events = "http://llm.invalid/v1", "m", 100
        anthropic_api_key = ""
    events = base_story() + [ev("bob", "PUT", "/api/vuln/invoices/101", 200, req={"amount": 0}, res=invoice(0))]
    seen = {}

    def fake(settings, messages):
        seen["payload"] = messages[0]["content"]  # system prompt is injected by call_llm_*, not part of messages
        bob = [e["id"] for e in analyze_rules(events, POLICY)["events"] if e["actor"] == "bob"]
        return json.dumps({"findings": [{"type": "BOLA", "title": "x", "severity": "critical", "status": "confirmed",
                                         "confidence": 0.99, "actor": "bob", "resource": "invoice_101",
                                         "evidence_event_ids": bob, "explanation": "AI says unauthorized write",
                                         "impact": "i", "remediation": "r"}]})
    r = analyze(events, policy=POLICY, settings=S(), use_llm=True, llm_fn=fake)
    assert r["engine"]["llm_used"] is True and r["engine"]["mode"] == "rules+llm"
    f = finding_for(r, "bob")[0]
    assert f["source"] == "rules" and f["ai_explanation"] == "AI says unauthorized write"
    assert "Authorization" not in seen["payload"] and "headers" not in seen["payload"]


def test_anthropic_provider_uses_tool_use_structured_output(monkeypatch):
    """The Anthropic path returns an already-parsed dict (from the tool_use block), not a JSON string."""
    from backend import llm_engine

    class S:
        llm_provider = "anthropic"
        anthropic_api_key, allow_external_ai = "ak", True
        anthropic_base_url, anthropic_model, llm_max_events, llm_timeout, llm_max_tokens = "http://a.invalid/v1", "claude-x", 100, 5, 1024
        openai_api_key = ""

    captured = {}

    def fake_urlopen(req, timeout=None):
        captured["body"] = json.loads(req.data)
        captured["headers"] = dict(req.header_items())

        class R:
            def read(self_inner):
                return json.dumps({"content": [{"type": "tool_use", "name": "submit_findings",
                                                "input": {"findings": []}}]}).encode()

            def __enter__(self_inner):
                return self_inner

            def __exit__(self_inner, *a):
                return False
        return R()

    monkeypatch.setattr(llm_engine.urllib.request, "urlopen", fake_urlopen)
    out = llm_engine.call_llm_anthropic(S(), [{"role": "user", "content": "hi"}])
    assert out == {"findings": []}
    assert captured["body"]["tool_choice"] == {"type": "tool", "name": "submit_review"}
    assert captured["body"]["model"] == "claude-x"
    assert any(k.lower() == "x-api-key" for k in captured["headers"])
    assert "Authorization" not in captured["headers"]  # Anthropic uses x-api-key, not Bearer


def test_demo_dataset_is_deterministic_and_matches_expectations():
    from pathlib import Path
    data = json.loads((Path(__file__).resolve().parent.parent / "samples" / "demo_sessions.json").read_text())
    events = [dict(e, role=s["role"], actor=s["actor"], session_id=s["id"]) for s in data["sessions"] for e in s["events"]]
    r1, r2 = analyze(events, policy=data["policy"], synthetic=True), analyze(events, policy=data["policy"], synthetic=True)
    strip = lambda r: {k: v for k, v in r.items() if k != "stats"}
    assert strip(r1) == strip(r2)
    non_info = [f for f in r1["findings"] if f["severity"] != "info"]
    summary = sorted((f["actor"], f["resource"], f["action"], f["status"], f["severity"]) for f in non_info)
    assert summary == [("bob", "account_alice", "read", "confirmed", "high"),  # cross-account PII leak, no policy needed
                       ("bob", "document_50", "read", "potential", "medium"),
                       ("bob", "invoice_101", "read", "confirmed", "high"),
                       ("bob", "invoice_101", "write", "confirmed", "critical")]
    # single-session passive checks: no response headers were recorded in the demo, so the sensitive-endpoint
    # header check fires as a purely informational ("observed") note - it must never inflate potential/confirmed
    info_findings = [f for f in r1["findings"] if f["severity"] == "info"]
    assert info_findings and all(f["status"] == "observed" for f in info_findings)
    assert r1["stats"]["potential"] == 1 and r1["stats"]["confirmed"] == 3
    assert any(c["resource"] == "invoice_202" for c in r1["candidates"])  # bob's own invoice, untested by anyone else
    secure = [e for e in r1["events"] if "/secure/" in e["path"] and e["actor"] == "bob"]
    assert secure and all(e["risk"] == "normal" for e in secure)


def test_cross_account_leak_detected_without_resource_ids_or_policy():
    # Account 1 (alice) looks at her own profile: nothing to do with invoices/resource ids at all.
    alice_profile = ev("alice", "GET", "/api/me", 200, res={"id": 1, "email": "alice.w@example.com", "name": "Alice W"})
    # Account 2 (bob) does something unrelated, but the response happens to include alice's email (overexposure bug).
    bob_checkout = ev("bob", "GET", "/api/v2/checkout-details", 200, res={"cart_id": 77, "contact_email": "alice.w@example.com"})
    r = run([alice_profile, bob_checkout], policy=None)  # NOTE: no policy at all, no resource ids matched
    leaks = [f for f in r["findings"] if f["type"] == "CROSS_ACCOUNT_DATA_LEAK"]
    assert len(leaks) == 1
    f = leaks[0]
    assert f["status"] == "confirmed" and f["severity"] == "high" and f["actor"] == "bob" and f["owner"] == "alice"
    assert alice_profile["id"] in f["evidence_event_ids"] and bob_checkout["id"] in f["evidence_event_ids"]
    assert "alice.w@example.com" not in f["explanation"]  # value is masked, not leaked into the report itself


def test_cross_account_leak_ignores_own_reflected_data_and_generic_values():
    alice_profile = ev("alice", "GET", "/api/me", 200, res={"email": "alice.w@example.com"})
    alice_again = ev("alice", "GET", "/api/me", 200, res={"email": "alice.w@example.com"})  # same account: not a leak
    r = run([alice_profile, alice_again], policy=None)
    assert [f for f in r["findings"] if f["type"] == "CROSS_ACCOUNT_DATA_LEAK"] == []


def test_candidates_list_untested_owned_resources_and_drops_already_checked_ones():
    events = base_story()  # alice only, owns invoice 101
    r = run(events)
    cands = [c["resource"] for c in r["candidates"]]
    assert "invoice_101" in cands
    # once bob also touches it, it's no longer a "candidate to try" - it is covered by ordinary findings instead
    events2 = events + [ev("bob", "GET", "/api/vuln/invoices/101", 200, res=invoice(550))]
    r2 = run(events2)
    assert "invoice_101" not in [c["resource"] for c in r2["candidates"]]
    assert any(f["resource"] == "invoice_101" for f in r2["findings"])


def test_demo_dataset_also_surfaces_candidates_field_in_stats():
    import json
    from pathlib import Path
    data = json.loads((Path(__file__).resolve().parent.parent / "samples" / "demo_sessions.json").read_text())
    events = [dict(e, role=s["role"], actor=s["actor"], session_id=s["id"]) for s in data["sessions"] for e in s["events"]]
    r = run(events, policy=data["policy"])
    assert "candidates" in r["stats"] and "leak_findings" in r["stats"]


def test_validate_ai_candidates_accepts_real_values_and_rejects_hallucinations():
    from backend.analyzer import validate_ai_candidates
    e = ev("alice", "GET", "/api/v2/checkout-details", 200, res={"cart_id": 1, "order_ref": "ORD-88412-XQ"})
    events = analyze_rules([e], None)["events"]
    real_id = events[0]["id"]
    good = {"event_id": real_id, "field": "order_ref", "value_sample": "ORD-88412-XQ",
           "resource_type_guess": "order", "reason": "looks like a cross-referenceable order id"}
    accepted, rejected = validate_ai_candidates([good], events)
    assert len(accepted) == 1 and accepted[0]["actor"] == "alice" and rejected == []

    hallucinated = dict(good, event_id="event_999")
    wrong_value = dict(good, value_sample="totally-made-up-value")
    accepted2, rejected2 = validate_ai_candidates([hallucinated, wrong_value], events)
    assert accepted2 == [] and len(rejected2) == 2


def test_validate_ai_candidates_rejects_credential_shaped_values():
    from backend.analyzer import validate_ai_candidates
    e = ev("alice", "GET", "/api/v2/checkout-details", 200, res={"session_jwt": "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.sig"})
    events = analyze_rules([e], None)["events"]
    bad = {"event_id": events[0]["id"], "field": "session_jwt",
          "value_sample": "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.sig", "resource_type_guess": "", "reason": "x"}
    accepted, rejected = validate_ai_candidates([bad], events)
    assert accepted == [] and "credential" in rejected[0]


def test_validate_ai_candidates_handles_missing_or_malformed_input():
    from backend.analyzer import validate_ai_candidates
    events = analyze_rules([ev("alice", "GET", "/api/x", 200)], None)["events"]
    assert validate_ai_candidates(None, events) == ([], [])
    assert validate_ai_candidates([], events) == ([], [])
    accepted, rejected = validate_ai_candidates(["not a dict", {"event_id": "e1"}], events)
    assert accepted == [] and len(rejected) == 2


def test_merge_findings_only_attaches_commentary_to_same_type_not_any_shared_actor_resource():
    """Regression: actor+resource alone used to be enough to match - that could wrongly glue an AI
    EXCESSIVE_DATA_EXPOSURE explanation onto an unrelated BOLA finding sharing the same actor/resource."""
    rule_findings = [{"id": "finding_001", "type": "BOLA", "actor": "bob", "resource": "invoice_101",
                      "status": "confirmed", "severity": "critical", "event_ids": ["e1"], "source": "rules",
                      "action": "read", "explanation": "original BOLA text", "ai_explanation": None}]
    ai_findings = [{"type": "EXCESSIVE_DATA_EXPOSURE", "title": "t", "severity": "medium", "status": "potential",
                   "confidence": 0.5, "actor": "bob", "resource": "invoice_101", "evidence_event_ids": ["e1"],
                   "explanation": "unrelated semantic finding", "impact": "i", "remediation": "r"}]
    merged, notes = merge_findings(rule_findings, ai_findings)
    bola = [f for f in merged if f["type"] == "BOLA"][0]
    exposure = [f for f in merged if f["type"] == "EXCESSIVE_DATA_EXPOSURE"][0]
    assert bola["ai_explanation"] is None  # NOT polluted by the unrelated-type AI finding
    assert exposure["ai_explanation"] == "unrelated semantic finding" and exposure["status"] == "potential"


def test_full_pipeline_with_llm_semantic_exposure_and_candidate_objects():
    checkout = ev("alice", "GET", "/api/v2/checkout-details", 200, res={"cart_id": 1, "ref_код": "secret-business-value",
                                                                        "order_ref": "ORD-55"})
    events = [checkout]

    class S:
        llm_provider = "openai"
        openai_api_key, allow_external_ai = "k", True
        openai_base_url, openai_model, llm_max_events, llm_timeout, llm_max_tokens = "http://x.invalid/v1", "m", 100, 5, 1000
        anthropic_api_key = ""

    def fake(settings, messages):
        from backend.analyzer import analyze_rules
        rules = analyze_rules(events, None)
        eid = rules["events"][0]["id"]
        return json.dumps({
            "findings": [{"type": "EXCESSIVE_DATA_EXPOSURE", "title": "Non-English internal field",
                         "severity": "medium", "status": "potential", "confidence": 0.6, "actor": "alice",
                         "resource": "/api/v2/checkout-details", "evidence_event_ids": [eid],
                         "explanation": "ref_код looks like an internal reference code regardless of language",
                         "impact": "i", "remediation": "r"}],  # note: resource is the ENDPOINT PATTERN, no method
            "candidate_objects": [{"event_id": eid, "field": "order_ref", "value_sample": "ORD-55",
                                   "resource_type_guess": "order", "reason": "looks like an order reference id"}],
        })

    r = analyze(events, policy=None, settings=S(), use_llm=True, llm_fn=fake)
    assert r["engine"]["llm_used"] is True
    semantic = [f for f in r["findings"] if f["type"] == "EXCESSIVE_DATA_EXPOSURE" and f["source"] == "llm"]
    assert len(semantic) == 1 and semantic[0]["status"] == "potential"
    assert len(r["ai_candidates"]) == 1 and r["ai_candidates"][0]["value_sample"] == "ORD-55"
    assert r["stats"]["ai_candidates"] == 1


def test_openai_request_sends_identifiable_user_agent():
    """Regression: Python's default User-Agent ("Python-urllib/3.x") gets silently blocked (empty 403) by at
    least one real OpenAI-compatible provider's edge layer (observed with Groq); curl's own default UA was
    never affected, which is why identical request bodies worked via curl but not from this code. A normal,
    identifiable User-Agent avoids that."""
    from backend import llm_engine

    class S:
        llm_provider = "openai"
        openai_api_key, allow_external_ai = "k", True
        openai_base_url, openai_model, llm_max_events, llm_timeout, llm_max_tokens = "http://x.invalid/v1", "m", 100, 5, 8192

    captured = {}

    def fake_urlopen(req, timeout=None):
        captured["headers"] = dict(req.header_items())

        class R:
            def read(self_inner):
                return json.dumps({"choices": [{"message": {"content": '{"findings": [], "candidate_objects": []}'}}]}).encode()

            def __enter__(self_inner):
                return self_inner

            def __exit__(self_inner, *a):
                return False
        return R()

    orig = llm_engine.urllib.request.urlopen
    llm_engine.urllib.request.urlopen = fake_urlopen
    try:
        llm_engine.call_llm_openai(S(), [{"role": "user", "content": "hi"}])
        ua = next((v for k, v in captured["headers"].items() if k.lower() == "user-agent"), None)
        assert ua == llm_engine.USER_AGENT and "python" not in ua.lower()
    finally:
        llm_engine.urllib.request.urlopen = orig


def test_openai_http_error_surfaces_the_providers_own_message():
    """Regression: a bare 'HTTP 403' with no further detail made the real cause (an edge-layer block with an
    EMPTY body, see the User-Agent test above) indistinguishable from an ordinary API-level rejection with a
    real error message. The banner must show whatever the provider actually said, when it said anything."""
    import urllib.error
    from backend import llm_engine

    class S:
        llm_provider = "openai"
        openai_api_key, allow_external_ai = "k", True
        openai_base_url, openai_model, llm_max_events, llm_timeout, llm_max_tokens = "http://x.invalid/v1", "m", 100, 5, 8192

    def fake_urlopen(req, timeout=None):
        raise urllib.error.HTTPError(req.full_url, 403, "Forbidden", {}, io.BytesIO(b'{"error":{"message":"model access denied"}}'))

    orig = llm_engine.urllib.request.urlopen
    llm_engine.urllib.request.urlopen = fake_urlopen
    try:
        try:
            llm_engine.call_llm_openai(S(), [{"role": "user", "content": "hi"}])
            raise SystemExit("should have raised LLMError")
        except llm_engine.LLMError as e:
            assert "HTTP 403" in str(e) and "model access denied" in str(e)
    finally:
        llm_engine.urllib.request.urlopen = orig
    # An edge-layer block with a genuinely empty body must not crash - it should fall back to a plain "HTTP 403".

    def fake_urlopen_empty(req, timeout=None):
        raise urllib.error.HTTPError(req.full_url, 403, "Forbidden", {}, io.BytesIO(b""))

    llm_engine.urllib.request.urlopen = fake_urlopen_empty
    try:
        try:
            llm_engine.call_llm_openai(S(), [{"role": "user", "content": "hi"}])
            raise SystemExit("should have raised LLMError")
        except llm_engine.LLMError as e:
            assert str(e) == "OpenAI-compatible provider returned HTTP 403"
    finally:
        llm_engine.urllib.request.urlopen = orig


def test_validate_ai_output_tolerates_a_method_prefix_on_resource():
    """Regression: the model sometimes echoes back the combined 'METHOD /pattern' endpoint string (the only
    pattern-ish field it was actually shown) as 'resource' instead of the bare pattern. That's a formatting
    mismatch, not a hallucinated resource, and must not be rejected."""
    e = ev("alice", "GET", "/", 200, res={"ok": True})
    events = analyze_rules([e], None)["events"]
    finding = {"type": "BUSINESS_LOGIC_ANOMALY", "title": "t", "severity": "low", "status": "potential",
              "confidence": 0.4, "actor": "alice", "resource": "GET /", "evidence_event_ids": [events[0]["id"]],
              "explanation": "e", "impact": "i", "remediation": "r"}
    accepted, rejected = validate_ai_output({"findings": [finding]}, events)
    assert rejected == [] and len(accepted) == 1 and accepted[0]["resource"] == "/"


def test_validate_ai_candidates_tolerates_non_ascii_escaping_differences():
    """Regression: a stored body serialized with Python's default ensure_ascii=True escapes non-ASCII text
    (e.g. Cyrillic) as \\uXXXX, while the evidence sent to the model is re-serialized with ensure_ascii=False,
    so the model legitimately sees and echoes back the plain readable characters. A naive raw-text substring
    check would then reject a perfectly real value purely due to this formatting difference."""
    from backend.analyzer import validate_ai_candidates
    e = ev("alice", "GET", "/api/v2/checkout-details", 200, res={"ref_код": "значення-55"})
    events = analyze_rules([e], None)["events"]
    assert "\\u" in events[0]["res_body"]  # sanity check: this is really escaped in the stored raw text
    good = {"event_id": events[0]["id"], "field": "ref_код", "value_sample": "значення-55",
           "resource_type_guess": "order", "reason": "looks like a reference code"}
    accepted, rejected = validate_ai_candidates([good], events)
    assert rejected == [] and len(accepted) == 1 and accepted[0]["value_sample"] == "значення-55"
    # a genuinely different value must still be rejected - this isn't a loosened check
    wrong = dict(good, value_sample="зовсім-інше-значення")
    accepted2, rejected2 = validate_ai_candidates([wrong], events)
    assert accepted2 == [] and len(rejected2) == 1


def test_openai_request_sends_explicit_generous_max_tokens():
    """Regression: max_tokens was never sent at all for the OpenAI-compatible path, so a provider's own
    (sometimes modest) default applied. A reasoning model can spend much of that budget on internal 'reasoning'
    before the actual JSON, leaving too little room to finish - producing a truncated, schema-invalid response
    that looked like a generic validation failure with no useful detail (observed on Groq)."""
    from backend import llm_engine

    class S:
        llm_provider = "openai"
        openai_api_key, allow_external_ai = "k", True
        openai_base_url, openai_model, llm_max_events, llm_timeout, llm_max_tokens = "http://x.invalid/v1", "m", 100, 5, 8192

    captured = {}

    def fake_urlopen(req, timeout=None):
        captured["body"] = json.loads(req.data)

        class R:
            def read(self_inner):
                return json.dumps({"choices": [{"message": {"content": '{"findings": [], "candidate_objects": []}'}}]}).encode()

            def __enter__(self_inner):
                return self_inner

            def __exit__(self_inner, *a):
                return False
        return R()

    orig = llm_engine.urllib.request.urlopen
    llm_engine.urllib.request.urlopen = fake_urlopen
    try:
        llm_engine.call_llm_openai(S(), [{"role": "user", "content": "hi"}])
        assert captured["body"]["max_tokens"] == 8192
    finally:
        llm_engine.urllib.request.urlopen = orig
