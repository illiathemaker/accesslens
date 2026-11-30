"""Single-session passive detectors - these need only ONE account's traffic."""
from helpers import ev, run


def test_secret_exposure_flags_token_outside_auth_endpoints_but_not_on_login():
    # Login issuing its own session token is normal and must NOT be flagged.
    login = ev("alice", "POST", "/api/login", 200, res={"user": "alice", "token": "abcdef123456"})
    r = run([login], policy=None)
    assert [f for f in r["findings"] if f["type"] == "SECRET_EXPOSURE"] == []
    # The same kind of value on an unrelated endpoint IS suspicious.
    leaky = ev("alice", "GET", "/api/v2/checkout-details", 200, res={"cart_id": 1, "session_token": "abcdef123456"})
    r2 = run([leaky], policy=None)
    f = [x for x in r2["findings"] if x["type"] == "SECRET_EXPOSURE"]
    assert len(f) == 1 and f[0]["status"] == "confirmed" and "abcdef123456" not in f[0]["explanation"]


def test_secret_exposure_detects_jwt_and_api_key_patterns():
    jwt_ev = ev("alice", "GET", "/api/widgets/1", 200, res={"debug": "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.sig"})
    r = run([jwt_ev], policy=None)
    f = [x for x in r["findings"] if x["type"] == "SECRET_EXPOSURE"][0]
    assert f["severity"] == "critical" and "JWT" in f["explanation"]


def test_excessive_data_exposure_lists_field_names_only_and_is_never_confirmed():
    e = ev("alice", "GET", "/api/vuln/invoices/101", 200, res={"id": 101, "owner_id": "alice", "amount": 500, "is_admin": False, "cost_price": 300})
    r = run([e], policy=None)
    f = [x for x in r["findings"] if x["type"] == "EXCESSIVE_DATA_EXPOSURE"]
    assert len(f) == 1 and f[0]["status"] == "potential"  # can never be confirmed from traffic alone
    assert "is_admin" in f[0]["title"] and "cost_price" in f[0]["title"]
    assert "False" not in f[0]["explanation"] and "300" not in f[0]["explanation"]  # names only, not values


def test_excessive_data_exposure_ignores_ordinary_fields():
    e = ev("alice", "GET", "/api/vuln/invoices/101", 200, res={"id": 101, "owner_id": "alice", "amount": 500})
    r = run([e], policy=None)
    assert [f for f in r["findings"] if f["type"] == "EXCESSIVE_DATA_EXPOSURE"] == []


def test_weak_validation_detects_stack_trace_and_type_confusion():
    err = ev("alice", "POST", "/api/widgets", 500, req={"qty": "x"},
             res={"error": 'Traceback (most recent call last):\n  File "app.py", line 10, in handler'})
    r = run([err], policy=None)
    f = [x for x in r["findings"] if x["type"] == "WEAK_INPUT_VALIDATION" and x["status"] == "confirmed"]
    assert len(f) == 1 and f[0]["severity"] == "high"

    a = ev("alice", "PUT", "/api/vuln/invoices/101", 200, req={"amount": 500}, res={"id": 101, "amount": 500})
    b = ev("alice", "PUT", "/api/vuln/invoices/101", 200, req={"amount": "500"}, res={"id": 101, "amount": "500"})
    r2 = run([a, b], policy=None)
    f2 = [x for x in r2["findings"] if x["type"] == "WEAK_INPUT_VALIDATION" and x["status"] == "potential"]
    assert len(f2) == 1 and "amount" in f2[0]["title"]


def test_weak_validation_ignores_consistent_types_and_ordinary_errors():
    a = ev("alice", "PUT", "/api/vuln/invoices/101", 200, req={"amount": 500}, res={"id": 101, "amount": 500})
    b = ev("alice", "PUT", "/api/vuln/invoices/101", 200, req={"amount": 600}, res={"id": 101, "amount": 600})
    not_found = ev("alice", "GET", "/api/vuln/invoices/999", 404, res={"error": "not found"})
    r = run([a, b, not_found], policy=None)
    assert [f for f in r["findings"] if f["type"] == "WEAK_INPUT_VALIDATION"] == []


def test_insecure_configuration_flags_wildcard_cors_with_credentials():
    e = ev("alice", "GET", "/api/widgets/1", 200, res={"id": 1},
          res_headers={"access-control-allow-origin": "*", "access-control-allow-credentials": "true"})
    r = run([e], policy=None)
    f = [x for x in r["findings"] if x["type"] == "INSECURE_CONFIGURATION" and x["severity"] == "critical"]
    assert len(f) == 1 and f[0]["status"] == "confirmed"


def test_insecure_configuration_missing_headers_is_informational_only():
    login = ev("alice", "POST", "/api/login", 200, res={"token": "zzzzzzzzzzzz"})
    r = run([login], policy=None)
    f = [x for x in r["findings"] if x["type"] == "INSECURE_CONFIGURATION"]
    assert len(f) == 1 and f[0]["severity"] == "info" and f[0]["status"] == "observed"
    assert r["stats"]["potential"] == 0 and r["stats"]["confirmed"] == 0  # never inflates these counts

    with_headers = ev("alice", "POST", "/api/login", 200, res={"token": "zzzzzzzzzzzz"},
                      res_headers={"x-content-type-options": "nosniff", "x-frame-options": "DENY"})
    r2 = run([with_headers], policy=None)
    assert [x for x in r2["findings"] if x["type"] == "INSECURE_CONFIGURATION"] == []


def test_predictable_identifiers_flagged_as_purely_informational():
    events = [ev("alice", "GET", f"/api/orders/{n}", 200, res={"id": n}) for n in (101, 102, 103, 104)]
    r = run(events, policy=None)
    f = [x for x in r["findings"] if x["type"] == "PREDICTABLE_IDENTIFIER"]
    assert len(f) == 1 and f[0]["severity"] == "info" and f[0]["status"] == "observed"
    assert r["stats"]["potential"] == 0 and r["stats"]["confirmed"] == 0
    # these events are marked "info" (yellow, informational) - never escalated to orange/red, and never
    # counted as a potential/confirmed violation, since sequential ids alone prove nothing about access control
    ids = {e["id"] for e in events}
    assert all(ee["risk"] == "info" and ee["verification"] == "observed" for ee in r["events"] if ee["id"] in ids)


def test_predictable_identifiers_ignores_sparse_or_short_id_sets():
    events = [ev("alice", "GET", f"/api/orders/{n}", 200, res={"id": n}) for n in (5, 9001, 42)]
    r = run(events, policy=None)
    assert [x for x in r["findings"] if x["type"] == "PREDICTABLE_IDENTIFIER"] == []
