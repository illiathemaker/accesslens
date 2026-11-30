import json

from backend.redaction import (REDACTED, mask_pii, redact_body_sample, redact_headers, redact_json,
                               redact_url, sanitize_event)


def test_sensitive_json_fields_are_redacted_recursively():
    out = redact_json({"password": "x", "token": "t", "amount": 5, "nested": {"api_key": "k", "csrfToken": "c"},
                       "items": [{"session_id": "s", "id": 1}], "author": "kept"})
    assert out["password"] == REDACTED and out["token"] == REDACTED
    assert out["nested"] == {"api_key": REDACTED, "csrfToken": REDACTED}
    assert out["items"][0] == {"session_id": REDACTED, "id": 1}
    assert out["amount"] == 5 and out["author"] == "kept"


def test_headers_and_urls_are_redacted():
    h = redact_headers({"Authorization": "Bearer abc", "Cookie": "sid=1", "Accept": "application/json"})
    assert h["Authorization"] == REDACTED and h["Cookie"] == REDACTED and h["Accept"] == "application/json"
    url = redact_url("http://user:pw@example.local/api/x?id=5&access_token=zzz&apikey=1#frag")
    assert "pw@" not in url and "zzz" not in url and "frag" not in url and "id=5" in url


def test_body_samples_are_scrubbed_and_limited():
    sample = redact_body_sample('{"user":"a","token":"secret","jwt":"x"}', "application/json")
    assert "secret" not in sample and json.loads(sample)["user"] == "a"
    assert "hunter2" not in redact_body_sample("password=hunter2&name=bob", "application/x-www-form-urlencoded")
    assert "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abc" not in redact_body_sample(
        "see eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abc ok", "text/plain")
    assert redact_body_sample("x" * 10000, "text/plain", 100).endswith("[truncated]")
    assert redact_body_sample("\x89PNG", "image/png") == "[binary body omitted]"


def test_sanitize_event_and_llm_masking():
    ev = sanitize_event({"url": "http://h/a?token=abc", "req_body": '{"password":"p"}',
                         "req_content_type": "application/json", "res_body": None, "headers": {"Cookie": "a=b"}})
    assert "abc" not in ev["url"] and "p\"" not in ev["req_body"].replace(REDACTED, "")
    assert ev["headers"]["Cookie"] == REDACTED
    assert "[EMAIL]" in mask_pii("contact bob@example.com now") and "bob@" not in mask_pii("bob@example.com")
