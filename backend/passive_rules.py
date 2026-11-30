"""Single-session passive detectors: these need only ONE account's traffic, unlike the cross-account IDOR/BOLA
and leak-matching logic in analyzer.py. Nothing here fuzzes, replays, or probes - every finding is derived purely
from requests the tester themselves made while browsing normally.

Business-logic anomalies are the one category deliberately left OUT of this file: recognising "this workflow
step looks skippable" or "this price looks client-controlled" in general needs semantic judgement that a fixed
rule set cannot generalise to arbitrary APIs. That category is handled by the optional LLM review in
llm_engine.py instead, and even then is capped at POTENTIAL (never CONFIRMED) because a single session gives no
independent way to verify it - see merge_findings() in analyzer.py.
"""
import re

from .graph_builder import resource_label, slug

SEVERITY_ORDER = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}

_AUTH_PATH_RE = re.compile(r"(?i)(^|/)(login|logout|auth|token|session|oauth|signin|sign-in|signup|sign-up|refresh)(/|$|[?#])")
_SECRET_SEVERITY = {"jwt": "critical", "api_key": "critical", "aws_access_key": "critical",
                    "private_key_block": "critical", "bearer_or_basic_credential": "high",
                    "api_key_field": "high", "password_field": "high", "token_field": "medium"}
_SECRET_LABEL = {"jwt": "a JWT", "api_key": "an API key", "aws_access_key": "an AWS access key",
                 "private_key_block": "a private key block", "bearer_or_basic_credential": "a bearer/basic credential",
                 "api_key_field": "an API key field", "password_field": "a password field", "token_field": "a token field"}

_EXCESSIVE_FIELD_RE = re.compile(
    r"(?i)password_hash|internal_notes?|is_admin|is_staff|is_superuser|\bssn\b|social_security|salary|"
    r"cost_price|\bmargin\b|debug_info|private_key|raw_[a-z]+|_raw$|\binternal_id\b"
)
_STACKTRACE_RE = re.compile(
    r"(?i)traceback \(most recent call last\)|stack ?trace|\bat [\w.$]+\(|org\.springframework|"
    r"System\.Exception|NullPointerException|\.py\"?,? line \d+|Microsoft\.AspNetCore|django\.core|"
    r"ActiveRecord::|Unhandled exception"
)


def _f(ftype, title, severity, status, confidence, actor, resource, event_ids, explanation, impact, remediation):
    return {"type": ftype, "title": title, "severity": severity, "status": status, "confidence": confidence,
            "actor": actor, "resource": resource, "endpoint": None, "action": None,
            "event_ids": sorted(set(event_ids)), "evidence_event_ids": sorted(set(event_ids)),
            "explanation": explanation, "impact": impact, "remediation": remediation, "owner": None,
            "source": "rules", "ai_explanation": None}


# ----------------------------------------------------------------------------- 1. secret exposure
def detect_secret_exposure(events):
    """A credential-shaped value appears in a RESPONSE on an endpoint that isn't itself issuing credentials.
    A login/token/session endpoint returning its own session token is expected behaviour, not a finding - those
    paths are excluded entirely, on purpose, to avoid flagging normal authentication flows."""
    out, seen = [], set()
    for ev in events:
        if _AUTH_PATH_RE.search(ev["path"]) or not ev["res_secret_kinds"]:
            continue
        for kind in ev["res_secret_kinds"]:
            key = (ev["actor"], ev["endpoint_pattern"], kind)
            if key in seen:
                continue
            seen.add(key)
            sev = _SECRET_SEVERITY.get(kind, "medium")
            out.append(_f(
                "SECRET_EXPOSURE", f"Response exposes {_SECRET_LABEL.get(kind, kind)}", sev, "confirmed",
                0.9 if sev == "critical" else 0.8, ev["actor"], ev["endpoint_pattern"], [ev["id"]],
                f"The response body of {ev['method']} {ev['path']} (event {ev['id']}) contains a pattern "
                f"matching {_SECRET_LABEL.get(kind, kind)}, on an endpoint that does not appear to be part of "
                "authentication. The exact value is never stored or reported, only that this pattern was present.",
                "A credential or secret may be exposed to any client that can reach this endpoint.",
                "Audit this endpoint and remove credentials, tokens, or keys from its response; rotate any value that may have already been exposed."))
    return out


# ----------------------------------------------------------------------------- 2. excessive data exposure
def detect_excessive_exposure(events):
    """A response includes field NAMES that read as internal/business-sensitive (is_admin, cost_price, ssn, ...)
    on what looks like an ordinary object/profile response. This can never be CONFIRMED from traffic alone - only
    the API owner can say whether a field is intentionally internal-only - so it is always POTENTIAL, listing the
    field names (never their values) for a human to judge."""
    out = []
    for ev in events:
        if not (200 <= ev["status"] < 300) or ev["res_json"] is None or _AUTH_PATH_RE.search(ev["path"]):
            continue
        body = ev["res_json"]
        if isinstance(body, dict) and "id" not in body and len(body) == 1:
            body = next(iter(body.values()))
        if not isinstance(body, dict):
            continue
        hits = sorted({k for k in body if _EXCESSIVE_FIELD_RE.search(str(k))})
        if not hits:
            continue
        out.append(_f(
            "EXCESSIVE_DATA_EXPOSURE", f"Response includes internal-looking field(s): {', '.join(hits)}",
            "medium", "potential", 0.5, ev["actor"], ev["resource_key"] or ev["endpoint_pattern"], [ev["id"]],
            f"{ev['method']} {ev['path']} (event {ev['id']}) returned field name(s) {', '.join(hits)}, which "
            "commonly denote internal, administrative, or otherwise non-public data. Whether this is intentional "
            "depends on the application's own data model - AccessLens cannot confirm that from traffic alone.",
            "If unintentional, this gives any caller of the endpoint visibility into data that should stay internal.",
            "Confirm whether these fields are meant to be client-visible; if not, remove them from the response schema (don't just hide them in the UI)."))
    return out


# ----------------------------------------------------------------------------- 3. weak input validation
def detect_weak_validation(events):
    out = []
    for ev in events:
        if ev["status"] >= 500 and ev["res_body"] and _STACKTRACE_RE.search(ev["res_body"]):
            out.append(_f(
                "WEAK_INPUT_VALIDATION", "Server returned an unhandled error with internal details", "high",
                "confirmed", 0.85, ev["actor"], ev["endpoint_pattern"], [ev["id"]],
                f"{ev['method']} {ev['path']} (event {ev['id']}) returned HTTP {ev['status']} with a response "
                "body matching a server stack-trace/unhandled-exception pattern. This indicates the input was not "
                "handled gracefully and may reveal internal implementation details.",
                "Internal paths, framework versions, or logic details may be exposed, aiding further attacks.",
                "Add input validation and a generic error handler so unexpected input never surfaces an internal stack trace."))

    by_field = {}
    for ev in events:
        if not (200 <= ev["status"] < 300) or not isinstance(ev["req_json"], dict):
            continue
        for k, v in ev["req_json"].items():
            if v is None or isinstance(v, bool):
                continue
            kind = "number" if isinstance(v, (int, float)) else "string" if isinstance(v, str) else type(v).__name__
            by_field.setdefault((ev["endpoint_pattern"], k), {}).setdefault(kind, []).append(ev["id"])
    for (pattern, field), kinds in by_field.items():
        if len(kinds) < 2:
            continue
        ids = [i for group in kinds.values() for i in group]
        out.append(_f(
            "WEAK_INPUT_VALIDATION", f"Field '{field}' accepted as multiple types on {pattern}", "low",
            "potential", 0.4, None, pattern, ids,
            f"{pattern} accepted '{field}' as {', '.join(sorted(kinds))} in different accepted (2xx) requests. "
            "Accepting inconsistent types for the same field can indicate weak server-side validation.",
            "Type confusion can lead to unexpected server behaviour or let malformed data reach business logic.",
            "Validate and coerce input types server-side; reject requests whose field types don't match the expected schema."))
    return out


# ----------------------------------------------------------------------------- 4. insecure configuration
def detect_insecure_headers(events):
    """Checked ONLY on same-origin responses (that's all this capture method can see). Cross-origin CORS
    behaviour - the more common place CORS misconfiguration actually matters - is out of scope for a passive,
    non-probing tool and is NOT claimed here."""
    out, warned_missing = [], set()
    for ev in events:
        if not (200 <= ev["status"] < 300):
            continue
        h = ev["res_headers"]
        if h.get("access-control-allow-origin") == "*" and str(h.get("access-control-allow-credentials", "")).lower() == "true":
            out.append(_f(
                "INSECURE_CONFIGURATION", "CORS allows any origin together with credentials", "critical",
                "confirmed", 0.95, ev["actor"], ev["endpoint_pattern"], [ev["id"]],
                f"{ev['method']} {ev['path']} (event {ev['id']}) returned Access-Control-Allow-Origin: * together "
                "with Access-Control-Allow-Credentials: true. Browsers forbid this combination for a reason: it "
                "lets any website read authenticated responses on behalf of a logged-in visitor.",
                "Any website could make credentialed requests to this API on behalf of a signed-in user.",
                "Never combine a wildcard CORS origin with credentialed requests; echo a specific allow-listed origin instead."))
        sensitive = bool(_AUTH_PATH_RE.search(ev["path"])) or "admin" in ev["path"].lower()
        if sensitive and ev["id"] not in warned_missing:
            missing = [n for n in ("x-content-type-options", "x-frame-options") if n not in h]
            if missing:
                warned_missing.add(ev["id"])
                out.append(_f(
                    "INSECURE_CONFIGURATION", f"Sensitive endpoint missing header(s): {', '.join(missing)}", "info",
                    "observed", 0.3, ev["actor"], ev["endpoint_pattern"], [ev["id"]],
                    f"{ev['method']} {ev['path']} (event {ev['id']}), a sensitive endpoint, did not return "
                    f"{', '.join(missing)}. This is a defence-in-depth observation, not proof of a vulnerability by itself.",
                    "Missing hardening headers slightly widen the attack surface for unrelated client-side issues (clickjacking, MIME sniffing).",
                    "Add the missing security headers application-wide, e.g. via a reverse-proxy or middleware default."))
    return out


# ----------------------------------------------------------------------------- 5. predictable identifiers
def detect_predictable_ids(events):
    """Purely informational: sequential/low-entropy IDs are a risk SIGNAL, not a vulnerability by themselves.
    Always 'observed' severity 'info', so it never inflates the potential/confirmed counts or recolours the graph."""
    by_type = {}
    for ev in events:
        if ev["resource_type"] and ev["resource_id"] and ev["resource_id"].isdigit():
            by_type.setdefault(ev["resource_type"], {})[int(ev["resource_id"])] = ev["id"]
    out = []
    for rtype, ids in sorted(by_type.items()):
        values = sorted(ids)
        if len(values) < 3:
            continue
        runs = sum(1 for a, b in zip(values, values[1:]) if b - a == 1)
        if runs >= len(values) - 2:  # almost entirely consecutive
            event_ids = [ids[v] for v in values]
            out.append(_f(
                "PREDICTABLE_IDENTIFIER", f"{rtype.replace('_', ' ').title()} identifiers look sequential", "info",
                "observed", 0.5, None, rtype, event_ids,
                f"Observed {rtype} ids {', '.join(map(str, values))} are sequential or near-sequential integers. "
                "This makes it easy to enumerate other objects of this type; it is a design risk signal, not proof "
                "that any specific object is reachable without authorization.",
                "Sequential ids make it cheap to guess other objects' identifiers once access control has any gap.",
                "Prefer non-sequential identifiers (UUIDs) for anything that is also subject to an access-control check."))
    return out


def run_all(events):
    """All five deterministic, single-session detectors, combined."""
    findings = []
    findings += detect_secret_exposure(events)
    findings += detect_excessive_exposure(events)
    findings += detect_weak_validation(events)
    findings += detect_insecure_headers(events)
    findings += detect_predictable_ids(events)
    return findings
