"""Hypothesis ledger: the closed loop that turns "LLM suggestion" into something falsifiable.

    1. The LLM reads the site profile and proposes HYPOTHESES about human-made misconfiguration
       ("order status is client-settable", "the v1 API was left without the checks v2 has", ...).
    2. Every hypothesis must carry a machine-checkable VERIFIER (which request, by whom, what outcome would
       support it). Anything the model cannot express that way, or that cites events/fields that do not exist,
       is rejected - the model is never trusted.
    3. A human performs the suggested manual test in the browser while AccessLens records it.
    4. On every later analysis the verifier is evaluated, deterministically and WITHOUT any LLM, against events
       recorded AFTER the hypothesis was issued. Verdict: untested / supported / not_reproduced.

The model proposes, the logs judge. A verdict is never "confirmed": HTTP behaviour alone cannot prove that a
shop's owner did not intend it - "supported" means "the suspected behaviour was reproduced, now a human decides".
"""
import hashlib
import re

from . import graph_builder as gb
from .graph_builder import slug
from .profile import _walk
from .redaction import detect_secret_kinds, mask_pii

CATEGORIES = (
    "client_trusted_value",      # price/total/discount/qty/shipping/currency accepted as the client sent it
    "workflow_state",            # order/payment/verification state that can be set or skipped by the client
    "promo_and_credit",          # coupons, gift cards, loyalty points, refunds: reuse, stacking, no per-user limit
    "order_and_document_access", # guest order lookup, tracking, invoices/PDF/exports reachable by guessable ids
    "api_version_drift",         # an older/parallel API version without the checks of the current one
    "debug_and_environment",     # test/sandbox/staging flags, debug or internal endpoints, test-mode payment
    "role_and_admin_exposure",   # staff/admin functionality reachable or behaving differently for normal users
    "data_exposure",             # objects/lists returning more (or other people's) data than the UI needs
    "transport_and_caching",     # CORS/cache/headers on private responses
    "operator_shortcuts",        # names like bypass_/temp_fix/legacy/override - a human workaround left in place
    "inconsistent_enforcement",  # the exact same call, by the same actor, answered differently at different times
    "deploy_regression",         # grounded in 'diff': this flow behaved differently in an earlier recording
    "other",
)
VERIFIER_KINDS = ("access_succeeds", "field_present", "value_accepted")
FOLLOWUP_KINDS = ("deepen", "retry")  # deepen: push a SUPPORTED hypothesis further; retry: adjust a NOT_REPRODUCED one
LEVEL = {"low": 1, "medium": 2, "high": 3, "critical": 4}
MAX_HYPOTHESES = 8
_METHODS = {"GET", "POST", "PUT", "PATCH", "DELETE"}
_ENDPOINT_RE = re.compile(r"^/[A-Za-z0-9_\-./{}~:%@+]{0,199}$")
_FIELD_RE = re.compile(r"^[A-Za-z0-9_.\[\]\-]{0,60}$")
_METHOD_PREFIX_RE = re.compile(r"^(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\s+(/\S*)$", re.I)
# AccessLens is a passive, manual-test planner. A hypothesis whose test plan depends on automation is out of scope.
_AUTOMATION_RE = re.compile(r"(?i)brute.?force|fuzz|wordlist|sqlmap|intruder|dictionary attack|enumerate (all|every)|"
                            r"credential stuffing|denial of service|\bdos\b|mass[- ]?(scan|request)|automated? (script|loop|scan)")
_WORD_RE = re.compile(r"[a-zA-Z][a-zA-Z0-9_]{2,}")
_GENERIC_WORDS = {  # too common in boilerplate security prose to count as "site-specific" on their own
    "the", "and", "for", "this", "that", "with", "from", "may", "might", "could", "would", "should", "server",
    "client", "request", "response", "endpoint", "field", "value", "user", "account", "data", "api", "test",
    "check", "access", "allow", "allowed", "accept", "accepted", "trust", "trusted", "control", "security",
    "vulnerable", "vulnerability", "misconfiguration", "configuration", "application", "app", "attacker",
    "owner", "object", "resource", "system", "input", "output", "sent", "unchanged", "without", "appears",
    "appear", "looks", "like", "suggests", "suggest", "indicates", "possibly", "likely", "instead",
}


def _site_vocabulary(events) -> set:
    """Endpoint-path segments and JSON field names actually seen in THIS recording - the lexicon a grounded
    hypothesis should draw on. Deliberately permissive (any real token, 3+ chars, excluding common filler words)
    so legitimate reasoning is never blocked; it only catches text with NO concrete tie to the site at all."""
    vocab = set()
    for e in events:
        for seg in (e.get("endpoint_pattern") or "").split("/"):
            seg = seg.strip("{}").lower()
            if len(seg) >= 3:
                vocab.add(seg)
        for body in (e.get("req_json"), e.get("res_json")):
            if isinstance(body, (dict, list)):
                for k in _walk(body):
                    leaf = k.rsplit(".", 1)[-1].replace("[]", "").lower()
                    if len(leaf) >= 3:
                        vocab.add(leaf)
    return vocab


def _is_grounded(text: str, vocab: set) -> bool:
    words = {w.lower() for w in _WORD_RE.findall(text)} - _GENERIC_WORDS
    return any(w in vocab or any(w in v or v in w for v in vocab if len(v) >= 4) for w in words if len(w) >= 3)


def _norm_endpoint(raw: str):
    """-> (method_or_'', canonical '/pattern/{id}') or None if unusable."""
    raw = str(raw or "").strip()
    method = ""
    m = _METHOD_PREFIX_RE.match(raw)
    if m:
        method, raw = m.group(1).upper(), m.group(2)
    raw = raw.split("?", 1)[0]
    if not _ENDPOINT_RE.match(raw):
        return None
    segs = ["0" if re.fullmatch(r"\{[^}]*\}", s) else s for s in raw.split("/") if s]
    return method, gb.normalize_path("/" + "/".join(segs))["pattern"]


def hypothesis_key(category, method, pattern, field, parent="") -> str:
    # `parent` keeps a follow-up's key distinct from its parent's (and from sibling follow-ups) even when they
    # share the same category/endpoint/field - which happens often, since a "retry" deliberately targets the
    # same spot with a different account or value.
    return hashlib.sha1(f"{category}|{method}|{pattern}|{field}|{parent}".encode()).hexdigest()[:8]


def priority(h) -> int:
    return LEVEL.get(h["likelihood"], 1) * LEVEL.get(h["impact"], 1)


# ----------------------------------------------------------------------------- validation of model output
def validate_hypotheses(raw, events, resolved_ids=None):
    vocab = _site_vocabulary(events)
    """Return (accepted, rejection_messages). Nothing the model says is trusted: ids must exist, the verifier must
    be well-formed, text may not contain anything credential-shaped, and test plans may not rely on automation.

    When `resolved_ids` is given, this validates FOLLOW-UP hypotheses instead of root ones: each item must also
    carry follow_up_of (one of resolved_ids) and follow_up_kind ('deepen' for a SUPPORTED parent, 'retry' for a
    NOT_REPRODUCED one); the returned dicts carry parent_id/follow_up_kind. For root hypotheses (resolved_ids is
    None) both are always None, so every ledger entry has the same shape regardless of how it was created."""
    if raw is None:
        return [], []
    if not isinstance(raw, list):
        return [], ["AI hypotheses is not a list"]
    index = {e["id"]: e for e in events}
    seen_patterns = {e["endpoint_pattern"] for e in events}
    accepted, rejected, keys = [], [], set()
    for n, h in enumerate(raw[:MAX_HYPOTHESES + 4]):
        tag = f"AI hypothesis #{n + 1}"
        if not isinstance(h, dict):
            rejected.append(f"{tag}: not an object")
            continue
        try:
            category, title = str(h["category"]), str(h["title"]).strip()
            misconf, why = str(h["misconfiguration"]).strip(), str(h["why_suspected"]).strip()
            ids, likelihood, impact = h["evidence_event_ids"], str(h["likelihood"]), str(h["impact"])
            steps, safe, vuln = h["manual_steps"], str(h["safe_signal"]).strip(), str(h["vulnerable_signal"]).strip()
            v = h["verifier"]
            kind, vmethod, vendpoint = str(v["kind"]), str(v["method"]).upper(), v["endpoint"]
            who, field = str(v.get("who") or "*").strip(), str(v.get("field") or "").strip()
            if resolved_ids is not None:
                follow_up_of, follow_up_kind = str(h["follow_up_of"]), str(h["follow_up_kind"])
            else:
                follow_up_of = follow_up_kind = None
        except (KeyError, TypeError, AttributeError):
            rejected.append(f"{tag}: missing or malformed field")
            continue
        norm = _norm_endpoint(vendpoint)
        texts = [title, misconf, why, safe, vuln] + [str(s) for s in steps] if isinstance(steps, list) else []
        if resolved_ids is not None and (follow_up_of not in resolved_ids or follow_up_kind not in FOLLOWUP_KINDS):
            rejected.append(f"{tag}: follow_up_of must cite one of the resolved hypotheses, follow_up_kind must be deepen/retry")
        elif category not in CATEGORIES or likelihood not in ("low", "medium", "high") or impact not in LEVEL:
            rejected.append(f"{tag}: unknown category/likelihood/impact")
        elif not title or not misconf or not why:
            rejected.append(f"{tag}: empty title/misconfiguration/why")
        elif not isinstance(ids, list) or not ids or not all(isinstance(i, str) and i in index for i in ids):
            rejected.append(f"{tag}: cites event ids that were not recorded")
        elif not isinstance(steps, list) or not 1 <= len(steps) <= 6 or not all(isinstance(s, str) and s.strip() for s in steps):
            rejected.append(f"{tag}: manual_steps must be 1-6 non-empty strings")
        elif kind not in VERIFIER_KINDS or vmethod not in _METHODS or norm is None or not _FIELD_RE.match(field):
            rejected.append(f"{tag}: verifier is not machine-checkable (kind/method/endpoint/field)")
        elif kind in ("field_present", "value_accepted") and not field:
            rejected.append(f"{tag}: verifier kind '{kind}' needs a field")
        elif any(detect_secret_kinds(t) for t in texts):
            rejected.append(f"{tag}: text contains something credential-shaped - dropped")
        elif any(_AUTOMATION_RE.search(t) for t in texts):
            rejected.append(f"{tag}: test plan relies on automation/brute force - AccessLens only plans manual tests")
        elif not _is_grounded(misconf + " " + why, vocab):
            rejected.append(f"{tag}: reasoning doesn't reference anything actually seen on this site (no matching "
                            "endpoint/field name) - looks generic, dropped")
        else:
            pattern = norm[1]
            key = hypothesis_key(category, vmethod, pattern, field, parent=follow_up_of or "")
            if key in keys:
                rejected.append(f"{tag}: duplicate of another hypothesis in the same answer")
                continue
            keys.add(key)
            accepted.append({
                "id": "H-" + key, "key": key, "category": category, "title": mask_pii(title, 160),
                "parent_id": follow_up_of, "follow_up_kind": follow_up_kind,
                "misconfiguration": mask_pii(misconf, 400), "why_suspected": mask_pii(why, 700),
                "evidence_event_ids": sorted(set(ids)), "likelihood": likelihood, "impact": impact,
                "manual_steps": [mask_pii(s, 260) for s in steps], "safe_signal": mask_pii(safe, 300),
                "vulnerable_signal": mask_pii(vuln, 300),
                "verifier": {"kind": kind, "method": vmethod, "endpoint": pattern,
                             "who": "*" if who in ("", "*", "any") else slug(who)[:40], "field": field,
                             "observed_endpoint": pattern in seen_patterns},
            })
    accepted.sort(key=lambda x: -priority(x))
    return accepted[:MAX_HYPOTHESES], rejected


# ----------------------------------------------------------------------------- verifier
def _who_ok(ev, who) -> bool:
    return who in ("", "*") or ev["actor"] == slug(who) or ev["role_kind"] == who.lower()


def _last(path: str) -> str:
    return path.split(".")[-1].replace("[]", "").lower()


def _flat(obj, prefix="", out=None, depth=0):
    out = {} if out is None else out
    if depth > 4 or len(out) > 200:
        return out
    if isinstance(obj, dict):
        for k, v in obj.items():
            p = f"{prefix}.{k}" if prefix else str(k)
            out[p] = v
            _flat(v, p, out, depth + 1)
    elif isinstance(obj, list):
        for item in obj[:5]:
            _flat(item, prefix + "[]", out, depth + 1)
    return out


def _field_match(flat: dict, field: str):
    f = field.lower().replace("[]", "")
    return [(p, v) for p, v in flat.items() if p.lower().replace("[]", "") == f or _last(p) == _last(field)]


def evaluate(h, events):
    """Deterministic verdict for ONE hypothesis against all events; only events newer than the hypothesis's
    baseline count, so the evidence the model was shown can never 'verify' its own suggestion."""
    v, base = h["verifier"], h.get("baseline_ts") or 0
    pattern = _norm_endpoint(v["endpoint"])[1]
    scoped = [e for e in events if e["endpoint_pattern"] == pattern and (not v["method"] or e["method"] == v["method"])]
    fresh = [e for e in scoped if (e["ts"] or 0) > base and _who_ok(e, v["who"])]
    if not fresh:
        hint = ""
        if any((e["ts"] or 0) > base for e in scoped):
            hint = f" (new requests exist but not by '{v['who']}')"
        return {"verdict": "untested", "events": [], "note": "No request matching this verifier was recorded after the "
                                                              "hypothesis was issued" + hint + "."}
    ok = [e for e in fresh if 200 <= e["status"] < 300]
    kind, hits, note = v["kind"], [], ""
    if kind == "access_succeeds":
        hits = ok
        note = "A matching request succeeded (2xx)." if hits else "Matching requests were refused or failed: " + \
            ", ".join(sorted({str(e["status"]) for e in fresh}))
    elif kind == "field_present":
        for e in ok:
            if e["res_json"] is not None and _field_match(_flat(e["res_json"]), v["field"]):
                hits.append(e)
        note = f"A 2xx response contained '{v['field']}'." if hits else f"'{v['field']}' did not appear in any 2xx response."
    elif kind == "value_accepted":
        baseline = {str(val) for e in scoped if (e["ts"] or 0) <= base and e["req_json"] is not None
                    for _, val in _field_match(_flat(e["req_json"]), v["field"]) if not isinstance(val, (dict, list))}
        if not baseline:
            return {"verdict": "untested", "events": [], "note": f"No earlier request carried '{v['field']}' to compare with."}
        for e in ok:
            if e["req_json"] is not None:
                vals = [str(val) for _, val in _field_match(_flat(e["req_json"]), v["field"]) if not isinstance(val, (dict, list))]
                if any(val not in baseline for val in vals):
                    hits.append(e)
        note = (f"A request with a different '{v['field']}' value than any earlier one was accepted (2xx)."
                if hits else f"No accepted request used a new '{v['field']}' value.")
    if hits:
        return {"verdict": "supported", "events": [e["id"] for e in hits][:10], "note": note}
    return {"verdict": "not_reproduced", "events": [e["id"] for e in fresh][:10], "note": note}


# ----------------------------------------------------------------------------- ledger
def merge_ledger(prior, new, baseline_ts, created_at):
    """Existing entries keep their identity and baseline (a re-proposed hypothesis never resets a test); only
    genuinely new ones are added, with a baseline = newest event the model could have seen."""
    ledger = [dict(h) for h in (prior or []) if isinstance(h, dict) and h.get("id") and h.get("verifier")]
    known = {h["id"] for h in ledger}
    for h in new:
        if h["id"] not in known:
            ledger.append({**h, "baseline_ts": baseline_ts, "created_at": created_at, "verdict": "untested",
                           "verdict_events": [], "verdict_note": ""})
    return ledger


def evaluate_ledger(ledger, events):
    for h in ledger:
        res = evaluate(h, events)
        h["verdict"], h["verdict_events"], h["verdict_note"] = res["verdict"], res["events"], res["note"]
    order = {"supported": 0, "untested": 1, "not_reproduced": 2}
    ledger.sort(key=lambda h: (order.get(h["verdict"], 3), -priority(h), h["id"]))
    return ledger


def ledger_summary(ledger):
    """What the model is told about earlier hypotheses so it neither repeats them nor re-suggests refuted ones."""
    return [{"title": h["title"][:80], "endpoint": h["verifier"]["endpoint"], "verdict": h["verdict"]} for h in ledger][:12]
