"""Deterministic access-control analysis (the 'local rules' engine) plus validation and
merging of optional LLM findings.

Findings use one schema regardless of engine. CONFIRMED is only produced when ALL of these hold:
  1. ownership of the object is established by explicit evidence (response field or policy),
  2. the actor is neither the owner nor a privileged role,
  3. the supplied policy explicitly denies that operation for non-owners,
  4. the recorded behaviour proves the outcome (data returned / state actually changed).
A bare HTTP 200 never confirms anything.
"""
import re
import time

from . import graph_builder as gb
from . import diff as diff_mod
from . import hypotheses as hyp
from . import passive_rules
from .graph_builder import slug, resource_label, normalize_event, STATUS_ORDER, RISK_ORDER

SEVERITY_ORDER = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
SEVERITY_TO_RISK = {"info": "info", "low": "info", "medium": "medium", "high": "high", "critical": "critical"}
FINDING_TYPES = {"BOLA", "IDOR", "HORIZONTAL_PRIVILEGE_ESCALATION", "VERTICAL_PRIVILEGE_ESCALATION",
                 "BROKEN_ACCESS_CONTROL", "BUSINESS_LOGIC", "UNVERIFIED_SHARED_ACCESS", "CROSS_ACCOUNT_DATA_LEAK",
                 "SECRET_EXPOSURE", "EXCESSIVE_DATA_EXPOSURE", "WEAK_INPUT_VALIDATION", "INSECURE_CONFIGURATION",
                 "PREDICTABLE_IDENTIFIER", "BUSINESS_LOGIC_ANOMALY"}
# BUSINESS_LOGIC_ANOMALY is produced only by the optional LLM review (llm_engine.py): recognising it in general
# needs semantic judgement a fixed rule set can't provide. Every other type here is deterministic and always on.
STATUSES = set(STATUS_ORDER)
OWNER_KEYS = ("owner_id", "ownerId", "owner", "user_id", "userId", "created_by", "createdBy")
SAMPLE = 600

STRICT_OWNERSHIP_TEMPLATE = {
    "name": "Strict ownership (declared by the tester)",
    "description": "Only the owner and administrators may read, write or delete owned objects.",
    "default": {"owner": ["read", "write", "delete"], "admin": ["read", "write", "delete"], "other": []},
    "resource_types": {},
    "admin_only_prefixes": ["/api/admin"],
    "admin_actors": [],
    "identities": {},
    "ownership": {},
}


# ----------------------------------------------------------------------------- policy helpers
def normalize_policy(policy):
    """Return a cleaned policy dict, or None when no usable explicit rules were supplied."""
    if not isinstance(policy, dict):
        return None
    clean = {
        "name": str(policy.get("name") or "Unnamed policy")[:120],
        "default": policy.get("default") if isinstance(policy.get("default"), dict) else None,
        "resource_types": policy.get("resource_types") if isinstance(policy.get("resource_types"), dict) else {},
        "admin_only_prefixes": [str(p) for p in policy.get("admin_only_prefixes", []) if isinstance(p, str)],
        "admin_actors": [str(a) for a in policy.get("admin_actors", []) if isinstance(a, (str, int))],
        "identities": policy.get("identities") if isinstance(policy.get("identities"), dict) else {},
        "ownership": policy.get("ownership") if isinstance(policy.get("ownership"), dict) else {},
    }
    if not (clean["default"] or clean["resource_types"] or clean["admin_only_prefixes"]):
        return None
    return clean


def policy_decision(policy, rtype, relation, action):
    """'allow' / 'deny' when the policy is explicit about it, else None."""
    if not policy:
        return None
    rules = policy.get("resource_types") or {}
    rule = rules.get(rtype) or rules.get(f"{rtype}s") or policy.get("default")
    if not isinstance(rule, dict) or relation not in rule:
        return None
    allowed = rule.get(relation) or []
    return "allow" if ("*" in allowed or action in allowed) else "deny"


def same_identity(a, b, identities) -> bool:
    sa, sb = slug(a), slug(b)
    if sa == sb:
        return True
    for actor, aliases in (identities or {}).items():
        group = {slug(actor)} | {slug(x) for x in (aliases if isinstance(aliases, list) else [aliases])}
        if sa in group and sb in group:
            return True
    return False


def _matching_prefix(path, policy):
    return bool(policy) and any(path.startswith(p) for p in policy.get("admin_only_prefixes", []))


def _looks_admin_path(path):
    return "admin" in [s.lower() for s in path.split("/") if s]


# ----------------------------------------------------------------------------- ownership
def _unwrap(obj):
    if isinstance(obj, dict) and "id" not in obj and len(obj) == 1:
        inner = next(iter(obj.values()))
        if isinstance(inner, dict):
            return inner
    return obj


def _owner_of(obj):
    for key in OWNER_KEYS:
        v = obj.get(key)
        if isinstance(v, (str, int)) and not isinstance(v, bool) and str(v) != "":
            return str(v)
        if isinstance(v, dict):
            for k2 in ("id", "username", "name"):
                if isinstance(v.get(k2), (str, int)):
                    return str(v[k2])
    return None


def extract_ownership(events, policy=None):
    """Ownership known from EXPLICIT evidence only: owner fields in successful responses, or the policy."""
    seen = {}

    def note(key, owner, eid):
        seen.setdefault(key, []).append((slug(owner), eid))

    for ev in events:
        if not 200 <= ev["status"] < 300 or ev["res_json"] is None:
            continue
        body = _unwrap(ev["res_json"])
        if isinstance(body, dict) and ev["resource_key"]:
            if body.get("id") is None or str(body["id"]) == ev["resource_id"]:
                owner = _owner_of(body)
                if owner:
                    note(ev["resource_key"], owner, ev["id"])
        items = []
        if not ev["resource_key"]:
            if isinstance(body, list):
                items = body
            elif isinstance(body, dict):
                items = next((v for v in body.values() if isinstance(v, list)), [])
        rtype = ev["collection_type"]
        for item in items[:200]:
            if rtype and isinstance(item, dict) and item.get("id") is not None:
                owner = _owner_of(item)
                if owner:
                    note(f"{rtype}_{item['id']}", owner, ev["id"])
    ownership = {}
    for key, notes in seen.items():
        owners = {o for o, _ in notes}
        ownership[key] = {"owner": sorted(owners)[0] if len(owners) == 1 else None,
                          "conflict": len(owners) > 1, "source": "response",
                          "events": sorted({e for _, e in notes})}
    for key, owner in ((policy or {}).get("ownership") or {}).items():
        ownership[str(key)] = {"owner": slug(owner), "conflict": False, "source": "policy",
                               "events": ownership.get(str(key), {}).get("events", [])}
    return ownership


# ----------------------------------------------------------------------------- evidence helpers
def _data_returned(ev):
    body = ev["res_json"]
    if isinstance(body, list):
        return len(body) > 0
    if isinstance(body, dict):
        if "error" in body:
            return False
        return any(k.lower() not in ("message", "detail", "code") for k in body)
    return False


def modification_evidence(i, ev, events):
    """Did a write demonstrably change the object? Requires the response to echo the submitted
    values AND earlier state to differ (or a later read to show the new value)."""
    req, res = _unwrap(ev["req_json"]), _unwrap(ev["res_json"])
    if not isinstance(req, dict) or not isinstance(res, dict):
        return None
    changed = [k for k, v in req.items() if k in res and res[k] == v and k != "id" and k not in OWNER_KEYS]
    if not changed:
        return None
    support, diff, prior, later = [], [], False, False
    for j in range(i - 1, -1, -1):
        e = events[j]
        if e["resource_key"] != ev["resource_key"] or not 200 <= e["status"] < 300:
            continue
        o = _unwrap(e["res_json"])
        if isinstance(o, dict) and any(k in o and o[k] != req[k] for k in changed):
            prior = True
            support.append(e["id"])
            diff = [f"{k}: {o[k]!r} -> {req[k]!r}" for k in changed if k in o and o[k] != req[k]]
            break
    for j in range(i + 1, len(events)):
        e = events[j]
        if e["resource_key"] != ev["resource_key"] or e["action"] != "read" or not 200 <= e["status"] < 300:
            continue
        o = _unwrap(e["res_json"])
        if isinstance(o, dict) and all(o.get(k) == req[k] for k in changed):
            later = True
            support.append(e["id"])
            break
    if not (prior or later):
        return None
    return {"changed": changed, "support": support, "prior_differs": prior, "later_read": later, "diff": diff}


def _deleted_later(i, ev, events):
    for j in range(i + 1, len(events)):
        e = events[j]
        if e["resource_key"] == ev["resource_key"] and e["status"] in (404, 410):
            return e["id"]
    return None


# ----------------------------------------------------------------------------- cross-session data-leak matching
# Finds a value that belongs to one account's own data (their email, phone, address, ...) re-appearing in a
# DIFFERENT account's response. This needs no hint about which objects to compare: it is derived purely from what
# each account's own, self-identified responses contain. A match is direct evidence - it does not depend on
# resource-id patterns or an explicit policy.
_PII_KEY_RE = re.compile(
    r"(?i)e[-_]?mail|phone|mobile|tel(?:ephone)?\b|address|street|\bcity\b|zip|postal|iban|"
    r"card[-_]?(number|num)?|cvv|full[-_]?name|first[-_]?name|last[-_]?name|surname|birth|passport"
)
_EMAIL_FULL_RE = re.compile(r"^[\w.+-]+@[\w-]+\.[\w.-]+$")
_PHONE_FULL_RE = re.compile(r"^\+?\d[\d\s().-]{6,17}\d$")
_SELF_PATH_RE = re.compile(r"(?i)(^|/)(me|my|profile|account|settings|whoami|self)(/|$|[?#])")
_GENERIC_VALUES = {"true", "false", "null", "none", "active", "inactive", "pending", "completed", "unknown", "n/a"}
PII_MIN_LEN = 4
MAX_LEAK_FINDINGS_PER_PAIR = 12


def _walk_scalars(obj, depth=0, budget=None):
    """Yield (key, value) for every scalar leaf of a JSON-like structure. key is the last dict key seen, or None."""
    if budget is None:
        budget = [600]
    if depth > 10 or budget[0] <= 0:
        return
    if isinstance(obj, dict):
        for k, v in obj.items():
            budget[0] -= 1
            if budget[0] <= 0:
                return
            if isinstance(v, (dict, list)):
                yield from _walk_scalars(v, depth + 1, budget)
            else:
                yield str(k), v
    elif isinstance(obj, list):
        for item in obj[:100]:
            yield from _walk_scalars(item, depth + 1, budget)


def _is_pii(key, value):
    if not isinstance(value, str):
        return False
    v = value.strip()
    if len(v) < PII_MIN_LEN or v.lower() in _GENERIC_VALUES:
        return False
    if _EMAIL_FULL_RE.match(v) or _PHONE_FULL_RE.match(v):
        return True
    if key and _PII_KEY_RE.search(key):
        return not v.isdigit() or len(v) >= 6  # avoid matching tiny numeric codes by key name alone
    return False


def _mask_sample(v):
    if "@" in v:
        name, _, domain = v.partition("@")
        return (name[:2] + "…@" + domain) if len(name) > 2 else "…@" + domain
    return v[:2] + "…" + v[-2:] if len(v) > 4 else "…"


def collect_owner_pii(events, identities):
    """Map normalized PII value -> list of {owner, key, event_id, resource}, drawn ONLY from data an actor
    retrieved about themself (their own confirmed-owned resource, or a self/profile/account endpoint)."""
    store = {}
    for ev in events:
        if not 200 <= ev["status"] < 300 or ev["res_json"] is None:
            continue
        is_self = (ev["resource_key"] is None and ev["role_kind"] != "admin" and _SELF_PATH_RE.search(ev["path"]))
        if not is_self:
            continue
        body = _unwrap(ev["res_json"])
        for k, v in _walk_scalars(body):
            if _is_pii(k, v):
                norm = v.strip().lower()
                store.setdefault(norm, []).append(
                    {"owner": ev["actor"], "key": k, "event_id": ev["id"], "resource": ev["resource_key"], "raw": v.strip()})
    return store


def collect_owner_pii_from_resources(events, ownership, identities):
    """Same idea, but sourced from any resource whose owner is explicitly established, read by its owner."""
    store = {}
    for ev in events:
        if not 200 <= ev["status"] < 300 or ev["res_json"] is None or not ev["resource_key"]:
            continue
        own = ownership.get(ev["resource_key"])
        if not (own and own["owner"] and not own["conflict"] and same_identity(own["owner"], ev["actor"], identities)):
            continue
        body = _unwrap(ev["res_json"])
        for k, v in _walk_scalars(body):
            if _is_pii(k, v):
                norm = v.strip().lower()
                store.setdefault(norm, []).append(
                    {"owner": ev["actor"], "key": k, "event_id": ev["id"], "resource": ev["resource_key"], "raw": v.strip()})
    return store


def detect_leaks(events, ownership, identities):
    """Scan every response for a value that is known to belong to a DIFFERENT account. Returns a flat list of
    individual matches; build_leak_findings groups them into findings."""
    store = collect_owner_pii(events, identities)
    for norm, hits in collect_owner_pii_from_resources(events, ownership, identities).items():
        store.setdefault(norm, []).extend(hits)
    if not store:
        return []
    seen_pairs, leaks = set(), []
    for ev in events:
        if not 200 <= ev["status"] < 300 or ev["res_json"] is None:
            continue
        body = _unwrap(ev["res_json"])
        is_collection = ev["resource_key"] is None and (
            isinstance(body, list) or (isinstance(body, dict) and any(isinstance(v, list) for v in body.values())))
        for k, v in _walk_scalars(body):
            if not _is_pii(k, v):
                continue
            hits = store.get(v.strip().lower())
            if not hits:
                continue
            for src in hits:
                if same_identity(src["owner"], ev["actor"], identities):
                    continue  # the actor's own data, reflected back - not a leak
                pair = (ev["id"], src["event_id"])
                if pair in seen_pairs:
                    continue
                seen_pairs.add(pair)
                v_stripped = v.strip()
                strong = bool(_EMAIL_FULL_RE.match(v_stripped) or _PHONE_FULL_RE.match(v_stripped)) or len(v_stripped) >= 8
                confirmed = strong and not is_collection
                leaks.append({
                    "leak_event": ev["id"], "origin_event": src["event_id"], "actor": ev["actor"],
                    "owner_actor": src["owner"], "field": k or "value", "value_sample": _mask_sample(v_stripped),
                    "resource": ev["resource_key"] or src["resource"],
                    "status": "confirmed" if confirmed else "potential",
                    "severity": "high" if confirmed else "medium",
                    "confidence": 0.9 if confirmed else 0.55,
                })
    return leaks


def build_leak_findings(leaks):
    groups = {}
    for lk in leaks:
        key = (lk["actor"], lk["owner_actor"], lk["field"])
        g = groups.setdefault(key, {"events": set(), "support": set(), "sev": lk["severity"], "status": lk["status"],
                                    "conf": lk["confidence"], "sample": lk["value_sample"], "resource": lk["resource"]})
        g["events"].add(lk["leak_event"])
        g["support"].add(lk["origin_event"])
        if (SEVERITY_ORDER[lk["severity"]], STATUS_ORDER[lk["status"]]) > (SEVERITY_ORDER[g["sev"]], STATUS_ORDER[g["status"]]):
            g["sev"], g["status"], g["conf"], g["sample"] = lk["severity"], lk["status"], lk["confidence"], lk["value_sample"]
    out = []
    for (actor, owner_actor, field), g in groups.items():
        ids = sorted(g["events"])[:MAX_LEAK_FINDINGS_PER_PAIR]
        field_label = field.replace("_", " ")
        out.append({
            "type": "CROSS_ACCOUNT_DATA_LEAK", "title": f"{owner_actor}'s {field_label} exposed to {actor}",
            "severity": g["sev"], "status": g["status"], "confidence": g["conf"], "actor": actor,
            "resource": g["resource"] or f"account_{owner_actor}", "endpoint": None, "action": "read",
            "event_ids": ids, "evidence_event_ids": sorted(set(ids) | g["support"]),
            "explanation": (
                f"A response seen by {actor} contains a value ({g['sample']}) matching {owner_actor}'s own "
                f"{field_label}, which {owner_actor} supplied about themself in {', '.join(sorted(g['support']))}. "
                "This is direct cross-account evidence, independent of any declared policy."),
            "impact": "Disclosure of another account's personal data.",
            "remediation": "Scope every response strictly to the authenticated account; audit the endpoint for logic that merges or fails to filter records by owner.",
            "owner": owner_actor, "source": "rules", "ai_explanation": None,
        })
    return out


# ----------------------------------------------------------------------------- candidate objects (next step to try)
# Resources whose owner is known but which no OTHER account has yet attempted to open. AccessLens does not open
# them itself: this list is what a tester opens by hand, under a second account, while recording continues.
def build_candidates(events, ownership, identities, max_items=25):
    touched_by, first_event = {}, {}
    for ev in events:
        if not ev["resource_key"] or ev["role_kind"] == "admin":
            continue  # an administrator's access doesn't answer "has an ordinary second account tried this?"
        touched_by.setdefault(ev["resource_key"], set()).add(ev["actor"])
        first_event.setdefault(ev["resource_key"], ev)
    for ev in events:  # still prefer a non-admin event as the sample to show, but keep admin-only resources too
        if ev["resource_key"]:
            first_event.setdefault(ev["resource_key"], ev)
    out = []
    for key, own in sorted(ownership.items()):
        if not own["owner"] or own["conflict"]:
            continue
        others = {a for a in touched_by.get(key, set()) if not same_identity(a, own["owner"], identities)}
        if others:
            continue  # a different (non-admin) account already touched this resource; covered by ordinary findings instead
        ev = first_event.get(key)
        if not ev:
            continue
        out.append({
            "resource": key, "label": resource_label(key), "owner": own["owner"], "sample_endpoint": ev["endpoint"],
            "sample_path": ev["path"], "source_event_id": ev["id"],
            "suggestion": f"Not yet tested from another account: open {ev['method']} {ev['path']} while signed in as a different account.",
        })
        if len(out) >= max_items:
            break
    return out


# ----------------------------------------------------------------------------- classification
def _c(risk, status, kind, reason, violation=None):
    return {"risk": risk, "status": status, "kind": kind, "reason": reason, "violation": violation, "finding_id": None}


_IMPACT = {
    "read": "Disclosure of another user's data.",
    "write": "Unauthorized modification of another user's data, possibly including financial or business-critical state.",
    "delete": "Unauthorized destruction of another user's data.",
}
_REMEDIATION = {
    "read": "Enforce server-side object-level authorization on every request: compare the authenticated principal with the object's owner (or an explicit permission) before returning data.",
    "write": "Validate resource ownership and authorization on every server-side write; never trust the object id supplied by the client, and derive permissions from the authenticated session.",
    "delete": "Require an ownership or explicit permission check before deleting any object, and return 403/404 for objects the caller may not access.",
}


def _violation(vtype, action, severity, status, confidence, support, explanation, impact=None, remediation=None):
    return {"vtype": vtype, "action": action, "severity": severity, "status": status, "confidence": confidence,
            "support": support, "explanation": explanation, "impact": impact or _IMPACT[action],
            "remediation": remediation or _REMEDIATION[action]}


def classify_event(i, ev, events, ownership, policy, identities):
    st, action = ev["status"], ev["action"]
    who = f"{ev['actor']} ({ev['role']})"
    if st in (401, 403) or (st == 404 and ev["resource_key"]):
        return _c("normal", "observed", "denied", f"Request denied with HTTP {st}: access control enforced.")
    if not 200 <= st < 300:
        return _c("info", "observed", "info", f"HTTP {st}: no access decision to evaluate.")

    if ev["role_kind"] != "admin" and (_matching_prefix(ev["path"], policy) or _looks_admin_path(ev["path"])):
        explicit = _matching_prefix(ev["path"], policy)
        proven = explicit and (action != "read" or _data_returned(ev))
        sev = ("critical" if action != "read" else "high") if proven else ("high" if action != "read" else "medium")
        status = "confirmed" if proven else "potential"
        missing = [] if proven else ["no explicit policy marks this path admin-only"] if not explicit else [
            "response did not demonstrably return data"]
        text = (f"{who} received HTTP {st} on administrative endpoint {ev['endpoint']}. "
                + ("The supplied policy declares this path admin-only." if explicit else
                   "The path looks administrative but no policy declares it admin-only.")
                + (f" Missing evidence: {'; '.join(missing)}." if missing else ""))
        v = _violation("VERTICAL_PRIVILEGE_ESCALATION", action, sev, status, 0.95 if proven else 0.6, [], text,
                       "A non-administrative account can reach administrative functionality.",
                       "Enforce role checks server-side on every administrative route; deny by default.")
        return _c(SEVERITY_TO_RISK[sev], status, "vertical", text, v)

    key = ev["resource_key"]
    if not key:
        return _c("normal", "observed", "collection", "Request targets an endpoint rather than a specific object.")
    own = ownership.get(key)
    known = bool(own and own["owner"] and not own["conflict"])
    rtype = ev["resource_type"]
    if ev["role_kind"] == "admin":
        rel = "other" if known and policy_decision(policy, rtype, "admin", action) == "deny" else "admin"
    elif known and same_identity(own["owner"], ev["actor"], identities):
        rel = "owner"
    elif known:
        rel = "other"
    else:
        rel = "unknown"

    label = resource_label(key)
    if rel == "owner":
        return _c("normal", "observed", "owner_access", f"{who} accessed {label}, which they own.")
    if rel == "admin":
        return _c("normal", "observed", "admin_access", f"{who} is a privileged role accessing {label}.")
    if rel == "unknown":
        why = "ownership conflicts between responses" if own and own["conflict"] else "no explicit ownership evidence"
        return _c("info", "observed", "unknown_owner", f"{who} accessed {label}; {why}, so no judgement is possible.")

    decision = policy_decision(policy, rtype, "other", action)
    if decision == "allow":
        return _c("normal", "observed", "policy_allowed", f"Policy explicitly allows non-owners to {action} {rtype} objects.")
    explicit = decision == "deny"
    pname = policy["name"] if policy else None
    base = (f"{who} sent {ev['method']} {ev['path']} and the server answered HTTP {st}. {label} is owned by "
            f"{own['owner']} ({own['source']} evidence: {', '.join(own['events']) or 'policy'}). ")
    pol_txt = (f"The supplied policy '{pname}' does not allow non-owners to {action} {rtype} objects. "
               if explicit else "No supplied policy states whether non-owners may access this object type. ")
    support = list(own["events"])

    if action == "read":
        returned = _data_returned(ev)
        if explicit and returned:
            sev, status, conf, extra = "high", "confirmed", 0.92, "The response body returned the object's data."
        elif returned:
            sev, status, conf, extra = "medium", "potential", 0.6, "Data was returned, but no policy denies this access. Missing evidence: explicit authorization policy."
        else:
            sev, status, conf, extra = "low", "insufficient_evidence", 0.35, "The HTTP 200 alone is not proof of exposure: no response data was recorded. Missing evidence: returned object data."
    elif action == "write":
        mod = modification_evidence(i, ev, events)
        if mod:
            support += mod["support"]
            extra = (f"The response reflects the submitted values ({'; '.join(mod['diff']) or ', '.join(mod['changed'])})"
                     + (" and earlier recorded state differs, so the change took effect." if mod["prior_differs"]
                        else " and a later read shows the new value."))
        else:
            extra = "A modification was not demonstrated by the recorded evidence (no echoed values with differing prior state)."
        if explicit and mod:
            sev, status, conf = "critical", "confirmed", 0.97
        else:
            sev, status, conf = "high", "potential", 0.7 if mod else 0.55
            if not explicit:
                extra += " Missing evidence: explicit authorization policy."
    else:  # delete
        gone = _deleted_later(i, ev, events)
        if gone:
            support.append(gone)
        if explicit and gone:
            sev, status, conf, extra = "critical", "confirmed", 0.9, "A later request shows the object no longer exists."
        else:
            sev, status, conf = "high", "potential", 0.55
            extra = "Deletion was accepted but its effect was not demonstrated or no policy denies it."
    v = _violation("BOLA", action, sev, status, conf, support, base + pol_txt + extra)
    v["owner"] = own["owner"]
    return _c(SEVERITY_TO_RISK[sev], status, "horizontal", v["explanation"], v)


# ----------------------------------------------------------------------------- findings
_ACTION_WORD = {"read": "Read", "write": "Modification", "delete": "Deletion"}


def _title(v, ev):
    if v["vtype"] == "VERTICAL_PRIVILEGE_ESCALATION":
        return {"confirmed": "Non-admin Access to Admin Endpoint"}.get(v["status"], "Possible Non-admin Access to Admin Endpoint")
    noun = (ev["resource_type"] or "object").replace("_", " ").title()
    word = _ACTION_WORD[v["action"]]
    return {"confirmed": f"Unauthorized {noun} {word}", "potential": f"Suspicious {noun} {word}"}.get(
        v["status"], f"Unverified {noun} {word}")


def build_findings(events, classes, ownership):
    groups = {}
    for ev in events:
        v = classes[ev["id"]]["violation"]
        if not v:
            continue
        subject = ev["resource_key"] or ev["endpoint_pattern"]
        key = (ev["actor"], v["vtype"], subject, v["action"])
        g = groups.setdefault(key, {"ev": ev, "v": v, "events": [], "support": set()})
        g["events"].append(ev["id"])
        g["support"].update(v["support"])
        if (SEVERITY_ORDER[v["severity"]], STATUS_ORDER[v["status"]]) > (
                SEVERITY_ORDER[g["v"]["severity"]], STATUS_ORDER[g["v"]["status"]]):
            g["v"] = v
    findings = []
    for (actor, vtype, subject, action), g in groups.items():
        v, ev = g["v"], g["ev"]
        findings.append({
            "type": vtype, "title": _title(v, ev), "severity": v["severity"], "status": v["status"],
            "confidence": v["confidence"], "actor": actor, "resource": subject, "endpoint": ev["endpoint"],
            "action": action, "event_ids": sorted(g["events"]),
            "evidence_event_ids": sorted(set(g["events"]) | g["support"]),
            "explanation": v["explanation"], "impact": v["impact"], "remediation": v["remediation"],
            "owner": v.get("owner"), "source": "rules", "ai_explanation": None,
        })
    # Objects touched by several non-privileged actors with no ownership evidence at all.
    by_res = {}
    for ev in events:
        k = ev["resource_key"]
        own = ownership.get(k) if k else None
        if k and ev["role_kind"] != "admin" and 200 <= ev["status"] < 300 and not (own and own["owner"] and not own["conflict"]):
            by_res.setdefault(k, []).append(ev)
    for k, evs in sorted(by_res.items()):
        actors = list(dict.fromkeys(e["actor"] for e in evs))
        if len(actors) < 2:
            continue
        ids = sorted(e["id"] for e in evs)
        findings.append({
            "type": "UNVERIFIED_SHARED_ACCESS", "title": f"Unverified Shared Access to {resource_label(k)}",
            "severity": "low", "status": "insufficient_evidence", "confidence": 0.3, "actor": actors[1],
            "resource": k, "endpoint": evs[0]["endpoint"], "action": evs[0]["action"], "event_ids": ids,
            "evidence_event_ids": ids,
            "explanation": f"{', '.join(actors)} all received successful responses for {resource_label(k)}, but no response or policy establishes who owns it. Whether this is legitimate cannot be decided.",
            "impact": "Unknown: depends on the intended ownership of the object.",
            "remediation": "Define the intended ownership/permission model for this object type, then re-run the analysis with an explicit policy.",
            "owner": None, "source": "rules", "ai_explanation": None,
        })
        for e in evs:
            classes[e["id"]]["status"] = "insufficient_evidence"
    return findings


def _number(findings):
    findings.sort(key=lambda f: (-SEVERITY_ORDER[f["severity"]], -STATUS_ORDER[f["status"]],
                                 f["source"], f["actor"], str(f["resource"]), f["action"]))
    for n, f in enumerate(findings, 1):
        f["id"] = f"finding_{n:03d}"
    return findings


def _upgrade_classes(classes, findings):
    """Reflect a finding's severity/status onto the per-event classification used for graph colouring, without
    ever downgrading what classify_event already established."""
    for f in findings:
        for eid in f["event_ids"]:
            c = classes.get(eid)
            if not c:
                continue
            risk = SEVERITY_TO_RISK[f["severity"]]
            if RISK_ORDER[risk] > RISK_ORDER[c["risk"]]:
                c["risk"] = risk
            if STATUS_ORDER[f["status"]] > STATUS_ORDER[c["status"]]:
                c["status"] = f["status"]
            if f["status"] != "observed":
                c["reason"] = f["explanation"]


def analyze_rules(raw_events, policy=None):
    policy = normalize_policy(policy)
    admin_actors = (policy or {}).get("admin_actors", [])
    ordered = sorted(enumerate(raw_events), key=lambda p: (p[1].get("ts") or 0, p[0]))
    events = [normalize_event(e, admin_actors) for _, e in ordered]
    ownership = extract_ownership(events, policy)
    identities = (policy or {}).get("identities", {})
    classes = {ev["id"]: classify_event(i, ev, events, ownership, policy, identities) for i, ev in enumerate(events)}

    # Cross-account evidence (needs two accounts) and single-session passive checks (need only one) are both
    # deterministic and always on; the resulting findings' severity/status are reflected back onto the per-event
    # classification so graph edges and the finding list stay consistent.
    leak_findings = build_leak_findings(detect_leaks(events, ownership, identities))
    single_session_findings = passive_rules.run_all(events)
    _upgrade_classes(classes, leak_findings)
    _upgrade_classes(classes, single_session_findings)

    findings = _number(build_findings(events, classes, ownership) + leak_findings + single_session_findings)
    candidates = build_candidates(events, ownership, identities)
    return {"events": events, "classes": classes, "ownership": ownership, "findings": findings, "policy": policy,
            "candidates": candidates}


# ----------------------------------------------------------------------------- AI output validation
_METHOD_PREFIX_RE = re.compile(r"^(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\s+(/\S*)$", re.IGNORECASE)


def validate_ai_output(raw, events, ownership=None):
    """Strictly validate model output against the recorded evidence.
    Returns (accepted_findings, rejection_messages). Nothing the model says is trusted."""
    rejected = []
    if not isinstance(raw, dict) or not isinstance(raw.get("findings"), list):
        return [], ["AI output is not an object with a 'findings' array"]
    index = {e["id"]: e for e in events}
    actors = {e["actor"] for e in events}
    subjects = {e["resource_key"] for e in events if e["resource_key"]} | {e["endpoint_pattern"] for e in events}
    accepted = []
    for n, f in enumerate(raw["findings"][:50]):
        tag = f"AI finding #{n + 1}"
        if not isinstance(f, dict):
            rejected.append(f"{tag}: not an object")
            continue
        try:
            ftype, sev, status = f["type"], f["severity"], f["status"]
            conf = float(f["confidence"])
            actor, resource = slug(f["actor"]), str(f["resource"])
            ids = f["evidence_event_ids"]
            expl, impact, rem, title = (str(f[k]) for k in ("explanation", "impact", "remediation", "title"))
        except (KeyError, TypeError, ValueError):
            rejected.append(f"{tag}: missing or malformed field")
            continue
        # The model is told to use "the literal endpoint pattern" as resource when no specific object id
        # applies, but the per-event evidence it sees only exposes a combined "METHOD /pattern" string (there's
        # no separate bare-pattern field for it to copy) - so it understandably sometimes echoes that whole
        # string back. Strip an accidental method prefix before matching, rather than reject something that's
        # really just a formatting mismatch, not a hallucinated resource.
        method_match = _METHOD_PREFIX_RE.match(resource)
        if resource not in subjects and method_match and method_match.group(2) in subjects:
            resource = method_match.group(2)
        if ftype not in FINDING_TYPES or sev not in SEVERITY_ORDER or status not in STATUSES:
            rejected.append(f"{tag}: unknown type/severity/status")
        elif not 0.0 <= conf <= 1.0:
            rejected.append(f"{tag}: confidence out of range")
        elif not isinstance(ids, list) or not ids or not all(isinstance(i, str) and i in index for i in ids):
            rejected.append(f"{tag}: references event IDs that were not recorded")
        elif actor not in actors:
            rejected.append(f"{tag}: unknown actor '{actor}'")
        elif resource not in subjects:
            rejected.append(f"{tag}: unknown resource '{resource}'")
        elif not any(index[i]["actor"] == actor for i in ids):
            rejected.append(f"{tag}: no cited event was performed by '{actor}'")
        elif not any(index[i]["resource_key"] == resource or index[i]["endpoint_pattern"] == resource for i in ids):
            rejected.append(f"{tag}: no cited event concerns '{resource}'")
        elif ftype in ("BOLA", "IDOR") and ownership and (ownership.get(resource) or {}).get("owner") == actor:
            rejected.append(f"{tag}: actor is the established owner of '{resource}'")
        else:
            accepted.append({"type": ftype, "title": title[:160], "severity": sev, "status": status,
                             "confidence": conf, "actor": actor, "resource": resource,
                             "evidence_event_ids": sorted(set(ids)), "explanation": expl[:1500],
                             "impact": impact[:600], "remediation": rem[:600]})
    return accepted, rejected


def _value_in_event(value_sample, ev):
    """True if value_sample corresponds to a real value recorded for this event. Tries an exact substring match
    on the raw body text first (the common case); if that fails, falls back to comparing against the ALREADY
    PARSED scalar values in the event's JSON (req_json/res_json) - this is tolerant of serialization-only
    differences, such as the stored raw text escaping non-ASCII characters (e.g. Cyrillic) as \\uXXXX sequences
    while the model, reading the evidence package (which is re-serialized with ensure_ascii=False), echoes the
    readable characters back. It stays strict about VALUE equality: a paraphrased, truncated, or invented value
    still fails, since it won't equal any real parsed scalar either."""
    target = value_sample.strip()
    if not target:
        return False
    for body_text, body_json in ((ev.get("req_body"), ev.get("req_json")), (ev.get("res_body"), ev.get("res_json"))):
        if body_text and target in body_text:
            return True
        if body_json is not None:
            for _, v in _walk_scalars(body_json):
                if isinstance(v, (str, int, float)) and not isinstance(v, bool) and str(v).strip() == target:
                    return True
    return False


def validate_ai_candidates(raw, events):
    """Strictly validate LLM-suggested 'objects to test next' that the deterministic build_candidates() missed -
    e.g. an identifier embedded in a JSON body rather than the URL path, or named in a language the fixed
    field-name regex doesn't cover. Each suggestion must cite a real event AND the exact value it points at must
    actually appear in that event's (already-redacted) body - this rejects anything hallucinated. As a second,
    independent safety net on top of the LLM's instructions, a suggestion is also rejected if the value itself
    still matches a secret-shaped pattern (it should already be [REDACTED] by this point; this only guards
    against the model paraphrasing or partially reproducing something it shouldn't)."""
    from .redaction import detect_secret_kinds

    if not isinstance(raw, list):
        return [], ["AI candidate_objects is not a list"] if raw else []
    index = {e["id"]: e for e in events}
    accepted, rejected = [], []
    for n, c in enumerate(raw[:30]):
        tag = f"AI candidate #{n + 1}"
        if not isinstance(c, dict):
            rejected.append(f"{tag}: not an object")
            continue
        try:
            event_id, field = str(c["event_id"]), str(c["field"])[:120]
            value_sample, reason = str(c["value_sample"])[:200], str(c["reason"])[:500]
            resource_type_guess = str(c.get("resource_type_guess", ""))[:60]
        except (KeyError, TypeError):
            rejected.append(f"{tag}: missing or malformed field")
            continue
        ev = index.get(event_id)
        if not ev:
            rejected.append(f"{tag}: references an event id that was not recorded")
        elif not value_sample.strip():
            rejected.append(f"{tag}: empty value")
        elif not _value_in_event(value_sample, ev):
            rejected.append(f"{tag}: the cited value does not appear in that event's recorded body")
        elif detect_secret_kinds(value_sample):
            rejected.append(f"{tag}: the cited value looks like a credential/secret, not an object identifier - dropped")
        else:
            accepted.append({"event_id": event_id, "actor": ev["actor"], "field": field,
                             "value_sample": value_sample, "resource_type_guess": resource_type_guess,
                             "endpoint": ev["endpoint"], "path": ev["path"], "reason": reason})
    return accepted, rejected


def merge_findings(rule_findings, ai_findings):
    """Rules stay authoritative. The AI can add commentary to a MATCHING rule finding (same actor, resource AND
    type - matching on actor+resource alone would risk attaching commentary to an unrelated finding now that the
    AI reviews several finding types) or contribute extra POTENTIAL findings, but can never create a CONFIRMED one."""
    notes = []
    for af in ai_findings:
        match = next((f for f in rule_findings
                      if f["actor"] == af["actor"] and f["resource"] == af["resource"] and f["type"] == af["type"]), None)
        if match:
            match["ai_explanation"] = af["explanation"]
            if af["status"] == "confirmed" and match["status"] != "confirmed":
                notes.append(f"AI claimed CONFIRMED for {af['actor']}/{af['resource']}; rules did not establish it, kept as {match['status']}.")
            continue
        status = "potential" if af["status"] == "confirmed" else af["status"]
        if af["status"] == "confirmed":
            notes.append(f"AI finding for {af['actor']}/{af['resource']} downgraded from confirmed to potential.")
        sev = af["severity"] if SEVERITY_ORDER[af["severity"]] <= SEVERITY_ORDER["high"] else "high"
        rule_findings.append({**af, "status": status, "severity": sev, "confidence": min(af["confidence"], 0.7),
                              "endpoint": None, "action": None, "event_ids": af["evidence_event_ids"],
                              "owner": None, "source": "llm", "ai_explanation": af["explanation"]})
    return _number(rule_findings), notes


# ----------------------------------------------------------------------------- orchestration
def _event_summary(ev, cls):
    cut = lambda s: s if s is None or len(s) <= SAMPLE else s[:SAMPLE] + "…"
    return {"id": ev["id"], "session_id": ev["session_id"], "ts": ev["ts"], "actor": ev["actor"],
            "role": ev["role"], "method": ev["method"], "path": ev["path"], "endpoint": ev["endpoint"],
            "status": ev["status"], "resource": ev["resource_key"], "duration_ms": ev["duration_ms"],
            "req_sample": cut(ev["req_body"]), "res_sample": cut(ev["res_body"]),
            "risk": cls["risk"], "verification": cls["status"], "reason": cls["reason"],
            "finding_id": cls["finding_id"]}


def analyze(raw_events, policy=None, settings=None, use_llm=False, llm_fn=None, synthetic=False, prior_hypotheses=None, diff=None):
    """Full pipeline. Always runs the deterministic rules; optionally asks an LLM for extra review."""
    t0 = time.perf_counter()
    rules = analyze_rules(raw_events, policy)
    events, classes, ownership, findings = rules["events"], rules["classes"], rules["ownership"], rules["findings"]
    ai_candidates, new_hypotheses = [], []
    baseline_ts = max([e["ts"] or 0 for e in events] or [0])
    # A diff (profile.build_snapshot comparison against an earlier recording of the same flow) is the strongest
    # evidence this tool can get: something that behaved differently before is almost certainly a human change.
    # Its unambiguous findings (a new secret, a newly trusted field) need no LLM at all; see diff.py.
    if diff and diff_mod.has_changes(diff):
        findings, _ = merge_findings(findings, diff_mod.deterministic_regression_findings(diff))
    now_ms = int(time.time() * 1000)
    # The ledger of earlier hypotheses is re-evaluated on EVERY analysis, with or without an LLM: verdicts are
    # deterministic. Only proposing NEW root hypotheses, and following up on ones that just resolved, needs the
    # model - and those are two independent LLM calls (see below), so a failure in one never blocks the other.
    prior_ledger = [h for h in (prior_hypotheses or []) if isinstance(h, dict)]
    prior_verdict = {h["id"]: h.get("verdict", "untested") for h in prior_ledger}
    engine = {"mode": "rules", "label": "Rule-based local analysis (no LLM was called)", "llm_used": False,
              "provider": None, "model": None, "warnings": [], "profile": None, "followups_proposed": 0}
    llm_ok = False
    if use_llm:
        from . import llm_engine
        llm_ok, reason = llm_engine.llm_status(settings)
        if not llm_ok:
            engine["warnings"].append(f"External AI skipped, using local rules only: {reason}")
        else:
            try:
                res = llm_engine.run_llm(settings, rules, llm_fn=llm_fn, ledger=prior_ledger, diff=diff)
                findings, notes = merge_findings(findings, res.findings)
                ai_candidates, cand_rejected = validate_ai_candidates(res.raw_candidates, events)
                new_hypotheses, hyp_rejected = hyp.validate_hypotheses(res.raw_hypotheses, events)
                model = settings.anthropic_model if settings.llm_provider == "anthropic" else settings.openai_model
                endpoint = settings.anthropic_base_url if settings.llm_provider == "anthropic" else settings.openai_base_url
                engine.update(mode="rules+llm", llm_used=True, provider=endpoint, model=model, profile=res.info,
                              label=f"Rules + external LLM review ({settings.llm_provider}: {model}); a sanitized site profile (~{res.info.get('estimated_tokens', '?')} tokens, no raw bodies) was sent to {endpoint}")
                engine["warnings"] += res.rejected + notes + cand_rejected + hyp_rejected
            except llm_engine.LLMError as exc:
                engine["warnings"].append(f"External AI call failed, using local rules only: {exc}")

    # First pass: merge any new root hypotheses and evaluate EVERY hypothesis (old and new) against this
    # analysis's events. A brand-new hypothesis can never resolve in the same run (its baseline IS this run's
    # newest event), so "newly resolved" below can only be items that already existed before this call.
    ledger = hyp.evaluate_ledger(hyp.merge_ledger(prior_ledger, new_hypotheses, baseline_ts, now_ms), events)
    newly_resolved = [h for h in ledger if h["id"] in prior_verdict and h["verdict"] in ("supported", "not_reproduced")
                       and prior_verdict[h["id"]] != h["verdict"]]
    if use_llm and llm_ok and newly_resolved:
        try:
            fres = llm_engine.run_followup(settings, rules, newly_resolved, llm_fn=llm_fn)
            followups, fu_rejected = hyp.validate_hypotheses(fres.raw_hypotheses, events,
                                                              resolved_ids={h["id"] for h in newly_resolved})
            engine["followups_proposed"] = len(followups)
            engine["warnings"] += fu_rejected
            # Second pass: fold the new follow-ups in and re-evaluate once more (they start "untested" - no
            # event can postdate a baseline set to this same run's newest event - but this keeps sort order and
            # stats consistent with a single source of truth: evaluate_ledger).
            ledger = hyp.evaluate_ledger(hyp.merge_ledger(ledger, followups, baseline_ts, now_ms), events)
        except llm_engine.LLMError as exc:
            engine["warnings"].append(f"Follow-up hypothesis call failed, earlier hypotheses are still judged locally: {exc}")
    for f in findings:
        for eid in f.get("event_ids", []):
            if eid in classes and classes[eid]["finding_id"] is None:
                classes[eid]["finding_id"] = f["id"]
    graph = gb.build_graph(events, classes, ownership, findings)
    for f in findings:
        f["edge_ids"] = [e["id"] for e in graph["edges"] if f["id"] in e["finding_ids"]]
    open_status = ("potential", "insufficient_evidence")
    stats = {
        "events": len(events), "resources": len({e["resource_key"] for e in events if e["resource_key"]}),
        "actors": len({e["actor"] for e in events}), "roles": len({e["role"] for e in events}),
        "endpoints": len({e["endpoint"] for e in events}), "findings": len(findings),
        "potential": sum(f["status"] in open_status for f in findings),
        "confirmed": sum(f["status"] == "confirmed" for f in findings),
        "leak_findings": sum(f["type"] == "CROSS_ACCOUNT_DATA_LEAK" for f in findings),
        "candidates": len(rules["candidates"]), "ai_candidates": len(ai_candidates),
        "hypotheses": len(ledger), "hypotheses_new": len(new_hypotheses),
        "hypotheses_followups": sum(1 for h in ledger if h.get("parent_id")),
        "hypotheses_followups_new": engine["followups_proposed"],
        "hypotheses_supported": sum(h["verdict"] == "supported" for h in ledger),
        "hypotheses_untested": sum(h["verdict"] == "untested" for h in ledger),
        "findings_by_type": {t: sum(f["type"] == t for f in findings) for t in sorted({f["type"] for f in findings})},
        "duration_ms": int((time.perf_counter() - t0) * 1000),
    }
    return {"engine": engine, "stats": stats, "graph": graph, "findings": findings, "synthetic": synthetic,
            "policy": rules["policy"], "policy_applied": rules["policy"] is not None,
            "ownership": ownership, "candidates": rules["candidates"], "ai_candidates": ai_candidates, "hypotheses": ledger,
            "events": [_event_summary(e, classes[e["id"]]) for e in events[:2000]]}
