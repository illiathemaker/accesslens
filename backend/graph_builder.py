"""Deterministic normalisation of HTTP events and construction of the access-control graph.

No LLM is involved here: endpoint patterns, resource identity, actors and the graph itself
are derived purely from recorded events.
"""
import json
import re
from urllib.parse import urlsplit

GREEN, YELLOW, ORANGE, RED = "#00FF66", "#FFE600", "#FF6600", "#FF0055"
RISK_ORDER = {"normal": 0, "info": 1, "medium": 2, "high": 3, "critical": 4}
RISK_COLOR = {"normal": GREEN, "info": YELLOW, "medium": ORANGE, "high": ORANGE, "critical": RED}
STATUS_ORDER = {"observed": 0, "insufficient_evidence": 1, "potential": 2, "confirmed": 3}

_ID_RE = re.compile(
    r"^(\d+|[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}"
    r"|[0-9a-fA-F]{16,}|[A-Za-z]{1,4}[-_]\d+)$"
)
_IGNORED_PREFIX = {"api", "v1", "v2", "v3", "v4", "rest"}
_ACTIONS = {"GET": "read", "HEAD": "read", "OPTIONS": "read", "POST": "write", "PUT": "write",
            "PATCH": "write", "DELETE": "delete"}


def slug(value) -> str:
    return re.sub(r"[^a-z0-9]+", "_", str(value).lower()).strip("_") or "unknown"


def singular(word: str) -> str:
    w = word.lower()
    if w.endswith("ies") and len(w) > 4:
        return w[:-3] + "y"
    if w.endswith("sses"):
        return w[:-2]
    if w.endswith("s") and not w.endswith(("ss", "us", "is")) and len(w) > 2:
        return w[:-1]
    return w


def is_id_segment(seg: str) -> bool:
    return bool(_ID_RE.match(seg))


def normalize_path(path: str) -> dict:
    """Return endpoint pattern and resource identity for a URL path."""
    segs = [s for s in path.split("/") if s]
    pattern = "/" + "/".join("{id}" if is_id_segment(s) else s for s in segs)
    id_idx = [i for i, s in enumerate(segs) if is_id_segment(s) and i >= 1]
    resource_type = resource_id = None
    if id_idx:
        i = id_idx[-1]
        resource_type, resource_id = singular(segs[i - 1]), segs[i]
    named = [s for s in segs if not is_id_segment(s) and s.lower() not in _IGNORED_PREFIX]
    collection = singular(named[-1]) if named else None
    return {"pattern": pattern, "resource_type": resource_type, "resource_id": resource_id,
            "collection_type": None if resource_id else collection}


def role_kind(role: str, actor: str, admin_actors=()) -> str:
    if re.search(r"admin", f"{role} {actor}", re.I) or slug(actor) in {slug(a) for a in admin_actors}:
        return "admin"
    if re.search(r"guest|anonymous|unauth", f"{role} {actor}", re.I):
        return "guest"
    return "user"


def _safe_json(text):
    if not text or not isinstance(text, str):
        return None
    t = text.lstrip()
    if t[:1] not in ("{", "["):
        return None
    try:
        return json.loads(text)
    except ValueError:
        return None


def normalize_event(raw: dict, admin_actors=()) -> dict:
    """Attach derived semantic fields to a recorded event."""
    method = str(raw.get("method", "GET")).upper()
    path = raw.get("path") or urlsplit(str(raw.get("url", ""))).path or "/"
    info = normalize_path(path)
    role = str(raw.get("role") or "unknown")
    actor = slug(raw.get("actor") or role)
    rtype, rid = info["resource_type"], info["resource_id"]
    try:
        status = int(raw.get("status") or 0)
    except (TypeError, ValueError):
        status = 0
    return {
        "id": str(raw["id"]), "session_id": raw.get("session_id"), "ts": raw.get("ts") or 0,
        "method": method, "path": path, "endpoint": f"{method} {info['pattern']}",
        "endpoint_pattern": info["pattern"], "status": status, "action": _ACTIONS.get(method, "read"),
        "role": role, "actor": actor, "role_kind": role_kind(role, actor, admin_actors),
        "resource_type": rtype, "resource_id": rid, "collection_type": info["collection_type"],
        "resource_key": f"{rtype}_{rid}" if rtype and rid else None,
        "req_body": raw.get("req_body"), "res_body": raw.get("res_body"),
        "req_json": _safe_json(raw.get("req_body")), "res_json": _safe_json(raw.get("res_body")),
        "duration_ms": raw.get("duration_ms"),
        # Computed once, before redaction, from the ORIGINAL body text (see backend/redaction.py). These carry
        # only the *kind* of secret-looking pattern found (e.g. "jwt"), never the matched value itself.
        "req_secret_kinds": list(raw.get("req_secret_kinds") or []), "res_secret_kinds": list(raw.get("res_secret_kinds") or []),
        # A small allow-listed set of security-relevant response headers (never cookies/auth/secrets - see
        # redaction.ALLOWED_RESPONSE_HEADERS), captured only for same-origin responses.
        "res_headers": dict(raw.get("res_headers") or {}),
    }


def resource_label(key: str) -> str:
    rtype, _, rid = key.rpartition("_")
    return f"{rtype.replace('_', ' ').title()} {rid}"


def _worst(a: str, b: str) -> str:
    return a if RISK_ORDER[a] >= RISK_ORDER[b] else b


def build_graph(events: list, classes: dict, ownership: dict, findings: list) -> dict:
    """Nodes: actors, resources, endpoints. Edges: interactions (coloured by risk),
    ownership evidence and resource-to-endpoint structure."""
    nodes, edges = {}, {}
    finding_by_event = {}
    for f in findings:
        for eid in f.get("event_ids", []):
            finding_by_event.setdefault(eid, set()).add(f["id"])

    def node(nid, kind, label, **extra):
        n = nodes.setdefault(nid, {"id": nid, "kind": kind, "label": label, "risk": "normal",
                                   "event_ids": [], **extra})
        return n

    for ev in events:
        cls = classes[ev["id"]]
        actor_id = f"actor:{ev['actor']}"
        a = node(actor_id, "actor", ev["actor"], role=ev["role"], role_kind=ev["role_kind"])
        ep_id = f"endpoint:{ev['endpoint']}"
        e = node(ep_id, "endpoint", ev["endpoint"])
        if ev["resource_key"]:
            res_id = f"resource:{ev['resource_key']}"
            r = node(res_id, "resource", resource_label(ev["resource_key"]), resource_key=ev["resource_key"],
                     resource_type=ev["resource_type"])
            target, tnode = res_id, r
            sid = f"struct:{res_id}|{ep_id}"
            edges.setdefault(sid, {"id": sid, "kind": "structure", "from": res_id, "to": ep_id,
                                   "label": "exposed via", "risk": "structure", "event_ids": [],
                                   "finding_ids": [], "verification": "observed"})
        else:
            target, tnode = ep_id, e
        eid = f"edge:{ev['actor']}|{target}|{ev['method']}|{ev['status']}"
        ed = edges.setdefault(eid, {
            "id": eid, "kind": "interaction", "from": actor_id, "to": target, "actor": ev["actor"],
            "role": ev["role"], "resource": ev["resource_key"], "endpoint": ev["endpoint"],
            "method": ev["method"], "status": ev["status"], "label": f"{ev['method']} {ev['status']}",
            "risk": "normal", "verification": "observed", "event_ids": [], "finding_ids": [],
            "reasons": [],
        })
        ed["event_ids"].append(ev["id"])
        ed["risk"] = _worst(ed["risk"], cls["risk"])
        if STATUS_ORDER[cls["status"]] > STATUS_ORDER[ed["verification"]]:
            ed["verification"] = cls["status"]
        if cls["reason"] not in ed["reasons"]:
            ed["reasons"].append(cls["reason"])
        ed["finding_ids"] = sorted(set(ed["finding_ids"]) | finding_by_event.get(ev["id"], set()))
        for n in (a, tnode):
            n["risk"] = _worst(n["risk"], cls["risk"])
            n["event_ids"].append(ev["id"])
        if ev["resource_key"]:
            edges[sid]["event_ids"].append(ev["id"])

    for key, own in sorted(ownership.items()):
        res_id, owner_id = f"resource:{key}", f"actor:{own.get('owner')}"
        if own.get("owner") and not own.get("conflict") and res_id in nodes and owner_id in nodes:
            oid = f"owns:{owner_id}|{res_id}"
            edges[oid] = {"id": oid, "kind": "ownership", "from": owner_id, "to": res_id, "label": "owns",
                          "risk": "normal", "event_ids": own["events"], "finding_ids": [],
                          "verification": "observed", "source": own.get("source")}
            nodes[res_id]["owner"] = own["owner"]
    for ed in edges.values():
        ed["color"] = RISK_COLOR.get(ed["risk"], "#475569")
    for n in nodes.values():
        n["color"] = RISK_COLOR[n["risk"]]
        n["event_ids"] = sorted(set(n["event_ids"]))
    for ed in edges.values():
        ed["event_ids"] = sorted(set(ed["event_ids"]))
    return {"nodes": sorted(nodes.values(), key=lambda n: n["id"]),
            "edges": sorted(edges.values(), key=lambda e: e["id"])}
