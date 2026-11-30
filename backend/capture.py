"""Session and event persistence. Every incoming event is re-redacted and validated here."""
import time
import uuid
from urllib.parse import urlsplit

import json

from .graph_builder import slug
from .redaction import detect_secret_kinds, filter_response_headers, sanitize_event

METHODS = {"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"}


class CaptureError(ValueError):
    """Raised for invalid capture requests (mapped to HTTP 4xx by the API layer)."""

    def __init__(self, message, status=400):
        super().__init__(message)
        self.status = status


def _now_ms() -> int:
    return int(time.time() * 1000)


def _origin(url: str) -> str:
    p = urlsplit(url)
    return f"{p.scheme}://{p.netloc}".lower() if p.scheme and p.netloc else ""


def session_row(row) -> dict:
    d = dict(row)
    d["synthetic"] = bool(d["synthetic"])
    return d


def create_session(conn, assessment, role, actor, target, synthetic=False, session_id=None) -> dict:
    origin = _origin(target)
    if not origin:
        raise CaptureError("target must be an absolute http(s) origin, e.g. http://127.0.0.1:8001")
    sid = session_id or "sess_" + uuid.uuid4().hex[:12]
    conn.execute(
        "INSERT INTO sessions (id, assessment, role, actor, target, status, synthetic, started_at) "
        "VALUES (?,?,?,?,?,?,?,?)",
        (sid, assessment.strip(), role.strip(), slug(actor or role), origin,
         "completed" if synthetic else "recording", int(synthetic), _now_ms()))
    return get_session(conn, sid)


def get_session(conn, sid):
    row = conn.execute("SELECT * FROM sessions WHERE id=?", (sid,)).fetchone()
    return session_row(row) if row else None


def list_sessions(conn) -> list:
    rows = conn.execute("SELECT * FROM sessions ORDER BY started_at DESC").fetchall()
    return [session_row(r) for r in rows]


def add_events(conn, sid, events, max_batch, max_session, max_sample, trusted_ids=False) -> dict:
    """Store events for a recording session. Events outside the session's approved origin are dropped."""
    session = get_session(conn, sid)
    if not session:
        raise CaptureError("session not found", 404)
    if session["status"] != "recording" and not trusted_ids:
        raise CaptureError("session is not recording", 409)
    if len(events) > max_batch and not trusted_ids:
        raise CaptureError(f"batch exceeds {max_batch} events", 413)
    if session["event_count"] + len(events) > max_session and not trusted_ids:
        raise CaptureError(f"session event limit ({max_session}) reached", 413)
    accepted = rejected = 0
    for raw in events:
        # Detect secret-shaped PATTERNS (never the values) and filter headers BEFORE redaction touches the body -
        # by the time sanitize_event() runs, a real secret is already masked to [REDACTED] and undetectable.
        req_kinds = detect_secret_kinds(raw.get("req_body"))
        res_kinds = detect_secret_kinds(raw.get("res_body"))
        res_headers = filter_response_headers(raw.get("res_headers"))
        ev = sanitize_event(dict(raw), max_sample)
        method = str(ev.get("method", "")).upper()
        origin = _origin(ev["url"])
        if method not in METHODS or (origin and origin != session["target"]):
            rejected += 1
            continue
        cur = conn.execute(
            "INSERT INTO events (id, session_id, ts, method, url, path, status, req_ct, res_ct, req_body, "
            "res_body, duration_ms, req_secrets, res_secrets, res_headers, role, actor) "
            "VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (raw.get("id") if trusted_ids else None, sid, int(ev.get("ts") or _now_ms()), method, ev["url"],
             urlsplit(ev["url"]).path or "/", int(ev.get("status") or 0), ev.get("req_content_type"),
             ev.get("res_content_type"), ev.get("req_body"), ev.get("res_body"), ev.get("duration_ms"),
             json.dumps(req_kinds), json.dumps(res_kinds), json.dumps(res_headers),
             session["role"], session["actor"]))
        if not trusted_ids:
            conn.execute("UPDATE events SET id=? WHERE pk=?", (f"event_{cur.lastrowid:05d}", cur.lastrowid))
        accepted += 1
    conn.execute("UPDATE sessions SET event_count = event_count + ? WHERE id=?", (accepted, sid))
    return {"accepted": accepted, "rejected": rejected}


def stop_session(conn, sid) -> dict:
    session = get_session(conn, sid)
    if not session:
        raise CaptureError("session not found", 404)
    if session["status"] == "recording":
        conn.execute("UPDATE sessions SET status='completed', ended_at=? WHERE id=?", (_now_ms(), sid))
    return get_session(conn, sid)


def load_events(conn, session_ids) -> list:
    if not session_ids:
        return []
    marks = ",".join("?" * len(session_ids))
    rows = conn.execute(f"SELECT * FROM events WHERE session_id IN ({marks}) ORDER BY ts, pk", list(session_ids)).fetchall()
    out = []
    for r in rows:
        d = dict(r)
        out.append({"id": d["id"], "session_id": d["session_id"], "ts": d["ts"], "method": d["method"], "url": d["url"],
                    "path": d["path"], "status": d["status"], "req_body": d["req_body"], "res_body": d["res_body"],
                    "duration_ms": d["duration_ms"], "role": d["role"], "actor": d["actor"],
                    "req_secret_kinds": json.loads(d["req_secrets"]) if d.get("req_secrets") else [],
                    "res_secret_kinds": json.loads(d["res_secrets"]) if d.get("res_secrets") else [],
                    "res_headers": json.loads(d["res_headers"]) if d.get("res_headers") else {}})
    return out


def recent_events(conn, limit=50, session_id=None) -> list:
    sql, args = "SELECT id, session_id, ts, method, path, status, role, actor, duration_ms FROM events", []
    if session_id:
        sql += " WHERE session_id=?"
        args.append(session_id)
    rows = conn.execute(sql + " ORDER BY pk DESC LIMIT ?", args + [limit]).fetchall()
    return [dict(r) for r in rows]
