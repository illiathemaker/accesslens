"""AccessLens - Passive Access-Control Analyzer. FastAPI application entry point.

Run:  python app.py        (serves the dashboard and API on http://127.0.0.1:8000)
"""
import json
import time
import uuid
from contextlib import asynccontextmanager
from urllib.parse import urlsplit

from fastapi import FastAPI, HTTPException, Query, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.middleware.trustedhost import TrustedHostMiddleware
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles

from backend import __version__, capture
from backend.analyzer import STRICT_OWNERSHIP_TEMPLATE, analyze, analyze_rules
from backend.config import BASE_DIR, get_settings
from backend.database import db, init_db
from backend.llm_engine import llm_status
from backend.redaction import detect_secret_kinds, filter_response_headers, sanitize_event
from backend import diff as diff_mod
from backend.profile import build_snapshot
from backend.schemas import AnalyzeRequest, EventBatch, Heartbeat, SaveBaselineRequest, SessionCreate

EXTENSION = {"last_seen": 0.0, "version": None, "recording": False}
LOCAL_HOSTS = {"127.0.0.1", "localhost"}


@asynccontextmanager
async def lifespan(_: FastAPI):
    init_db()
    yield


app = FastAPI(title="AccessLens", version=__version__, lifespan=lifespan)
app.add_middleware(TrustedHostMiddleware, allowed_hosts=["127.0.0.1", "localhost", "testserver"])
app.add_middleware(CORSMiddleware, allow_origin_regex=r"^chrome-extension://[a-z]{32}$",
                   allow_methods=["GET", "POST"], allow_headers=["Content-Type"])


@app.middleware("http")
async def local_api_guard(request: Request, call_next):
    """Local-only protections: request size cap and rejection of cross-site state changes."""
    length = request.headers.get("content-length")
    if length and length.isdigit() and int(length) > get_settings().max_request_bytes:
        return JSONResponse({"detail": "request body too large"}, status_code=413)
    origin = request.headers.get("origin")
    if request.method not in ("GET", "HEAD", "OPTIONS") and origin:
        parts = urlsplit(origin)
        if not (origin.startswith("chrome-extension://") or parts.hostname in LOCAL_HOSTS):
            return JSONResponse({"detail": "cross-site request rejected"}, status_code=403)
    return await call_next(request)


def _fail(exc: capture.CaptureError):
    raise HTTPException(status_code=exc.status, detail=str(exc))


def _load_ledger(conn, assessment) -> list:
    rows = conn.execute("SELECT payload FROM hypotheses WHERE assessment=?", (assessment,)).fetchall()
    out = []
    for r in rows:
        try:
            out.append(json.loads(r["payload"]))
        except ValueError:
            continue
    return out


def _save_ledger(conn, assessment, ledger) -> None:
    now = int(time.time() * 1000)
    for h in ledger:
        conn.execute("INSERT INTO hypotheses (id, assessment, payload, updated_at) VALUES (?,?,?,?) "
                     "ON CONFLICT(id, assessment) DO UPDATE SET payload=excluded.payload, updated_at=excluded.updated_at",
                     (h["id"], assessment, json.dumps(h), now))


def _snapshot(events) -> dict:
    """build_snapshot() works on NORMALISED events (endpoint pattern, role kind, ...); stored events are raw."""
    return build_snapshot(analyze_rules(events, None)["events"])


def _load_baseline(conn, assessment, baseline_id):
    row = conn.execute("SELECT snapshot FROM baselines WHERE id=? AND assessment=?", (baseline_id, assessment)).fetchone()
    if not row:
        raise HTTPException(404, "baseline not found for this assessment")
    return json.loads(row["snapshot"])


def _store_analysis(conn, result, assessment, session_ids) -> dict:
    aid, created = "ana_" + uuid.uuid4().hex[:10], int(time.time() * 1000)
    result = {"analysis_id": aid, "created_at": created, "assessment": assessment,
              "session_ids": session_ids, **result}
    conn.execute(
        "INSERT INTO analyses (id, created_at, assessment, session_ids, engine, llm_used, synthetic, stats, result) "
        "VALUES (?,?,?,?,?,?,?,?,?)",
        (aid, created, assessment, json.dumps(session_ids), result["engine"]["mode"],
         int(result["engine"]["llm_used"]), int(result["synthetic"]), json.dumps(result["stats"]), json.dumps(result)))
    return result


# ------------------------------------------------------------------ health / config
@app.get("/api/health")
def health():
    return {"status": "ok", "version": __version__, "time": int(time.time() * 1000)}


@app.get("/api/config")
def config():
    s = get_settings()
    usable, reason = llm_status(s)
    model = s.anthropic_model if s.llm_provider == "anthropic" else s.openai_model
    endpoint = s.anthropic_base_url if s.llm_provider == "anthropic" else s.openai_base_url
    key_configured = bool(s.anthropic_api_key if s.llm_provider == "anthropic" else s.openai_api_key)
    return {"version": __version__, "llm": {"provider": s.llm_provider or None, "configured": key_configured,
                                            "external_allowed": s.allow_external_ai, "usable": usable,
                                            "reason": reason, "model": model, "endpoint": endpoint,
                                            "prompt_tokens": s.llm_prompt_tokens, "max_tokens": s.llm_max_tokens}}


@app.get("/api/policy/template")
def policy_template():
    return STRICT_OWNERSHIP_TEMPLATE


@app.post("/api/extension/heartbeat")
def heartbeat(hb: Heartbeat):
    EXTENSION.update(last_seen=time.time(), version=hb.version, recording=hb.recording)
    return {"ok": True}


@app.get("/api/extension/status")
def extension_status():
    age = time.time() - EXTENSION["last_seen"] if EXTENSION["last_seen"] else None
    return {"connected": age is not None and age < 90, "version": EXTENSION["version"],
            "recording": EXTENSION["recording"] and age is not None and age < 90,
            "seconds_since_seen": None if age is None else int(age)}


# ------------------------------------------------------------------ sessions
@app.post("/api/sessions", status_code=201)
def create_session(body: SessionCreate):
    try:
        with db() as conn:
            return capture.create_session(conn, body.assessment, body.role, body.actor, body.target)
    except capture.CaptureError as exc:
        _fail(exc)


@app.get("/api/sessions")
def list_sessions():
    with db() as conn:
        return capture.list_sessions(conn)


@app.get("/api/sessions/{session_id}")
def get_session(session_id: str):
    with db() as conn:
        session = capture.get_session(conn, session_id)
        if not session:
            raise HTTPException(404, "session not found")
        return {**session, "recent_events": capture.recent_events(conn, 100, session_id)}


@app.post("/api/sessions/{session_id}/events")
def post_events(session_id: str, batch: EventBatch):
    s = get_settings()
    try:
        with db() as conn:
            return capture.add_events(conn, session_id, [e.model_dump(exclude_none=True) for e in batch.events],
                                      s.max_batch_events, s.max_session_events, s.max_body_sample)
    except capture.CaptureError as exc:
        _fail(exc)


@app.post("/api/sessions/{session_id}/stop")
def stop_session(session_id: str):
    try:
        with db() as conn:
            return capture.stop_session(conn, session_id)
    except capture.CaptureError as exc:
        _fail(exc)


@app.get("/api/events/recent")
def recent(limit: int = Query(40, ge=1, le=200)):
    with db() as conn:
        return capture.recent_events(conn, limit)


# ------------------------------------------------------------------ analysis
@app.post("/api/analyze")
def analyze_endpoint(req: AnalyzeRequest):
    s = get_settings()
    with db() as conn:
        if req.events:
            events = []
            for n, e in enumerate(req.events, 1):
                raw = e.model_dump(exclude_none=True)
                # Same order as the capture pipeline: detect secret-pattern KINDS and filter headers from the
                # ORIGINAL body before sanitize_event() redacts it - otherwise a real secret would already be
                # masked to [REDACTED] and undetectable.
                req_kinds, res_kinds = detect_secret_kinds(raw.get("req_body")), detect_secret_kinds(raw.get("res_body"))
                res_headers = filter_response_headers(raw.get("res_headers"))
                d = sanitize_event(raw, s.max_body_sample)
                d.update(id=f"log_{n:05d}", session_id="uploaded", ts=d.get("ts") or n,
                         path=urlsplit(d["url"]).path or "/", req_secret_kinds=req_kinds, res_secret_kinds=res_kinds,
                         res_headers=res_headers)
                events.append(d)
            ids, assessment = ["uploaded"], req.assessment or "Uploaded logs"
        else:
            ids = req.session_ids
            if not ids and req.assessment:
                ids = [x["id"] for x in capture.list_sessions(conn) if x["assessment"] == req.assessment]
            if not ids:
                raise HTTPException(400, "provide session_ids, an assessment name with sessions, or events")
            found = [capture.get_session(conn, i) for i in ids]
            if not all(found):
                raise HTTPException(404, "one or more sessions were not found")
            events, assessment = capture.load_events(conn, ids), req.assessment or found[0]["assessment"]
        if not events:
            raise HTTPException(400, "the selected sessions contain no recorded events")
        computed_diff = None
        if req.baseline_id:
            computed_diff = diff_mod.diff_snapshots(_load_baseline(conn, assessment, req.baseline_id), _snapshot(events))
        result = analyze(events, policy=req.policy, settings=s, use_llm=req.use_llm,
                         synthetic=False if req.events else all(x["synthetic"] for x in found),
                         prior_hypotheses=_load_ledger(conn, assessment), diff=computed_diff)
        _save_ledger(conn, assessment, result["hypotheses"])
        return _store_analysis(conn, result, assessment, ids)


@app.post("/api/baselines")
def save_baseline(req: SaveBaselineRequest):
    """Snapshot the current state of a flow (field names/shapes, never values - see profile.build_snapshot) so
    a LATER recording of the same flow can be diffed against it. Typical use: save one right before a deploy,
    record the same flow again afterwards, and run /api/analyze with baseline_id set to that saved id."""
    with db() as conn:
        ids = req.session_ids or [x["id"] for x in capture.list_sessions(conn) if x["assessment"] == req.assessment]
        if not ids:
            raise HTTPException(400, "no sessions found for this assessment")
        events = capture.load_events(conn, ids)
        if not events:
            raise HTTPException(400, "the selected sessions contain no recorded events")
        baseline_id = f"base_{uuid.uuid4().hex[:12]}"
        conn.execute("INSERT INTO baselines (id, assessment, label, snapshot, created_at) VALUES (?,?,?,?,?)",
                     (baseline_id, req.assessment, req.label, json.dumps(_snapshot(events)), int(time.time() * 1000)))
        return {"id": baseline_id, "assessment": req.assessment, "label": req.label, "session_count": len(ids), "event_count": len(events)}


@app.get("/api/baselines")
def list_baselines(assessment: str = Query(..., min_length=1, max_length=120)):
    with db() as conn:
        rows = conn.execute("SELECT id, label, created_at FROM baselines WHERE assessment=? ORDER BY created_at DESC",
                            (assessment,)).fetchall()
        return [dict(r) for r in rows]


@app.delete("/api/baselines/{baseline_id}")
def delete_baseline(baseline_id: str, assessment: str = Query(..., min_length=1, max_length=120)):
    with db() as conn:
        conn.execute("DELETE FROM baselines WHERE id=? AND assessment=?", (baseline_id, assessment))
    return {"ok": True}


@app.get("/api/hypotheses")
def list_hypotheses(assessment: str = Query(..., min_length=1, max_length=120)):
    """The hypothesis ledger of one assessment, with the verdict from the most recent analysis."""
    with db() as conn:
        return _load_ledger(conn, assessment)


@app.delete("/api/hypotheses/{hyp_id}")
def delete_hypothesis(hyp_id: str, assessment: str = Query(..., min_length=1, max_length=120)):
    with db() as conn:
        conn.execute("DELETE FROM hypotheses WHERE id=? AND assessment=?", (hyp_id, assessment))
    return {"ok": True}


@app.get("/api/analyses")
def list_analyses():
    with db() as conn:
        rows = conn.execute("SELECT id, created_at, assessment, session_ids, engine, llm_used, synthetic, stats "
                            "FROM analyses ORDER BY created_at DESC LIMIT 100").fetchall()
    return [{**dict(r), "session_ids": json.loads(r["session_ids"]), "stats": json.loads(r["stats"]),
             "llm_used": bool(r["llm_used"]), "synthetic": bool(r["synthetic"])} for r in rows]


@app.get("/api/analyses/{analysis_id}")
def get_analysis(analysis_id: str):
    with db() as conn:
        row = conn.execute("SELECT result FROM analyses WHERE id=?", (analysis_id,)).fetchone()
    if not row:
        raise HTTPException(404, "analysis not found")
    return json.loads(row["result"])


@app.post("/api/demo/run")
def run_demo(use_llm: bool = Query(False)):
    """Load the deterministic synthetic dataset and analyze it (local rules; add ?use_llm=true to also ask the
    configured LLM for hypotheses - still subject to the same opt-in checks as any analysis)."""
    data = json.loads((BASE_DIR / "samples" / "demo_sessions.json").read_text(encoding="utf-8"))
    s = get_settings()
    with db() as conn:
        conn.execute("DELETE FROM sessions WHERE synthetic=1 AND assessment=?", (data["assessment"],))
        ids = []
        for sess in data["sessions"]:
            capture.create_session(conn, data["assessment"], sess["role"], sess["actor"], data["target"],
                                   synthetic=True, session_id=sess["id"])
            capture.add_events(conn, sess["id"], sess["events"], s.max_batch_events, s.max_session_events,
                               s.max_body_sample, trusted_ids=True)
            ids.append(sess["id"])
        result = analyze(capture.load_events(conn, ids), policy=data["policy"], settings=s, use_llm=use_llm, synthetic=True,
                         prior_hypotheses=_load_ledger(conn, data["assessment"]))
        _save_ledger(conn, data["assessment"], result["hypotheses"])
        return _store_analysis(conn, result, data["assessment"], ids)


# ------------------------------------------------------------------ dashboard
app.mount("/static", StaticFiles(directory=str(BASE_DIR / "static")), name="static")


@app.get("/", include_in_schema=False)
def index():
    return FileResponse(BASE_DIR / "static" / "index.html")


if __name__ == "__main__":
    import uvicorn

    cfg = get_settings()
    uvicorn.run("app:app", host=cfg.host, port=cfg.port, log_level="info")
