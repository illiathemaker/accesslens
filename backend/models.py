"""SQLite schema. Plain SQL via the standard library keeps the MVP dependency-light and fully testable."""

SCHEMA = """
CREATE TABLE IF NOT EXISTS sessions (
    id          TEXT PRIMARY KEY,
    assessment  TEXT NOT NULL,
    role        TEXT NOT NULL,
    actor       TEXT NOT NULL,
    target      TEXT NOT NULL,
    status      TEXT NOT NULL DEFAULT 'recording',
    synthetic   INTEGER NOT NULL DEFAULT 0,
    started_at  INTEGER NOT NULL,
    ended_at    INTEGER,
    event_count INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS events (
    pk           INTEGER PRIMARY KEY AUTOINCREMENT,
    id           TEXT UNIQUE,
    session_id   TEXT NOT NULL REFERENCES sessions(id) ON DELETE CASCADE,
    ts           INTEGER NOT NULL,
    method       TEXT NOT NULL,
    url          TEXT NOT NULL,
    path         TEXT NOT NULL,
    status       INTEGER NOT NULL,
    req_ct       TEXT,
    res_ct       TEXT,
    req_body     TEXT,
    res_body     TEXT,
    duration_ms  INTEGER,
    req_secrets  TEXT,   -- JSON list of secret-pattern KINDS found pre-redaction (never the values themselves)
    res_secrets  TEXT,   -- same, for the response body
    res_headers  TEXT,   -- JSON object of allow-listed security response headers only (see redaction.py)
    role         TEXT NOT NULL,
    actor        TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_events_session ON events(session_id);
CREATE TABLE IF NOT EXISTS analyses (
    id          TEXT PRIMARY KEY,
    created_at  INTEGER NOT NULL,
    assessment  TEXT,
    session_ids TEXT NOT NULL,
    engine      TEXT NOT NULL,
    llm_used    INTEGER NOT NULL DEFAULT 0,
    synthetic   INTEGER NOT NULL DEFAULT 0,
    stats       TEXT NOT NULL,
    result      TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS hypotheses (
    id          TEXT NOT NULL,
    assessment  TEXT NOT NULL,
    payload     TEXT NOT NULL,   -- JSON: the hypothesis, its verifier, baseline_ts and latest verdict
    updated_at  INTEGER NOT NULL,
    PRIMARY KEY (id, assessment)
);
CREATE TABLE IF NOT EXISTS baselines (
    id          TEXT NOT NULL,
    assessment  TEXT NOT NULL,
    label       TEXT NOT NULL,
    snapshot    TEXT NOT NULL,   -- JSON: backend.profile.build_snapshot() output for one recording
    created_at  INTEGER NOT NULL,
    PRIMARY KEY (id, assessment)
);
"""
