"""SQLite connection handling."""
import sqlite3
from contextlib import contextmanager

from .config import get_settings
from .models import SCHEMA


def _connect() -> sqlite3.Connection:
    conn = sqlite3.connect(get_settings().db_path, timeout=15, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    conn.execute("PRAGMA journal_mode = WAL")
    return conn


def init_db() -> None:
    conn = _connect()
    try:
        conn.executescript(SCHEMA)
        # Additive, best-effort upgrade for a database created before these columns existed.
        for col in ("req_secrets TEXT", "res_secrets TEXT", "res_headers TEXT"):
            try:
                conn.execute(f"ALTER TABLE events ADD COLUMN {col}")
            except sqlite3.OperationalError:
                pass  # already present
        conn.commit()
    finally:
        conn.close()


@contextmanager
def db():
    """One connection per request/operation; commits on success, rolls back on error."""
    conn = _connect()
    try:
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()
