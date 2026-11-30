"""Pydantic request/response validation for the REST API."""
from typing import Any, Optional

from pydantic import BaseModel, Field


class SessionCreate(BaseModel):
    assessment: str = Field(min_length=1, max_length=120)
    role: str = Field(min_length=1, max_length=60)
    actor: Optional[str] = Field(default=None, max_length=60)
    target: str = Field(min_length=1, max_length=300)


class EventIn(BaseModel):
    ts: Optional[int] = None
    method: str = Field(min_length=1, max_length=10)
    url: str = Field(min_length=1, max_length=4096)
    status: int = Field(ge=0, le=599)
    req_content_type: Optional[str] = Field(default=None, max_length=200)
    res_content_type: Optional[str] = Field(default=None, max_length=200)
    req_body: Optional[str] = Field(default=None, max_length=20000)
    res_body: Optional[str] = Field(default=None, max_length=20000)
    duration_ms: Optional[int] = Field(default=None, ge=0, le=3_600_000)
    headers: Optional[dict[str, str]] = None
    # A small set of security-relevant response headers (see redaction.ALLOWED_RESPONSE_HEADERS). Anything
    # outside that allow-list is dropped server-side regardless of what's sent here.
    res_headers: Optional[dict[str, str]] = Field(default=None, max_length=10)


class EventBatch(BaseModel):
    events: list[EventIn] = Field(max_length=200)


class LogEvent(EventIn):
    """An event supplied directly to /api/analyze (uploaded logs)."""
    role: str = Field(min_length=1, max_length=60)
    actor: Optional[str] = Field(default=None, max_length=60)


class AnalyzeRequest(BaseModel):
    session_ids: Optional[list[str]] = Field(default=None, max_length=50)
    assessment: Optional[str] = Field(default=None, max_length=120)
    events: Optional[list[LogEvent]] = Field(default=None, max_length=5000)
    policy: Optional[dict[str, Any]] = None
    use_llm: bool = False
    baseline_id: Optional[str] = Field(default=None, max_length=64)  # diff this recording against an earlier one


class SaveBaselineRequest(BaseModel):
    assessment: str = Field(min_length=1, max_length=120)
    label: str = Field(min_length=1, max_length=120)
    session_ids: Optional[list[str]] = Field(default=None, max_length=50)  # default: every session of `assessment`


class Heartbeat(BaseModel):
    version: str = Field(max_length=20)
    recording: bool = False
