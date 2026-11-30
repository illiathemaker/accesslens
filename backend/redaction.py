"""Redaction of secrets and minimisation of data. Applied in the extension AND again here."""
import json
import re
from urllib.parse import parse_qsl, urlsplit

REDACTED = "[REDACTED]"

SENSITIVE_KEY_RE = re.compile(
    r"passw(or)?d|pwd|secret|token|api[-_]?key|authorization|auth(?!or)|cookie|session|"
    r"csrf|xsrf|jwt|bearer|credential|private[-_]?key|access[-_]?key|signature|otp|^sid$",
    re.IGNORECASE,
)
SENSITIVE_HEADERS = {
    "authorization", "proxy-authorization", "cookie", "set-cookie", "x-api-key", "x-auth-token",
    "x-csrf-token", "x-xsrf-token", "x-session-id",
}
_JWT_RE = re.compile(r"eyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]*")
_BEARER_RE = re.compile(r"(?i)\b(bearer|basic)\s+[A-Za-z0-9._~+/=-]{8,}")
_SK_RE = re.compile(r"\bsk-[A-Za-z0-9_-]{16,}")
_KV_RE = re.compile(
    r"(?i)\b(passw(?:or)?d|pwd|secret|token|api[_-]?key|session\w*|csrf\w*|xsrf\w*)=([^&\s\"']+)"
)
_EMAIL_RE = re.compile(r"[\w.+-]+@[\w-]+\.[\w.-]+")
_BINARY_CT_RE = re.compile(r"image/|audio/|video/|font/|octet-stream|zip|pdf|multipart/", re.IGNORECASE)
MAX_DEPTH = 12
MAX_LIST = 200


def is_sensitive_key(key) -> bool:
    return bool(SENSITIVE_KEY_RE.search(str(key)))


def scrub_text(text: str) -> str:
    text = _JWT_RE.sub(REDACTED, text)
    text = _BEARER_RE.sub(lambda m: f"{m.group(1)} {REDACTED}", text)
    text = _SK_RE.sub(REDACTED, text)
    return _KV_RE.sub(lambda m: f"{m.group(1)}={REDACTED}", text)


def redact_json(obj, depth: int = 0):
    if depth > MAX_DEPTH:
        return REDACTED
    if isinstance(obj, dict):
        return {k: (REDACTED if is_sensitive_key(k) else redact_json(v, depth + 1)) for k, v in obj.items()}
    if isinstance(obj, list):
        return [redact_json(v, depth + 1) for v in obj[:MAX_LIST]]
    if isinstance(obj, str):
        return scrub_text(obj)
    return obj


def redact_headers(headers):
    if not isinstance(headers, dict):
        return {}
    out = {}
    for k, v in headers.items():
        if str(k).lower() in SENSITIVE_HEADERS or is_sensitive_key(k):
            out[str(k)] = REDACTED
        else:
            out[str(k)] = scrub_text(str(v))[:300]
    return out


def redact_url(url: str) -> str:
    """Drop credentials and fragment, mask sensitive query parameters."""
    try:
        parts = urlsplit(url)
    except ValueError:
        return REDACTED
    netloc = parts.netloc.rsplit("@", 1)[-1]
    pairs = []
    for chunk in parts.query.split("&") if parts.query else []:
        key, sep, value = chunk.partition("=")
        pairs.append(f"{key}={REDACTED}" if sep and is_sensitive_key(key) else scrub_text(chunk))
    out = f"{parts.scheme}://{netloc}{parts.path}" if parts.scheme else parts.path
    return out + ("?" + "&".join(pairs) if pairs else "")


def is_binary_content_type(ct) -> bool:
    return bool(ct and _BINARY_CT_RE.search(ct))


def redact_body_sample(body, content_type=None, max_len: int = 4096):
    """Return a redacted, size-limited sample of a body, or None."""
    if body is None:
        return None
    if is_binary_content_type(content_type):
        return "[binary body omitted]"
    text = body if isinstance(body, str) else json.dumps(body)
    stripped = text.lstrip()
    out = None
    if stripped[:1] in ("{", "["):
        try:
            out = json.dumps(redact_json(json.loads(text)), separators=(",", ":"), ensure_ascii=False)
        except ValueError:
            out = None
    if out is None and content_type and "x-www-form-urlencoded" in content_type.lower():
        pairs = parse_qsl(text, keep_blank_values=True)
        out = "&".join(f"{k}={REDACTED if is_sensitive_key(k) else scrub_text(v)}" for k, v in pairs)
    if out is None:
        out = scrub_text(text)
    return out if len(out) <= max_len else out[:max_len] + "…[truncated]"


def sanitize_event(event: dict, max_len: int = 4096) -> dict:
    """Redact every free-form field of an incoming event."""
    ev = dict(event)
    ev["url"] = redact_url(str(ev.get("url", "")))
    ev["req_body"] = redact_body_sample(ev.get("req_body"), ev.get("req_content_type"), max_len)
    ev["res_body"] = redact_body_sample(ev.get("res_body"), ev.get("res_content_type"), max_len)
    if "headers" in ev:
        ev["headers"] = redact_headers(ev.get("headers"))
    return ev


# ----------------------------------------------------------------------------- secret-kind detection
# Detects THAT a secret-shaped value is present and WHAT KIND it is, without ever capturing the value itself.
# This lets the analyzer report "this response leaked a JWT" as evidence while the actual JWT is never stored,
# logged, or sent anywhere (including to an external LLM). Must be called on the ORIGINAL body text, before
# redact_body_sample() masks it.
_KIND_PATTERNS = (
    ("jwt", _JWT_RE), ("api_key", _SK_RE), ("bearer_or_basic_credential", _BEARER_RE),
    ("password_field", re.compile(r'(?i)"?password"?\s*[:=]\s*"?[^"&\s,}]{3,}')),
    ("token_field", re.compile(r'(?i)"?(?:access_|refresh_|session_|csrf_|xsrf_)?token"?\s*[:=]\s*"?[^"&\s,}]{6,}')),
    ("api_key_field", re.compile(r'(?i)"?api[_-]?key"?\s*[:=]\s*"?[^"&\s,}]{6,}')),
    ("private_key_block", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----")),
    ("aws_access_key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
)


def detect_secret_kinds(text) -> list:
    """Return the distinct kinds of secret-shaped pattern found in text (original, unredacted). Never returns
    the matched substrings."""
    if not text or not isinstance(text, str):
        return []
    return sorted({kind for kind, pattern in _KIND_PATTERNS if pattern.search(text)})


# A small, explicit allow-list of response headers that are safe to capture and useful for configuration checks.
# Deliberately excludes Set-Cookie, Authorization, and anything else that could carry a credential; browsers also
# refuse to expose Set-Cookie to page JavaScript, so it could not be captured even if listed here.
ALLOWED_RESPONSE_HEADERS = {
    "content-security-policy", "x-content-type-options", "x-frame-options", "strict-transport-security",
    "access-control-allow-origin", "access-control-allow-credentials", "referrer-policy",
}


def filter_response_headers(headers) -> dict:
    """Keep only the allow-listed security headers; drop everything else (defense in depth - the extension
    applies the same allow-list before sending, this applies it again server-side)."""
    if not isinstance(headers, dict):
        return {}
    return {k.lower(): str(v)[:300] for k, v in headers.items() if k.lower() in ALLOWED_RESPONSE_HEADERS}


def mask_pii(text, limit: int = 300):
    """Extra minimisation for evidence that leaves the machine (external LLM)."""
    if text is None:
        return None
    text = _EMAIL_RE.sub("[EMAIL]", scrub_text(str(text)))
    return text if len(text) <= limit else text[:limit] + "…"
