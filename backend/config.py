"""Runtime configuration, read from environment variables (and an optional .env file)."""
import os
from dataclasses import dataclass
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent


def _load_dotenv() -> None:
    env_file = BASE_DIR / ".env"
    if not env_file.is_file():
        return
    for line in env_file.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, _, value = line.partition("=")
        os.environ.setdefault(key.strip(), value.strip().strip('"').strip("'"))


def _env(name: str, default: str = "") -> str:
    """ACCESSLENS_<name>, falling back to the legacy GRAPHSEC_<name> so an existing .env keeps working."""
    value = os.environ.get(f"ACCESSLENS_{name}")
    if value is None:
        value = os.environ.get(f"GRAPHSEC_{name}", default)
    return value


def _bool(name: str, default: bool) -> bool:
    return _env(name, str(default)).strip().lower() in ("1", "true", "yes", "on")


def _default_db_path() -> str:
    """accesslens.db; an existing legacy graphsec.db is reused so recorded sessions are not lost."""
    new, old = BASE_DIR / "accesslens.db", BASE_DIR / "graphsec.db"
    return str(old if old.is_file() and not new.is_file() else new)


@dataclass(frozen=True)
class Settings:
    db_path: str
    host: str
    port: int
    llm_provider: str  # "openai", "anthropic", or "" (none configured)
    openai_api_key: str
    openai_base_url: str
    openai_model: str
    anthropic_api_key: str
    anthropic_base_url: str
    anthropic_model: str
    allow_external_ai: bool
    llm_timeout: int = 60
    llm_max_events: int = 150
    # Sized for a free 8k tokens-per-minute tier (Groq counts prompt + max_tokens): ~2k fixed prompt/schema +
    # llm_prompt_tokens of evidence + llm_max_tokens of answer must stay under the provider's limit. On a paid
    # tier raise both (e.g. ACCESSLENS_LLM_PROMPT_TOKENS=20000, ACCESSLENS_LLM_MAX_TOKENS=8192) for a richer profile.
    # If a provider still answers 413/429 "Limit N, Requested M", the request is shrunk to fit and retried once.
    llm_max_tokens: int = 3000
    llm_prompt_tokens: int = 2800
    llm_reasoning_effort: str = ""  # "", "low"/"medium"/"high", or "none"; "" = low for gpt-oss models, else omitted
    max_batch_events: int = 200
    max_session_events: int = 5000
    max_body_sample: int = 4096
    max_request_bytes: int = 2_000_000


def _detect_provider(openai_key: str, anthropic_key: str) -> str:
    forced = os.environ.get("LLM_PROVIDER", "").strip().lower()
    if forced in ("openai", "anthropic"):
        return forced
    if anthropic_key:
        return "anthropic"
    if openai_key:
        return "openai"
    return ""


def get_settings() -> Settings:
    """Settings are re-read on every call so tests can override the environment."""
    _load_dotenv()
    openai_key = os.environ.get("OPENAI_API_KEY", "").strip()
    anthropic_key = os.environ.get("ANTHROPIC_API_KEY", "").strip()
    return Settings(
        db_path=_env("DB_PATH", _default_db_path()),
        host=_env("HOST", "127.0.0.1"),
        port=int(_env("PORT", "8000")),
        llm_provider=_detect_provider(openai_key, anthropic_key),
        openai_api_key=openai_key,
        openai_base_url=os.environ.get("OPENAI_BASE_URL", "https://api.openai.com/v1").rstrip("/"),
        openai_model=os.environ.get("OPENAI_MODEL", "gpt-4o-mini"),
        anthropic_api_key=anthropic_key,
        anthropic_base_url=os.environ.get("ANTHROPIC_BASE_URL", "https://api.anthropic.com/v1").rstrip("/"),
        anthropic_model=os.environ.get("ANTHROPIC_MODEL", "claude-sonnet-4-5"),
        allow_external_ai=_bool("ALLOW_EXTERNAL_AI", False),
        llm_max_tokens=int(_env("LLM_MAX_TOKENS", "3000")),
        llm_prompt_tokens=int(_env("LLM_PROMPT_TOKENS", "2800")),
        llm_reasoning_effort=_env("LLM_REASONING_EFFORT", "").strip().lower(),
    )
