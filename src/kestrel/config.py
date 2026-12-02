"""Runtime settings, read once from environment variables and validated up front."""

from __future__ import annotations

import os
import re
from collections.abc import Mapping
from dataclasses import dataclass, field

from .errors import ConfigError

PROVIDERS = ("heuristic", "ollama", "anthropic")
_SCHEMA_RE = re.compile(r"^[a-z_][a-z0-9_]{0,40}$")
_TRUE = {"1", "true", "yes", "on"}
_FALSE = {"0", "false", "no", "off"}


def _int(env: Mapping[str, str], name: str, default: int, lo: int, hi: int) -> int:
    raw = env.get(name)
    if raw is None or raw == "":
        return default
    try:
        value = int(raw)
    except ValueError as exc:
        raise ConfigError(f"{name} must be an integer, got {raw!r}") from exc
    if not lo <= value <= hi:
        raise ConfigError(f"{name} must be between {lo} and {hi}, got {value}")
    return value


def _bool(env: Mapping[str, str], name: str, default: bool) -> bool:
    raw = env.get(name)
    if raw is None or raw == "":
        return default
    low = raw.strip().lower()
    if low in _TRUE:
        return True
    if low in _FALSE:
        return False
    raise ConfigError(f"{name} must be true or false, got {raw!r}")


@dataclass(frozen=True)
class Settings:
    database_url: str
    db_schema: str | None = None
    pool_max: int = 10
    provider: str = "ollama"
    ollama_url: str = "http://localhost:11434"
    ollama_model: str = "qwen2.5:3b"
    ollama_timeout_s: int = 240
    anthropic_api_key: str = field(default="", repr=False)
    anthropic_model: str = "claude-sonnet-5-5"
    anthropic_base_url: str = "https://api.anthropic.com"
    triage_max_steps: int = 6
    job_max_attempts: int = 3
    job_lease_s: int = 300
    session_ttl_hours: int = 12
    session_idle_minutes: int = 120
    cookie_secure: bool = True
    enable_sim: bool = False
    max_ingest_records: int = 1000
    max_ingest_bytes: int = 5_000_000
    login_max_failures: int = 5
    login_window_minutes: int = 15
    detector_batch: int = 500
    retention_days: int = 30
    log_level: str = "INFO"

    @classmethod
    def from_env(cls, env: Mapping[str, str] | None = None) -> Settings:
        e = os.environ if env is None else env
        url = e.get("KESTREL_DATABASE_URL", "").strip()
        if not url:
            raise ConfigError("KESTREL_DATABASE_URL is required")
        schema = e.get("KESTREL_DB_SCHEMA", "").strip() or None
        if schema is not None and not _SCHEMA_RE.match(schema):
            raise ConfigError("KESTREL_DB_SCHEMA must match [a-z_][a-z0-9_]{0,40}")
        provider = e.get("KESTREL_PROVIDER", "ollama").strip().lower()
        if provider not in PROVIDERS:
            raise ConfigError(f"KESTREL_PROVIDER must be one of {', '.join(PROVIDERS)}")
        api_key = e.get("ANTHROPIC_API_KEY", "").strip()
        if provider == "anthropic" and not api_key:
            raise ConfigError("ANTHROPIC_API_KEY is required when KESTREL_PROVIDER=anthropic")
        level = e.get("KESTREL_LOG_LEVEL", "INFO").strip().upper()
        if level not in {"DEBUG", "INFO", "WARNING", "ERROR"}:
            raise ConfigError("KESTREL_LOG_LEVEL must be DEBUG, INFO, WARNING or ERROR")
        return cls(
            database_url=url,
            db_schema=schema,
            pool_max=_int(e, "KESTREL_POOL_MAX", 10, 2, 100),
            provider=provider,
            ollama_url=e.get("OLLAMA_URL", cls.ollama_url).rstrip("/"),
            ollama_model=e.get("OLLAMA_MODEL", cls.ollama_model),
            ollama_timeout_s=_int(e, "OLLAMA_TIMEOUT_S", 240, 5, 3600),
            anthropic_api_key=api_key,
            anthropic_model=e.get("ANTHROPIC_MODEL", cls.anthropic_model),
            anthropic_base_url=e.get("ANTHROPIC_BASE_URL", cls.anthropic_base_url).rstrip("/"),
            triage_max_steps=_int(e, "KESTREL_TRIAGE_MAX_STEPS", 6, 1, 20),
            job_max_attempts=_int(e, "KESTREL_JOB_MAX_ATTEMPTS", 3, 1, 20),
            job_lease_s=_int(e, "KESTREL_JOB_LEASE_S", 300, 10, 7200),
            session_ttl_hours=_int(e, "KESTREL_SESSION_TTL_HOURS", 12, 1, 168),
            session_idle_minutes=_int(e, "KESTREL_SESSION_IDLE_MINUTES", 120, 5, 1440),
            cookie_secure=_bool(e, "KESTREL_COOKIE_SECURE", True),
            enable_sim=_bool(e, "KESTREL_ENABLE_SIM", False),
            max_ingest_records=_int(e, "KESTREL_MAX_INGEST_RECORDS", 1000, 1, 10_000),
            max_ingest_bytes=_int(e, "KESTREL_MAX_INGEST_BYTES", 5_000_000, 1024, 100_000_000),
            login_max_failures=_int(e, "KESTREL_LOGIN_MAX_FAILURES", 5, 1, 100),
            login_window_minutes=_int(e, "KESTREL_LOGIN_WINDOW_MINUTES", 15, 1, 1440),
            detector_batch=_int(e, "KESTREL_DETECTOR_BATCH", 500, 10, 10_000),
            retention_days=_int(e, "KESTREL_RETENTION_DAYS", 30, 1, 3650),
            log_level=level,
        )
