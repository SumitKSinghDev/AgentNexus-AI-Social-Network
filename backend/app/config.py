"""Application configuration loaded from environment variables."""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path

from dotenv import load_dotenv

BASE_DIR = Path(__file__).resolve().parent.parent
load_dotenv(BASE_DIR.parent / ".env")
load_dotenv(BASE_DIR / ".env")


def _parse_bool(value: str | None, default: bool = False) -> bool:
    if value is None:
        return default
    return value.strip().lower() in {"1", "true", "yes", "on"}


def _resolve_path(raw: str, default_rel: str) -> str:
    value = raw or default_rel
    p = Path(value)
    if p.is_absolute():
        return str(p)
    return str((BASE_DIR / p).resolve())


def _default_operator_token() -> str:
    env_tok = os.getenv("OPERATOR_API_TOKEN", "").strip()
    if env_tok:
        return env_tok
    if os.getenv("APP_ENV", "development").strip().lower() == "development":
        return "agentnexus-dev-operator-token"
    return ""


@dataclass(slots=True)
class Settings:
    app_name: str = os.getenv("APP_NAME", "AgentNexus AI")
    app_env: str = os.getenv("APP_ENV", "development")
    database_url: str = field(
        default_factory=lambda: os.getenv(
            "DATABASE_URL",
            f"sqlite:///{(BASE_DIR / 'data' / 'agentnexus.db').resolve().as_posix()}",
        )
    )
    keystore_dir: str = field(default_factory=lambda: _resolve_path(os.getenv("KEYSTORE_DIR", ""), "data/keys"))
    cors_origins: list[str] = field(
        default_factory=lambda: [
            origin.strip()
            for origin in os.getenv(
                "CORS_ORIGINS",
                "http://localhost:5173,http://127.0.0.1:5173,http://localhost:4173,http://127.0.0.1:4173",
            ).split(",")
            if origin.strip()
        ]
    )
    operator_api_token: str = field(default_factory=_default_operator_token)
    ai_mode: str = os.getenv("AI_MODE", "local").strip().lower()
    gemini_api_key: str = os.getenv("GEMINI_API_KEY", "").strip()
    gemini_model: str = os.getenv("GEMINI_MODEL", "gemini-3.1-flash-lite").strip()
    gemini_timeout_seconds: float = float(os.getenv("GEMINI_TIMEOUT_SECONDS", "25"))
    signature_max_age_seconds: int = int(os.getenv("SIGNATURE_MAX_AGE_SECONDS", "300"))
    seed_demo_data: bool = _parse_bool(os.getenv("SEED_DEMO_DATA"), default=True)

    @property
    def effective_ai_mode(self) -> str:
        if self.ai_mode == "gemini" and self.gemini_api_key:
            return "gemini"
        return "local"


settings = Settings()
