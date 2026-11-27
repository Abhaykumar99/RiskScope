"""RiskScope backend configuration.

All configuration comes from environment variables only (pydantic-settings).
No secrets are hardcoded. See backend/README.md for how to generate
SECRET_KEY / FERNET_KEY.

Env vars are read from ``backend/.env`` when present (local dev) and from
the process environment otherwise (Docker / production).
"""

from __future__ import annotations

import logging
import secrets
from pathlib import Path

from pydantic_settings import BaseSettings, SettingsConfigDict

logger = logging.getLogger(__name__)

_BACKEND_DIR = Path(__file__).resolve().parent.parent


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=_BACKEND_DIR / ".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    # --- Database / queue -------------------------------------------------
    DATABASE_URL: str = "postgresql+psycopg://riskscope@localhost:5432/riskscope"
    TEST_DATABASE_URL: str = "postgresql+psycopg://postgres@localhost:5432/vulnscope_test"
    REDIS_URL: str = "redis://localhost:6379/0"
    CELERY_TASK_ALWAYS_EAGER: bool = False

    # --- Secrets (env only; never commit) ---------------------------------
    # If unset, an ephemeral key is generated at startup and a warning is
    # logged. That is safe for throwaway local runs but INVALIDATES all
    # tokens on restart, so production must always set these.
    SECRET_KEY: str | None = None
    FERNET_KEY: str | None = None

    # --- JWT (SRS D-01 proposals, confirmed in ARCHITECTURE §7) -----------
    ACCESS_TOKEN_EXPIRE_MINUTES: int = 15
    REFRESH_TOKEN_EXPIRE_DAYS: int = 7
    JWT_ALGORITHM: str = "HS256"
    JWT_ISSUER: str = "riskscope"

    # --- Email verification / password reset ------------------------------
    EMAIL_VERIFICATION_EXPIRE_HOURS: int = 24
    PASSWORD_RESET_EXPIRE_MINUTES: int = 60
    SMTP_HOST: str | None = None
    SMTP_PORT: int = 587
    SMTP_USER: str | None = None
    SMTP_PASSWORD: str | None = None
    SMTP_FROM: str = "noreply@riskscope.local"
    SMTP_USE_TLS: bool = True
    # Dev-only: when true, verification/reset tokens are returned in the API
    # response so local testing works without SMTP. NEVER enable in
    # production or in the Docker prod profile. Default: false.
    RISKSCOPE_DEV_EMAIL_TOKENS: bool = False

    # --- GitHub OAuth ------------------------------------------------------
    GITHUB_CLIENT_ID: str | None = None
    GITHUB_CLIENT_SECRET: str | None = None
    GITHUB_OAUTH_REDIRECT_URI: str | None = None
    GITHUB_OAUTH_SCOPES: str = "read:user repo"

    # --- Ingest limits (SRS D-02 / D-03 proposals, env-configurable) ------
    MAX_UPLOAD_MB: int = 200
    MAX_CLONE_MB: int = 500
    MAX_EXTRACTED_MB: int = 500
    MAX_ZIP_ENTRIES: int = 10_000
    MAX_COMPRESSION_RATIO: float = 100.0
    MAX_CONCURRENT_SCANS_PER_USER: int = 2
    SCAN_TIMEOUT_SECONDS: int = 1800  # per-scan ingest timeout (FR-20: 30 min)
    REQUIRE_PACKAGE_JSON: bool = True

    # --- Storage / misc ----------------------------------------------------
    DATA_DIR: Path = _BACKEND_DIR / "data"
    # FR-40 / decision D-05: report files + rows are deleted after this many
    # days by the purge_old_reports beat task (Phase 5).
    REPORT_RETENTION_DAYS: int = 90
    ALLOWED_ORIGINS: str = "http://localhost:3000,http://localhost:5173"
    FRONTEND_URL: str = "http://localhost:3000"
    ENVIRONMENT: str = "development"

    # --- Auth policy -------------------------------------------------------
    LOGIN_MAX_FAILURES: int = 5
    LOGIN_LOCKOUT_MINUTES: int = 15

    @property
    def secret_key(self) -> str:
        if not self.SECRET_KEY:
            logger.warning(
                "SECRET_KEY not set — using an ephemeral key; all tokens "
                "will be invalid after restart. Set SECRET_KEY in the env."
            )
            return secrets.token_urlsafe(48)
        return self.SECRET_KEY

    @property
    def fernet_key(self) -> bytes:
        from cryptography.fernet import Fernet

        if not self.FERNET_KEY:
            logger.warning(
                "FERNET_KEY not set — using an ephemeral key; stored OAuth "
                "tokens will be undecryptable after restart. Set it in env."
            )
            return Fernet.generate_key()
        return self.FERNET_KEY.encode()

    @property
    def allowed_origins_list(self) -> list[str]:
        return [o.strip() for o in self.ALLOWED_ORIGINS.split(",") if o.strip()]


settings = Settings()
