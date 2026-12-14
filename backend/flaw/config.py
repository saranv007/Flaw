from __future__ import annotations

import base64
import json
import logging
import os
import secrets
from functools import lru_cache
from pathlib import Path
from typing import List

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict

logger = logging.getLogger("flaw.config")


def _load_or_create_local_keys(state_dir: Path) -> tuple[str, str]:
    """Persist randomly generated dev keys with 0600 permissions so restarts stay consistent."""
    state_dir.mkdir(parents=True, exist_ok=True)
    key_file = state_dir / "local_keys.json"
    if key_file.exists():
        try:
            data = json.loads(key_file.read_text(encoding="utf-8"))
            if data.get("secret_key") and data.get("master_key"):
                return data["secret_key"], data["master_key"]
        except Exception:
            logger.warning("Failed reading local key store; regenerating ephemeral keys")

    secret_key = secrets.token_urlsafe(48)
    master_key = base64.urlsafe_b64encode(secrets.token_bytes(32)).decode("ascii")
    tmp_path = state_dir / "local_keys.json.tmp"
    tmp_path.write_text(
        json.dumps({"secret_key": secret_key, "master_key": master_key}, indent=2),
        encoding="utf-8",
    )
    os.chmod(tmp_path, 0o600)
    tmp_path.replace(key_file)
    os.chmod(key_file, 0o600)
    return secret_key, master_key


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    flaw_env: str = Field(default="development", alias="FLAW_ENV")
    app_name: str = Field(default="FLAW", alias="FLAW_APP_NAME")
    host: str = Field(default="127.0.0.1", alias="FLAW_HOST")
    port: int = Field(default=8000, alias="FLAW_PORT")
    cors_origins_raw: str = Field(
        default="http://localhost:5173,http://127.0.0.1:5173,tauri://localhost",
        alias="FLAW_CORS_ORIGINS",
    )

    database_url: str = Field(default="sqlite:///./.flaw/flaw.db", alias="DATABASE_URL")
    redis_url: str = Field(default="", alias="REDIS_URL")

    secret_key: str = Field(default="", alias="FLAW_SECRET_KEY")
    master_key: str = Field(default="", alias="FLAW_MASTER_KEY")
    access_token_expire_minutes: int = Field(default=60 * 12)
    refresh_token_expire_days: int = Field(default=14)

    state_dir: str = Field(default="./.flaw", alias="FLAW_STATE_DIR")
    evidence_dir: str = Field(default="./.flaw/evidence", alias="FLAW_EVIDENCE_DIR")
    max_upload_mb: int = Field(default=25, alias="FLAW_MAX_UPLOAD_MB")
    default_rate_limit_rpm: int = Field(default=120, alias="FLAW_DEFAULT_RATE_LIMIT_RPM")
    worker_concurrency: int = Field(default=4, alias="FLAW_WORKER_CONCURRENCY")
    tool_timeout_seconds: int = Field(default=60, alias="FLAW_TOOL_TIMEOUT_SECONDS")

    github_client_id: str = Field(default="", alias="GITHUB_CLIENT_ID")
    github_client_secret: str = Field(default="", alias="GITHUB_CLIENT_SECRET")
    google_client_id: str = Field(default="", alias="GOOGLE_CLIENT_ID")
    google_client_secret: str = Field(default="", alias="GOOGLE_CLIENT_SECRET")
    oauth_redirect_base: str = Field(default="http://127.0.0.1:8000", alias="OAUTH_REDIRECT_BASE")

    ollama_base_url: str = Field(default="http://127.0.0.1:11434", alias="OLLAMA_BASE_URL")
    n8n_base_url: str = Field(default="", alias="N8N_BASE_URL")
    hackerone_api_base: str = Field(default="https://api.hackerone.com/v1", alias="HACKERONE_API_BASE")

    @property
    def cors_origins(self) -> List[str]:
        return [origin.strip() for origin in self.cors_origins_raw.split(",") if origin.strip()]

    def model_post_init(self, __context: object) -> None:
        state_path = Path(self.state_dir)
        state_path.mkdir(parents=True, exist_ok=True)
        Path(self.evidence_dir).mkdir(parents=True, exist_ok=True)

        if not self.secret_key or not self.master_key:
            if self.flaw_env == "production":
                raise RuntimeError(
                    "FLAW_SECRET_KEY and FLAW_MASTER_KEY must be set explicitly in production."
                )
            sec, mast = _load_or_create_local_keys(state_path)
            if not self.secret_key:
                self.secret_key = sec
            if not self.master_key:
                self.master_key = mast


@lru_cache
def get_settings() -> Settings:
    return Settings()
