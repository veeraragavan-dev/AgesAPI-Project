import base64
import hashlib
import os
import secrets
from functools import lru_cache
from typing import List

from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    app_name: str = "AegisAPI"
    environment: str = "development"
    frontend_origin: str = ""
    cors_origins: str = "http://localhost:5173,http://127.0.0.1:5173"

    # Database
    mongodb_uri: str = "mongodb://localhost:27017"
    mongodb_db: str = "aegisapi_db"

    # JWT & Encryption
    jwt_secret_key: str = ""
    jwt_algorithm: str = "HS256"
    jwt_expire_minutes: int = 1440
    encryption_key: str = ""

    # OWASP ZAP
    zap_enabled: bool = False
    zap_base_url: str = "http://localhost:8080"
    zap_api_key: str = ""

    # Scanner safety
    allow_local_targets: bool = False
    scan_timeout_seconds: float = 12.0
    max_endpoints_per_scan: int = 40

    # AI (backend-only)
    ai_provider: str = "openai_compatible"
    ai_base_url: str = "https://api.openai.com/v1"
    ai_api_key: str = ""
    ai_model: str = "gpt-4o-mini"
    gemini_api_key: str = ""
    gemini_model: str = "gemini-2.0-flash"

    # Reports
    reports_dir: str = "./generated_reports"

    @property
    def cors_origin_list(self) -> List[str]:
        origins: List[str] = []
        raw_values = [*self.cors_origins.split(","), self.frontend_origin]
        for raw in raw_values:
            cleaned = raw.strip().rstrip("/")
            if cleaned and cleaned not in origins:
                origins.append(cleaned)
        return origins

    @property
    def effective_jwt_secret(self) -> str:
        if self.jwt_secret_key and self.jwt_secret_key != "change-me-to-a-strong-random-secret-key":
            return self.jwt_secret_key
        # Derive an ephemeral process secret in dev if not configured
        env_cached = os.environ.get("_AEGIS_EPHEMERAL_JWT_SECRET")
        if not env_cached:
            env_cached = secrets.token_urlsafe(48)
            os.environ["_AEGIS_EPHEMERAL_JWT_SECRET"] = env_cached
        return env_cached

    @property
    def effective_fernet_key(self) -> bytes:
        if self.encryption_key:
            return self.encryption_key.encode("utf-8")
        # Derive deterministic Fernet key from effective JWT secret so stored secrets stay readable during a run
        digest = hashlib.sha256(self.effective_jwt_secret.encode("utf-8")).digest()
        return base64.urlsafe_b64encode(digest)

    @property
    def ai_configured(self) -> bool:
        if self.ai_provider == "gemini":
            return bool(self.gemini_api_key)
        return bool(self.ai_api_key)


@lru_cache
def get_settings() -> Settings:
    return Settings()
