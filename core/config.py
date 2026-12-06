"""Environment-driven configuration for VeriFlow Pro."""

from __future__ import annotations

from functools import lru_cache
from pathlib import Path
from typing import List
from urllib.parse import urlparse

from pydantic import Field, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Application settings loaded from environment variables and .env."""

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        case_sensitive=False,
        extra="ignore",
    )

    app_name: str = "VeriFlow Pro"
    app_version: str = "1.0.0"
    app_secret_key: str = Field(default="veriflow-dev-ephemeral-secret-change-in-prod")
    log_level: str = Field(default="INFO")
    host: str = Field(default="0.0.0.0")
    port: int = Field(default=8000, ge=1, le=65535)

    # AI Configuration
    gemini_api_key: str = Field(default="")
    gemini_model: str = Field(default="gemini-2.5-flash")

    # Database Configuration
    database_url: str = Field(default="sqlite+aiosqlite:///./veriflow.db")

    # Execution & Concurrency Limits
    max_concurrent_audits: int = Field(default=3, ge=1, le=20)
    audit_rate_limit_per_minute: int = Field(default=30, ge=1, le=600)
    http_request_timeout_seconds: float = Field(default=5.0, ge=1.0, le=30.0)
    openapi_timeout_seconds: float = Field(default=8.0, ge=1.0, le=30.0)
    max_response_bytes: int = Field(default=1_048_576, ge=1024, le=10_485_760)  # 1 MB
    max_openapi_bytes: int = Field(default=2_097_152, ge=1024, le=10_485_760)   # 2 MB
    max_redirects: int = Field(default=3, ge=0, le=5)
    executor_concurrency: int = Field(default=3, ge=1, le=5)

    # Demo Mode Configuration
    demo_mode: bool = Field(default=True)
    demo_target_url: str = Field(default="http://127.0.0.1:8001")
    demo_openapi_url: str = Field(default="")

    # Storage
    generated_dir: Path = Field(default=Path("generated"))

    @property
    def resolved_demo_openapi_url(self) -> str:
        """Return explicit DEMO_OPENAPI_URL or derive it from DEMO_TARGET_URL."""
        explicit = (self.demo_openapi_url or "").strip()
        if explicit:
            return explicit
        return f"{self.demo_target_url.rstrip('/')}/openapi.json"

    @property
    def resolved_demo_patched_url(self) -> str:
        return f"{self.demo_target_url.rstrip('/')}/patched"

    @property
    def resolved_demo_patched_openapi_url(self) -> str:
        return f"{self.demo_target_url.rstrip('/')}/patched/openapi.json"

    @field_validator("database_url")
    @classmethod
    def normalize_database_url(cls, v: str) -> str:
        """Ensure synchronous sqlite:/// URLs are upgraded to sqlite+aiosqlite:///."""
        if v.startswith("sqlite:///") and not v.startswith("sqlite+aiosqlite:///"):
            return v.replace("sqlite:///", "sqlite+aiosqlite:///", 1)
        if v.startswith("postgres://"):
            return v.replace("postgres://", "postgresql+asyncpg://", 1)
        if v.startswith("postgresql://") and "+asyncpg" not in v:
            return v.replace("postgresql://", "postgresql+asyncpg://", 1)
        return v

    @property
    def has_gemini_key(self) -> bool:
        """Return True if a usable Gemini API key is configured."""
        key = (self.gemini_api_key or "").strip()
        return bool(key) and key != "your-gemini-api-key-here"

    @property
    def demo_allowed_origins(self) -> List[str]:
        """Return normalized scheme+netloc origins allowed exclusively in demo mode."""
        if not self.demo_mode:
            return []
        origins: List[str] = []
        for raw_url in (self.demo_target_url, self.resolved_demo_openapi_url):
            parsed = urlparse(raw_url)
            if parsed.scheme in {"http", "https"} and parsed.netloc:
                origin = f"{parsed.scheme}://{parsed.netloc}".lower()
                if origin not in origins:
                    origins.append(origin)
                # Also allow localhost alias if 127.0.0.1 is configured (and vice versa)
                if parsed.hostname == "127.0.0.1" and parsed.port:
                    alt = f"{parsed.scheme}://localhost:{parsed.port}".lower()
                    if alt not in origins:
                        origins.append(alt)
                elif parsed.hostname == "localhost" and parsed.port:
                    alt = f"{parsed.scheme}://127.0.0.1:{parsed.port}".lower()
                    if alt not in origins:
                        origins.append(alt)
        return origins


def get_settings() -> Settings:
    """Return application settings loaded from environment and .env."""
    return Settings()
