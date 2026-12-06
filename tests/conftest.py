"""Shared pytest fixtures for isolated DB, settings, and mock transports."""

from __future__ import annotations

import socket
from pathlib import Path
from typing import Any, List

import pytest

from core.config import Settings
from core.database import DatabaseManager


def fake_public_dns_resolver(hostname: str, port: int, type: int = socket.SOCK_STREAM) -> List[Any]:
    """Deterministic public IP DNS stub for unit tests (93.184.216.34)."""
    return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", port))]


@pytest.fixture
def test_settings(tmp_path: Path) -> Settings:
    return Settings(
        gemini_api_key="",  # Tests default to deterministic mode unless explicitly testing Gemini parsing
        database_url=f"sqlite+aiosqlite:///{(tmp_path / 'test_veriflow.db').as_posix()}",
        generated_dir=tmp_path / "generated",
        demo_mode=True,
        demo_target_url="http://127.0.0.1:8001",
        demo_openapi_url="http://127.0.0.1:8001/openapi.json",
        max_concurrent_audits=3,
        audit_rate_limit_per_minute=50,
    )


@pytest.fixture
async def test_db(test_settings: Settings) -> DatabaseManager:
    db = DatabaseManager(test_settings.database_url)
    await db.create_tables()
    yield db
    await db.dispose()
