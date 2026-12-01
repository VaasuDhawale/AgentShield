"""Pytest fixtures and test environment configuration."""

import os
import sys

# Ensure backend root is on sys.path
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

import pytest
from httpx import ASGITransport, AsyncClient
from app.core.config import EnvironmentType, Settings, settings
from app.core.database import close_database, get_engine
from app.main import create_app
from app.models.base import Base

# Enforce TEST environment profile
settings.ENVIRONMENT = EnvironmentType.TEST


@pytest.fixture
def test_settings() -> Settings:
    """Provides safe test settings."""
    return Settings(
        ENVIRONMENT=EnvironmentType.TEST,
        DEBUG=True,
        POSTGRES_DB="agentshield_test",
        POSTGRES_PASSWORD="test_password_for_unit_testing",
        REDIS_PASSWORD="test_password_for_unit_testing",
        SECRET_KEY="test_secret_key_at_least_32_characters_long_for_tests",
    )


@pytest.fixture(autouse=True)
async def init_test_db():
    """Initializes schema tables on the test database engine."""
    try:
        async with get_engine().begin() as conn:
            await conn.run_sync(Base.metadata.create_all)
        yield
    finally:
        # Disposing the pool releases the in-memory database and its SQLite worker thread.
        await close_database()


@pytest.fixture
def app():
    """Application factory fixture."""
    return create_app()


@pytest.fixture
async def async_client(app):
    """Async HTTP client for testing API endpoints."""
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        yield client
