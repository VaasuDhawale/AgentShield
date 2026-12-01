"""Unit tests for Pydantic application settings and fail-closed validation."""

import pytest
from pydantic import ValidationError
from app.core.config import EnvironmentType, Settings


def test_default_development_settings():
    """Tests that development settings initialize with valid defaults."""
    s = Settings(ENVIRONMENT=EnvironmentType.DEVELOPMENT)
    assert s.APP_NAME == "AgentShield"
    assert s.ENVIRONMENT == EnvironmentType.DEVELOPMENT
    assert s.POSTGRES_PORT == 5432
    assert "postgresql+asyncpg://" in s.async_database_url
    assert "redis://" in s.redis_url


def test_worker_settings_accept_bounded_postgres_pool(monkeypatch):
    monkeypatch.setenv("POSTGRES_POOL_SIZE", "2")
    monkeypatch.setenv("POSTGRES_MAX_OVERFLOW", "0")
    settings = Settings(ENVIRONMENT=EnvironmentType.DEVELOPMENT)
    assert (settings.POSTGRES_POOL_SIZE, settings.POSTGRES_MAX_OVERFLOW) == (2, 0)

    monkeypatch.setenv("POSTGRES_POOL_SIZE", "0")
    with pytest.raises(ValidationError, match="POSTGRES_POOL_SIZE"):
        Settings(ENVIRONMENT=EnvironmentType.DEVELOPMENT)


def test_production_rejects_insecure_secret_key():
    """Tests Rule R-08 & Fail-Closed: Production rejects default/insecure SECRET_KEY."""
    with pytest.raises(ValidationError) as exc_info:
        Settings(
            ENVIRONMENT=EnvironmentType.PRODUCTION,
            SECRET_KEY="0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
            POSTGRES_PASSWORD="SuperSecureProductionPassword123!",
            REDIS_PASSWORD="SuperSecureRedisPassword123!",
            DEBUG=False,
        )
    assert "Insecure default SECRET_KEY" in str(exc_info.value)


def test_production_rejects_insecure_db_password():
    """Tests Rule R-08 & Fail-Closed: Production rejects placeholder DB password."""
    with pytest.raises(ValidationError) as exc_info:
        Settings(
            ENVIRONMENT=EnvironmentType.PRODUCTION,
            SECRET_KEY="a" * 64,
            POSTGRES_PASSWORD="CHANGE_ME_DEV_PASSWORD",
            REDIS_PASSWORD="SuperSecureRedisPassword123!",
            DEBUG=False,
        )
    assert "Insecure POSTGRES_PASSWORD" in str(exc_info.value)


def test_production_rejects_debug_mode():
    """Tests Fail-Closed: Production rejects DEBUG=True."""
    with pytest.raises(ValidationError) as exc_info:
        Settings(
            ENVIRONMENT=EnvironmentType.PRODUCTION,
            SECRET_KEY="a" * 64,
            POSTGRES_PASSWORD="SuperSecureProductionPassword123!",
            REDIS_PASSWORD="SuperSecureRedisPassword123!",
            DEBUG=True,
        )
    assert "DEBUG must be False in production" in str(exc_info.value)


def test_invalid_log_level():
    """Tests validation of LOG_LEVEL choices."""
    with pytest.raises(ValidationError):
        Settings(LOG_LEVEL="INVALID_LEVEL")
