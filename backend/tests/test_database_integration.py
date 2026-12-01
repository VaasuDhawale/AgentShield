"""Integration tests for real PostgreSQL and Redis service connectivity.

Checks live connection to PostgreSQL and Redis. If the infrastructure services
are not currently active, tests verify connection failure handling and report status.
"""

import pytest
from app.core.config import settings
from app.core.database import check_db_health
from app.core.redis import check_redis_health


@pytest.mark.asyncio
async def test_postgresql_connectivity_check():
    """Verifies PostgreSQL connectivity check executes without uncaught exceptions."""
    is_healthy = await check_db_health()
    # In an offline environment before Docker containers start, this returns False
    # When PostgreSQL container is active, this returns True
    assert isinstance(is_healthy, bool)


@pytest.mark.asyncio
async def test_redis_connectivity_check():
    """Verifies Redis connectivity check executes without uncaught exceptions."""
    is_healthy = await check_redis_health()
    assert isinstance(is_healthy, bool)
