"""Opt-in checks for the dedicated Phase 16 PostgreSQL and Redis containers."""

import asyncio
import hmac
import importlib
import os
from pathlib import Path
from uuid import uuid4

import pytest
from alembic import command
from alembic.config import Config
from alembic.script import ScriptDirectory
from sqlalchemy import insert, text
from sqlalchemy.engine import URL
from sqlalchemy.exc import DBAPIError
from sqlalchemy.ext.asyncio import AsyncConnection, create_async_engine

from app.auth.rate_limiter import RateLimitExceededError, SlidingWindowRateLimiter
from app.core.config import EnvironmentType, settings
from app.core.exceptions import AgentShieldError
from app.models.agent import Agent
from app.models.tenant import Tenant

pytestmark = pytest.mark.skipif(os.environ.get("AGENTSHIELD_PHASE16_CONTAINER_TESTS") != "1",
                                reason="dedicated Phase 16 PostgreSQL and Redis containers are not enabled")
BACKEND = Path(__file__).resolve().parents[1]


def _engine(role: str, password: str):
    url = URL.create("postgresql+asyncpg", username=role, password=password, host="127.0.0.1", port=55416,
                     database="agentshield_phase16", query={"ssl": "disable"})
    return create_async_engine(url, hide_parameters=True, connect_args={"timeout": 5})


async def _verify_target(connection: AsyncConnection, role: str) -> None:
    database, username = (await connection.execute(text("SELECT current_database(), current_user"))).one()
    if database != "agentshield_phase16" or username != role:
        raise RuntimeError("Unexpected Phase 16 PostgreSQL database or role")
    marker = (await connection.execute(text("SELECT marker FROM phase16_qa.target_marker"))).scalar_one()
    if not hmac.compare_digest(marker, os.environ["PHASE16_INSTANCE_MARKER"]):
        raise RuntimeError("Unverified Phase 16 PostgreSQL instance")


async def test_postgresql_upgrade_head_and_cross_tenant_rls():
    migrator = _engine("agentshield_migrator", os.environ["PHASE16_PG_MIGRATOR_PASSWORD"])
    client = _engine("agentshield_app", os.environ["PHASE16_PG_APP_PASSWORD"])
    config = Config(str(BACKEND / "alembic.ini"))
    config.set_main_option("script_location", str(BACKEND / "migrations"))

    def upgrade(connection) -> None:
        config.attributes["connection"] = connection
        command.upgrade(config, "head")

    try:
        async with migrator.connect() as connection:
            await _verify_target(connection, "agentshield_migrator")
            await connection.rollback()
            await connection.run_sync(upgrade)
            actual = await connection.scalar(text("SELECT version_num FROM alembic_version"))
            assert actual == ScriptDirectory.from_config(config).get_current_head()

        async with client.connect() as connection:
            await _verify_target(connection, "agentshield_app")
            assert await connection.scalar(text("SELECT rolsuper OR rolbypassrls FROM pg_roles WHERE rolname = current_user")) is False
            tenant_a, tenant_b = uuid4(), uuid4()
            agent_a, agent_b = uuid4(), uuid4()
            for tenant, agent in ((tenant_a, agent_a), (tenant_b, agent_b)):
                await connection.execute(insert(Tenant).values(id=tenant, name="Phase 16 fixture", slug=tenant.hex))
                await connection.execute(text("SELECT set_config('app.current_tenant_id', :tenant, true)"), {"tenant": str(tenant)})
                await connection.execute(insert(Agent).values(id=agent, tenant_id=tenant, name="Phase 16 fixture",
                                                               slug=agent.hex, model_name="fixture"))
            assert await connection.scalar(text("SELECT id FROM agents WHERE id = :id"), {"id": agent_b}) == agent_b
            assert await connection.scalar(text("SELECT id FROM agents WHERE id = :id"), {"id": agent_a}) is None
            changed = await connection.execute(text("UPDATE agents SET name = 'Fixture rename' WHERE id = :id"), {"id": agent_a})
            assert changed.rowcount == 0
            with pytest.raises(DBAPIError) as denied:
                async with connection.begin_nested():
                    await connection.execute(insert(Agent).values(id=uuid4(), tenant_id=tenant_a, name="Cross-tenant fixture",
                                                                   slug=uuid4().hex, model_name="fixture"))
            assert denied.value.orig.sqlstate == "42501"
            await connection.rollback()
            assert await connection.scalar(text("SELECT id FROM tenants WHERE id = :id"), {"id": tenant_a}) is None
    finally:
        await client.dispose()
        await migrator.dispose()


async def test_redis_distributed_limit_uses_one_atomic_window(monkeypatch):
    from redis.asyncio import Redis

    postgres = _engine("agentshield_app", os.environ["PHASE16_PG_APP_PASSWORD"])
    try:
        async with postgres.connect() as connection:
            await _verify_target(connection, "agentshield_app")
    finally:
        await postgres.dispose()

    async with Redis(host="127.0.0.1", port=56379, password=os.environ["PHASE16_REDIS_PASSWORD"],
                     socket_connect_timeout=2, socket_timeout=2) as redis:
        assert await redis.ping()

        async def FIXTURE_client():
            return redis

        module = importlib.import_module("app.auth.rate_limiter")
        monkeypatch.setattr(module, "get_redis_client", FIXTURE_client)
        monkeypatch.setattr(settings, "ENVIRONMENT", EnvironmentType.PRODUCTION)
        limiters = (SlidingWindowRateLimiter(), SlidingWindowRateLimiter())
        identity = uuid4().hex
        results = await asyncio.gather(*(limiters[i % 2].check_rate_limit(identity, "phase16", 5, 10)
                                         for i in range(12)), return_exceptions=True)
        assert results.count(True) == 5
        assert sum(isinstance(result, RateLimitExceededError) for result in results) == 7

        async def FIXTURE_outage():
            return None

        monkeypatch.setattr(module, "get_redis_client", FIXTURE_outage)
        with pytest.raises(AgentShieldError) as unavailable:
            await limiters[0].check_rate_limit(identity, "phase16", 5, 10)
        assert unavailable.value.status_code == 503
