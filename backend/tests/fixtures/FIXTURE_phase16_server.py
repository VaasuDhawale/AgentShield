"""Run the real ASGI routes over loopback with disposable, synthetic QA data."""

import os
import secrets
from collections import Counter
from contextlib import asynccontextmanager
from pathlib import Path
from sqlite3 import Error as SQLiteError
from tempfile import TemporaryDirectory

import uvicorn
from sqlalchemy import event
from sqlalchemy.engine import ExceptionContext
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

from app.auth.crypto import hash_agent_secret
from app.auth.oidc import ExchangedTokens, OIDCError, VerifiedIdentity, oidc_client
from app.auth.roles import HumanRole
from app.core import database
from app.core.config import EnvironmentType, settings
from app.main import create_app
from app.models.agent import Agent, AgentCredential
from app.models.base import Base
from app.models.tenant import Membership, Role, Tenant, User

FIXTURE_CALLBACK = "http://127.0.0.1:3000/auth/callback"
FIXTURE_ACCOUNTS = {"admin": HumanRole.TENANT_ADMIN, **{f"viewer-{i}": HumanRole.VIEWER for i in range(4)}}
FIXTURE_AGENT_SECRETS = tuple(secrets.token_urlsafe(24) for _ in range(4))
FIXTURE_PORT = 8000


async def FIXTURE_exchange(code: str, redirect_uri: str, verifier: str) -> ExchangedTokens:
    account = code.removeprefix("fixture-phase16-")
    if code != f"fixture-phase16-{account}" or account not in FIXTURE_ACCOUNTS:
        raise OIDCError("Unknown synthetic account")
    if redirect_uri != FIXTURE_CALLBACK or len(verifier) < 43:
        raise OIDCError("Invalid fixture callback")
    return ExchangedTokens(access_token=code, expires_in=900)


async def FIXTURE_identity(access_token: str) -> VerifiedIdentity:
    name = access_token.removeprefix("fixture-phase16-")
    if name not in FIXTURE_ACCOUNTS:
        raise OIDCError("Unknown synthetic token")
    return VerifiedIdentity(sub=access_token, email=f"{name}@phase16.example.invalid", email_verified=True,
                            name=f"Phase 16 {name}")


async def _seed(engine) -> None:
    async with engine.connect() as connection:
        mode = await connection.exec_driver_sql("PRAGMA journal_mode=WAL")
        if mode.scalar_one() != "wal":
            raise RuntimeError("SQLite fixture requires WAL for the concurrent workload")
    async with engine.begin() as connection:
        await connection.run_sync(Base.metadata.create_all)
    sessions = database.get_session_factory()
    async with sessions.begin() as db:
        tenant = Tenant(name="Phase 16 QA", slug="fixture-phase16")
        roles = {role: Role(name=role.value, is_system=True) for role in set(FIXTURE_ACCOUNTS.values())}
        users = {name: User(email=f"{name}@phase16.example.invalid", full_name=f"Phase 16 {name}",
                            external_id=f"fixture-phase16-{name}") for name in FIXTURE_ACCOUNTS}
        db.add_all([tenant, *roles.values(), *users.values()])
        await db.flush()
        db.add_all(Membership(tenant_id=tenant.id, user_id=users[name].id, role_id=roles[role].id)
                   for name, role in FIXTURE_ACCOUNTS.items())
        for index, secret in enumerate(FIXTURE_AGENT_SECRETS):
            agent = Agent(tenant_id=tenant.id, name=f"Fixture agent {index}", slug=f"fixture-agent-{index}",
                          model_name="fixture-local")
            db.add(agent)
            await db.flush()
            db.add(AgentCredential(tenant_id=tenant.id, agent_id=agent.id, name="Fixture event writer",
                                   prefix=f"ash_live_phase16qa{index}", key_hash=hash_agent_secret(secret),
                                   scopes=["executions:log", "tools:read"]))


def create_fixture_app(*, database_errors: Counter[str] | None = None):
    if os.environ.get("ENVIRONMENT") != "test" or settings.ENVIRONMENT != EnvironmentType.TEST:
        raise SystemExit("This fixture requires ENVIRONMENT=test")
    settings.OBSERVABILITY_METRICS_ENABLED = True
    settings.OTEL_EXPORTER_OTLP_TRACES_ENDPOINT = None
    settings.OBSERVABILITY_METRICS_TOKEN = None
    settings.ML_CLASSIFIER_ENABLED = False
    settings.OIDC_REDIRECT_URIS = [FIXTURE_CALLBACK]
    app = create_app()
    lifespan = app.router.lifespan_context

    @asynccontextmanager
    async def fixture_lifespan(live_app):
        with TemporaryDirectory(prefix="agentshield-phase16-http-") as directory:
            path = (Path(directory) / "qa.sqlite").as_posix()
            engine = create_async_engine(f"sqlite+aiosqlite:///{path}", hide_parameters=True)
            database._engine = engine
            database._session_factory = async_sessionmaker(engine, expire_on_commit=False, autoflush=False)
            database._instrument_engine(engine)
            if database_errors is not None:
                @event.listens_for(engine.sync_engine, "handle_error")
                def FIXTURE_count_sqlite_error(context: ExceptionContext) -> None:
                    original = context.original_exception
                    if isinstance(original, SQLiteError):
                        database_errors[getattr(original, "sqlite_errorname", "SQLITE_UNKNOWN")] += 1
            try:
                await _seed(engine)
                async with lifespan(live_app):
                    yield
            finally:
                await database.close_database()

    app.router.lifespan_context = fixture_lifespan
    oidc_client.exchange_code_for_tokens = FIXTURE_exchange
    oidc_client.get_verified_identity = FIXTURE_identity
    return app


if __name__ == "__main__":
    uvicorn.run(create_fixture_app(), host="127.0.0.1", port=FIXTURE_PORT, access_log=False)
