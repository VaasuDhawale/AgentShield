"""Async SQLAlchemy connection pooling and PostgreSQL Row-Level Security (RLS) session lifecycle.

Implements:
- Non-blocking async connection engine with connection pool recycling
- Lazy engine instantiation to prevent import-time failures before driver installation
- Tenant context binding via session variables (`SET LOCAL app.current_tenant_id`)
- Robust transaction management with fail-closed rollbacks
"""

import asyncio
import time
from typing import Any, AsyncGenerator, Optional

from sqlalchemy import event, func, select, text
from sqlalchemy.engine import Connection, ExceptionContext, ExecutionContext
from sqlalchemy.ext.asyncio import (
    AsyncEngine,
    AsyncSession,
    async_sessionmaker,
    create_async_engine,
)

from app.core.config import settings
from app.core.logging import logger
from app.core.middleware import tenant_id_ctx
from app.observability.telemetry import database_span, metrics

_engine: Optional[AsyncEngine] = None
_session_factory: Optional[async_sessionmaker[AsyncSession]] = None


def _instrument_engine(engine: AsyncEngine) -> None:
    @event.listens_for(engine.sync_engine, "before_cursor_execute")
    def before_query(conn: Connection, cursor: object, statement: str, parameters: object, context: ExecutionContext, executemany: bool) -> None:
        context.agentshield_db_span = (time.perf_counter(), database_span())  # type: ignore[attr-defined]

    @event.listens_for(engine.sync_engine, "after_cursor_execute")
    def after_query(conn: Connection, cursor: object, statement: str, parameters: object, context: ExecutionContext, executemany: bool) -> None:
        start, operation = context.agentshield_db_span  # type: ignore[attr-defined]
        metrics.observe("database_latency_seconds", time.perf_counter() - start)
        metrics.dependency("database", True)
        if operation is not None:
            operation.end()

    @event.listens_for(engine.sync_engine, "handle_error")
    def query_error(error: ExceptionContext) -> None:
        measurement = getattr(error.execution_context, "agentshield_db_span", None)
        if measurement is not None:
            start, operation = measurement
            metrics.observe("database_latency_seconds", time.perf_counter() - start)
            if operation is not None:
                operation.set_attribute("agentshield.failed", True)
                operation.end()
        metrics.dependency("database", False)


def get_engine() -> AsyncEngine:
    """Returns singleton AsyncEngine with connection pooling, initializing lazily."""
    global _engine, _session_factory
    if _engine is None:
        db_url = settings.async_database_url
        if settings.ENVIRONMENT.value == "test":
            db_url = "sqlite+aiosqlite:///:memory:"

        try:
            if settings.ENVIRONMENT.value == "test":
                _engine = create_async_engine(
                    db_url,
                    echo=settings.POSTGRES_ECHO,
                    hide_parameters=True,
                )
            else:
                ssl_context = settings.postgres_tls_context()
                connect_args: dict[str, Any] = {
                    "timeout": 5, "command_timeout": 15,
                    "server_settings": {"statement_timeout": "15000", "lock_timeout": "5000"},
                }
                if ssl_context is not None:
                    connect_args["ssl"] = ssl_context
                _engine = create_async_engine(
                    db_url,
                    echo=settings.POSTGRES_ECHO,
                    hide_parameters=True,
                    pool_size=settings.POSTGRES_POOL_SIZE,
                    max_overflow=settings.POSTGRES_MAX_OVERFLOW,
                    pool_timeout=settings.POSTGRES_POOL_TIMEOUT,
                    pool_recycle=1800,  # Recycle connections after 30 minutes
                    pool_pre_ping=True,  # Test connection viability before check-out
                    connect_args=connect_args,
                )
            _session_factory = async_sessionmaker(
                bind=_engine,
                class_=AsyncSession,
                expire_on_commit=False,
                autoflush=False,
                autocommit=False,
            )
        except (ImportError, ModuleNotFoundError) as exc:
            if settings.ENVIRONMENT.value in ("staging", "production"):
                raise RuntimeError("PostgreSQL driver is required for the configured environment") from exc
            logger.warning(f"PostgreSQL driver asyncpg not found ({exc}); initializing SQLite in-memory engine.")
            _engine = create_async_engine("sqlite+aiosqlite:///:memory:", echo=settings.POSTGRES_ECHO, hide_parameters=True)
            _session_factory = async_sessionmaker(
                bind=_engine,
                class_=AsyncSession,
                expire_on_commit=False,
                autoflush=False,
                autocommit=False,
            )
        except Exception:
            logger.error("Failed to create database engine")
            raise
        _instrument_engine(_engine)
    return _engine


def get_session_factory() -> async_sessionmaker[AsyncSession]:
    """Returns async sessionmaker factory."""
    global _session_factory
    if _session_factory is None:
        get_engine()
    if _session_factory is None:
        raise RuntimeError("Database session factory initialization failed")
    return _session_factory


async def get_db() -> AsyncGenerator[AsyncSession, None]:
    """FastAPI dependency providing a transactional AsyncSession with RLS tenant context."""
    session_factory = get_session_factory()
    async with session_factory() as session:
        current_tenant = tenant_id_ctx.get()
        try:
            # Set PostgreSQL session local tenant parameter for RLS enforcement (only on PostgreSQL)
            if current_tenant and current_tenant != "system":
                await bind_tenant_context(session, current_tenant)
            yield session
            await session.commit()
        except Exception as exc:
            await session.rollback()
            # Request validation and DB exceptions can include raw caller input.
            logger.error("Database transaction failed (%s)", type(exc).__name__)
            raise
        finally:
            await session.close()


async def bind_tenant_context(session: AsyncSession, tenant_id: str) -> None:
    """Set a transaction-local RLS candidate tenant without granting access."""
    if session.get_bind().dialect.name == "postgresql":
        await session.execute(select(func.set_config("app.current_tenant_id", tenant_id, True)))


async def bind_actor_context(session: AsyncSession, user_id: str) -> None:
    """Allow membership discovery for an already authenticated user."""
    if session.get_bind().dialect.name == "postgresql":
        await session.execute(select(func.set_config("app.current_user_id", user_id, True)))


async def check_db_health() -> bool:
    """Verifies active PostgreSQL connection."""
    try:
        engine = get_engine()
        if engine.dialect.name != "postgresql":
            return False
        async with asyncio.timeout(5), engine.connect() as conn:
            if settings.ENVIRONMENT.value in ("staging", "production"):
                return bool(await conn.scalar(text("""
                    SELECT NOT (rolsuper OR rolbypassrls OR rolcreaterole OR rolcreatedb OR rolreplication)
                    AND pg_get_userbyid(datdba) <> current_user
                    FROM pg_roles, pg_database
                    WHERE rolname = current_user AND datname = current_database()
                """)))
            await conn.execute(text("SELECT 1"))
        return True
    except (ImportError, ModuleNotFoundError) as exc:
        logger.warning(f"Database driver not installed on host: {exc}")
        return False
    except Exception:
        logger.warning("Database health check failed")
        return False


async def close_database() -> None:
    global _engine, _session_factory
    if _engine is not None:
        await _engine.dispose()
        _engine, _session_factory = None, None
