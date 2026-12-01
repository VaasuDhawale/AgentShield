"""FastAPI Application Factory for AgentShield."""

import asyncio
from contextlib import asynccontextmanager
from typing import AsyncGenerator

from fastapi import Depends, FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.api.health import router as health_router
from app.api.v1.events import metrics_router
from app.api.v1.executions import dispatch_router
from app.api.v1.router import api_v1_router, canonical_v1_router
from app.api.v1.system import router as system_router
from app.auth.dependencies import require_permissions
from app.core.config import settings
from app.core.database import check_db_health, close_database
from app.core.exceptions import register_exception_handlers
from app.core.logging import logger
from app.core.middleware import HTTPSecurityMiddleware
from app.core.redis import check_redis_health, close_redis, get_redis_client
from app.observability.middleware import ObservabilityMiddleware
from app.observability.telemetry import start_exporter, stop_exporter
from app.security.ml_classifier import initialize_classifier


@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncGenerator[None, None]:
    """Manages application startup and graceful shutdown lifecycle."""
    logger.info(
        f"Starting {settings.APP_NAME} in [{settings.ENVIRONMENT.value}] mode...",
        extra={"extra_fields": {"environment": settings.ENVIRONMENT.value}},
    )

    # Validate settings on startup
    if settings.DEBUG and settings.ENVIRONMENT.value in ("production", "staging"):
        raise RuntimeError("FAIL-CLOSED: Debug mode forbidden in production/staging.")

    # Warm up Redis connection pool in background
    try:
        if await get_redis_client() is not None:
            logger.info("Redis connection pool initialized.")
    except Exception as exc:
        logger.warning("Initial Redis connection warm-up deferred (%s)", type(exc).__name__)

    exporter = None
    try:
        if settings.ENVIRONMENT.value in ("production", "staging") and not all(
            await asyncio.gather(check_db_health(), check_redis_health())
        ):
            raise RuntimeError("Required security dependencies are unavailable")
        if settings.ML_CLASSIFIER_ENABLED:
            try:
                await asyncio.to_thread(initialize_classifier)
            except Exception:
                raise RuntimeError("Configured ML classifier failed to initialize") from None
        exporter = start_exporter(settings.OTEL_EXPORTER_OTLP_TRACES_ENDPOINT)
        yield
    finally:
        logger.info("Shutting down AgentShield application...")
        await close_redis()
        await close_database()
        if exporter is not None:
            await asyncio.to_thread(stop_exporter, exporter)
        logger.info("AgentShield shutdown complete.")


def create_app(*, executor_only: bool = False) -> FastAPI:
    """Creates and configures the FastAPI application instance."""
    locked_docs = executor_only or settings.ENVIRONMENT.value in ("staging", "production")
    app = FastAPI(
        title=settings.APP_NAME,
        description="Enterprise AI Agent Security, Monitoring & Governance Platform",
        version="0.1.0",
        docs_url=None if locked_docs else "/docs",
        redoc_url=None if locked_docs else "/redoc",
        openapi_url=None if locked_docs else "/openapi.json",
        lifespan=lifespan,
    )

    # 1. Register Middlewares
    app.add_middleware(
        CORSMiddleware,
        allow_origins=settings.CORS_ORIGINS,
        allow_credentials=True,
        allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
        allow_headers=["*"],
        expose_headers=["X-Trace-Id", "X-Next-Cursor"],
    )
    app.add_middleware(HTTPSecurityMiddleware)
    app.add_middleware(ObservabilityMiddleware)

    # 2. Register Centralized Exception Handlers (RFC 7807)
    register_exception_handlers(app)

    # 3. Mount Health Endpoints (Root Level)
    app.include_router(health_router)
    app.include_router(metrics_router)

    if executor_only or not settings.EXECUTION_ISOLATED:
        for prefix in dict.fromkeys((settings.API_V1_STR, "/api/v1")):
            app.include_router(dispatch_router, prefix=prefix)
    if executor_only:
        return app

    # 4. Mount Versioned API Routes (/v1)
    app.include_router(api_v1_router, prefix=settings.API_V1_STR)
    status_permissions = [Depends(require_permissions("system:status:read"))] if settings.ENVIRONMENT.value in (
        "staging", "production",
    ) else []
    app.include_router(system_router, prefix=settings.API_V1_STR, dependencies=status_permissions)
    if settings.API_V1_STR != "/api/v1":
        app.include_router(canonical_v1_router, prefix="/api/v1")

    return app


def create_executor() -> FastAPI:
    return create_app(executor_only=True)


# Default app instance
app = create_app()
