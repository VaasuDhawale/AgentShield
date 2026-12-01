"""Health check routes: /health/live and /health/ready."""

import asyncio
import time
from collections.abc import Awaitable, Callable
from datetime import datetime, timezone

from fastapi import APIRouter, Response, status

from app.core.database import check_db_health
from app.core.redis import check_redis_health
from app.observability.telemetry import metrics
from app.schemas.health import DependencyHealth, LivenessResponse, ReadinessResponse

router = APIRouter(prefix="/health", tags=["Health"])


@router.get("/live", response_model=LivenessResponse, summary="Liveness probe")
async def health_live() -> LivenessResponse:
    """Verifies that the ASGI application worker process is alive and responsive."""
    return LivenessResponse(
        status="ok",
        timestamp=datetime.now(timezone.utc),
    )


async def _probe(name: str, check: Callable[[], Awaitable[bool]]) -> DependencyHealth:
    started = time.perf_counter()
    available = await check()
    metrics.dependency(name, available)
    return DependencyHealth(status="UP" if available else "DOWN",
                            latency_ms=round((time.perf_counter() - started) * 1000, 2),
                            error=None if available else f"{name.capitalize()} connection failed")


@router.get("/ready", response_model=ReadinessResponse, summary="Readiness probe")
async def health_ready(response: Response) -> ReadinessResponse:
    """Verifies active connectivity to essential dependencies (PostgreSQL, Redis).

    Fails closed: if any dependency is DOWN, responds with HTTP 503.
    """
    postgres, redis = await asyncio.gather(_probe("database", check_db_health), _probe("redis", check_redis_health))
    is_ready = postgres.status == redis.status == "UP"
    if not is_ready:
        response.status_code = status.HTTP_503_SERVICE_UNAVAILABLE

    return ReadinessResponse(
        status="UP" if is_ready else "DOWN",
        timestamp=datetime.now(timezone.utc),
        dependencies={"postgresql": postgres, "redis": redis},
    )
