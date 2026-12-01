"""System status endpoints."""

from datetime import datetime, timezone

from fastapi import APIRouter

from app.core.config import settings
from app.core.database import check_db_health
from app.schemas.health import SystemStatusResponse
from app.security.ml_classifier import classifier_status

router = APIRouter(prefix="/system", tags=["System"])


@router.get("/status", response_model=SystemStatusResponse, summary="Operational system status")
async def get_system_status() -> SystemStatusResponse:
    """Returns platform operational metadata, component statuses, and version."""
    secure = settings.ENVIRONMENT.value in ("staging", "production")
    database_ready = await check_db_health() if secure else None
    return SystemStatusResponse(
        app=settings.APP_NAME,
        version="0.1.0",
        environment=settings.ENVIRONMENT.value,
        status="DEGRADED" if database_ready is False else "OPERATIONAL",
        timestamp=datetime.now(timezone.utc),
        components={
            "api_gateway": "ONLINE",
            "database_runtime_role": "UNVERIFIED" if database_ready is None else "READY" if database_ready else "UNAVAILABLE",
            "fail_closed_interceptor": "ENABLED",
            "prompt_guard": "HYBRID" if classifier_status()["ml_available"] else "DETERMINISTIC",
        },
    )
