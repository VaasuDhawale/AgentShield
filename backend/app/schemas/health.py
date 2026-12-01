"""Pydantic schemas for health and system status endpoints."""

from datetime import datetime
from typing import Dict, Optional

from pydantic import BaseModel, Field


class LivenessResponse(BaseModel):
    status: str = Field(default="ok", description="Process liveness state")
    timestamp: datetime = Field(description="UTC timestamp of the check")


class DependencyHealth(BaseModel):
    status: str = Field(description="Health state: UP, DOWN, or DEGRADED")
    latency_ms: Optional[float] = Field(default=None, description="Check latency in milliseconds")
    error: Optional[str] = Field(default=None, description="Error message if unhealthy")


class ReadinessResponse(BaseModel):
    status: str = Field(description="Readiness state: UP or DOWN")
    timestamp: datetime = Field(description="UTC timestamp of the check")
    dependencies: Dict[str, DependencyHealth] = Field(description="Health state of critical backends")


class SystemStatusResponse(BaseModel):
    app: str = Field(description="Application name")
    version: str = Field(description="Software version")
    environment: str = Field(description="Runtime environment (development, staging, production)")
    status: str = Field(description="Overall platform operational status")
    timestamp: datetime = Field(description="UTC timestamp")
    components: Dict[str, str] = Field(description="Status of individual system components")
