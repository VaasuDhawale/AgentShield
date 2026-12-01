"""Typed tenant console contracts."""

from datetime import date, datetime
from typing import Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field

from app.observability.contracts import Severity
from app.schemas.risk_policy import EnforcementDecision

IncidentStatus = Literal["OPEN", "INVESTIGATING", "MITIGATED", "RESOLVED"]
IncidentSeverity = Literal["LOW", "MEDIUM", "HIGH", "CRITICAL"]
IncidentPriority = Literal["P1", "P2", "P3", "P4"]


class IncidentCreate(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)
    title: str = Field(min_length=1, max_length=200)
    description: str = Field(default="", max_length=2000)
    severity: IncidentSeverity
    priority: IncidentPriority = "P2"
    trigger_event_id: UUID | None = None


class IncidentUpdate(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)
    status: IncidentStatus | None = None
    assigned_user_id: UUID | None = None
    owner_user_id: UUID | None = None
    severity: IncidentSeverity | None = None
    priority: IncidentPriority | None = None
    resolution: str | None = Field(default=None, min_length=1, max_length=2000)


class IncidentResponse(IncidentCreate):
    model_config = ConfigDict(from_attributes=True)
    id: UUID
    status: IncidentStatus
    assigned_user_id: UUID | None
    owner_user_id: UUID | None
    resolution: str | None
    resolved_at: datetime | None
    created_at: datetime
    updated_at: datetime


class IncidentPage(BaseModel):
    items: list[IncidentResponse]
    total: int
    page: int
    page_size: int


class DetectionDay(BaseModel):
    day: date
    count: int


class ConsoleMetrics(BaseModel):
    start: datetime
    end: datetime
    active_agents: int | None
    monitored_executions: int
    blocked_executions: int
    pending_approvals: int | None
    average_risk_score: float | None
    detections: int
    detections_by_day: list[DetectionDay]
    detections_by_severity: dict[Severity, int]
    detections_by_source: dict[str, int]
    execution_decisions: dict[EnforcementDecision, int]
    policy_versions: int
    mean_scan_latency_ms: float | None
