"""Public security intelligence contracts."""

from datetime import datetime
from typing import Annotated, Literal, Self
from uuid import UUID

from pydantic import BaseModel, BeforeValidator, ConfigDict, Field, model_validator

from app.observability.contracts import Severity
from app.schemas.console import ConsoleMetrics, IncidentPriority, IncidentSeverity, IncidentStatus

ReportFormat = Literal["csv", "json"]


def _affirmative(value: object) -> object:
    if value is not True:
        raise ValueError("Explicit confirmation is required")
    return value


Confirmation = Annotated[Literal[True], BeforeValidator(_affirmative)]


class CountMetric(BaseModel):
    key: str
    count: int


class ExecutionMetric(CountMetric):
    blocked: int
    average_risk: float


class ModelEvaluationCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")
    model_version: str = Field(min_length=1, max_length=120, pattern=r"^[A-Za-z0-9][A-Za-z0-9._:/+@-]*$")
    dataset_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    true_positive: int = Field(ge=0, le=1_000_000, strict=True)
    false_positive: int = Field(ge=0, le=1_000_000, strict=True)
    true_negative: int = Field(ge=0, le=1_000_000, strict=True)
    false_negative: int = Field(ge=0, le=1_000_000, strict=True)

    @model_validator(mode="after")
    def require_samples(self) -> Self:
        if not any((self.true_positive, self.false_positive, self.true_negative, self.false_negative)):
            raise ValueError("An evaluation must contain measured labeled samples")
        return self


class ModelEvaluationMetric(ModelEvaluationCreate):
    id: UUID
    created_at: datetime
    precision: float | None
    recall: float | None
    false_positive_rate: float | None


class IntelligenceMetrics(ConsoleMetrics):
    allowed_executions: int
    redacted_executions: int
    redacted_dlp_scans: int
    threat_categories: list[CountMetric]
    risk_distribution: list[CountMetric]
    agent_ranks: list[ExecutionMetric] | None
    tools: list[ExecutionMetric] | None
    policy_rule_matches: list[CountMetric] | None
    triggered_policies: list[CountMetric] | None
    mean_approval_turnaround_ms: float | None
    reviewed_approvals: int | None
    model_evaluations: list[ModelEvaluationMetric]


class IncidentNoteCreate(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)
    note: str = Field(min_length=1, max_length=3000)


class IncidentEvidenceCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")
    event_id: UUID


class EmergencySuspension(BaseModel):
    model_config = ConfigDict(extra="forbid")
    agent_id: UUID
    confirm: Confirmation


class IncidentEntryView(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: UUID
    kind: str
    actor_id: UUID
    note: str | None
    evidence_id: UUID | None
    details: dict[str, str | None]
    created_at: datetime


class IncidentTimeline(BaseModel):
    items: list[IncidentEntryView]
    has_more: bool


class IncidentEvidenceItem(BaseModel):
    entry_id: UUID
    type: str
    timestamp: datetime
    event_id: UUID | None
    event_type: str | None
    event_severity: str | None
    event_hash: str | None


class IncidentEvidenceReport(BaseModel):
    incident_id: UUID
    status: IncidentStatus
    severity: IncidentSeverity
    priority: IncidentPriority
    truncated: bool
    entries: list[IncidentEvidenceItem]


class AlertSettings(BaseModel):
    model_config = ConfigDict(extra="forbid", from_attributes=True)
    minimum_severity: Severity
    group_minutes: int = Field(ge=1, le=1440, strict=True)


class SecurityAlertView(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: UUID
    event_type: str
    severity: Severity
    agent_id: UUID | None
    first_event_id: UUID
    last_event_id: UUID
    last_event_at: datetime
    count: int
    acknowledged_at: datetime | None
    acknowledged_by: UUID | None
    webhook_status: Literal["SENDING", "DELIVERED", "UNCONFIRMED"] | None
    created_at: datetime
    updated_at: datetime


class SecurityAlertPage(BaseModel):
    items: list[SecurityAlertView]
    has_more: bool
    webhook_available: bool


class ApproveWebhookDelivery(BaseModel):
    model_config = ConfigDict(extra="forbid")
    confirm: Confirmation


BehaviorSignal = Literal["request_bursts", "tool_sequences", "destination_categories", "data_volumes", "policy_violations"]
BehaviorStatus = Literal["INSUFFICIENT_BASELINE", "INSUFFICIENT_OBSERVATIONS", "WITHIN_BASELINE", "DEVIATION"]


class BaselineStatistic(BaseModel):
    samples: int
    upper_bound: int | None = None
    frequencies: dict[str, int] = Field(default_factory=dict)


class BehaviorObservation(BaseModel):
    signal: BehaviorSignal
    status: BehaviorStatus
    baseline_samples: int
    observation_samples: int
    observed: int | None = None
    upper_bound: int | None = None
    unseen_patterns: int = 0


class BaselineView(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: UUID
    agent_id: UUID
    version: int
    algorithm_version: int
    start: datetime
    end: datetime
    execution_count: int
    statistics: dict[BehaviorSignal, BaselineStatistic]


class AssessmentView(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: UUID
    baseline_id: UUID
    start: datetime
    end: datetime
    observations: list[BehaviorObservation]
