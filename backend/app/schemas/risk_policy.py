"""Strongly typed declarative policy & explainable risk schemas — Phase 7.

Strictly declarative: NO eval(), exec(), or arbitrary code expressions.
"""

from __future__ import annotations

import uuid
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Dict, List, Literal, Optional, Tuple

from pydantic import BaseModel, ConfigDict, Field, PrivateAttr, field_validator, model_validator

from app.core.destinations import destination_matches, parse_destination
from app.schemas.dlp import DataClassification


# ---------------------------------------------------------------------------
# Risk Enumerations & Models
# ---------------------------------------------------------------------------


class RiskSeverity(str, Enum):
    LOW = "LOW"           # 0 - 34
    MEDIUM = "MEDIUM"     # 35 - 64
    HIGH = "HIGH"         # 65 - 84
    CRITICAL = "CRITICAL" # 85 - 100


class EnforcementDecision(str, Enum):
    ALLOW = "ALLOW"
    REQUIRE_APPROVAL = "REQUIRE_APPROVAL"
    DENY = "DENY"


class ToolPrivilegeLevel(str, Enum):
    READ_ONLY = "READ_ONLY"
    WRITE = "WRITE"
    NETWORK = "NETWORK"
    ADMIN = "ADMIN"
    DESTRUCTIVE = "DESTRUCTIVE"


class DetectorAvailabilityStatus(str, Enum):
    AVAILABLE = "AVAILABLE"
    DEGRADED = "DEGRADED"
    UNAVAILABLE = "UNAVAILABLE"
    FAILED_CLOSED = "FAILED_CLOSED"


class RiskThresholds(BaseModel):
    """Configurable initial heuristic severity boundaries (not validated probabilities)."""
    medium_min: float = Field(default=35.0, ge=1.0, le=98.0)
    high_min: float = Field(default=65.0, ge=2.0, le=99.0)
    critical_min: float = Field(default=85.0, ge=3.0, le=100.0)

    @model_validator(mode="after")
    def validate_ordering(self) -> "RiskThresholds":
        if not (0 < self.medium_min < self.high_min < self.critical_min <= 100.0):
            raise ValueError("Thresholds must satisfy 0 < medium_min < high_min < critical_min <= 100")
        return self


class RiskWeights(BaseModel):
    """Configurable weights summing to 100.0 for risk score calculation."""
    prompt_injection: float = Field(default=25.0, ge=0.0, le=100.0)
    jailbreak: float = Field(default=20.0, ge=0.0, le=100.0)
    data_sensitivity: float = Field(default=20.0, ge=0.0, le=100.0)
    tool_privilege: float = Field(default=10.0, ge=0.0, le=100.0)
    permission_violation: float = Field(default=10.0, ge=0.0, le=100.0)
    destination_trust: float = Field(default=5.0, ge=0.0, le=100.0)
    behavioral_anomaly: float = Field(default=5.0, ge=0.0, le=100.0)
    execution_context: float = Field(default=5.0, ge=0.0, le=100.0)

    @model_validator(mode="after")
    def validate_total_weight(self) -> "RiskWeights":
        total = (
            self.prompt_injection
            + self.jailbreak
            + self.data_sensitivity
            + self.tool_privilege
            + self.permission_violation
            + self.destination_trust
            + self.behavioral_anomaly
            + self.execution_context
        )
        if abs(total - 100.0) > 1e-6:
            raise ValueError(f"RiskWeights must sum to 100.0 (got {total})")
        return self


class RiskSignalInput(BaseModel):
    """Normalized input signals for the explainable risk engine.

    Optional signals may be None when a detector is unavailable; the engine
    records unavailability explicitly and applies fail-closed rules where required.
    """
    prompt_injection_score: Optional[float] = Field(default=None, ge=0.0, le=1.0)
    jailbreak_score: Optional[float] = Field(default=None, ge=0.0, le=1.0)
    data_classification: Optional[DataClassification] = None
    tool_privilege: ToolPrivilegeLevel = Field(default=ToolPrivilegeLevel.READ_ONLY)
    agent_permission_violation: bool = False
    destination: Optional[str] = None
    destination_trust_risk: Optional[float] = Field(default=None, ge=0.0, le=1.0)
    behavioral_anomaly_score: Optional[float] = Field(default=None, ge=0.0, le=1.0)
    execution_context_risk: Optional[float] = Field(default=None, ge=0.0, le=1.0)

    # Detector health & hard-violation flags
    prompt_detector_status: DetectorAvailabilityStatus = DetectorAvailabilityStatus.AVAILABLE
    dlp_detector_status: DetectorAvailabilityStatus = DetectorAvailabilityStatus.AVAILABLE
    capability_detector_status: DetectorAvailabilityStatus = DetectorAvailabilityStatus.AVAILABLE
    require_all_detectors: bool = False
    emergency_lockdown: bool = False
    ssrf_or_blocked_destination: bool = False
    secret_exfiltration_detected: bool = False


class SignalContribution(BaseModel):
    """Explainable breakdown of a single risk signal's contribution."""
    signal: str
    raw_value: Any
    weight: float
    contribution: float
    reason: str


class RiskEvaluationResult(BaseModel):
    """Explainable risk assessment output."""
    risk_score: float = Field(ge=0.0, le=100.0)
    severity: RiskSeverity
    is_heuristic_threshold: bool = Field(
        default=True,
        description="Thresholds are initial heuristics, not calibrated probabilities",
    )
    hard_violation_triggered: bool = False
    signal_contributions: List[SignalContribution]
    reasons: List[str]
    detector_availability: Dict[str, str]
    policy_version: str = "unassigned"
    decision: EnforcementDecision


# ---------------------------------------------------------------------------
# Declarative Policy Language (NO eval / exec)
# ---------------------------------------------------------------------------


class PolicyScope(str, Enum):
    PLATFORM_MANDATORY = "PLATFORM_MANDATORY"
    TENANT = "TENANT"
    AGENT = "AGENT"
    TOOL = "TOOL"


class PolicyEffect(str, Enum):
    MANDATORY_DENY = "MANDATORY_DENY"
    DENY = "DENY"
    REQUIRE_APPROVAL = "REQUIRE_APPROVAL"
    ALLOW = "ALLOW"


_FORBIDDEN_EXPR_MARKERS = ("eval(", "exec(", "__import__", "lambda ", "os.system", "subprocess")


class PolicyCondition(BaseModel):
    """Strongly typed declarative conditions (AND-combined when specified)."""
    model_config = ConfigDict(extra="forbid")

    agent_ids: Optional[List[uuid.UUID]] = Field(default=None, min_length=1)
    tool_names: Optional[List[str]] = Field(default=None, min_length=1)
    required_capabilities: Optional[List[str]] = Field(default=None, min_length=1)
    blocked_classifications: Optional[List[DataClassification]] = Field(default=None, min_length=1)
    min_data_classification: Optional[DataClassification] = None
    destination_allowlist: Optional[List[str]] = Field(default=None, max_length=100)
    blocked_destinations: Optional[List[str]] = Field(default=None, min_length=1, max_length=100)
    max_requests_per_minute: Optional[int] = Field(default=None, ge=1, le=1_000_000)
    allowed_hours_utc: Optional[Tuple[int, int]] = None
    min_risk_score: Optional[float] = Field(default=None, ge=0.0, le=100.0)
    emergency_lockdown: bool = False

    @field_validator("allowed_hours_utc")
    @classmethod
    def validate_hours(cls, v: Optional[Tuple[int, int]]) -> Optional[Tuple[int, int]]:
        if v is not None:
            start_h, end_h = v
            if not (0 <= start_h <= 23 and 0 <= end_h <= 23):
                raise ValueError("allowed_hours_utc values must be between 0 and 23")
        return v

    @model_validator(mode="after")
    def check_no_destination_overlap(self) -> "PolicyCondition":
        allowed = [parse_destination(value, policy_entry=True) for value in self.destination_allowlist or []]
        blocked = [parse_destination(value, policy_entry=True) for value in self.blocked_destinations or []]
        if any(destination_matches(a, b) or destination_matches(b, a) for a in allowed for b in blocked):
            raise ValueError("Destination appears in both allowlist and blocklist")
        return self


class DeclarativePolicyRule(BaseModel):
    """Single strongly typed declarative policy rule."""
    model_config = ConfigDict(extra="forbid")
    _source_policy_id: uuid.UUID | None = PrivateAttr(default=None)

    rule_id: str = Field(min_length=1, max_length=80)
    name: str = Field(min_length=1, max_length=150)
    scope: PolicyScope = PolicyScope.TENANT
    effect: PolicyEffect
    priority: int = Field(default=100, ge=1, le=10000)
    enabled: bool = True
    conditions: PolicyCondition = Field(default_factory=PolicyCondition)
    reason: str = Field(min_length=1, max_length=500)

    @field_validator("rule_id", "name", "reason")
    @classmethod
    def reject_executable_markers(cls, v: str) -> str:
        lowered = v.lower()
        for marker in _FORBIDDEN_EXPR_MARKERS:
            if marker in lowered:
                raise ValueError(f"Executable expression marker '{marker}' is forbidden in declarative policies")
        return v

    @model_validator(mode="after")
    def validate_scope(self) -> "DeclarativePolicyRule":
        if self.scope == PolicyScope.AGENT and not self.conditions.agent_ids:
            raise ValueError("AGENT rules require agent_ids")
        if self.scope == PolicyScope.TOOL and not self.conditions.tool_names:
            raise ValueError("TOOL rules require tool_names")
        if self.scope == PolicyScope.PLATFORM_MANDATORY and self.effect != PolicyEffect.MANDATORY_DENY:
            raise ValueError("Platform mandatory rules must use MANDATORY_DENY")
        return self


class DeclarativePolicyDefinition(BaseModel):
    """Validated declarative policy rule set stored in PolicyVersion.rule_definition."""
    model_config = ConfigDict(extra="forbid")

    schema_version: Literal["1.0"] = "1.0"
    rules: List[DeclarativePolicyRule] = Field(min_length=1, max_length=100)

    @model_validator(mode="after")
    def validate_unique_rule_ids(self) -> "DeclarativePolicyDefinition":
        ids = [r.rule_id for r in self.rules]
        if len(ids) != len(set(ids)):
            raise ValueError("Duplicate rule_id values within policy definition")
        return self


# ---------------------------------------------------------------------------
# Policy Evaluation Context & Result
# ---------------------------------------------------------------------------


class PolicyEvaluationContext(BaseModel):
    """Runtime context evaluated against active declarative policies."""
    tenant_id: uuid.UUID
    agent_id: Optional[uuid.UUID] = None
    tool_name: Optional[str] = None
    agent_capabilities: List[str] = Field(default_factory=list)
    required_capabilities: List[str] = Field(default_factory=list)
    data_classification: DataClassification = DataClassification.PUBLIC
    destination: Optional[str] = None
    requests_in_last_minute: Optional[int] = Field(default=None, ge=0)
    current_hour_utc: Optional[int] = Field(default=None, ge=0, le=23)
    risk_score: float = Field(default=0.0, ge=0.0, le=100.0)
    hard_violation: bool = False
    approval_granted: bool = False
    emergency_lockdown: bool = False


class PolicyEvaluationResult(BaseModel):
    """Final enforcement decision with full precedence trace."""
    decision: EnforcementDecision
    precedence_stage: str
    matched_rules: List[str]
    reasons: List[str]
    policy_version: str
    approval_overridden_mandatory_deny: bool = False
    _matched_policy_ids: tuple[uuid.UUID, ...] = PrivateAttr(default=())

    @property
    def confirmed_policy_violation(self) -> bool:
        return (
            self.decision == EnforcementDecision.DENY
            and self.precedence_stage in {"MANDATORY_DENY", "EXPLICIT_DENY"}
            and bool(self.matched_rules)
        )


# ---------------------------------------------------------------------------
# API Request / Response Schemas
# ---------------------------------------------------------------------------


class PolicyCreateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str = Field(min_length=1, max_length=100)
    description: str = Field(default="", max_length=500)
    policy_type: str = Field(default="GUARDRAIL", max_length=50)
    target_type: str = Field(default="TENANT", max_length=50)
    priority: int = Field(default=100, ge=1, le=10000)
    is_mandatory: bool = False
    rule_definition: DeclarativePolicyDefinition
    activate: bool = False


class PolicyActivateRequest(BaseModel):
    version_number: Optional[int] = Field(
        default=None, ge=1, description="Specific version to activate or roll back to; defaults to latest"
    )


class PolicyVersionResponse(BaseModel):
    id: uuid.UUID
    version_number: int
    is_active: bool
    rule_definition: Dict[str, Any]
    created_at: datetime


class PolicyResponse(BaseModel):
    id: uuid.UUID
    tenant_id: uuid.UUID
    name: str
    description: str
    policy_type: str
    target_type: str
    status: str
    priority: int
    active_version: Optional[int] = None
    versions: List[PolicyVersionResponse] = Field(default_factory=list)
    created_at: datetime


class PolicySimulateRequest(BaseModel):
    """Dry-run simulation of risk + policy evaluation."""
    signals: RiskSignalInput = Field(default_factory=RiskSignalInput)
    agent_id: Optional[uuid.UUID] = None
    tool_name: Optional[str] = None
    agent_capabilities: List[str] = Field(default_factory=list)
    required_capabilities: List[str] = Field(default_factory=list)
    destination: Optional[str] = None
    requests_in_last_minute: Optional[int] = Field(default=None, ge=0)
    current_hour_utc: Optional[int] = Field(default=None, ge=0, le=23)
    approval_granted: bool = False
    draft_rule_definition: Optional[DeclarativePolicyDefinition] = None


class PolicySimulateResponse(BaseModel):
    risk: RiskEvaluationResult
    policy: PolicyEvaluationResult
    decision: EnforcementDecision


class RiskEventListItem(BaseModel):
    id: uuid.UUID
    agent_id: Optional[uuid.UUID] = None
    tool_name: Optional[str] = None
    risk_score: float
    severity: RiskSeverity
    decision: EnforcementDecision
    hard_violation_triggered: bool
    reasons: List[str]
    policy_version: str
    created_at: datetime
    signal_contributions: List[SignalContribution] = Field(default_factory=list)
    detector_availability: Dict[str, str] = Field(default_factory=dict)
    matched_rules: List[str] = Field(default_factory=list)


class PaginatedRiskEvents(BaseModel):
    items: List[RiskEventListItem]
    total: int
    page: int
    page_size: int
