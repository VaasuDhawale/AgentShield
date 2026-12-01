"""Pydantic schemas for Runtime Execution & Human-in-the-Loop Approvals — Phase 8."""

from __future__ import annotations

import uuid
from datetime import datetime
from enum import Enum
from typing import Any, Dict, List, Optional

from pydantic import BaseModel, ConfigDict, Field, JsonValue

from app.schemas.risk_policy import EnforcementDecision, RiskSeverity, SignalContribution


class ExecutionStatus(str, Enum):
    PENDING = "PENDING"
    AUTHORIZED = "AUTHORIZED"
    PENDING_APPROVAL = "PENDING_APPROVAL"
    RUNNING = "RUNNING"
    COMPLETED = "COMPLETED"
    BLOCKED = "BLOCKED"
    FAILED = "FAILED"


class ApprovalStatus(str, Enum):
    PENDING = "PENDING"
    PARTIALLY_APPROVED = "PARTIALLY_APPROVED"
    APPROVED = "APPROVED"
    REJECTED = "REJECTED"
    EXPIRED = "EXPIRED"
    CONSUMED = "CONSUMED"
    CANCELLED = "CANCELLED"


class ExecutionEvaluateRequest(BaseModel):
    """Request to evaluate a proposed agent tool execution."""
    model_config = ConfigDict(extra="forbid")

    agent_id: uuid.UUID
    run_id: Optional[uuid.UUID] = None
    tool_id: uuid.UUID
    tool_version: str = Field(default="1.0.0", min_length=1, max_length=40)
    arguments: Dict[str, JsonValue] = Field(default_factory=dict)
    destination: Optional[str] = Field(default=None, min_length=1, max_length=500)
    session_id: str = Field(default="default-session", min_length=1, max_length=100)
    idempotency_key: Optional[str] = Field(default=None, min_length=1, max_length=128)
    prompt_text: str = Field(default="", max_length=100_000)
    required_capabilities: List[str] = Field(default_factory=list)
    dual_approval: bool = False
    approval_ttl_seconds: int = Field(default=300, ge=30, le=3600)


class ExecutionEvaluateResponse(BaseModel):
    execution_id: uuid.UUID
    run_id: Optional[uuid.UUID] = None
    status: ExecutionStatus
    decision: EnforcementDecision
    risk_score: float
    severity: RiskSeverity
    policy_version: str
    action_digest: str
    reasons: List[str]
    signal_contributions: List[SignalContribution] = Field(default_factory=list)
    detector_availability: Dict[str, str] = Field(default_factory=dict)
    approval_id: Optional[uuid.UUID] = None
    approval_expires_at: Optional[datetime] = None
    idempotent_replay: bool = False


class ExecutionExecuteRequest(BaseModel):
    """Request to execute an evaluated action (with optional approval_id)."""
    model_config = ConfigDict(extra="forbid")

    approval_id: Optional[uuid.UUID] = None
    arguments: Optional[Dict[str, JsonValue]] = None
    destination: Optional[str] = Field(default=None, min_length=1, max_length=500)
    tool_version: Optional[str] = Field(default=None, min_length=1, max_length=40)


class ExecutionExecuteResponse(BaseModel):
    execution_id: uuid.UUID
    status: ExecutionStatus
    decision: EnforcementDecision
    result: Optional[Dict[str, Any]] = None
    result_dlp_status: Optional[str] = None
    policy_version: str
    reasons: List[str] = Field(default_factory=list)
    idempotency_note: str = (
        "Internal execution state transitions are atomic; external tool side effects "
        "depend on downstream service idempotency support."
    )


class ApprovalActionRequest(BaseModel):
    reason: Optional[str] = Field(default=None, max_length=500)


class ApprovalResponse(BaseModel):
    id: uuid.UUID
    tenant_id: uuid.UUID
    execution_id: uuid.UUID
    agent_id: uuid.UUID
    tool_id: uuid.UUID
    requesting_principal: str
    tool_version: str
    destination: Optional[str] = None
    policy_version: str
    action_digest: str
    status: ApprovalStatus
    risk_score: float
    required_approvals: int
    approver_ids: List[str]
    reviewer_user_id: Optional[uuid.UUID] = None
    requested_arguments: Dict[str, Any]
    rejection_reason: Optional[str] = None
    expires_at: datetime
    resolved_at: Optional[datetime] = None
    consumed_at: Optional[datetime] = None
    emergency_cancelled_at: Optional[datetime] = None
    created_at: datetime


class PaginatedApprovals(BaseModel):
    items: List[ApprovalResponse]
    total: int
    page: int
    page_size: int
