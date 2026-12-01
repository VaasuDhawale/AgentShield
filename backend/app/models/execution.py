"""Execution, Threat, SecurityEvent, and Approval models."""

import uuid
from datetime import datetime, timezone
from typing import Any, List, Optional

from sqlalchemy import (
    DateTime,
    Float,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy.dialects.postgresql import JSONB, UUID
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.models.base import Base, TenantMixin, TimestampMixin, UUIDMixin


class Execution(Base, UUIDMixin, TimestampMixin, TenantMixin):
    """Record of an intercepted agent prompt or tool call lifecycle."""

    __tablename__ = "executions"
    __table_args__ = (
        Index("ix_executions_tenant_agent", "tenant_id", "agent_id"),
        Index("ix_exec_tenant_created", "tenant_id", "created_at"),
        Index("ix_exec_tenant_agent_created", "tenant_id", "agent_id", "created_at", "id"),
        Index("ix_executions_session", "session_id"),
        Index("ix_executions_status", "status"),
        UniqueConstraint("tenant_id", "idempotency_key", name="uq_executions_tenant_idempotency"),
    )

    agent_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), ForeignKey("agents.id", ondelete="CASCADE"), nullable=False)
    session_id: Mapped[str] = mapped_column(String(100), nullable=False)
    tool_id: Mapped[Optional[uuid.UUID]] = mapped_column(UUID(as_uuid=True), ForeignKey("tools.id", ondelete="SET NULL"), nullable=True)
    agent_run_id: Mapped[Optional[uuid.UUID]] = mapped_column(ForeignKey("agent_runs.id", ondelete="SET NULL"))
    idempotency_key: Mapped[Optional[str]] = mapped_column(String(128), nullable=True)
    requesting_principal: Mapped[str] = mapped_column(String(120), default="", nullable=False)
    tool_version: Mapped[str] = mapped_column(String(40), default="1.0.0", nullable=False)
    destination: Mapped[Optional[str]] = mapped_column(String(500), nullable=True)
    canonical_arguments: Mapped[dict[str, Any]] = mapped_column(JSONB, default=dict, nullable=False)
    action_digest: Mapped[str] = mapped_column(String(64), default="", nullable=False)
    policy_version: Mapped[str] = mapped_column(String(80), default="baseline-v1", nullable=False)
    risk_score: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    decision: Mapped[str] = mapped_column(String(30), default="DENY", nullable=False)
    status: Mapped[str] = mapped_column(String(30), default="PENDING", nullable=False)  # PENDING, AUTHORIZED, PENDING_APPROVAL, RUNNING, COMPLETED, BLOCKED, FAILED
    prompt_text: Mapped[str] = mapped_column(Text, default="", nullable=False)
    prompt_tokens: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    execution_metadata: Mapped[dict[str, Any]] = mapped_column(JSONB, default=dict, nullable=False)
    result_payload: Mapped[Optional[dict[str, Any]]] = mapped_column(JSONB, nullable=True)
    result_dlp_status: Mapped[Optional[str]] = mapped_column(String(40), nullable=True)
    started_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), nullable=False)
    completed_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)

    # Relationships
    threats: Mapped[List["Threat"]] = relationship("Threat", back_populates="execution", cascade="all, delete-orphan")
    security_events: Mapped[List["SecurityEvent"]] = relationship("SecurityEvent", back_populates="execution", cascade="all, delete-orphan")
    approvals: Mapped[List["Approval"]] = relationship("Approval", back_populates="execution", cascade="all, delete-orphan")


class Threat(Base, UUIDMixin, TimestampMixin, TenantMixin):
    """Detected adversarial threat or security anomaly."""

    __tablename__ = "threats"
    __table_args__ = (
        Index("ix_threats_tenant_severity", "tenant_id", "severity"),
        Index("ix_threats_type", "threat_type"),
    )

    execution_id: Mapped[Optional[uuid.UUID]] = mapped_column(UUID(as_uuid=True), ForeignKey("executions.id", ondelete="SET NULL"), nullable=True)
    threat_type: Mapped[str] = mapped_column(String(60), nullable=False)  # PROMPT_INJECTION, JAILBREAK, DATA_LEAKAGE, SSRF
    severity: Mapped[str] = mapped_column(String(20), nullable=False)  # CRITICAL, HIGH, MEDIUM, LOW, INFO
    confidence_score: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    raw_payload: Mapped[str] = mapped_column(Text, default="", nullable=False)
    mitigation_applied: Mapped[str] = mapped_column(String(100), default="BLOCKED", nullable=False)
    detected_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), nullable=False)

    # Relationships
    execution: Mapped[Optional["Execution"]] = relationship("Execution", back_populates="threats")


class SecurityEvent(Base, UUIDMixin, TimestampMixin, TenantMixin):
    """High-level security event emitted for SOC alerting."""

    __tablename__ = "security_events"
    __table_args__ = (
        Index("ix_sec_events_tenant_created", "tenant_id", "created_at"),
        Index("ix_sec_events_severity", "severity"),
    )

    execution_id: Mapped[Optional[uuid.UUID]] = mapped_column(UUID(as_uuid=True), ForeignKey("executions.id", ondelete="SET NULL"), nullable=True)
    agent_id: Mapped[Optional[uuid.UUID]] = mapped_column(UUID(as_uuid=True), ForeignKey("agents.id", ondelete="SET NULL"), nullable=True)
    event_type: Mapped[str] = mapped_column(String(80), nullable=False)
    severity: Mapped[str] = mapped_column(String(20), nullable=False)
    description: Mapped[str] = mapped_column(String(500), nullable=False)
    event_metadata: Mapped[dict[str, Any]] = mapped_column(JSONB, default=dict, nullable=False)

    # Relationships
    execution: Mapped[Optional["Execution"]] = relationship("Execution", back_populates="security_events")


class Approval(Base, UUIDMixin, TimestampMixin, TenantMixin):
    """Human-in-the-Loop authorization request record."""

    __tablename__ = "approvals"
    __table_args__ = (
        Index("ix_approvals_tenant_status", "tenant_id", "status"),
        Index("ix_approval_tenant_resolved", "tenant_id", "resolved_at"),
        Index("ix_approvals_expires", "expires_at"),
    )

    execution_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), ForeignKey("executions.id", ondelete="CASCADE"), nullable=False)
    agent_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), ForeignKey("agents.id", ondelete="CASCADE"), nullable=False)
    tool_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), ForeignKey("tools.id", ondelete="CASCADE"), nullable=False)
    requested_arguments: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False)
    modified_arguments: Mapped[Optional[dict[str, Any]]] = mapped_column(JSONB, nullable=True)
    requesting_principal: Mapped[str] = mapped_column(String(120), default="", nullable=False)
    tool_version: Mapped[str] = mapped_column(String(40), default="1.0.0", nullable=False)
    destination: Mapped[Optional[str]] = mapped_column(String(500), nullable=True)
    policy_version: Mapped[str] = mapped_column(String(80), default="baseline-v1", nullable=False)
    action_digest: Mapped[str] = mapped_column(String(64), default="", nullable=False)
    nonce: Mapped[str] = mapped_column(String(64), default="", nullable=False)
    required_approvals: Mapped[int] = mapped_column(Integer, default=1, nullable=False)
    approver_ids: Mapped[list[str]] = mapped_column(JSONB, default=list, nullable=False)
    status: Mapped[str] = mapped_column(String(30), default="PENDING", nullable=False)  # PENDING, PARTIALLY_APPROVED, APPROVED, REJECTED, EXPIRED, CONSUMED, CANCELLED
    risk_score: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    reviewer_user_id: Mapped[Optional[uuid.UUID]] = mapped_column(UUID(as_uuid=True), ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    rejection_reason: Mapped[Optional[str]] = mapped_column(String(500), nullable=True)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    resolved_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    consumed_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    emergency_cancelled_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)

    # Relationships
    execution: Mapped["Execution"] = relationship("Execution", back_populates="approvals")



class SecurityScan(Base, UUIDMixin, TimestampMixin, TenantMixin):
    """Persisted result of a hybrid AI threat detection scan."""

    __tablename__ = "security_scans"
    __table_args__ = (
        Index("ix_security_scans_tenant_created", "tenant_id", "created_at"),
        Index("ix_security_scans_disposition", "tenant_id", "disposition"),
        Index("ix_security_scans_severity", "tenant_id", "severity"),
    )

    agent_id: Mapped[Optional[uuid.UUID]] = mapped_column(
        UUID(as_uuid=True), ForeignKey("agents.id", ondelete="SET NULL"), nullable=True
    )
    session_id: Mapped[Optional[str]] = mapped_column(String(128), nullable=True)
    source_type: Mapped[str] = mapped_column(String(40), nullable=False, default="USER_PROMPT")
    detector_status: Mapped[str] = mapped_column(String(40), nullable=False)
    disposition: Mapped[str] = mapped_column(String(40), nullable=False)
    severity: Mapped[str] = mapped_column(String(20), nullable=False)
    threat_categories: Mapped[list[str]] = mapped_column(JSONB, default=list, nullable=False)
    classifier_scores: Mapped[dict[str, Any]] = mapped_column(JSONB, default=dict, nullable=False)
    evidence: Mapped[list[dict[str, Any]]] = mapped_column(JSONB, default=list, nullable=False)
    model_version: Mapped[str] = mapped_column(String(120), nullable=False)
    processing_time_ms: Mapped[float] = mapped_column(Float, nullable=False)
    chunks_analyzed: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    input_sha256: Mapped[str] = mapped_column(String(64), nullable=False)
