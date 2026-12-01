"""RiskEvent ORM model — Phase 7."""

import uuid
from typing import Any, Optional

from sqlalchemy import Boolean, Float, Index, String
from sqlalchemy.dialects.postgresql import JSONB, UUID
from sqlalchemy.orm import Mapped, mapped_column

from app.models.base import Base, TenantMixin, TimestampMixin, UUIDMixin


class RiskEvent(Base, UUIDMixin, TimestampMixin, TenantMixin):
    """Persisted explainable risk evaluation & policy enforcement decision."""

    __tablename__ = "risk_events"
    __table_args__ = (
        Index("ix_risk_events_tenant_created", "tenant_id", "created_at"),
        Index("ix_risk_events_severity", "tenant_id", "severity"),
        Index("ix_risk_events_decision", "tenant_id", "decision"),
    )

    agent_id: Mapped[Optional[uuid.UUID]] = mapped_column(UUID(as_uuid=True), nullable=True)
    session_id: Mapped[Optional[str]] = mapped_column(String(128), nullable=True)
    tool_name: Mapped[Optional[str]] = mapped_column(String(120), nullable=True)
    risk_score: Mapped[float] = mapped_column(Float, nullable=False)
    severity: Mapped[str] = mapped_column(String(20), nullable=False)
    decision: Mapped[str] = mapped_column(String(30), nullable=False)
    hard_violation_triggered: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    signal_contributions: Mapped[list[dict[str, Any]]] = mapped_column(JSONB, default=list, nullable=False)
    reasons: Mapped[list[str]] = mapped_column(JSONB, default=list, nullable=False)
    detector_availability: Mapped[dict[str, Any]] = mapped_column(JSONB, default=dict, nullable=False)
    policy_version: Mapped[str] = mapped_column(String(80), nullable=False)
    matched_rules: Mapped[list[str]] = mapped_column(JSONB, default=list, nullable=False)
    matched_policy_ids: Mapped[list[str]] = mapped_column(JSONB, default=list, server_default="[]", nullable=False)
