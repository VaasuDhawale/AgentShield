"""Tenant-owned investigation, alert and measurement records."""

from datetime import datetime
from typing import Any
from uuid import UUID

from sqlalchemy import DateTime, ForeignKey, Index, String, Text, UniqueConstraint, event
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.engine import Connection
from sqlalchemy.orm import Mapped, Mapper, mapped_column

from app.models.base import Base, TenantMixin, TimestampMixin, UUIDMixin


class IncidentEntry(Base, UUIDMixin, TenantMixin, TimestampMixin):
    __tablename__ = "incident_entries"
    __table_args__ = (
        Index("ix_incident_entry_timeline", "tenant_id", "incident_id", "created_at", "id"),
        UniqueConstraint("tenant_id", "incident_id", "evidence_id", name="uq_incident_evidence"),
    )

    incident_id: Mapped[UUID] = mapped_column(ForeignKey("incidents.id", ondelete="RESTRICT"))
    actor_id: Mapped[UUID] = mapped_column(ForeignKey("users.id", ondelete="RESTRICT"))
    kind: Mapped[str] = mapped_column(String(30))
    note: Mapped[str | None] = mapped_column(Text)
    evidence_id: Mapped[UUID | None] = mapped_column(ForeignKey("audit_logs.id", ondelete="RESTRICT"))
    details: Mapped[dict[str, Any]] = mapped_column(JSONB, default=dict)


class AlertSetting(Base, TenantMixin):
    __tablename__ = "security_alert_settings"

    tenant_id: Mapped[UUID] = mapped_column(ForeignKey("tenants.id", ondelete="CASCADE"), primary_key=True)
    minimum_severity: Mapped[str] = mapped_column(String(16))
    group_minutes: Mapped[int]


class SecurityAlert(Base, UUIDMixin, TenantMixin, TimestampMixin):
    __tablename__ = "security_alerts"
    __table_args__ = (
        Index("ix_alert_tenant_updated", "tenant_id", "updated_at", "id"),
        Index("ix_alert_tenant_fingerprint", "tenant_id", "fingerprint", "created_at"),
    )

    fingerprint: Mapped[str] = mapped_column(String(64))
    event_type: Mapped[str] = mapped_column(String(80))
    severity: Mapped[str] = mapped_column(String(16))
    agent_id: Mapped[UUID | None]
    first_event_id: Mapped[UUID] = mapped_column(ForeignKey("audit_logs.id", ondelete="RESTRICT"))
    last_event_id: Mapped[UUID] = mapped_column(ForeignKey("audit_logs.id", ondelete="RESTRICT"))
    last_event_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    count: Mapped[int] = mapped_column(default=1)
    acknowledged_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    acknowledged_by: Mapped[UUID | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"))
    webhook_status: Mapped[str | None] = mapped_column(String(16))


class BehaviorBaseline(Base, UUIDMixin, TenantMixin, TimestampMixin):
    __tablename__ = "behavior_baselines"
    __table_args__ = (
        UniqueConstraint("tenant_id", "agent_id", "version", name="uq_behavior_baseline_version"),
    )

    agent_id: Mapped[UUID] = mapped_column(ForeignKey("agents.id", ondelete="RESTRICT"))
    version: Mapped[int]
    algorithm_version: Mapped[int]
    start: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    end: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    execution_count: Mapped[int]
    statistics: Mapped[dict[str, Any]] = mapped_column(JSONB)


class BehaviorAssessment(Base, UUIDMixin, TenantMixin, TimestampMixin):
    __tablename__ = "behavior_assessments"
    __table_args__ = (
        UniqueConstraint("tenant_id", "baseline_id", "start", name="uq_behavior_assessment_window"),
    )

    baseline_id: Mapped[UUID] = mapped_column(ForeignKey("behavior_baselines.id", ondelete="RESTRICT"))
    start: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    end: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    observations: Mapped[list[dict[str, Any]]] = mapped_column(JSONB)


class ModelEvaluation(Base, UUIDMixin, TenantMixin, TimestampMixin):
    __tablename__ = "model_evaluations"
    __table_args__ = (
        Index("ix_model_evaluation_tenant_created", "tenant_id", "created_at", "id"),
        UniqueConstraint("tenant_id", "model_version", "dataset_sha256", name="uq_model_evaluation_dataset"),
    )

    model_version: Mapped[str] = mapped_column(String(120))
    dataset_sha256: Mapped[str] = mapped_column(String(64))
    true_positive: Mapped[int]
    false_positive: Mapped[int]
    true_negative: Mapped[int]
    false_negative: Mapped[int]


def _reject_mutation(mapper: Mapper[object], connection: Connection, target: object) -> None:
    raise ValueError("Investigation and measurement evidence is append-only")


for _model in (IncidentEntry, BehaviorBaseline, BehaviorAssessment, ModelEvaluation):
    event.listen(_model, "before_update", _reject_mutation)
    event.listen(_model, "before_delete", _reject_mutation)
