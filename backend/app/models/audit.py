"""AuditLog, Incident, Notification, and OutboxEvent models."""

import uuid
from datetime import datetime, timezone
from typing import Any, Optional

from sqlalchemy import (
    BigInteger,
    DateTime,
    Float,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
    UniqueConstraint,
    event,
)
from sqlalchemy.dialects.postgresql import JSONB, UUID
from sqlalchemy.engine import Connection
from sqlalchemy.orm import Mapped, Mapper, mapped_column

from app.models.base import Base, TenantMixin, TimestampMixin, UUIDMixin


class _AuditColumns:
    agent_id: Mapped[Optional[uuid.UUID]] = mapped_column(UUID(as_uuid=True))
    execution_id: Mapped[Optional[uuid.UUID]] = mapped_column(UUID(as_uuid=True))
    trace_id: Mapped[Optional[str]] = mapped_column(String(32))
    severity: Mapped[Optional[str]] = mapped_column(String(16))
    risk_score: Mapped[Optional[float]] = mapped_column(Float)
    decision: Mapped[Optional[str]] = mapped_column(String(24))
    policy_version: Mapped[Optional[str]] = mapped_column(String(80))
    sanitized_metadata: Mapped[Optional[dict[str, Any]]] = mapped_column(JSONB)
    actor_id: Mapped[str] = mapped_column(String(100), nullable=False)  # User UUID or Agent UUID
    actor_type: Mapped[str] = mapped_column(String(30), nullable=False)  # USER, AGENT, SYSTEM
    action: Mapped[str] = mapped_column(String(100), nullable=False)  # TOOL_CALL_APPROVED, POLICY_CREATED, etc.
    target_resource: Mapped[str] = mapped_column(String(200), nullable=False)
    payload_hash: Mapped[str] = mapped_column(String(64), nullable=False)  # SHA-256 of payload
    previous_record_hash: Mapped[str] = mapped_column(String(64), default="", nullable=False)
    record_signature: Mapped[str] = mapped_column(String(128), default="", nullable=False)
    ip_address: Mapped[Optional[str]] = mapped_column(String(45), nullable=True)
    user_agent: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        nullable=False,
    )


class AuditLog(Base, _AuditColumns, UUIDMixin, TenantMixin):
    """Stored tenant audit evidence."""

    __tablename__ = "audit_logs"
    __table_args__ = (
        Index("ix_audit_logs_tenant_created", "tenant_id", "created_at"),
        Index("ix_audit_logs_actor", "actor_id"),
        Index("uq_audit_tenant_sequence", "tenant_id", "sequence", unique=True),
        Index("ix_audit_tenant_trace", "tenant_id", "trace_id", "sequence"),
    )

    tenant_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("tenants.id", ondelete="RESTRICT"), nullable=False)
    sequence: Mapped[Optional[int]] = mapped_column(BigInteger)


class SystemAuditLog(Base, _AuditColumns, UUIDMixin):
    """Audit evidence for attempts without a verified tenant."""

    __tablename__ = "system_audit_logs"
    sequence: Mapped[int] = mapped_column(BigInteger, unique=True)


@event.listens_for(SystemAuditLog, "before_update")
@event.listens_for(SystemAuditLog, "before_delete")
@event.listens_for(AuditLog, "before_update")
@event.listens_for(AuditLog, "before_delete")
def reject_audit_mutation(mapper: Mapper[object], connection: Connection, target: object) -> None:
    raise ValueError("Audit evidence is append-only")


class Incident(Base, UUIDMixin, TimestampMixin, TenantMixin):
    """Security incident record created upon critical threat detection."""

    __tablename__ = "incidents"
    __table_args__ = (
        Index("ix_incidents_tenant_status", "tenant_id", "status"),
        Index("ix_incidents_severity", "severity"),
        UniqueConstraint("tenant_id", "trigger_event_id", name="uq_incident_trigger_event"),
    )

    title: Mapped[str] = mapped_column(String(200), nullable=False)
    description: Mapped[str] = mapped_column(Text, default="", nullable=False)
    severity: Mapped[str] = mapped_column(String(20), nullable=False)  # CRITICAL, HIGH, MEDIUM, LOW
    status: Mapped[str] = mapped_column(String(30), default="OPEN", nullable=False)  # OPEN, INVESTIGATING, MITIGATED, RESOLVED
    assigned_user_id: Mapped[Optional[uuid.UUID]] = mapped_column(UUID(as_uuid=True), ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    trigger_threat_id: Mapped[Optional[uuid.UUID]] = mapped_column(UUID(as_uuid=True), ForeignKey("threats.id", ondelete="SET NULL"), nullable=True)
    priority: Mapped[str] = mapped_column(String(4), default="P2", server_default="P2", nullable=False)
    owner_user_id: Mapped[Optional[uuid.UUID]] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"))
    trigger_event_id: Mapped[Optional[uuid.UUID]] = mapped_column(ForeignKey("audit_logs.id", ondelete="RESTRICT"))
    resolution: Mapped[Optional[str]] = mapped_column(Text)
    resolved_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True))


class Notification(Base, UUIDMixin, TimestampMixin, TenantMixin):
    """User/Operator notification dispatch record."""

    __tablename__ = "notifications"
    __table_args__ = (
        Index("ix_notifications_user_status", "recipient_user_id", "status"),
    )

    recipient_user_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), ForeignKey("users.id", ondelete="CASCADE"), nullable=False)
    channel: Mapped[str] = mapped_column(String(30), default="WEBSOCKET", nullable=False)  # WEBSOCKET, EMAIL, WEBHOOK
    title: Mapped[str] = mapped_column(String(150), nullable=False)
    message: Mapped[str] = mapped_column(Text, nullable=False)
    status: Mapped[str] = mapped_column(String(30), default="PENDING", nullable=False)  # PENDING, SENT, FAILED
    sent_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)


class OutboxEvent(Base, UUIDMixin, TenantMixin):
    """Reliable transactional outbox event for asynchronous publishing."""

    __tablename__ = "outbox_events"
    __table_args__ = (
        Index("ix_outbox_events_status", "status", "scheduled_at"),
        Index("ix_outbox_events_tenant_aggregate_created", "tenant_id", "aggregate_type", "created_at", "id"),
    )

    aggregate_type: Mapped[str] = mapped_column(String(50), nullable=False)  # EXECUTION, THREAT, APPROVAL
    aggregate_id: Mapped[str] = mapped_column(String(100), nullable=False)
    event_type: Mapped[str] = mapped_column(String(80), nullable=False)
    payload: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False)
    status: Mapped[str] = mapped_column(String(30), default="PENDING", nullable=False)  # PENDING, PROCESSED, FAILED
    retry_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    scheduled_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        nullable=False,
    )
    processed_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        nullable=False,
    )


class SystemAuditOutbox(Base):
    """Durable publication entry for system audit evidence."""

    __tablename__ = "system_audit_outbox"
    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True)
    event_type: Mapped[str] = mapped_column(String(80), nullable=False)
    sequence: Mapped[int] = mapped_column(BigInteger, unique=True)


class AuditUnscopedLock(Base):
    """SQLite write-lock anchor for events without a verified tenant."""

    __tablename__ = "audit_unscoped_lock"
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=False)
