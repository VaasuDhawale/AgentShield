"""DLP event and policy ORM models — Phase 6."""

import uuid
from datetime import datetime, timezone
from typing import Optional

from sqlalchemy import DateTime, Float, ForeignKey, Index, Integer, String, Text
from sqlalchemy.dialects.postgresql import JSONB, UUID
from sqlalchemy.orm import Mapped, mapped_column

from app.models.base import Base, TenantMixin, TimestampMixin, UUIDMixin


class DLPEvent(Base, UUIDMixin, TimestampMixin, TenantMixin):
    """Persisted DLP finding event — stores sanitized data only, never raw secrets."""

    __tablename__ = "dlp_events"
    __table_args__ = (
        Index("ix_dlp_events_tenant_created", "tenant_id", "created_at"),
        Index("ix_dlp_events_entity_type", "tenant_id", "entity_type"),
        Index("ix_dlp_events_classification", "tenant_id", "classification"),
        Index("ix_dlp_events_scan_id", "scan_id"),
    )

    scan_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), nullable=False)
    entity_type: Mapped[str] = mapped_column(String(60), nullable=False)
    classification: Mapped[str] = mapped_column(String(30), nullable=False)
    action_taken: Mapped[str] = mapped_column(String(30), nullable=False)
    target_type: Mapped[str] = mapped_column(String(40), nullable=False)
    score: Mapped[float] = mapped_column(Float, nullable=False)
    fingerprint: Mapped[str] = mapped_column(
        String(64), nullable=False,
        comment="SHA-256 keyed fingerprint; NOT the raw detected value",
    )
    redacted_preview: Mapped[Optional[str]] = mapped_column(
        String(60), nullable=True,
        comment="Partially masked value preview (e.g. j***@example.com)",
    )
    recognizer_id: Mapped[str] = mapped_column(String(100), nullable=False)
    start_offset: Mapped[int] = mapped_column(Integer, nullable=False)
    end_offset: Mapped[int] = mapped_column(Integer, nullable=False)
    event_metadata: Mapped[dict] = mapped_column("metadata", JSONB, default=dict, nullable=False)


class DLPPolicy(Base, UUIDMixin, TimestampMixin, TenantMixin):
    """Tenant-scoped DLP policy configuration persisted in database."""

    __tablename__ = "dlp_policies"
    __table_args__ = (
        Index("ix_dlp_policies_tenant_active", "tenant_id", "enabled"),
    )

    name: Mapped[str] = mapped_column(String(200), nullable=False)
    description: Mapped[str] = mapped_column(Text, default="", nullable=False)
    enabled: Mapped[bool] = mapped_column(default=True, nullable=False)
    default_action: Mapped[str] = mapped_column(
        String(30), default="REDACT", nullable=False
    )
    rules: Mapped[list] = mapped_column(JSONB, default=list, nullable=False)
    allow_external_detection: Mapped[bool] = mapped_column(default=False, nullable=False)
    buffer_streaming_output: Mapped[bool] = mapped_column(default=True, nullable=False)
