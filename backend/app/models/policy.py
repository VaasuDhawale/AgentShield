"""Policy and PolicyVersion models."""

import uuid
from typing import Any, List, Optional

from sqlalchemy import Boolean, ForeignKey, Index, Integer, String, UniqueConstraint, text
from sqlalchemy.dialects.postgresql import JSONB, UUID
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.models.base import Base, TenantMixin, TimestampMixin, UUIDMixin


class Policy(Base, UUIDMixin, TimestampMixin, TenantMixin):
    """Declarative security policy container."""

    __tablename__ = "policies"
    __table_args__ = (
        UniqueConstraint("tenant_id", "name", name="uq_policy_tenant_name"),
        Index("ix_policies_tenant_status", "tenant_id", "status"),
    )

    name: Mapped[str] = mapped_column(String(100), nullable=False)
    description: Mapped[str] = mapped_column(String(500), default="", nullable=False)
    policy_type: Mapped[str] = mapped_column(String(50), nullable=False)  # RBAC, ABAC, GUARDRAIL, EGRESS
    target_type: Mapped[str] = mapped_column(String(50), nullable=False)  # AGENT, TOOL, PROMPT, TENANT
    status: Mapped[str] = mapped_column(String(30), default="ACTIVE", nullable=False)  # ACTIVE, DRAFT, ARCHIVED
    priority: Mapped[int] = mapped_column(Integer, default=100, nullable=False)

    # Relationships
    versions: Mapped[List["PolicyVersion"]] = relationship("PolicyVersion", back_populates="policy", cascade="all, delete-orphan")


class PolicyVersion(Base, UUIDMixin, TimestampMixin, TenantMixin):
    """Immutable, versioned policy rule definition."""

    __tablename__ = "policy_versions"
    __table_args__ = (
        UniqueConstraint("policy_id", "version_number", name="uq_policy_version"),
        Index("ix_policy_versions_active", "policy_id", "is_active"),
        Index(
            "uq_policy_versions_one_active",
            "policy_id",
            unique=True,
            postgresql_where=text("is_active"),
            sqlite_where=text("is_active"),
        ),
    )

    policy_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), ForeignKey("policies.id", ondelete="CASCADE"), nullable=False)
    version_number: Mapped[int] = mapped_column(Integer, nullable=False)
    rule_definition: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False)
    created_by_user_id: Mapped[Optional[uuid.UUID]] = mapped_column(UUID(as_uuid=True), ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    is_active: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)

    # Relationships
    policy: Mapped["Policy"] = relationship("Policy", back_populates="versions")
