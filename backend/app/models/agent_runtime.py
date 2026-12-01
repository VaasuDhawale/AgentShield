"""Durable LLM assignments, delegated identities, and resource accounting."""

import uuid
from datetime import datetime

from sqlalchemy import Boolean, DateTime, ForeignKey, Index, Integer, String, Text, UniqueConstraint
from sqlalchemy.dialects.postgresql import JSONB, UUID
from sqlalchemy.orm import Mapped, mapped_column

from app.models.base import Base, TenantMixin, TimestampMixin, UUIDMixin


class LLMProfile(Base, TenantMixin, TimestampMixin, UUIDMixin):
    __tablename__ = "llm_profiles"
    __table_args__ = (UniqueConstraint("tenant_id", "name", name="uq_llm_profile_name"),)

    name: Mapped[str] = mapped_column(String(80))
    provider: Mapped[str] = mapped_column(String(32))
    endpoint: Mapped[str] = mapped_column(String(300))
    model: Mapped[str] = mapped_column(String(150))
    sealed_key: Mapped[str | None] = mapped_column(Text)
    registered_by: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True))
    approved: Mapped[bool] = mapped_column(Boolean, default=False)


class DelegationGrant(Base, TenantMixin, TimestampMixin, UUIDMixin):
    __tablename__ = "agent_delegation_grants"
    __table_args__ = (UniqueConstraint("tenant_id", "parent_agent_id", "child_agent_id", name="uq_agent_delegation_pair"),)

    parent_agent_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("agents.id", ondelete="CASCADE"))
    child_agent_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("agents.id", ondelete="CASCADE"))
    scopes: Mapped[list[str]] = mapped_column(JSONB, default=list)
    capabilities: Mapped[list[str]] = mapped_column(JSONB, default=list)
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)


class AgentRun(Base, TenantMixin, TimestampMixin, UUIDMixin):
    __tablename__ = "agent_runs"
    __table_args__ = (Index("ix_agent_runs_tenant_agent", "tenant_id", "agent_id"),)

    agent_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("agents.id", ondelete="CASCADE"))
    parent_run_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("agent_runs.id", ondelete="CASCADE"))
    source_credential_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True))
    claim_credential_id: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True))
    scopes: Mapped[list[str]] = mapped_column(JSONB, default=list)
    capabilities: Mapped[list[str]] = mapped_column(JSONB, default=list)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    sealed_message: Mapped[str | None] = mapped_column(Text)


class AgentUsage(Base, TenantMixin, TimestampMixin, UUIDMixin):
    __tablename__ = "agent_usage"
    __table_args__ = (Index("ix_agent_usage_budget", "tenant_id", "agent_id", "created_at"),)

    agent_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("agents.id", ondelete="CASCADE"))
    operation: Mapped[str] = mapped_column(String(48))
    reserved_tokens: Mapped[int] = mapped_column(Integer, default=0)
