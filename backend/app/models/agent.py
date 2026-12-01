"""Agent, AgentCapability, Integration, and Tool models."""

import uuid
from datetime import datetime
from typing import Any, List, Optional

from sqlalchemy import Boolean, DateTime, ForeignKey, Index, Integer, String, UniqueConstraint
from sqlalchemy.dialects.postgresql import JSONB, UUID
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.models.base import Base, TenantMixin, TimestampMixin, UUIDMixin


class Agent(Base, UUIDMixin, TimestampMixin, TenantMixin):
    """Governed AI Agent entity."""

    __tablename__ = "agents"
    __table_args__ = (
        UniqueConstraint("tenant_id", "slug", name="uq_agent_tenant_slug"),
        Index("ix_agents_tenant_status", "tenant_id", "status"),
    )

    name: Mapped[str] = mapped_column(String(100), nullable=False)
    slug: Mapped[str] = mapped_column(String(100), nullable=False)
    description: Mapped[str] = mapped_column(String(500), default="", nullable=False)
    framework: Mapped[str] = mapped_column(String(50), default="CUSTOM", nullable=False)  # LangChain, AutoGen, CrewAI, Custom
    model_name: Mapped[str] = mapped_column(String(100), nullable=False)
    status: Mapped[str] = mapped_column(String(30), default="ACTIVE", nullable=False)  # ACTIVE, SUSPENDED, DECOMMISSIONED
    is_active: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    risk_level: Mapped[str] = mapped_column(String(20), default="LOW", nullable=False)  # CRITICAL, HIGH, MEDIUM, LOW
    model_profile_id: Mapped[Optional[uuid.UUID]] = mapped_column(ForeignKey("llm_profiles.id", ondelete="SET NULL"))
    last_heartbeat_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True))
    requests_per_minute: Mapped[Optional[int]] = mapped_column(Integer)
    tokens_per_minute: Mapped[Optional[int]] = mapped_column(Integer)

    # Relationships
    capabilities: Mapped[List["AgentCapability"]] = relationship("AgentCapability", back_populates="agent", cascade="all, delete-orphan")


class AgentCapability(Base, UUIDMixin, TimestampMixin, TenantMixin):
    """Specific operational capability assigned to an agent."""

    __tablename__ = "agent_capabilities"
    __table_args__ = (
        UniqueConstraint("tenant_id", "agent_id", "capability_type", name="uq_agent_capability"),
        Index("ix_agent_capabilities_agent", "agent_id"),
    )

    agent_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), ForeignKey("agents.id", ondelete="CASCADE"), nullable=False)
    capability_type: Mapped[str] = mapped_column(String(60), nullable=False)  # FILE_SYSTEM, DATABASE, CODE_EXEC, NETWORK_CALL
    is_enabled: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    parameters: Mapped[dict[str, Any]] = mapped_column(JSONB, default=dict, nullable=False)

    # Relationships
    agent: Mapped["Agent"] = relationship("Agent", back_populates="capabilities")


class Integration(Base, UUIDMixin, TimestampMixin, TenantMixin):
    """Upstream service or protocol integration (MCP Server, LLM Provider, Webhook)."""

    __tablename__ = "integrations"
    __table_args__ = (
        UniqueConstraint("tenant_id", "name", name="uq_integration_tenant_name"),
        Index("ix_integrations_tenant_type", "tenant_id", "integration_type"),
    )

    name: Mapped[str] = mapped_column(String(100), nullable=False)
    integration_type: Mapped[str] = mapped_column(String(50), nullable=False)  # MCP, LLM_PROVIDER, WEBHOOK
    endpoint_url: Mapped[str] = mapped_column(String(500), nullable=False)
    config_encrypted: Mapped[dict[str, Any]] = mapped_column(JSONB, default=dict, nullable=False)
    mcp_configuration: Mapped[dict[str, Any]] = mapped_column(JSONB, default=dict, nullable=False)
    status: Mapped[str] = mapped_column(String(30), default="HEALTHY", nullable=False)

    # Relationships
    tools: Mapped[List["Tool"]] = relationship("Tool", back_populates="integration", cascade="all, delete-orphan")


class Tool(Base, UUIDMixin, TimestampMixin, TenantMixin):
    """Executable tool exposed to AI agents via MCP or custom adapters."""

    __tablename__ = "tools"
    __table_args__ = (
        UniqueConstraint("tenant_id", "integration_id", "name", name="uq_tool_tenant_integration_name"),
        Index("ix_tools_tenant_name", "tenant_id", "name"),
    )

    integration_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), ForeignKey("integrations.id", ondelete="CASCADE"), nullable=False)
    name: Mapped[str] = mapped_column(String(100), nullable=False)
    description: Mapped[str] = mapped_column(String(500), default="", nullable=False)
    input_schema: Mapped[dict[str, Any]] = mapped_column(JSONB, default=dict, nullable=False)
    is_destructive: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    is_read_only: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    requires_approval: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    requires_dual_approval: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    version: Mapped[str] = mapped_column(String(40), default="1.0.0", nullable=False)
    mcp_metadata: Mapped[dict[str, Any]] = mapped_column(JSONB, default=dict, nullable=False)

    # Relationships
    integration: Mapped["Integration"] = relationship("Integration", back_populates="tools")



class AgentCredential(Base, UUIDMixin, TimestampMixin, TenantMixin):
    """Scoped, rotatable API credentials for autonomous AI agents."""

    __tablename__ = "agent_credentials"
    __table_args__ = (
        UniqueConstraint("tenant_id", "prefix", name="uq_agent_credential_tenant_prefix"),
        Index("ix_agent_credentials_prefix", "prefix"),
        Index("ix_agent_credentials_agent", "agent_id"),
        Index("ix_agent_credentials_status", "tenant_id", "is_revoked"),
    )

    agent_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), ForeignKey("agents.id", ondelete="CASCADE"), nullable=False)
    name: Mapped[str] = mapped_column(String(100), nullable=False)
    prefix: Mapped[str] = mapped_column(String(30), nullable=False)  # Public lookup identifier
    key_hash: Mapped[str] = mapped_column(String(128), nullable=False)  # SHA-256 hash of secret
    scopes: Mapped[list[str]] = mapped_column(JSONB, default=list, nullable=False)  # E.g. ["tools:call", "prompts:intercept"]
    is_revoked: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    revoked_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    expires_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    last_used_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    delegated_run_id: Mapped[Optional[uuid.UUID]] = mapped_column(ForeignKey("agent_runs.id", ondelete="CASCADE"))

    # Relationships
    agent: Mapped["Agent"] = relationship("Agent")


class MCPToolReview(Base, UUIDMixin, TimestampMixin, TenantMixin):
    """An approved MCP schema and permission snapshot for a specific tool version."""

    __tablename__ = "mcp_tool_reviews"
    __table_args__ = (UniqueConstraint("tool_id", "version", name="uq_mcp_review_tool_version"),)

    tool_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), ForeignKey("tools.id", ondelete="CASCADE"))
    version: Mapped[str] = mapped_column(String(40), nullable=False)
    reviewer_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), ForeignKey("users.id", ondelete="RESTRICT"))
    definition: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False)
