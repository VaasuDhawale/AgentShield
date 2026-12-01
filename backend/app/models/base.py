"""Declarative Base and reusable mixins for all AgentShield database models.

Includes:
- RFC 4122 v4 UUID primary keys
- Timezone-aware UTC timestamps
- Tenant foreign key mixin with indexing for RLS compatibility
"""

import uuid
from datetime import datetime, timezone

from sqlalchemy import DateTime, ForeignKey
from sqlalchemy.dialects.postgresql import JSONB, UUID
from sqlalchemy.ext.compiler import compiles
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column
from sqlalchemy.sql.compiler import TypeCompiler


# SQLite compatibility for unit testing JSONB columns
@compiles(JSONB, "sqlite")  # type: ignore[no-untyped-call, misc]
def _compile_jsonb_sqlite(type_: JSONB, compiler: TypeCompiler, **kw: object) -> str:
    return "JSON"


class Base(DeclarativeBase):
    """Root declarative base."""
    pass


class UUIDMixin:
    """Provides a primary key with UUIDv4."""

    id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        primary_key=True,
        default=uuid.uuid4,
        index=True,
    )


class TimestampMixin:
    """Provides timezone-aware UTC created_at and updated_at timestamps."""

    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        nullable=False,
        index=True,
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        onupdate=lambda: datetime.now(timezone.utc),
        nullable=False,
    )


class TenantMixin:
    """Enforces multi-tenant data isolation with indexed tenant_id foreign key."""

    tenant_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("tenants.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
