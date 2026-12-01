"""Alembic migration 0004: DLP events and policies tables.

Creates:
  - dlp_events: Stores sanitized DLP findings (never raw secrets).
  - dlp_policies: Tenant-scoped DLP policy configuration.
  - PostgreSQL RLS policies for tenant isolation.
"""

from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

revision = "0004"
down_revision = "0003_security_scans"
branch_labels = None
depends_on = None


def upgrade() -> None:
    # --- dlp_events ---
    op.create_table(
        "dlp_events",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column("tenant_id", postgresql.UUID(as_uuid=True), sa.ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False),
        sa.Column("scan_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("entity_type", sa.String(60), nullable=False),
        sa.Column("classification", sa.String(30), nullable=False),
        sa.Column("action_taken", sa.String(30), nullable=False),
        sa.Column("target_type", sa.String(40), nullable=False),
        sa.Column("score", sa.Float, nullable=False),
        sa.Column("fingerprint", sa.String(64), nullable=False, comment="SHA-256 keyed fingerprint; NOT the raw detected value"),
        sa.Column("redacted_preview", sa.String(60), nullable=True, comment="Partially masked value preview"),
        sa.Column("recognizer_id", sa.String(100), nullable=False),
        sa.Column("start_offset", sa.Integer, nullable=False),
        sa.Column("end_offset", sa.Integer, nullable=False),
        sa.Column("metadata", postgresql.JSONB, server_default=sa.text("'{}'::jsonb"), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
    )
    op.create_index("ix_dlp_events_tenant_created", "dlp_events", ["tenant_id", "created_at"])
    op.create_index("ix_dlp_events_entity_type", "dlp_events", ["tenant_id", "entity_type"])
    op.create_index("ix_dlp_events_classification", "dlp_events", ["tenant_id", "classification"])
    op.create_index("ix_dlp_events_scan_id", "dlp_events", ["scan_id"])

    # --- dlp_policies ---
    op.create_table(
        "dlp_policies",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column("tenant_id", postgresql.UUID(as_uuid=True), sa.ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False),
        sa.Column("name", sa.String(200), nullable=False),
        sa.Column("description", sa.Text, server_default="", nullable=False),
        sa.Column("enabled", sa.Boolean, server_default=sa.text("true"), nullable=False),
        sa.Column("default_action", sa.String(30), server_default="REDACT", nullable=False),
        sa.Column("rules", postgresql.JSONB, server_default=sa.text("'[]'::jsonb"), nullable=False),
        sa.Column("allow_external_detection", sa.Boolean, server_default=sa.text("false"), nullable=False),
        sa.Column("buffer_streaming_output", sa.Boolean, server_default=sa.text("true"), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
    )
    op.create_index("ix_dlp_policies_tenant_active", "dlp_policies", ["tenant_id", "enabled"])

    # --- RLS ---
    op.execute("ALTER TABLE dlp_events ENABLE ROW LEVEL SECURITY")
    op.execute("ALTER TABLE dlp_policies ENABLE ROW LEVEL SECURITY")
    op.execute(
        "CREATE POLICY dlp_events_tenant_isolation ON dlp_events "
        "USING (tenant_id::text = current_setting('app.current_tenant_id', true))"
    )
    op.execute(
        "CREATE POLICY dlp_policies_tenant_isolation ON dlp_policies "
        "USING (tenant_id::text = current_setting('app.current_tenant_id', true))"
    )


def downgrade() -> None:
    op.execute("DROP POLICY IF EXISTS dlp_policies_tenant_isolation ON dlp_policies")
    op.execute("DROP POLICY IF EXISTS dlp_events_tenant_isolation ON dlp_events")
    op.drop_table("dlp_policies")
    op.drop_table("dlp_events")
