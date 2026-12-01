"""Alembic migration 0005: Risk events table with PostgreSQL RLS."""

from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

revision = "0005"
down_revision = "0004"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "risk_events",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column("tenant_id", postgresql.UUID(as_uuid=True), sa.ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False),
        sa.Column("agent_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("session_id", sa.String(128), nullable=True),
        sa.Column("tool_name", sa.String(120), nullable=True),
        sa.Column("risk_score", sa.Float, nullable=False),
        sa.Column("severity", sa.String(20), nullable=False),
        sa.Column("decision", sa.String(30), nullable=False),
        sa.Column("hard_violation_triggered", sa.Boolean, server_default=sa.text("false"), nullable=False),
        sa.Column("signal_contributions", postgresql.JSONB, server_default=sa.text("'[]'::jsonb"), nullable=False),
        sa.Column("reasons", postgresql.JSONB, server_default=sa.text("'[]'::jsonb"), nullable=False),
        sa.Column("detector_availability", postgresql.JSONB, server_default=sa.text("'{}'::jsonb"), nullable=False),
        sa.Column("policy_version", sa.String(80), nullable=False),
        sa.Column("matched_rules", postgresql.JSONB, server_default=sa.text("'[]'::jsonb"), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
    )
    op.create_index("ix_risk_events_tenant_created", "risk_events", ["tenant_id", "created_at"])
    op.create_index("ix_risk_events_severity", "risk_events", ["tenant_id", "severity"])
    op.create_index("ix_risk_events_decision", "risk_events", ["tenant_id", "decision"])

    op.execute("ALTER TABLE risk_events ENABLE ROW LEVEL SECURITY")
    op.execute(
        "CREATE POLICY risk_events_tenant_isolation ON risk_events "
        "USING (tenant_id::text = current_setting('app.current_tenant_id', true))"
    )


def downgrade() -> None:
    op.execute("DROP POLICY IF EXISTS risk_events_tenant_isolation ON risk_events")
    op.drop_table("risk_events")
