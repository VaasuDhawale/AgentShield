"""Add security_scans table with PostgreSQL RLS enforcement.

Revision ID: 0003_security_scans
Revises: 0002_agent_credentials_and_membership_role
Create Date: 2026-11-28 16:05:00.000000
"""

from typing import Sequence, Union
from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

revision: str = "0003_security_scans"
down_revision: Union[str, None] = "0002_agent_credentials_and_membership_role"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.create_table(
        "security_scans",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column("tenant_id", postgresql.UUID(as_uuid=True), sa.ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False),
        sa.Column("agent_id", postgresql.UUID(as_uuid=True), sa.ForeignKey("agents.id", ondelete="SET NULL"), nullable=True),
        sa.Column("session_id", sa.String(128), nullable=True),
        sa.Column("source_type", sa.String(40), nullable=False, server_default="USER_PROMPT"),
        sa.Column("detector_status", sa.String(40), nullable=False),
        sa.Column("disposition", sa.String(40), nullable=False),
        sa.Column("severity", sa.String(20), nullable=False),
        sa.Column("threat_categories", postgresql.JSONB(astext_type=sa.Text()), nullable=False, server_default="[]"),
        sa.Column("classifier_scores", postgresql.JSONB(astext_type=sa.Text()), nullable=False, server_default="{}"),
        sa.Column("evidence", postgresql.JSONB(astext_type=sa.Text()), nullable=False, server_default="[]"),
        sa.Column("model_version", sa.String(120), nullable=False),
        sa.Column("processing_time_ms", sa.Float(), nullable=False),
        sa.Column("chunks_analyzed", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("input_sha256", sa.String(64), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_index("ix_security_scans_tenant_created", "security_scans", ["tenant_id", "created_at"])
    op.create_index("ix_security_scans_disposition", "security_scans", ["tenant_id", "disposition"])
    op.create_index("ix_security_scans_severity", "security_scans", ["tenant_id", "severity"])

    op.execute("ALTER TABLE security_scans ENABLE ROW LEVEL SECURITY;")
    op.execute("ALTER TABLE security_scans FORCE ROW LEVEL SECURITY;")
    op.execute("""
        DO $$
        BEGIN
            IF NOT EXISTS (
                SELECT 1 FROM pg_policies WHERE tablename = 'security_scans' AND policyname = 'tenant_isolation_policy'
            ) THEN
                CREATE POLICY tenant_isolation_policy ON security_scans
                    FOR ALL
                    TO agentshield_app
                    USING (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid);
            END IF;
        END $$;
    """)


def downgrade() -> None:
    op.execute("DROP POLICY IF EXISTS tenant_isolation_policy ON security_scans;")
    op.execute("ALTER TABLE security_scans DISABLE ROW LEVEL SECURITY;")
    op.drop_table("security_scans")
