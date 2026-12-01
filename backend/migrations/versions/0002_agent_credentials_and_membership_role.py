"""Add agent credentials table and membership role relation with RLS.

Revision ID: 0002_agent_credentials_and_membership_role
Revises: 0001_initial_schema_and_rls
Create Date: 2026-11-28 15:50:00.000000
"""

from typing import Sequence, Union
from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

revision: str = "0002_agent_credentials_and_membership_role"
down_revision: Union[str, None] = "0001_initial_schema_and_rls"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    # Alembic records this revision after upgrade(), and its ID exceeds the default width.
    op.alter_column("alembic_version", "version_num", existing_type=sa.String(32), type_=sa.String(128))

    # 1. Add role_id to memberships table
    op.add_column(
        "memberships",
        sa.Column(
            "role_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("roles.id", ondelete="SET NULL"),
            nullable=True,
        ),
    )
    op.create_index("ix_memberships_role_id", "memberships", ["role_id"])

    # 2. Create agent_credentials table
    op.create_table(
        "agent_credentials",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column(
            "tenant_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("tenants.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column(
            "agent_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("agents.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("name", sa.String(100), nullable=False),
        sa.Column("prefix", sa.String(30), nullable=False),
        sa.Column("key_hash", sa.String(128), nullable=False),
        sa.Column(
            "scopes",
            postgresql.JSONB(astext_type=sa.Text()),
            nullable=False,
            server_default="[]",
        ),
        sa.Column("is_revoked", sa.Boolean(), nullable=False, server_default="false"),
        sa.Column("revoked_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("last_used_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.UniqueConstraint("tenant_id", "prefix", name="uq_agent_credential_tenant_prefix"),
    )
    op.create_index("ix_agent_credentials_prefix", "agent_credentials", ["prefix"])
    op.create_index("ix_agent_credentials_agent", "agent_credentials", ["agent_id"])
    op.create_index("ix_agent_credentials_status", "agent_credentials", ["tenant_id", "is_revoked"])

    # 3. Enable and force PostgreSQL Row-Level Security (RLS) on agent_credentials
    op.execute("ALTER TABLE agent_credentials ENABLE ROW LEVEL SECURITY;")
    op.execute("ALTER TABLE agent_credentials FORCE ROW LEVEL SECURITY;")
    op.execute("""
        DO $$
        BEGIN
            IF NOT EXISTS (
                SELECT 1 FROM pg_policies WHERE tablename = 'agent_credentials' AND policyname = 'tenant_isolation_policy'
            ) THEN
                CREATE POLICY tenant_isolation_policy ON agent_credentials
                    FOR ALL
                    TO agentshield_app
                    USING (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid);
            END IF;
        END $$;
    """)


def downgrade() -> None:
    op.execute("DROP POLICY IF EXISTS tenant_isolation_policy ON agent_credentials;")
    op.execute("ALTER TABLE agent_credentials DISABLE ROW LEVEL SECURITY;")
    op.drop_table("agent_credentials")
    op.drop_index("ix_memberships_role_id", "memberships")
    op.drop_column("memberships", "role_id")
