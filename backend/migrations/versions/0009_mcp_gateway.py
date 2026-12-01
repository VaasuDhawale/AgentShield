"""Add persisted MCP registry settings and reviewed tool metadata."""

from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects.postgresql import JSONB, UUID

revision = "0009"
down_revision = "0008"
branch_labels = None
depends_on = None


def upgrade() -> None:
    for table, column in (("integrations", "mcp_configuration"), ("tools", "mcp_metadata")):
        op.add_column(table, sa.Column(column, JSONB, nullable=False, server_default=sa.text("'{}'::jsonb")))
    op.create_table(
        "mcp_tool_reviews",
        sa.Column("id", UUID(as_uuid=True), primary_key=True),
        sa.Column("tenant_id", UUID(as_uuid=True), sa.ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False),
        sa.Column("tool_id", UUID(as_uuid=True), sa.ForeignKey("tools.id", ondelete="CASCADE"), nullable=False),
        sa.Column("reviewer_id", UUID(as_uuid=True), sa.ForeignKey("users.id", ondelete="RESTRICT"), nullable=False),
        sa.Column("version", sa.String(40), nullable=False),
        sa.Column("definition", JSONB, nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.UniqueConstraint("tool_id", "version", name="uq_mcp_review_tool_version"),
    )
    op.execute("ALTER TABLE mcp_tool_reviews ENABLE ROW LEVEL SECURITY")
    op.execute("ALTER TABLE mcp_tool_reviews FORCE ROW LEVEL SECURITY")
    op.execute("""
        CREATE POLICY mcp_reviews_read ON mcp_tool_reviews FOR SELECT TO agentshield_app
        USING (tenant_id::text = current_setting('app.current_tenant_id', true))
    """)
    op.execute("""
        CREATE POLICY mcp_reviews_insert ON mcp_tool_reviews FOR INSERT TO agentshield_app
        WITH CHECK (tenant_id::text = current_setting('app.current_tenant_id', true))
    """)


def downgrade() -> None:
    op.drop_table("mcp_tool_reviews")
    op.drop_column("tools", "mcp_metadata")
    op.drop_column("integrations", "mcp_configuration")
