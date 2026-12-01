"""Add protected tool configuration and index the approval notification feed."""

from alembic import op
import sqlalchemy as sa

revision = "0008"
down_revision = "0007"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("tools", sa.Column("version", sa.String(40), server_default="1.0.0", nullable=False))
    op.add_column("tools", sa.Column("requires_dual_approval", sa.Boolean(), server_default=sa.false(), nullable=False))
    op.create_index(
        "ix_outbox_events_tenant_aggregate_created", "outbox_events",
        ["tenant_id", "aggregate_type", "created_at", "id"],
    )


def downgrade() -> None:
    op.drop_index("ix_outbox_events_tenant_aggregate_created", table_name="outbox_events")
    op.drop_column("tools", "requires_dual_approval")
    op.drop_column("tools", "version")
