"""Alembic migration 0006: Phase 8 execution & approval binding columns."""

from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

revision = "0006"
down_revision = "0005"
branch_labels = None
depends_on = None


def upgrade() -> None:
    # --- executions additions ---
    op.add_column("executions", sa.Column("idempotency_key", sa.String(128), nullable=True))
    op.add_column("executions", sa.Column("requesting_principal", sa.String(120), server_default="", nullable=False))
    op.add_column("executions", sa.Column("tool_version", sa.String(40), server_default="1.0.0", nullable=False))
    op.add_column("executions", sa.Column("destination", sa.String(500), nullable=True))
    op.add_column("executions", sa.Column("canonical_arguments", postgresql.JSONB, server_default=sa.text("'{}'::jsonb"), nullable=False))
    op.add_column("executions", sa.Column("action_digest", sa.String(64), server_default="", nullable=False))
    op.add_column("executions", sa.Column("policy_version", sa.String(80), server_default="baseline-v1", nullable=False))
    op.add_column("executions", sa.Column("risk_score", sa.Float, server_default="0", nullable=False))
    op.add_column("executions", sa.Column("decision", sa.String(30), server_default="DENY", nullable=False))
    op.add_column("executions", sa.Column("result_payload", postgresql.JSONB, nullable=True))
    op.add_column("executions", sa.Column("result_dlp_status", sa.String(40), nullable=True))
    op.create_unique_constraint("uq_executions_tenant_idempotency", "executions", ["tenant_id", "idempotency_key"])

    # --- approvals additions ---
    op.add_column("approvals", sa.Column("requesting_principal", sa.String(120), server_default="", nullable=False))
    op.add_column("approvals", sa.Column("tool_version", sa.String(40), server_default="1.0.0", nullable=False))
    op.add_column("approvals", sa.Column("destination", sa.String(500), nullable=True))
    op.add_column("approvals", sa.Column("policy_version", sa.String(80), server_default="baseline-v1", nullable=False))
    op.add_column("approvals", sa.Column("action_digest", sa.String(64), server_default="", nullable=False))
    op.add_column("approvals", sa.Column("nonce", sa.String(64), server_default="", nullable=False))
    op.add_column("approvals", sa.Column("required_approvals", sa.Integer, server_default="1", nullable=False))
    op.add_column("approvals", sa.Column("approver_ids", postgresql.JSONB, server_default=sa.text("'[]'::jsonb"), nullable=False))
    op.add_column("approvals", sa.Column("consumed_at", sa.DateTime(timezone=True), nullable=True))
    op.add_column("approvals", sa.Column("emergency_cancelled_at", sa.DateTime(timezone=True), nullable=True))


def downgrade() -> None:
    for col in (
        "emergency_cancelled_at", "consumed_at", "approver_ids", "required_approvals",
        "nonce", "action_digest", "policy_version", "destination", "tool_version", "requesting_principal",
    ):
        op.drop_column("approvals", col)

    op.drop_constraint("uq_executions_tenant_idempotency", "executions", type_="unique")
    for col in (
        "result_dlp_status", "result_payload", "decision", "risk_score",
        "policy_version", "action_digest", "canonical_arguments", "destination",
        "tool_version", "requesting_principal", "idempotency_key",
    ):
        op.drop_column("executions", col)
