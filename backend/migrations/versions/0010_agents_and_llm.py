"""Add model profiles, agent budgets, and bounded delegation records."""

from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects.postgresql import JSONB, UUID

revision = "0010"
down_revision = "0009"
branch_labels = None
depends_on = None


def _tenant_columns():
    return (
        sa.Column("id", UUID(as_uuid=True), primary_key=True),
        sa.Column("tenant_id", UUID(as_uuid=True), sa.ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
    )


def _agent_column(name):
    return sa.Column(name, UUID(as_uuid=True), sa.ForeignKey("agents.id", ondelete="CASCADE"), nullable=False)


def upgrade() -> None:
    op.create_table(
        "llm_profiles", *_tenant_columns(),
        sa.Column("name", sa.String(80), nullable=False), sa.Column("provider", sa.String(32), nullable=False),
        sa.Column("endpoint", sa.String(300), nullable=False), sa.Column("model", sa.String(150), nullable=False),
        sa.Column("sealed_key", sa.Text()), sa.Column("registered_by", UUID(as_uuid=True), nullable=False),
        sa.Column("approved", sa.Boolean(), nullable=False), sa.UniqueConstraint("tenant_id", "name", name="uq_llm_profile_name"),
    )
    op.add_column("agents", sa.Column("model_profile_id", UUID(as_uuid=True)))
    op.create_foreign_key("fk_agents_model_profile", "agents", "llm_profiles", ["model_profile_id"], ["id"], ondelete="SET NULL")
    op.add_column("agents", sa.Column("last_heartbeat_at", sa.DateTime(timezone=True)))
    op.add_column("agents", sa.Column("requests_per_minute", sa.Integer()))
    op.add_column("agents", sa.Column("tokens_per_minute", sa.Integer()))
    op.create_table(
        "agent_delegation_grants", *_tenant_columns(), _agent_column("parent_agent_id"), _agent_column("child_agent_id"),
        sa.Column("scopes", JSONB, nullable=False), sa.Column("capabilities", JSONB, nullable=False),
        sa.Column("enabled", sa.Boolean(), nullable=False),
        sa.UniqueConstraint("tenant_id", "parent_agent_id", "child_agent_id", name="uq_agent_delegation_pair"),
    )
    op.create_table(
        "agent_runs", *_tenant_columns(), _agent_column("agent_id"),
        sa.Column("parent_run_id", UUID(as_uuid=True), sa.ForeignKey("agent_runs.id", ondelete="CASCADE")),
        sa.Column("source_credential_id", UUID(as_uuid=True), nullable=False),
        sa.Column("claim_credential_id", UUID(as_uuid=True)),
        sa.Column("scopes", JSONB, nullable=False), sa.Column("capabilities", JSONB, nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False), sa.Column("sealed_message", sa.Text()),
    )
    op.create_index("ix_agent_runs_tenant_agent", "agent_runs", ["tenant_id", "agent_id"])
    op.add_column("agent_credentials", sa.Column("delegated_run_id", UUID(as_uuid=True)))
    op.create_foreign_key("fk_agent_credentials_delegated_run", "agent_credentials", "agent_runs",
                          ["delegated_run_id"], ["id"], ondelete="CASCADE")
    op.add_column("executions", sa.Column("agent_run_id", UUID(as_uuid=True)))
    op.create_foreign_key("fk_execution_agent_run", "executions", "agent_runs", ["agent_run_id"], ["id"], ondelete="SET NULL")
    op.create_table("agent_usage", *_tenant_columns(), _agent_column("agent_id"),
                    sa.Column("operation", sa.String(48), nullable=False), sa.Column("reserved_tokens", sa.Integer(), nullable=False))
    op.create_index("ix_agent_usage_budget", "agent_usage", ["tenant_id", "agent_id", "created_at"])
    for table in ("llm_profiles", "agent_delegation_grants", "agent_runs", "agent_usage"):
        op.execute(f"ALTER TABLE {table} ENABLE ROW LEVEL SECURITY")
        op.execute(f"ALTER TABLE {table} FORCE ROW LEVEL SECURITY")
        op.execute(f"CREATE POLICY tenant_scope ON {table} FOR ALL TO agentshield_app "
                   "USING (tenant_id::text = current_setting('app.current_tenant_id', true))")


def downgrade() -> None:
    op.drop_constraint("fk_execution_agent_run", "executions", type_="foreignkey")
    op.drop_column("executions", "agent_run_id")
    op.drop_constraint("fk_agent_credentials_delegated_run", "agent_credentials", type_="foreignkey")
    op.drop_column("agent_credentials", "delegated_run_id")
    for table in ("agent_usage", "agent_runs", "agent_delegation_grants"):
        op.drop_table(table)
    op.drop_constraint("fk_agents_model_profile", "agents", type_="foreignkey")
    for column in ("model_profile_id", "last_heartbeat_at", "requests_per_minute", "tokens_per_minute"):
        op.drop_column("agents", column)
    op.drop_table("llm_profiles")
