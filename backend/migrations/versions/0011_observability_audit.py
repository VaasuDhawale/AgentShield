"""Versioned audit envelopes, tenant sequence indexes, and append-only application access."""

from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

revision = "0011"
down_revision = "0010"
branch_labels = None
depends_on = None


def upgrade() -> None:
    columns = (
        sa.Column("sequence", sa.BigInteger()), sa.Column("agent_id", postgresql.UUID(as_uuid=True)),
        sa.Column("execution_id", postgresql.UUID(as_uuid=True)), sa.Column("trace_id", sa.String(32)),
        sa.Column("severity", sa.String(16)), sa.Column("risk_score", sa.Float()),
        sa.Column("decision", sa.String(24)), sa.Column("policy_version", sa.String(80)),
        sa.Column("sanitized_metadata", postgresql.JSONB()),
    )
    for column in columns:
        op.add_column("audit_logs", column)
    op.create_index("uq_audit_tenant_sequence", "audit_logs", ["tenant_id", "sequence"], unique=True)
    op.create_index("ix_audit_tenant_trace", "audit_logs", ["tenant_id", "trace_id", "sequence"])
    op.create_table("audit_unscoped_lock", sa.Column("id", sa.Integer(), primary_key=True, autoincrement=False))
    op.create_table(
        "system_audit_logs", sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column("sequence", sa.BigInteger(), nullable=False, unique=True),
        sa.Column("agent_id", postgresql.UUID(as_uuid=True)), sa.Column("execution_id", postgresql.UUID(as_uuid=True)),
        sa.Column("trace_id", sa.String(32)), sa.Column("severity", sa.String(16)), sa.Column("risk_score", sa.Float()),
        sa.Column("decision", sa.String(24)), sa.Column("policy_version", sa.String(80)),
        sa.Column("sanitized_metadata", postgresql.JSONB()), sa.Column("actor_id", sa.String(100), nullable=False),
        sa.Column("actor_type", sa.String(30), nullable=False), sa.Column("action", sa.String(100), nullable=False),
        sa.Column("target_resource", sa.String(200), nullable=False), sa.Column("payload_hash", sa.String(64), nullable=False),
        sa.Column("previous_record_hash", sa.String(64), nullable=False), sa.Column("record_signature", sa.String(128), nullable=False),
        sa.Column("ip_address", sa.String(45)), sa.Column("user_agent", sa.String(255)),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_table(
        "system_audit_outbox", sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column("event_type", sa.String(80), nullable=False), sa.Column("sequence", sa.BigInteger(), nullable=False, unique=True),
    )
    for table in ("system_audit_logs", "system_audit_outbox"):
        predicate = "current_setting('app.audit_unscoped', true) = 'on'"
        op.execute(f"ALTER TABLE {table} ENABLE ROW LEVEL SECURITY")
        op.execute(f"ALTER TABLE {table} FORCE ROW LEVEL SECURITY")
        op.execute(f"CREATE POLICY audit_unscoped_select ON {table} FOR SELECT TO agentshield_app USING ({predicate})")
        op.execute(f"CREATE POLICY audit_unscoped_insert ON {table} FOR INSERT TO agentshield_app WITH CHECK ({predicate})")
        op.execute(f"REVOKE UPDATE, DELETE, TRUNCATE ON {table} FROM agentshield_app")
    op.drop_constraint("audit_logs_tenant_id_fkey", "audit_logs", type_="foreignkey")
    op.create_foreign_key("audit_logs_tenant_id_fkey", "audit_logs", "tenants", ["tenant_id"], ["id"], ondelete="RESTRICT")
    op.execute("REVOKE UPDATE, DELETE, TRUNCATE ON audit_logs FROM agentshield_app")
    op.execute("REVOKE TRUNCATE ON outbox_events FROM agentshield_app")
    for operation in ("UPDATE", "DELETE"):
        op.execute(f"CREATE POLICY security_outbox_{operation.lower()} ON outbox_events AS RESTRICTIVE "
                   f"FOR {operation} TO agentshield_app USING (aggregate_type <> 'SECURITY_EVENT')")


def downgrade() -> None:
    # Never discard evidence from the newly introduced chains on a rollback.
    op.execute("""DO $$ BEGIN
        IF EXISTS (SELECT 1 FROM system_audit_logs) OR EXISTS (SELECT 1 FROM audit_logs WHERE sequence IS NOT NULL) THEN
            RAISE EXCEPTION 'Phase 11 audit evidence exists. Migration rollback would remove evidence.';
        END IF;
    END $$""")
    op.drop_table("system_audit_outbox")
    op.drop_table("system_audit_logs")
    op.execute("GRANT UPDATE, DELETE ON audit_logs TO agentshield_app")
    for operation in ("update", "delete"):
        op.execute(f"DROP POLICY security_outbox_{operation} ON outbox_events")
    op.drop_constraint("audit_logs_tenant_id_fkey", "audit_logs", type_="foreignkey")
    op.create_foreign_key("audit_logs_tenant_id_fkey", "audit_logs", "tenants", ["tenant_id"], ["id"], ondelete="CASCADE")
    op.drop_table("audit_unscoped_lock")
    for index in ("ix_audit_tenant_trace", "uq_audit_tenant_sequence"):
        op.drop_index(index, table_name="audit_logs")
    for column in ("sanitized_metadata", "policy_version", "decision", "risk_score", "severity", "trace_id",
                   "execution_id", "agent_id", "sequence"):
        op.drop_column("audit_logs", column)
