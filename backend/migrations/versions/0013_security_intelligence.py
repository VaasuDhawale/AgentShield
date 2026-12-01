"""Persist tenant-owned security intelligence and add reporting indexes."""

from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects.postgresql import JSONB

revision = "0013"
down_revision = "0012"
branch_labels = None
depends_on = None

_TABLES = (
    "incident_entries", "security_alert_settings", "security_alerts",
    "behavior_baselines", "behavior_assessments", "model_evaluations",
)
_APPEND_ONLY = {"incident_entries", "behavior_baselines", "behavior_assessments", "model_evaluations"}
_INDEXES = (
    ("ix_incident_entry_timeline", "incident_entries", ("tenant_id", "incident_id", "created_at", "id")),
    ("ix_alert_tenant_updated", "security_alerts", ("tenant_id", "updated_at", "id")),
    ("ix_alert_tenant_fingerprint", "security_alerts", ("tenant_id", "fingerprint", "created_at")),
    ("ix_model_evaluation_tenant_created", "model_evaluations", ("tenant_id", "created_at", "id")),
    ("ix_exec_tenant_created", "executions", ("tenant_id", "created_at")),
    ("ix_exec_tenant_agent_created", "executions", ("tenant_id", "agent_id", "created_at", "id")),
    ("ix_approval_tenant_resolved", "approvals", ("tenant_id", "resolved_at")),
)


def _fk(name, target, *, nullable=False, ondelete="RESTRICT"):
    return sa.Column(name, sa.Uuid(), sa.ForeignKey(target, ondelete=ondelete), nullable=nullable)


def _stamp(name, *, nullable=False):
    return sa.Column(name, sa.DateTime(timezone=True), nullable=nullable)


def _record_columns():
    return (
        sa.Column("id", sa.Uuid(), primary_key=True),
        _fk("tenant_id", "tenants.id", ondelete="CASCADE"),
        _stamp("created_at"),
        _stamp("updated_at"),
    )


def upgrade() -> None:
    op.add_column("risk_events", sa.Column("matched_policy_ids", JSONB, server_default="[]", nullable=False))
    op.add_column("incidents", sa.Column("priority", sa.String(4), server_default="P2", nullable=False))
    op.add_column("incidents", _fk("owner_user_id", "users.id", nullable=True, ondelete="SET NULL"))
    op.add_column("incidents", _fk("trigger_event_id", "audit_logs.id", nullable=True))
    op.add_column("incidents", sa.Column("resolution", sa.Text()))
    op.add_column("incidents", _stamp("resolved_at", nullable=True))
    op.create_unique_constraint("uq_incident_trigger_event", "incidents", ["tenant_id", "trigger_event_id"])
    op.create_table(
        "incident_entries", *_record_columns(), _fk("incident_id", "incidents.id"),
        _fk("actor_id", "users.id"), sa.Column("kind", sa.String(30), nullable=False),
        sa.Column("note", sa.Text()), _fk("evidence_id", "audit_logs.id", nullable=True),
        sa.Column("details", JSONB, nullable=False),
        sa.UniqueConstraint("tenant_id", "incident_id", "evidence_id", name="uq_incident_evidence"),
    )
    op.create_table(
        "security_alert_settings", _fk("tenant_id", "tenants.id", ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("tenant_id"), sa.Column("minimum_severity", sa.String(16), nullable=False),
        sa.Column("group_minutes", sa.Integer(), nullable=False),
    )
    op.create_table(
        "security_alerts", *_record_columns(), sa.Column("fingerprint", sa.String(64), nullable=False),
        sa.Column("event_type", sa.String(80), nullable=False), sa.Column("severity", sa.String(16), nullable=False),
        sa.Column("agent_id", sa.Uuid()), _fk("first_event_id", "audit_logs.id"),
        _fk("last_event_id", "audit_logs.id"), _stamp("last_event_at"), sa.Column("count", sa.Integer(), nullable=False),
        _stamp("acknowledged_at", nullable=True),
        _fk("acknowledged_by", "users.id", nullable=True, ondelete="SET NULL"),
        sa.Column("webhook_status", sa.String(16)),
    )
    op.create_table(
        "behavior_baselines", *_record_columns(), _fk("agent_id", "agents.id"),
        sa.Column("version", sa.Integer(), nullable=False), sa.Column("algorithm_version", sa.Integer(), nullable=False),
        _stamp("start"), _stamp("end"), sa.Column("execution_count", sa.Integer(), nullable=False),
        sa.Column("statistics", JSONB, nullable=False),
        sa.UniqueConstraint("tenant_id", "agent_id", "version", name="uq_behavior_baseline_version"),
    )
    op.create_table(
        "behavior_assessments", *_record_columns(), _fk("baseline_id", "behavior_baselines.id"),
        _stamp("start"), _stamp("end"), sa.Column("observations", JSONB, nullable=False),
        sa.UniqueConstraint("tenant_id", "baseline_id", "start", name="uq_behavior_assessment_window"),
    )
    op.create_table(
        "model_evaluations", *_record_columns(), sa.Column("model_version", sa.String(120), nullable=False),
        sa.Column("dataset_sha256", sa.String(64), nullable=False),
        *(sa.Column(name, sa.Integer(), nullable=False) for name in (
            "true_positive", "false_positive", "true_negative", "false_negative",
        )),
        sa.UniqueConstraint("tenant_id", "model_version", "dataset_sha256", name="uq_model_evaluation_dataset"),
    )
    for name, table, columns in _INDEXES:
        op.create_index(name, table, columns)
    for table in _TABLES:
        predicate = "tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid"
        op.execute(f"ALTER TABLE {table} ENABLE ROW LEVEL SECURITY")
        op.execute(f"ALTER TABLE {table} FORCE ROW LEVEL SECURITY")
        op.execute(f"CREATE POLICY tenant_isolation_policy ON {table} TO agentshield_app "
                   f"USING ({predicate}) WITH CHECK ({predicate})")
        if table in _APPEND_ONLY:
            op.execute(f"REVOKE UPDATE, DELETE, TRUNCATE ON {table} FROM agentshield_app")
        else:
            op.execute(f"REVOKE TRUNCATE ON {table} FROM agentshield_app")


def downgrade() -> None:
    for name, table, _ in reversed(_INDEXES):
        op.drop_index(name, table_name=table)
    for table in reversed(_TABLES):
        op.drop_table(table)
    op.drop_constraint("uq_incident_trigger_event", "incidents", type_="unique")
    for column in ("resolved_at", "resolution", "trigger_event_id", "owner_user_id", "priority"):
        op.drop_column("incidents", column)
    op.drop_column("risk_events", "matched_policy_ids")
