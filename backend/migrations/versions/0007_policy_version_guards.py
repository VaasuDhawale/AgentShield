"""Enforce one active version and append-only policy definitions in PostgreSQL."""

from alembic import op
import sqlalchemy as sa

revision = "0007"
down_revision = "0006"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_index(
        "uq_policy_versions_one_active",
        "policy_versions",
        ["policy_id"],
        unique=True,
        postgresql_where=sa.text("is_active"),
    )
    op.execute("""
        CREATE FUNCTION prevent_policy_version_edits() RETURNS trigger
        LANGUAGE plpgsql AS $$
        BEGIN
            IF ROW(NEW.id, NEW.tenant_id, NEW.policy_id, NEW.version_number,
                   NEW.rule_definition, NEW.created_at)
                IS DISTINCT FROM
               ROW(OLD.id, OLD.tenant_id, OLD.policy_id, OLD.version_number,
                   OLD.rule_definition, OLD.created_at)
            THEN
                RAISE EXCEPTION 'Policy version definitions are immutable';
            END IF;
            RETURN NEW;
        END;
        $$
    """)
    op.execute("""
        CREATE TRIGGER policy_versions_immutable
        BEFORE UPDATE ON policy_versions
        FOR EACH ROW EXECUTE FUNCTION prevent_policy_version_edits()
    """)
    op.execute("""
        CREATE POLICY read_global_system_roles ON roles
        FOR SELECT TO agentshield_app USING (tenant_id IS NULL AND is_system)
    """)


def downgrade() -> None:
    op.execute("DROP POLICY read_global_system_roles ON roles")
    op.execute("DROP TRIGGER policy_versions_immutable ON policy_versions")
    op.execute("DROP FUNCTION prevent_policy_version_edits()")
    op.drop_index("uq_policy_versions_one_active", table_name="policy_versions")
