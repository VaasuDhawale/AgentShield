"""Allow a verified user to read their own memberships across tenant partitions."""

from uuid import NAMESPACE_DNS, uuid5

from alembic import op
import sqlalchemy as sa

from app.auth.roles import HumanRole

revision = "0012"
down_revision = "0011"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute("""
        CREATE POLICY membership_owner_select ON memberships FOR SELECT TO agentshield_app
        USING (user_id = NULLIF(current_setting('app.current_user_id', true), '')::uuid)
    """)
    roles = sa.table("roles", sa.column("id", sa.Uuid()), sa.column("tenant_id", sa.Uuid()),
                     sa.column("name", sa.String()), sa.column("description", sa.String()),
                     sa.column("is_system", sa.Boolean()), sa.column("created_at", sa.DateTime(timezone=True)),
                     sa.column("updated_at", sa.DateTime(timezone=True)))
    for role in HumanRole:
        op.execute(roles.insert().from_select(
            ["id", "name", "description", "is_system", "created_at", "updated_at"],
            sa.select(sa.literal(uuid5(NAMESPACE_DNS, role.value)), sa.literal(role.value), sa.literal("System role"),
                      sa.true(), sa.func.now(), sa.func.now()).where(~sa.exists(sa.select(roles.c.id).where(
                          roles.c.tenant_id.is_(None), roles.c.is_system.is_(True), roles.c.name == role.value,
                      ))),
        ))


def downgrade() -> None:
    op.execute("DROP POLICY membership_owner_select ON memberships")
