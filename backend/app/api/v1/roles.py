"""Roles and Permissions API Routes."""

from typing import List

from fastapi import APIRouter, Depends
from sqlalchemy import or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.auth.dependencies import get_current_tenant, require_permissions
from app.auth.roles import PermissionCode, get_permissions_for_role
from app.core.database import get_db
from app.models.tenant import Role, Tenant
from app.schemas.auth import RoleResponse

router = APIRouter(prefix="/roles", tags=["Roles & Permissions"])


@router.get(
    "",
    response_model=List[RoleResponse],
    summary="List available roles and permissions",
    dependencies=[Depends(require_permissions(PermissionCode.ROLES_READ.value))],
)
async def list_available_roles(
    tenant: Tenant = Depends(get_current_tenant),
    db: AsyncSession = Depends(get_db),
) -> List[RoleResponse]:
    """Returns available platform and tenant roles along with assigned permissions."""
    stmt = select(Role).where(or_(Role.tenant_id == tenant.id, Role.tenant_id.is_(None) & Role.is_system.is_(True)))
    res = await db.execute(stmt)
    roles = res.scalars().all()

    output = []
    for r in roles:
        output.append(
            RoleResponse(
                id=r.id,
                name=r.name,
                description=r.description,
                is_system=r.is_system,
                permissions=sorted(list(get_permissions_for_role(r.name))),
            )
        )
    return output
