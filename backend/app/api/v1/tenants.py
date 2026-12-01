"""Tenant and Membership Management API Routes."""

import uuid
from typing import List

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy import or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.auth.dependencies import (
    AuthContext,
    get_current_tenant,
    get_current_user_and_tenant,
    require_permissions,
    verify_csrf_token,
)
from app.auth.roles import HumanRole, PermissionCode
from app.core.database import get_db
from app.models.tenant import Membership, Role, Tenant, User
from app.observability.audit import record_audit_evidence
from app.schemas.auth import (
    AddMemberRequest,
    MemberResponse,
    TenantResponse,
    UpdateMemberRoleRequest,
)
from app.security.policies.engine import lock_policy_tenant

router = APIRouter(prefix="/tenants", tags=["Tenants & Members"])


async def _assignable_role(db: AsyncSession, tenant_id: uuid.UUID, role_id: uuid.UUID) -> Role:
    role = await db.scalar(select(Role).where(
        Role.id == role_id, Role.name != HumanRole.RESTRICTED_PLATFORM_ADMIN.value,
        or_(Role.tenant_id == tenant_id, Role.tenant_id.is_(None) & Role.is_system.is_(True)),
    ))
    if role is None:
        raise HTTPException(422, "Role is not assignable in this workspace")
    return role


@router.get("/current", response_model=TenantResponse, summary="Get active tenant details")
async def get_active_tenant_details(
    tenant: Tenant = Depends(get_current_tenant),
) -> TenantResponse:
    """Returns details of caller's active tenant."""
    return TenantResponse(
        id=tenant.id,
        name=tenant.name,
        slug=tenant.slug,
        status=tenant.status,
        tier=tenant.tier,
        created_at=tenant.created_at,
    )


@router.get(
    "/current/members",
    response_model=List[MemberResponse],
    summary="List members of current tenant",
    dependencies=[Depends(require_permissions(PermissionCode.MEMBERS_READ.value))],
)
async def list_tenant_members(
    tenant: Tenant = Depends(get_current_tenant),
    db: AsyncSession = Depends(get_db),
) -> List[MemberResponse]:
    """Lists all registered members and their roles within the active tenant."""
    stmt = (
        select(Membership, User, Role)
        .join(User, Membership.user_id == User.id)
        .outerjoin(Role, Membership.role_id == Role.id)
        .where(Membership.tenant_id == tenant.id)
    )
    res = await db.execute(stmt)
    rows = res.all()

    output = []
    for mem, usr, rol in rows:
        output.append(
            MemberResponse(
                user_id=usr.id,
                email=usr.email,
                full_name=usr.full_name,
                role_id=rol.id if rol else None,
                role_name=rol.name if rol else None,
                status=mem.status,
                joined_at=mem.created_at,
            )
        )
    return output


@router.post(
    "/current/members",
    response_model=MemberResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Add or invite member to current tenant",
    dependencies=[
        Depends(verify_csrf_token),
        Depends(require_permissions(PermissionCode.MEMBERS_WRITE.value)),
    ],
)
async def add_tenant_member(
    payload: AddMemberRequest,
    auth: AuthContext = Depends(get_current_user_and_tenant),
    db: AsyncSession = Depends(get_db),
) -> MemberResponse:
    """Adds a new or existing user to the active tenant with an assigned role."""
    actor, tenant, _ = auth
    await lock_policy_tenant(db, tenant.id)
    # Verify role exists
    role = await _assignable_role(db, tenant.id, payload.role_id)

    # Find or create user
    stmt_user = select(User).where(User.email == payload.email)
    res_user = await db.execute(stmt_user)
    user = res_user.scalar_one_or_none()
    if not user:
        user = User(
            email=payload.email,
            full_name=payload.full_name,
            is_active=True,
            is_superuser=False,
        )
        db.add(user)
        await db.flush()

    # Check for existing membership
    stmt_existing = select(Membership).where(
        Membership.tenant_id == tenant.id,
        Membership.user_id == user.id,
    )
    res_existing = await db.execute(stmt_existing)
    if res_existing.scalar_one_or_none():
        raise HTTPException(status_code=409, detail="User is already a member of this tenant")

    # Create membership
    membership = Membership(
        tenant_id=tenant.id,
        user_id=user.id,
        role_id=role.id,
        status="ACTIVE",
    )
    db.add(membership)
    await record_audit_evidence(db, tenant_id=tenant.id, actor_id=str(actor.id), actor_type="USER",
                                action="ADMIN_MEMBER_ADDED", target_resource=f"tenant:{tenant.id}",
                                payload={"member_id": user.id, "role_id": role.id})
    await db.commit()

    return MemberResponse(
        user_id=user.id,
        email=user.email,
        full_name=user.full_name,
        role_id=role.id,
        role_name=role.name,
        status=membership.status,
        joined_at=membership.created_at,
    )


@router.patch(
    "/current/members/{user_id}",
    response_model=MemberResponse,
    summary="Update member's assigned role",
    dependencies=[
        Depends(verify_csrf_token),
        Depends(require_permissions(PermissionCode.MEMBERS_WRITE.value)),
    ],
)
async def update_member_role(
    user_id: uuid.UUID,
    payload: UpdateMemberRoleRequest,
    auth: AuthContext = Depends(get_current_user_and_tenant),
    db: AsyncSession = Depends(get_db),
) -> MemberResponse:
    """Updates the role of a tenant member."""
    actor, tenant, _ = auth
    await lock_policy_tenant(db, tenant.id)
    if actor.id == user_id:
        raise HTTPException(422, "You cannot change your own role")
    role = await _assignable_role(db, tenant.id, payload.role_id)

    stmt_mem = select(Membership).where(
        Membership.tenant_id == tenant.id,
        Membership.user_id == user_id,
    )
    res_mem = await db.execute(stmt_mem)
    membership = res_mem.scalar_one_or_none()
    if not membership:
        raise HTTPException(status_code=404, detail="Member not found in current tenant")

    membership.role_id = role.id

    stmt_user = select(User).where(User.id == user_id)
    res_user = await db.execute(stmt_user)
    user = res_user.scalar_one()

    await record_audit_evidence(db, tenant_id=tenant.id, actor_id=str(actor.id), actor_type="USER",
                                action="ADMIN_MEMBER_ROLE_CHANGED", target_resource=f"tenant:{tenant.id}",
                                payload={"member_id": user.id, "role_id": role.id})
    await db.commit()

    return MemberResponse(
        user_id=user.id,
        email=user.email,
        full_name=user.full_name,
        role_id=role.id,
        role_name=role.name,
        status=membership.status,
        joined_at=membership.created_at,
    )


@router.delete(
    "/current/members/{user_id}",
    status_code=status.HTTP_204_NO_CONTENT,
    summary="Remove member from tenant",
    dependencies=[
        Depends(verify_csrf_token),
        Depends(require_permissions(PermissionCode.MEMBERS_WRITE.value)),
    ],
)
async def remove_tenant_member(
    user_id: uuid.UUID,
    auth_tuple: tuple[User, Tenant, Membership] = Depends(get_current_user_and_tenant),
    db: AsyncSession = Depends(get_db),
) -> None:
    """Removes a member from the active tenant."""
    current_user, tenant, _ = auth_tuple
    if current_user.id == user_id:
        raise HTTPException(status_code=400, detail="Cannot remove yourself from the tenant")
    await lock_policy_tenant(db, tenant.id)

    stmt_mem = select(Membership).where(
        Membership.tenant_id == tenant.id,
        Membership.user_id == user_id,
    )
    res_mem = await db.execute(stmt_mem)
    membership = res_mem.scalar_one_or_none()
    if not membership:
        raise HTTPException(status_code=404, detail="Member not found in current tenant")

    await db.delete(membership)
    await record_audit_evidence(db, tenant_id=tenant.id, actor_id=str(current_user.id), actor_type="USER",
                                action="ADMIN_MEMBER_REMOVED", target_resource=f"tenant:{tenant.id}",
                                payload={"member_id": user_id})
    await db.commit()
