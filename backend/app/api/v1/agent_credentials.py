"""Scoped Agent Service Credential Management API Routes."""

import datetime
import uuid
from typing import List

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.auth.crypto import generate_agent_key_pair
from app.auth.dependencies import (
    AuthContext,
    get_current_tenant,
    get_current_user_and_tenant,
    require_permissions,
    verify_csrf_token,
)
from app.auth.roles import AgentCapabilityScope, PermissionCode
from app.core.database import get_db
from app.models.agent import Agent, AgentCredential
from app.models.tenant import Tenant
from app.observability.audit import record_audit_evidence
from app.schemas.auth import (
    AgentCredentialCreatedResponse,
    AgentCredentialResponse,
    CreateAgentCredentialRequest,
    RotateAgentCredentialResponse,
)
from app.security.policies.engine import lock_policy_tenant

router = APIRouter(prefix="/agents", tags=["Agent Credentials"])


@router.post(
    "/{agent_id}/credentials",
    response_model=AgentCredentialCreatedResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Generate scoped API key for an agent",
    dependencies=[
        Depends(verify_csrf_token),
        Depends(require_permissions(PermissionCode.CREDENTIALS_MANAGE.value)),
    ],
)
async def create_agent_credential(
    agent_id: uuid.UUID,
    payload: CreateAgentCredentialRequest,
    auth: AuthContext = Depends(get_current_user_and_tenant),
    db: AsyncSession = Depends(get_db),
) -> AgentCredentialCreatedResponse:
    """Generates a scoped service credential for an agent.

    The secret key is displayed ONCE and cannot be retrieved later (only the hash is stored).
    """
    user, tenant, _ = auth
    await lock_policy_tenant(db, tenant.id)
    # Verify agent exists in active tenant
    stmt_agent = select(Agent).where(Agent.id == agent_id, Agent.tenant_id == tenant.id)
    res_agent = await db.execute(stmt_agent)
    agent = res_agent.scalar_one_or_none()
    if not agent:
        raise HTTPException(status_code=404, detail="Agent not found in current tenant")

    # Validate scopes
    valid_scopes = {s.value for s in AgentCapabilityScope}
    for sc in payload.scopes:
        if sc not in valid_scopes:
            raise HTTPException(status_code=400, detail=f"Invalid agent capability scope: '{sc}'")

    # Generate key pair
    full_key, prefix, key_hash = generate_agent_key_pair()

    expires_at = None
    if payload.expires_in_days:
        expires_at = datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(days=payload.expires_in_days)

    cred = AgentCredential(
        tenant_id=tenant.id,
        agent_id=agent.id,
        name=payload.name,
        prefix=prefix,
        key_hash=key_hash,
        scopes=payload.scopes,
        expires_at=expires_at,
        is_revoked=False,
    )
    db.add(cred)
    await db.flush()
    await record_audit_evidence(db, tenant_id=tenant.id, actor_id=str(user.id), actor_type="USER",
                                action="CREDENTIAL_CREATED", target_resource=f"credential:{cred.id}",
                                agent_id=agent_id, payload={"credential_id": cred.id})
    await db.commit()

    return AgentCredentialCreatedResponse(
        id=cred.id,
        agent_id=cred.agent_id,
        name=cred.name,
        prefix=cred.prefix,
        api_key=full_key,
        scopes=cred.scopes,
        expires_at=cred.expires_at,
        created_at=cred.created_at,
    )


@router.get(
    "/{agent_id}/credentials",
    response_model=List[AgentCredentialResponse],
    summary="List active credentials for an agent",
    dependencies=[Depends(require_permissions(PermissionCode.CREDENTIALS_MANAGE.value))],
)
async def list_agent_credentials(
    agent_id: uuid.UUID,
    tenant: Tenant = Depends(get_current_tenant),
    db: AsyncSession = Depends(get_db),
) -> List[AgentCredentialResponse]:
    """Lists credentials for an agent (secret keys are never shown)."""
    stmt = (
        select(AgentCredential)
        .where(
            AgentCredential.agent_id == agent_id,
            AgentCredential.tenant_id == tenant.id,
        )
        .order_by(AgentCredential.created_at.desc())
    )
    res = await db.execute(stmt)
    credentials = res.scalars().all()

    return [
        AgentCredentialResponse(
            id=c.id,
            agent_id=c.agent_id,
            name=c.name,
            prefix=c.prefix,
            scopes=c.scopes,
            is_revoked=c.is_revoked,
            revoked_at=c.revoked_at,
            expires_at=c.expires_at,
            last_used_at=c.last_used_at,
            created_at=c.created_at,
        )
        for c in credentials
    ]


@router.post(
    "/{agent_id}/credentials/{credential_id}/rotate",
    response_model=RotateAgentCredentialResponse,
    summary="Rotate an agent credential",
    dependencies=[
        Depends(verify_csrf_token),
        Depends(require_permissions(PermissionCode.CREDENTIALS_MANAGE.value)),
    ],
)
async def rotate_agent_credential(
    agent_id: uuid.UUID,
    credential_id: uuid.UUID,
    auth: AuthContext = Depends(get_current_user_and_tenant),
    db: AsyncSession = Depends(get_db),
) -> RotateAgentCredentialResponse:
    """Rotates an existing credential: revokes the old key and returns a newly minted key."""
    user, tenant, _ = auth
    await lock_policy_tenant(db, tenant.id)
    stmt = select(AgentCredential).where(
        AgentCredential.id == credential_id,
        AgentCredential.agent_id == agent_id,
        AgentCredential.tenant_id == tenant.id,
    )
    res = await db.execute(stmt)
    old_cred = res.scalar_one_or_none()
    if not old_cred:
        raise HTTPException(status_code=404, detail="Credential not found")

    if old_cred.is_revoked:
        raise HTTPException(status_code=400, detail="Cannot rotate an already revoked credential")
    if old_cred.delegated_run_id is not None:
        raise HTTPException(status_code=400, detail="Delegated credentials cannot be rotated")

    # Revoke old credential
    now = datetime.datetime.now(datetime.timezone.utc)
    old_cred.is_revoked = True
    old_cred.revoked_at = now

    # Generate new credential with same name and scopes
    full_key, prefix, key_hash = generate_agent_key_pair()
    new_cred = AgentCredential(
        tenant_id=tenant.id,
        agent_id=agent_id,
        name=f"{old_cred.name} (Rotated)",
        prefix=prefix,
        key_hash=key_hash,
        scopes=old_cred.scopes,
        expires_at=old_cred.expires_at,
        is_revoked=False,
    )
    db.add(new_cred)
    await db.flush()
    await record_audit_evidence(db, tenant_id=tenant.id, actor_id=str(user.id), actor_type="USER",
                                action="CREDENTIAL_ROTATED", target_resource=f"credential:{credential_id}",
                                agent_id=agent_id, payload={"credential_id": new_cred.id})
    await db.commit()

    return RotateAgentCredentialResponse(
        old_credential_id=old_cred.id,
        new_credential=AgentCredentialCreatedResponse(
            id=new_cred.id,
            agent_id=new_cred.agent_id,
            name=new_cred.name,
            prefix=new_cred.prefix,
            api_key=full_key,
            scopes=new_cred.scopes,
            expires_at=new_cred.expires_at,
            created_at=new_cred.created_at,
        ),
    )


@router.delete(
    "/{agent_id}/credentials/{credential_id}",
    status_code=status.HTTP_204_NO_CONTENT,
    summary="Revoke an agent credential",
    dependencies=[
        Depends(verify_csrf_token),
        Depends(require_permissions(PermissionCode.CREDENTIALS_MANAGE.value)),
    ],
)
async def revoke_agent_credential(
    agent_id: uuid.UUID,
    credential_id: uuid.UUID,
    auth: AuthContext = Depends(get_current_user_and_tenant),
    db: AsyncSession = Depends(get_db),
) -> None:
    """Revokes an agent credential, preventing any further authentication."""
    user, tenant, _ = auth
    await lock_policy_tenant(db, tenant.id)
    stmt = select(AgentCredential).where(
        AgentCredential.id == credential_id,
        AgentCredential.agent_id == agent_id,
        AgentCredential.tenant_id == tenant.id,
    )
    res = await db.execute(stmt)
    cred = res.scalar_one_or_none()
    if not cred:
        raise HTTPException(status_code=404, detail="Credential not found")

    cred.is_revoked = True
    cred.revoked_at = datetime.datetime.now(datetime.timezone.utc)
    await record_audit_evidence(db, tenant_id=tenant.id, actor_id=str(user.id), actor_type="USER",
                                action="CREDENTIAL_REVOKED", target_resource=f"credential:{credential_id}",
                                agent_id=agent_id, payload={})
    await db.commit()
