"""Policy management & simulation API routes — Phase 7.

Endpoints:
  GET  /v1/policies               — list tenant policies & immutable versions
  POST /v1/policies               — create policy or append new immutable version
  POST /v1/policies/{id}/activate — transactionally activate / roll back a version
  POST /v1/policies/simulate      — dry-run risk + policy evaluation
"""

from __future__ import annotations

import uuid
from typing import List, Optional

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import selectinload

from app.auth.dependencies import (
    AuthContext,
    get_current_user_and_tenant,
    require_permissions,
    verify_csrf_token,
)
from app.core.database import get_db
from app.models.policy import Policy, PolicyVersion
from app.observability.audit import record_audit_evidence
from app.schemas.dlp import DataClassification
from app.schemas.risk_policy import (
    PolicyActivateRequest,
    PolicyCreateRequest,
    PolicyEvaluationContext,
    PolicyResponse,
    PolicySimulateRequest,
    PolicySimulateResponse,
    PolicyVersionResponse,
)
from app.security.policies.engine import (
    activate_policy_version,
    evaluate_policies,
    load_active_tenant_rules,
    lock_policy_tenant,
    policy_cache,
    validate_policy_conflicts,
)
from app.security.risk.engine import combine_decisions, evaluate_risk

router = APIRouter(prefix="/policies", tags=["Policies"])
_DEFAULT_ACTIVATION = PolicyActivateRequest()
_require_publish = require_permissions("policies:publish")


def _to_policy_response(policy: Policy, versions: List[PolicyVersion]) -> PolicyResponse:
    sorted_vers = sorted(versions, key=lambda v: v.version_number)
    active_ver = next((v.version_number for v in sorted_vers if v.is_active), None)
    return PolicyResponse(
        id=policy.id,
        tenant_id=policy.tenant_id,
        name=policy.name,
        description=policy.description,
        policy_type=policy.policy_type,
        target_type=policy.target_type,
        status=policy.status,
        priority=policy.priority,
        active_version=active_ver,
        versions=[
            PolicyVersionResponse(
                id=v.id,
                version_number=v.version_number,
                is_active=v.is_active,
                rule_definition=v.rule_definition,
                created_at=v.created_at,
            )
            for v in sorted_vers
        ],
        created_at=policy.created_at,
    )


@router.get("", response_model=List[PolicyResponse], summary="List tenant policies")
async def list_policies(
    status_filter: Optional[str] = Query(default=None, alias="status"),
    auth: AuthContext = Depends(get_current_user_and_tenant),
    _perm: None = Depends(require_permissions("policies:read")),
    db: AsyncSession = Depends(get_db),
) -> List[PolicyResponse]:
    _user, tenant, _membership = auth
    stmt = (
        select(Policy)
        .options(selectinload(Policy.versions))
        .where(Policy.tenant_id == tenant.id)
        .order_by(Policy.priority.asc(), Policy.created_at.desc())
    )
    if status_filter:
        stmt = stmt.where(Policy.status == status_filter)
    policies = (await db.execute(stmt)).scalars().all()
    return [_to_policy_response(p, p.versions) for p in policies]


@router.post(
    "",
    response_model=PolicyResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Create a policy or append a new immutable version",
    dependencies=[Depends(verify_csrf_token)],
)
async def create_or_version_policy(
    request: PolicyCreateRequest,
    auth: AuthContext = Depends(get_current_user_and_tenant),
    _perm: None = Depends(require_permissions("policies:write")),
    db: AsyncSession = Depends(get_db),
) -> PolicyResponse:
    user, tenant, _membership = auth
    if request.activate:
        await _require_publish(auth, db)
    if request.is_mandatory:
        raise HTTPException(status_code=422, detail="Platform mandatory policies are managed by the platform")

    # Validate internal rule conflicts before persisting
    conflicts = validate_policy_conflicts(request.rule_definition.rules)
    if conflicts:
        raise HTTPException(
            status_code=422,
            detail="Policy conflict detected: " + "; ".join(conflicts),
        )

    await lock_policy_tenant(db, tenant.id)
    existing_stmt = (
        select(Policy)
        .options(selectinload(Policy.versions))
        .where(Policy.tenant_id == tenant.id, Policy.name == request.name)
    )
    policy = (await db.execute(existing_stmt)).scalar_one_or_none()

    if policy is None:
        policy = Policy(
            tenant_id=tenant.id,
            name=request.name,
            description=request.description,
            policy_type=request.policy_type,
            target_type=request.target_type,
            status="DRAFT",
            priority=request.priority,
        )
        db.add(policy)
        await db.flush()
        next_version = 1
    else:
        existing_vers = policy.versions
        next_version = max((v.version_number for v in existing_vers), default=0) + 1

    new_ver = PolicyVersion(
        tenant_id=tenant.id,
        policy_id=policy.id,
        version_number=next_version,
        rule_definition=request.rule_definition.model_dump(mode="json"),
        created_by_user_id=user.id,
        is_active=False,
    )
    db.add(new_ver)
    policy_id = policy.id
    await db.flush()

    if request.activate:
        try:
            await activate_policy_version(
                db=db,
                tenant_id=tenant.id,
                policy_id=policy_id,
                version_number=next_version,
            )
        except ValueError as exc:
            raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(exc)) from None

    refreshed = (
        await db.execute(
            select(Policy)
            .options(selectinload(Policy.versions))
            .execution_options(populate_existing=True)
            .where(Policy.id == policy_id, Policy.tenant_id == tenant.id)
        )
    ).scalar_one()
    response = _to_policy_response(refreshed, refreshed.versions)
    version_tag = (await load_active_tenant_rules(db=db, tenant_id=tenant.id, use_cache=False))[0] if request.activate else None
    await record_audit_evidence(db, tenant_id=tenant.id, actor_id=str(user.id), actor_type="USER",
                                action="POLICY_ACTIVATED" if request.activate else "POLICY_VERSION_CREATED",
                                target_resource=f"policy:{policy_id}", payload={"version_number": next_version},
                                policy_version=version_tag)
    await db.commit()
    if request.activate:
        policy_cache.invalidate(tenant.id)
    return response


@router.post(
    "/{policy_id}/activate",
    response_model=PolicyVersionResponse,
    summary="Transactionally activate or roll back an immutable policy version",
    dependencies=[Depends(verify_csrf_token)],
)
async def activate_policy(
    policy_id: uuid.UUID,
    request: PolicyActivateRequest = _DEFAULT_ACTIVATION,
    auth: AuthContext = Depends(get_current_user_and_tenant),
    _perm: None = Depends(_require_publish),
    db: AsyncSession = Depends(get_db),
) -> PolicyVersionResponse:
    user, tenant, _membership = auth
    try:
        ver = await activate_policy_version(
            db=db,
            tenant_id=tenant.id,
            policy_id=policy_id,
            version_number=request.version_number,
        )
    except ValueError as exc:
        msg = str(exc)
        code = status.HTTP_404_NOT_FOUND if "not found" in msg.lower() else status.HTTP_409_CONFLICT
        raise HTTPException(status_code=code, detail=msg) from None

    response = PolicyVersionResponse(
        id=ver.id,
        version_number=ver.version_number,
        is_active=ver.is_active,
        rule_definition=ver.rule_definition,
        created_at=ver.created_at,
    )
    version_tag, _ = await load_active_tenant_rules(db=db, tenant_id=tenant.id, use_cache=False)
    await record_audit_evidence(db, tenant_id=tenant.id, actor_id=str(user.id), actor_type="USER",
                                action="POLICY_ACTIVATED", target_resource=f"policy:{policy_id}",
                                payload={"version_number": ver.version_number}, policy_version=version_tag)
    await db.commit()
    policy_cache.invalidate(tenant.id)
    return response


@router.post(
    "/simulate",
    response_model=PolicySimulateResponse,
    dependencies=[Depends(verify_csrf_token)],
    summary="Dry-run risk and declarative policy simulation",
)
async def simulate_policy(
    request: PolicySimulateRequest,
    auth: AuthContext = Depends(get_current_user_and_tenant),
    _perm: None = Depends(require_permissions("policies:read")),
    db: AsyncSession = Depends(get_db),
) -> PolicySimulateResponse:
    _user, tenant, _membership = auth

    if request.draft_rule_definition is not None:
        conflicts = validate_policy_conflicts(request.draft_rule_definition.rules)
        if conflicts:
            raise HTTPException(
                status_code=422,
                detail="Draft policy conflict: " + "; ".join(conflicts),
            )
        rules = request.draft_rule_definition.rules
        version_tag = "draft-simulation"
    else:
        version_tag, rules = await load_active_tenant_rules(db=db, tenant_id=tenant.id)

    risk_result = evaluate_risk(signals=request.signals, policy_version=version_tag)

    ctx = PolicyEvaluationContext(
        tenant_id=tenant.id,
        agent_id=request.agent_id,
        tool_name=request.tool_name,
        agent_capabilities=request.agent_capabilities,
        required_capabilities=request.required_capabilities,
        data_classification=request.signals.data_classification or DataClassification.PUBLIC,
        destination=request.destination or request.signals.destination,
        requests_in_last_minute=request.requests_in_last_minute,
        current_hour_utc=request.current_hour_utc,
        risk_score=risk_result.risk_score,
        hard_violation=risk_result.hard_violation_triggered,
        approval_granted=request.approval_granted,
        emergency_lockdown=request.signals.emergency_lockdown,
    )
    policy_result = evaluate_policies(ctx=ctx, tenant_rules=rules, policy_version=version_tag)

    return PolicySimulateResponse(
        risk=risk_result,
        policy=policy_result,
        decision=combine_decisions(
            risk_result.decision, policy_result.decision, approval_granted=request.approval_granted
        ),
    )
