"""Human-in-the-Loop Approvals API routes — Phase 8.

Endpoints:
  GET  /v1/approvals
  POST /v1/approvals/{approval_id}/approve
  POST /v1/approvals/{approval_id}/reject
  POST /v1/approvals/{approval_id}/cancel
"""

from __future__ import annotations

import uuid
from datetime import datetime, timedelta, timezone
from typing import Annotated, Optional

from fastapi import APIRouter, Depends, Header, HTTPException, Query, Request, status
from fastapi.responses import StreamingResponse
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.auth.dependencies import (
    AuthContext,
    get_current_user_and_tenant,
    require_permissions,
    verify_csrf_token,
)
from app.core.database import get_db
from app.models.audit import OutboxEvent
from app.models.execution import Approval
from app.schemas.execution import (
    ApprovalActionRequest,
    ApprovalResponse,
    ApprovalStatus,
    PaginatedApprovals,
)
from app.security.approvals.notifications import approval_notifications
from app.security.approvals.service import (
    approval_review_preview,
    approve_request,
    emergency_cancel_approval,
    expire_approvals,
    reject_request,
)

router = APIRouter(prefix="/approvals", tags=["Approvals"])
_DEFAULT_APPROVAL_ACTION = ApprovalActionRequest()


def _to_approval_response(a: Approval) -> ApprovalResponse:
    return ApprovalResponse(
        id=a.id,
        tenant_id=a.tenant_id,
        execution_id=a.execution_id,
        agent_id=a.agent_id,
        tool_id=a.tool_id,
        requesting_principal=a.requesting_principal,
        tool_version=a.tool_version,
        destination=a.destination,
        policy_version=a.policy_version,
        action_digest=a.action_digest,
        status=ApprovalStatus(a.status),
        risk_score=a.risk_score,
        required_approvals=a.required_approvals,
        approver_ids=list(a.approver_ids or []),
        requested_arguments=approval_review_preview(a),
        reviewer_user_id=a.reviewer_user_id,
        rejection_reason=a.rejection_reason,
        expires_at=a.expires_at,
        resolved_at=a.resolved_at,
        consumed_at=a.consumed_at,
        emergency_cancelled_at=a.emergency_cancelled_at,
        created_at=a.created_at,
    )


@router.get("", response_model=PaginatedApprovals, summary="List HITL approvals for tenant")
async def list_approvals(
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=20, ge=1, le=100),
    status_filter: Optional[str] = Query(default=None, alias="status"),
    auth: AuthContext = Depends(get_current_user_and_tenant),
    _perm: None = Depends(require_permissions("approvals:read")),
    db: AsyncSession = Depends(get_db),
) -> PaginatedApprovals:
    _user, tenant, _membership = auth
    await expire_approvals(db, tenant.id)
    base_query = select(Approval).where(Approval.tenant_id == tenant.id)
    if status_filter:
        try:
            ApprovalStatus(status_filter)
        except ValueError:
            raise HTTPException(status_code=422, detail="Invalid approval status") from None
        base_query = base_query.where(Approval.status == status_filter)

    total = (
        await db.execute(select(func.count()).select_from(base_query.subquery()))
    ).scalar_one()
    offset = (page - 1) * page_size
    rows = (
        await db.execute(
            base_query.order_by(Approval.created_at.desc()).offset(offset).limit(page_size)
        )
    ).scalars().all()
    return PaginatedApprovals(
        items=[_to_approval_response(a) for a in rows],
        total=total,
        page=page,
        page_size=page_size,
    )


@router.get("/events", response_class=StreamingResponse, summary="Stream approval notifications")
async def stream_approval_events(
    request: Request,
    last_event_id: Annotated[uuid.UUID | None, Header(alias="Last-Event-ID")] = None,
    auth: AuthContext = Depends(get_current_user_and_tenant),
    _perm: None = Depends(require_permissions("approvals:read")),
    db: AsyncSession = Depends(get_db),
) -> StreamingResponse:
    user, tenant, _ = auth
    tenant_id, user_id = tenant.id, user.id
    cursor = (datetime.now(timezone.utc) - timedelta(minutes=1), uuid.UUID(int=0))
    if last_event_id is not None:
        event = (await db.execute(select(OutboxEvent.created_at, OutboxEvent.id).where(
            OutboxEvent.id == last_event_id, OutboxEvent.tenant_id == tenant_id,
            OutboxEvent.aggregate_type == "APPROVAL",
        ))).one_or_none()
        if event is None:
            raise HTTPException(status_code=404, detail="Approval event cursor not found")
        cursor = event.created_at, event.id
    await db.rollback()
    return StreamingResponse(
        approval_notifications(tenant_id, user_id, cursor, request.state.stream_session_id,
                               request.state.stream_bearer_expiry or 0), media_type="text/event-stream",
        headers={"Cache-Control": "no-store", "X-Accel-Buffering": "no"},
    )


@router.get("/{approval_id}", response_model=ApprovalResponse, dependencies=[Depends(require_permissions("approvals:read"))])
async def get_approval(approval_id: uuid.UUID, auth: AuthContext = Depends(get_current_user_and_tenant),
                       db: AsyncSession = Depends(get_db)) -> ApprovalResponse:
    await expire_approvals(db, auth[1].id)
    row = await db.scalar(select(Approval).where(Approval.id == approval_id, Approval.tenant_id == auth[1].id))
    if row is None:
        raise HTTPException(404, "Approval not found")
    return _to_approval_response(row)


@router.post("/{approval_id}/approve", response_model=ApprovalResponse, summary="Approve HITL request",
             dependencies=[Depends(verify_csrf_token)])
async def approve(
    approval_id: uuid.UUID,
    _request: ApprovalActionRequest = _DEFAULT_APPROVAL_ACTION,
    auth: AuthContext = Depends(get_current_user_and_tenant),
    _perm: None = Depends(require_permissions("approvals:action")),
    db: AsyncSession = Depends(get_db),
) -> ApprovalResponse:
    user, tenant, _membership = auth
    try:
        approval = await approve_request(
            db,
            tenant_id=tenant.id,
            approval_id=approval_id,
            approver_user_id=user.id,
        )
        return _to_approval_response(approval)
    except LookupError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from None
    except PermissionError as exc:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=str(exc)) from None
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(exc)) from None


@router.post("/{approval_id}/reject", response_model=ApprovalResponse, summary="Reject HITL request",
             dependencies=[Depends(verify_csrf_token)])
async def reject(
    approval_id: uuid.UUID,
    request: ApprovalActionRequest = _DEFAULT_APPROVAL_ACTION,
    auth: AuthContext = Depends(get_current_user_and_tenant),
    _perm: None = Depends(require_permissions("approvals:action")),
    db: AsyncSession = Depends(get_db),
) -> ApprovalResponse:
    user, tenant, _membership = auth
    try:
        approval = await reject_request(
            db,
            tenant_id=tenant.id,
            approval_id=approval_id,
            reviewer_user_id=user.id,
            reason=request.reason,
        )
        return _to_approval_response(approval)
    except LookupError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from None
    except PermissionError as exc:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=str(exc)) from None
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(exc)) from None


@router.post("/{approval_id}/cancel", response_model=ApprovalResponse, summary="Emergency-cancel HITL request",
             dependencies=[Depends(verify_csrf_token)])
async def cancel(
    approval_id: uuid.UUID,
    request: ApprovalActionRequest = _DEFAULT_APPROVAL_ACTION,
    auth: AuthContext = Depends(get_current_user_and_tenant),
    _perm: None = Depends(require_permissions("approvals:action")),
    db: AsyncSession = Depends(get_db),
) -> ApprovalResponse:
    user, tenant, _membership = auth
    try:
        approval = await emergency_cancel_approval(
            db,
            tenant_id=tenant.id,
            approval_id=approval_id,
            actor_user_id=user.id,
            reason=request.reason or "Emergency cancellation",
        )
        return _to_approval_response(approval)
    except LookupError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from None
    except PermissionError as exc:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=str(exc)) from None
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(exc)) from None
