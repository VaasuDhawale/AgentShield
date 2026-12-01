"""Risk events API routes — Phase 7.

Endpoints:
  GET /v1/risk/events — paginated list of risk evaluation events for the tenant
"""

from __future__ import annotations

from datetime import datetime
from typing import Optional
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.auth.dependencies import AuthContext, get_current_user_and_tenant, require_permissions
from app.core.database import get_db
from app.models.risk import RiskEvent
from app.schemas.risk_policy import (
    EnforcementDecision,
    PaginatedRiskEvents,
    RiskEventListItem,
    RiskSeverity,
    SignalContribution,
)

router = APIRouter(prefix="/risk", tags=["Risk"])


@router.get(
    "/events",
    response_model=PaginatedRiskEvents,
    summary="List explainable risk evaluation events for the current tenant",
)
async def list_risk_events(
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=20, ge=1, le=100),
    severity: Optional[str] = Query(default=None),
    decision: Optional[str] = Query(default=None),
    agent_id: UUID | None = None,
    minimum_score: float | None = Query(default=None, ge=0, le=100),
    start: datetime | None = None,
    sort: str = Query(default="time", pattern=r"^(time|risk)$"),
    auth: AuthContext = Depends(get_current_user_and_tenant),
    _perm: None = Depends(require_permissions("threats:read")),
    db: AsyncSession = Depends(get_db),
) -> PaginatedRiskEvents:
    _user, tenant, _membership = auth

    base_query = select(RiskEvent).where(RiskEvent.tenant_id == tenant.id)
    if agent_id:
        base_query = base_query.where(RiskEvent.agent_id == agent_id)
    if minimum_score is not None:
        base_query = base_query.where(RiskEvent.risk_score >= minimum_score)
    if start:
        base_query = base_query.where(RiskEvent.created_at >= start)

    if severity:
        try:
            RiskSeverity(severity)
        except ValueError:
            raise HTTPException(status_code=422, detail="Invalid severity") from None
        base_query = base_query.where(RiskEvent.severity == severity)

    if decision:
        try:
            EnforcementDecision(decision)
        except ValueError:
            raise HTTPException(status_code=422, detail="Invalid decision") from None
        base_query = base_query.where(RiskEvent.decision == decision)

    total = (
        await db.execute(select(func.count()).select_from(base_query.subquery()))
    ).scalar_one()

    offset = (page - 1) * page_size
    if sort == "risk":
        base_query = base_query.order_by(RiskEvent.risk_score.desc())
    rows = (await db.scalars(base_query.order_by(RiskEvent.created_at.desc(), RiskEvent.id).offset(offset).limit(page_size))).all()

    items = [
        _risk_item(ev) for ev in rows
    ]

    return PaginatedRiskEvents(items=items, total=total, page=page, page_size=page_size)


def _risk_item(ev: RiskEvent) -> RiskEventListItem:
    return RiskEventListItem(
            id=ev.id,
            agent_id=ev.agent_id,
            tool_name=ev.tool_name,
            risk_score=ev.risk_score,
            severity=RiskSeverity(ev.severity),
            decision=EnforcementDecision(ev.decision),
            hard_violation_triggered=ev.hard_violation_triggered,
            reasons=ev.reasons or [],
            policy_version=ev.policy_version,
            created_at=ev.created_at,
            signal_contributions=[SignalContribution.model_validate(value) for value in (ev.signal_contributions or [])],
            detector_availability=ev.detector_availability or {},
            matched_rules=ev.matched_rules or [],
    )


@router.get("/events/{risk_id}", dependencies=[Depends(require_permissions("threats:read"))])
async def risk_detail(risk_id: UUID, auth: AuthContext = Depends(get_current_user_and_tenant),
                      db: AsyncSession = Depends(get_db)) -> RiskEventListItem:
    row = await db.scalar(select(RiskEvent).where(RiskEvent.tenant_id == auth[1].id, RiskEvent.id == risk_id))
    if row is None:
        raise HTTPException(404, "Risk event not found")
    return _risk_item(row)
