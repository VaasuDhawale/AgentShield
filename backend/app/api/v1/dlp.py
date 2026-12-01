"""DLP API routes — Phase 6.

Endpoints:
  POST /v1/dlp/scan     — scan content for sensitive data
  POST /v1/dlp/redact   — scan and return redacted content
  GET  /v1/dlp/events   — paginated list of DLP events for the tenant
"""

from __future__ import annotations

import logging
import uuid
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.auth.dependencies import (
    AuthContext,
    get_current_user_and_tenant,
    require_permissions,
    verify_csrf_token,
)
from app.core.database import get_db
from app.models.dlp import DLPEvent
from app.observability.audit import record_audit_evidence
from app.schemas.dlp import (
    DataClassification,
    DLPAction,
    DLPEntityType,
    DLPEventListItem,
    DLPFinding,
    DLPRedactRequest,
    DLPRedactResponse,
    DLPScanRequest,
    DLPScanResponse,
    DLPScanStatus,
    PaginatedDLPEvents,
    ScanTargetType,
)
from app.security.dlp.actions import apply_redaction
from app.security.dlp.engine import run_dlp_scan
from app.security.dlp.policies import get_default_policy_rules

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/dlp", tags=["DLP"])


async def _get_dlp_db(
    auth: AuthContext = Depends(get_current_user_and_tenant),
    db: AsyncSession = Depends(get_db),
) -> AsyncSession:
    """Bind the verified tenant to the transaction opened by the auth dependency."""
    _, tenant, _ = auth
    if db.get_bind().dialect.name == "postgresql":
        try:
            await db.execute(select(func.set_config("app.current_tenant_id", str(tenant.id), True)))
        except Exception:  # noqa: BLE001
            logger.error("Failed to bind DLP tenant context")
            raise HTTPException(status.HTTP_503_SERVICE_UNAVAILABLE, "DLP event storage unavailable") from None
    return db


async def _persist_events(
    db: AsyncSession,
    scan: DLPScanResponse,
    findings: list[DLPFinding],
    fallback_action: DLPAction,
    actor_id: uuid.UUID,
) -> None:
    if not scan.findings and scan.status != DLPScanStatus.ERROR_FAIL_CLOSED:
        return

    try:
        for finding in findings:
            db.add(DLPEvent(
                tenant_id=scan.tenant_id,
                scan_id=scan.scan_id,
                entity_type=finding.entity_type.value,
                classification=finding.classification.value,
                action_taken=(finding.action_taken or fallback_action).value,
                target_type=scan.target_type.value,
                score=finding.score,
                fingerprint=finding.fingerprint,
                redacted_preview=finding.redacted_preview,
                recognizer_id=finding.recognizer_id,
                start_offset=finding.start,
                end_offset=finding.end,
                event_metadata=finding.metadata,
            ))
        await record_audit_evidence(
            db, tenant_id=scan.tenant_id, actor_id=str(actor_id), actor_type="USER", action="SECURITY_DETECTION_DLP",
            target_resource=f"scan:{scan.scan_id}", payload={"finding_count": scan.finding_count},
            severity="HIGH" if scan.action_taken == DLPAction.BLOCK else "MEDIUM",
            decision="DENY" if scan.action_taken == DLPAction.BLOCK else None,
        )
        await db.commit()
    except Exception:  # noqa: BLE001
        logger.error("Failed to persist DLP events")
        raise HTTPException(status.HTTP_503_SERVICE_UNAVAILABLE, "DLP event storage unavailable") from None


# ---------------------------------------------------------------------------
# POST /dlp/scan
# ---------------------------------------------------------------------------


@router.post(
    "/scan",
    response_model=DLPScanResponse,
    status_code=status.HTTP_200_OK,
    summary="Scan content for sensitive data (DLP)",
    dependencies=[Depends(verify_csrf_token), Depends(require_permissions("threats:read"))],
)
async def dlp_scan(
    request: DLPScanRequest,
    auth: AuthContext = Depends(get_current_user_and_tenant),
    db: AsyncSession = Depends(_get_dlp_db),
) -> DLPScanResponse:
    user, tenant, _ = auth
    tenant_id: uuid.UUID = tenant.id

    result = run_dlp_scan(
        text=request.content,
        tenant_id=tenant_id,
        target_type=request.target_type,
        policy_rules=get_default_policy_rules(),
    )

    await _persist_events(db, result, result.findings, DLPAction.ALLOW, user.id)
    return result


# ---------------------------------------------------------------------------
# POST /dlp/redact
# ---------------------------------------------------------------------------


@router.post(
    "/redact",
    response_model=DLPRedactResponse,
    status_code=status.HTTP_200_OK,
    summary="Scan content and return a redacted version",
    dependencies=[Depends(verify_csrf_token), Depends(require_permissions("threats:read"))],
)
async def dlp_redact(
    request: DLPRedactRequest,
    auth: AuthContext = Depends(get_current_user_and_tenant),
    db: AsyncSession = Depends(_get_dlp_db),
) -> DLPRedactResponse:
    user, tenant, _ = auth
    tenant_id: uuid.UUID = tenant.id

    scan_result = run_dlp_scan(
        text=request.content,
        tenant_id=tenant_id,
        target_type=request.target_type,
        policy_rules=get_default_policy_rules(),
        default_action=request.replacement_strategy,
    )
    if scan_result.status == DLPScanStatus.ERROR_FAIL_CLOSED:
        await _persist_events(db, scan_result, [], DLPAction.BLOCK, user.id)
        raise HTTPException(status.HTTP_503_SERVICE_UNAVAILABLE, "DLP inspection failed")

    protected_actions = (DLPAction.BLOCK, DLPAction.REQUIRE_APPROVAL)
    findings_to_redact = scan_result.findings
    if request.entity_types:
        allowed = set(request.entity_types)
        findings_to_redact = [
            f for f in findings_to_redact
            if f.entity_type in allowed or f.action_taken in protected_actions
        ]

    for finding in findings_to_redact:
        if finding.action_taken in (DLPAction.REDACT, DLPAction.TOKENIZE):
            finding.action_taken = request.replacement_strategy

    # Apply redaction/tokenization
    redacted_content, findings = apply_redaction(
        text=request.content,
        findings=findings_to_redact,
    )

    await _persist_events(db, scan_result, findings, DLPAction.REDACT, user.id)
    return DLPRedactResponse(
        scan_id=scan_result.scan_id,
        redacted_content=redacted_content,
        findings=findings,
        finding_count=len(findings),
        processing_time_ms=scan_result.processing_time_ms,
    )


# ---------------------------------------------------------------------------
# GET /dlp/events
# ---------------------------------------------------------------------------


@router.get(
    "/events",
    response_model=PaginatedDLPEvents,
    summary="List DLP detection events for the current tenant",
)
async def list_dlp_events(
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=20, ge=1, le=100),
    entity_type: Optional[str] = Query(default=None),
    classification: Optional[str] = Query(default=None),
    auth: AuthContext = Depends(get_current_user_and_tenant),
    _perm: None = Depends(require_permissions("threats:read")),
    db: AsyncSession = Depends(_get_dlp_db),
) -> PaginatedDLPEvents:
    _, tenant, _ = auth
    tenant_id: uuid.UUID = tenant.id

    base_query = select(DLPEvent).where(DLPEvent.tenant_id == tenant_id)

    if entity_type:
        try:
            DLPEntityType(entity_type)
        except ValueError:
            raise HTTPException(status_code=422, detail="Invalid entity_type") from None
        base_query = base_query.where(DLPEvent.entity_type == entity_type)

    if classification:
        try:
            DataClassification(classification)
        except ValueError:
            raise HTTPException(status_code=422, detail="Invalid classification") from None
        base_query = base_query.where(DLPEvent.classification == classification)

    count_result = await db.execute(
        select(func.count()).select_from(base_query.subquery())
    )
    total = count_result.scalar_one()

    offset = (page - 1) * page_size
    rows = await db.execute(
        base_query.order_by(DLPEvent.created_at.desc()).offset(offset).limit(page_size)
    )
    events = rows.scalars().all()

    items = [
        DLPEventListItem(
            event_id=ev.id,
            scan_id=ev.scan_id,
            entity_type=DLPEntityType(ev.entity_type),
            classification=DataClassification(ev.classification),
            action_taken=DLPAction(ev.action_taken),
            target_type=ScanTargetType(ev.target_type),
            score=ev.score,
            created_at=ev.created_at,
        )
        for ev in events
    ]

    return PaginatedDLPEvents(items=items, total=total, page=page, page_size=page_size)
