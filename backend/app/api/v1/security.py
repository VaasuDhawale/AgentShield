"""Security scanning API routes — Phase 5.

Endpoints:
  POST /api/v1/security/scan          — submit content for hybrid threat detection
  GET  /api/v1/security/scans         — paginated list of past scans for the tenant
  GET  /api/v1/security/scans/{id}    — single scan result by UUID

Authorization:
  - POST scan: user session or OIDC bearer token, with CSRF protection for cookie requests
  - GET scans / GET scan: requires threats:read permission
  - Strict tenant isolation — users only see their own tenant's scans
"""

from __future__ import annotations

import logging
import uuid
from datetime import datetime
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
from app.models.agent import Agent
from app.models.execution import SecurityScan
from app.observability.audit import record_audit_evidence
from app.schemas.security import (
    DetectorStatus,
    EvidenceItem,
    PaginatedScanList,
    ScanDisposition,
    ScanSeverity,
    SecurityScanListItem,
    SecurityScanRequest,
    SecurityScanResponse,
    ThreatCategory,
)
from app.security.pipeline import _PipelineInputError, run_detection_pipeline

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/security", tags=["Security"])


# ---------------------------------------------------------------------------
# POST /security/scan
# ---------------------------------------------------------------------------


@router.post(
    "/scan",
    response_model=SecurityScanResponse,
    status_code=status.HTTP_200_OK,
    dependencies=[Depends(verify_csrf_token), Depends(require_permissions("threats:read"))],
    summary="Submit content for AI threat detection",
)
async def submit_scan(
    request: SecurityScanRequest,
    auth: AuthContext = Depends(get_current_user_and_tenant),
    db: AsyncSession = Depends(get_db),
) -> SecurityScanResponse:
    user, tenant, _ = auth
    tenant_id: uuid.UUID = tenant.id
    if request.agent_id and not await db.scalar(select(Agent.id).where(Agent.id == request.agent_id, Agent.tenant_id == tenant_id)):
        raise HTTPException(404, "Agent not found")

    try:
        result = await run_detection_pipeline(
            request=request,
            tenant_id=tenant_id,
            requesting_user_id=getattr(user, "id", None),
        )
    except _PipelineInputError as exc:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail=str(exc),
        ) from None

    try:
        scan_record = SecurityScan(
            id=result.scan_id,
            tenant_id=tenant_id,
            agent_id=request.agent_id,
            session_id=request.session_id,
            source_type=request.source_type.value,
            detector_status=result.detector_status.value,
            disposition=result.disposition.value,
            severity=result.severity.value,
            threat_categories=[c.value for c in result.threat_categories],
            classifier_scores=result.classifier_scores,
            evidence=[e.model_dump(exclude={"matched_fragment"}) for e in result.evidence],
            model_version=result.model_version,
            processing_time_ms=result.processing_time_ms,
            chunks_analyzed=result.chunks_analyzed,
            input_sha256=result.input_sha256,
        )
        db.add(scan_record)
        if result.disposition != ScanDisposition.CLEAN:
            await record_audit_evidence(
                db, tenant_id=tenant_id, actor_id=str(user.id), actor_type="USER", action="SECURITY_DETECTION",
                target_resource=f"scan:{result.scan_id}", payload={"finding_count": len(result.evidence)},
                severity=result.severity.value, agent_id=request.agent_id,
                decision="DENY" if result.disposition in (ScanDisposition.CONFIRMED_THREAT, ScanDisposition.ERROR_FAIL_CLOSED) else None,
            )
        await db.commit()
    except Exception:  # noqa: BLE001
        logger.error("Failed to persist security scan evidence")
        await db.rollback()
        raise HTTPException(status.HTTP_503_SERVICE_UNAVAILABLE, "Security scan evidence unavailable") from None

    return result.model_copy(update={"evidence": [item.model_copy(update={"matched_fragment": None}) for item in result.evidence]})


# ---------------------------------------------------------------------------
# GET /security/scans
# ---------------------------------------------------------------------------


@router.get(
    "/scans",
    response_model=PaginatedScanList,
    summary="List threat detection scans for the current tenant",
)
async def list_scans(
    page: int = Query(default=1, ge=1, description="Page number (1-based)"),
    page_size: int = Query(default=20, ge=1, le=100, description="Results per page"),
    disposition: Optional[str] = Query(default=None, description="Filter by disposition"),
    severity: Optional[str] = Query(default=None, description="Filter by severity"),
    category: ThreatCategory | None = None,
    agent_id: uuid.UUID | None = None,
    start: datetime | None = None,
    end: datetime | None = None,
    auth: AuthContext = Depends(get_current_user_and_tenant),
    _perm: None = Depends(require_permissions("threats:read")),
    db: AsyncSession = Depends(get_db),
) -> PaginatedScanList:
    _, tenant, _ = auth
    tenant_id: uuid.UUID = tenant.id

    base_query = select(SecurityScan).where(SecurityScan.tenant_id == tenant_id)
    if agent_id:
        base_query = base_query.where(SecurityScan.agent_id == agent_id)
    if start:
        base_query = base_query.where(SecurityScan.created_at >= start)
    if end:
        base_query = base_query.where(SecurityScan.created_at < end)
    if category:
        if db.get_bind().dialect.name == "postgresql":
            base_query = base_query.where(SecurityScan.threat_categories.contains([category.value]))
        else:
            categories = func.json_each(SecurityScan.threat_categories).table_valued("value", joins_implicitly=True)
            base_query = base_query.where(select(categories.c.value).where(categories.c.value == category.value).exists())

    if disposition:
        try:
            ScanDisposition(disposition)
        except ValueError:
            raise HTTPException(status_code=422, detail=f"Invalid disposition value: {disposition}") from None
        base_query = base_query.where(SecurityScan.disposition == disposition)

    if severity:
        try:
            ScanSeverity(severity)
        except ValueError:
            raise HTTPException(status_code=422, detail=f"Invalid severity value: {severity}") from None
        base_query = base_query.where(SecurityScan.severity == severity)

    count_result = await db.execute(
        select(func.count()).select_from(base_query.subquery())
    )
    total = count_result.scalar_one()

    offset = (page - 1) * page_size
    rows = await db.execute(
        base_query.order_by(SecurityScan.created_at.desc(), SecurityScan.id).offset(offset).limit(page_size)
    )
    scans = rows.scalars().all()

    items = [
        SecurityScanListItem(
            scan_id=scan.id,
            disposition=ScanDisposition(scan.disposition),
            severity=ScanSeverity(scan.severity),
            threat_categories=[ThreatCategory(c) for c in (scan.threat_categories or [])],
            detector_status=DetectorStatus(scan.detector_status),
            processing_time_ms=scan.processing_time_ms,
            chunks_analyzed=scan.chunks_analyzed,
            created_at=scan.created_at,
        )
        for scan in scans
    ]

    return PaginatedScanList(items=items, total=total, page=page, page_size=page_size)


# ---------------------------------------------------------------------------
# GET /security/scans/{scan_id}
# ---------------------------------------------------------------------------


@router.get(
    "/scans/{scan_id}",
    response_model=SecurityScanResponse,
    summary="Retrieve a single threat detection scan",
)
async def get_scan(
    scan_id: uuid.UUID,
    auth: AuthContext = Depends(get_current_user_and_tenant),
    _perm: None = Depends(require_permissions("threats:read")),
    db: AsyncSession = Depends(get_db),
) -> SecurityScanResponse:
    _, tenant, _ = auth
    tenant_id: uuid.UUID = tenant.id

    result = await db.execute(
        select(SecurityScan).where(
            SecurityScan.id == scan_id,
            SecurityScan.tenant_id == tenant_id,
        )
    )
    scan = result.scalar_one_or_none()

    if scan is None:
        raise HTTPException(status_code=404, detail="Scan not found")

    return SecurityScanResponse(
        scan_id=scan.id,
        tenant_id=tenant_id,
        detector_status=DetectorStatus(scan.detector_status),
        disposition=ScanDisposition(scan.disposition),
        severity=ScanSeverity(scan.severity),
        threat_categories=[ThreatCategory(c) for c in (scan.threat_categories or [])],
        classifier_scores=scan.classifier_scores or {},
        evidence=[EvidenceItem.model_validate({**item, "matched_fragment": None}) for item in (scan.evidence or [])],
        model_version=scan.model_version,
        processing_time_ms=scan.processing_time_ms,
        chunks_analyzed=scan.chunks_analyzed,
        input_sha256=scan.input_sha256,
        created_at=scan.created_at,
    )
