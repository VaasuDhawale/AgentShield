"""Tenant-scoped overview metrics and incident case management."""

from collections.abc import Mapping
from datetime import datetime, timezone
from typing import Annotated, cast
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Query, Response
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.auth.dependencies import (
    AuthContext,
    get_current_user_and_tenant,
    require_permissions,
    verify_csrf_token,
)
from app.auth.roles import get_permissions_for_role
from app.core.database import get_db
from app.models.agent import Agent
from app.models.audit import AuditLog, Incident
from app.models.intelligence import IncidentEntry
from app.models.tenant import Membership, Role, User
from app.observability.audit import record_audit_evidence
from app.observability.contracts import AuditRecord
from app.schemas.console import (
    ConsoleMetrics,
    IncidentCreate,
    IncidentPage,
    IncidentPriority,
    IncidentResponse,
    IncidentSeverity,
    IncidentStatus,
    IncidentUpdate,
)
from app.schemas.intelligence import (
    EmergencySuspension,
    IncidentEntryView,
    IncidentEvidenceCreate,
    IncidentEvidenceItem,
    IncidentEvidenceReport,
    IncidentNoteCreate,
    IncidentTimeline,
    ReportFormat,
)
from app.security.policies.engine import lock_policy_tenant
from app.services.console_metrics import load_console_metrics
from app.services.report_exports import report_content, report_response
from app.services.security_alerts import POLICY_VIOLATION_EVENTS

router = APIRouter(tags=["Console"])
Auth = Annotated[AuthContext, Depends(get_current_user_and_tenant)]
Db = Annotated[AsyncSession, Depends(get_db)]
_read = Depends(require_permissions("incidents:read"))
_write = Depends(require_permissions("incidents:write"))
_csrf = Depends(verify_csrf_token)
_audit_read = require_permissions("audit:read")
_TRANSITIONS = {
    "OPEN": {"INVESTIGATING"},
    "INVESTIGATING": {"MITIGATED", "RESOLVED"},
    "MITIGATED": {"INVESTIGATING", "RESOLVED"},
    "RESOLVED": {"INVESTIGATING"},
}


async def _incident(db: Db, tenant_id: UUID, incident_id: UUID) -> Incident:
    row = await db.scalar(select(Incident).where(Incident.id == incident_id, Incident.tenant_id == tenant_id))
    if row is None:
        raise HTTPException(404, "Incident not found")
    return row


async def _audit_event(db: Db, tenant_id: UUID, event_id: UUID) -> AuditLog:
    row = await db.scalar(select(AuditLog).where(
        AuditLog.tenant_id == tenant_id, AuditLog.id == event_id, AuditLog.sequence.is_not(None),
    ))
    if row is None:
        raise HTTPException(404, "Security event not found")
    return row


def _entry(row: Incident, user: User, kind: str, *, evidence_id: UUID | None = None, details: Mapping[str, object] | None = None, note: str | None = None) -> IncidentEntry:
    row.updated_at = datetime.now(timezone.utc)
    return IncidentEntry(tenant_id=row.tenant_id, incident_id=row.id, actor_id=user.id, kind=kind,
                         evidence_id=evidence_id, details=dict(details or {}), note=note)


async def _record_incident(db: AsyncSession, row: Incident, user: User, action: str, *, metadata: dict[str, object], agent_id: UUID | None=None) -> AuditRecord:
    return await record_audit_evidence(
        db, tenant_id=row.tenant_id, actor_id=str(user.id), actor_type="USER", action=action,
        target_resource=f"incident:{row.id}", severity=row.severity, payload=metadata, agent_id=agent_id,
    )


@router.get("/console/overview", dependencies=[Depends(require_permissions("audit:read"))])
async def console_overview(response: Response, auth: Auth, db: Db, hours: int = Query(24, ge=1, le=720)) -> ConsoleMetrics:
    user, tenant, membership = auth
    role = await db.get(Role, membership.role_id) if membership.role_id else None
    permissions = get_permissions_for_role(role.name) if role and role.tenant_id in (None, tenant.id) else set()
    response.headers["Cache-Control"] = "no-store"
    return await load_console_metrics(db, tenant.id, hours,
                                      read_agents=user.is_superuser or "agents:read" in permissions,
                                      read_approvals=user.is_superuser or "approvals:read" in permissions)


@router.get("/incidents", dependencies=[_read])
async def list_incidents(auth: Auth, db: Db, page: int = Query(1, ge=1, le=500), page_size: int = Query(20, ge=1, le=100),
                         status: IncidentStatus | None = None, severity: IncidentSeverity | None = None,
                         priority: IncidentPriority | None = None) -> IncidentPage:
    query = select(Incident).where(Incident.tenant_id == auth[1].id)
    if status:
        query = query.where(Incident.status == status)
    if severity:
        query = query.where(Incident.severity == severity)
    if priority:
        query = query.where(Incident.priority == priority)
    total = await db.scalar(select(func.count()).select_from(query.subquery()))
    rows = (await db.scalars(query.order_by(Incident.created_at.desc(), Incident.id).offset((page - 1) * page_size)
                             .limit(page_size))).all()
    return IncidentPage(items=[IncidentResponse.model_validate(row) for row in rows], total=total or 0, page=page, page_size=page_size)


@router.post("/incidents", status_code=201, dependencies=[_csrf, _write])
async def create_incident(payload: IncidentCreate, auth: Auth, db: Db) -> IncidentResponse:
    user, tenant, _ = auth
    await lock_policy_tenant(db, tenant.id)
    if payload.trigger_event_id:
        await _audit_read(auth, db)
        trigger = await _audit_event(db, tenant.id, payload.trigger_event_id)
        if (trigger.action not in POLICY_VIOLATION_EVENTS
                or (trigger.sanitized_metadata or {}).get("policy_violation") is not True):
            raise HTTPException(422, "The selected event is not a confirmed policy violation")
        if await db.scalar(select(Incident.id).where(
            Incident.tenant_id == tenant.id, Incident.trigger_event_id == trigger.id,
        )):
            raise HTTPException(409, "An incident already exists for this violation")
    row = Incident(tenant_id=tenant.id, owner_user_id=user.id, **payload.model_dump())
    db.add(row)
    await db.flush()
    db.add(_entry(row, user, "CREATED", evidence_id=row.trigger_event_id,
                  details={"status": row.status, "priority": row.priority}))
    await _record_incident(db, row, user, "INCIDENT_CREATED", metadata={"status": row.status, "event_id": row.trigger_event_id})
    result = IncidentResponse.model_validate(row)
    await db.commit()
    return result


@router.get("/incidents/{incident_id}", dependencies=[_read])
async def get_incident(incident_id: UUID, auth: Auth, db: Db) -> IncidentResponse:
    return IncidentResponse.model_validate(await _incident(db, auth[1].id, incident_id))


@router.patch("/incidents/{incident_id}", dependencies=[_csrf, _write])
async def update_incident(incident_id: UUID, payload: IncidentUpdate, auth: Auth, db: Db) -> IncidentResponse:
    user, tenant, _ = auth
    await lock_policy_tenant(db, tenant.id)
    row = await _incident(db, tenant.id, incident_id)
    changes = payload.model_dump(exclude_unset=True)
    for field in ("assigned_user_id", "owner_user_id"):
        if (member_id := changes.get(field)) is not None:
            if not await db.scalar(select(Membership.id).join(User, User.id == Membership.user_id).where(
                Membership.tenant_id == tenant.id, Membership.user_id == member_id, Membership.status == "ACTIVE",
                User.is_active.is_(True),
            )):
                raise HTTPException(422, "Assignee and owner must be active workspace members")
    target_status = payload.status or row.status
    if target_status != row.status and target_status not in _TRANSITIONS[row.status]:
        raise HTTPException(409, "This incident status transition is not allowed")
    if target_status == "RESOLVED" and not (payload.resolution or row.resolution):
        raise HTTPException(422, "Resolution details are required")
    if "resolution" in changes and (target_status != "RESOLVED" or payload.resolution is None):
        raise HTTPException(422, "Resolution details can be saved when the case is resolved")
    if target_status != row.status:
        row.resolved_at = datetime.now(timezone.utc) if target_status == "RESOLVED" else None
        if row.status == "RESOLVED":
            row.resolution = None
    details = {}
    for field, value in changes.items():
        if value is None and field not in {"assigned_user_id", "owner_user_id"}:
            continue
        if getattr(row, field) != value:
            setattr(row, field, value)
            details[field] = "updated" if field == "resolution" else str(value) if value is not None else None
    if not details:
        return IncidentResponse.model_validate(row)
    db.add(_entry(row, user, "UPDATED", details=details, note=payload.resolution))
    await _record_incident(db, row, user, "INCIDENT_UPDATED", metadata={"status": row.status, "member_id": row.assigned_user_id})
    result = IncidentResponse.model_validate(row)
    await db.commit()
    return result


@router.get("/incidents/{incident_id}/timeline", dependencies=[_read])
async def incident_timeline(incident_id: UUID, auth: Auth, db: Db, page: int = Query(1, ge=1, le=100)) -> IncidentTimeline:
    tenant_id = auth[1].id
    await _incident(db, tenant_id, incident_id)
    rows = (await db.scalars(select(IncidentEntry).where(
        IncidentEntry.tenant_id == tenant_id, IncidentEntry.incident_id == incident_id,
    ).order_by(IncidentEntry.created_at.desc(), IncidentEntry.id.desc()).offset((page - 1) * 50).limit(51))).all()
    return IncidentTimeline(items=[IncidentEntryView.model_validate(row) for row in rows[:50]], has_more=len(rows) > 50)


@router.post("/incidents/{incident_id}/notes", status_code=201, dependencies=[_csrf, _write])
async def add_note(incident_id: UUID, payload: IncidentNoteCreate, auth: Auth, db: Db) -> IncidentEntryView:
    user, tenant, _ = auth
    await lock_policy_tenant(db, tenant.id)
    row = await _incident(db, tenant.id, incident_id)
    entry = _entry(row, user, "NOTE", note=payload.note)
    db.add(entry)
    await _record_incident(db, row, user, "INCIDENT_NOTE_ADDED", metadata={})
    result = IncidentEntryView.model_validate(entry)
    await db.commit()
    return result


@router.post("/incidents/{incident_id}/evidence", status_code=201,
             dependencies=[_csrf, Depends(require_permissions("incidents:write", "audit:read"))])
async def link_evidence(incident_id: UUID, payload: IncidentEvidenceCreate, auth: Auth, db: Db) -> IncidentEntryView:
    user, tenant, _ = auth
    await lock_policy_tenant(db, tenant.id)
    row = await _incident(db, tenant.id, incident_id)
    event = await _audit_event(db, tenant.id, payload.event_id)
    if await db.scalar(select(IncidentEntry.id).where(
        IncidentEntry.tenant_id == tenant.id, IncidentEntry.incident_id == incident_id,
        IncidentEntry.evidence_id == event.id,
    )):
        raise HTTPException(409, "This event is already linked")
    entry = _entry(row, user, "EVIDENCE_LINKED", evidence_id=event.id, details={"event_type": event.action})
    db.add(entry)
    await _record_incident(db, row, user, "INCIDENT_EVIDENCE_LINKED", metadata={"event_id": event.id})
    result = IncidentEntryView.model_validate(entry)
    await db.commit()
    return result


@router.post("/incidents/{incident_id}/suspend-agent",
             dependencies=[_csrf, Depends(require_permissions("incidents:write", "agents:write"))])
async def suspend_incident_agent(incident_id: UUID, payload: EmergencySuspension, auth: Auth, db: Db) -> IncidentEntryView:
    user, tenant, _ = auth
    await lock_policy_tenant(db, tenant.id)
    row = await _incident(db, tenant.id, incident_id)
    if row.status == "RESOLVED":
        raise HTTPException(409, "Reopen the incident before emergency suspension")
    agent = await db.scalar(select(Agent).where(Agent.tenant_id == tenant.id, Agent.id == payload.agent_id))
    if agent is None:
        raise HTTPException(404, "Agent not found")
    related = await db.scalar(select(IncidentEntry.id).join(AuditLog, AuditLog.id == IncidentEntry.evidence_id).where(
        IncidentEntry.tenant_id == tenant.id, IncidentEntry.incident_id == incident_id,
        AuditLog.tenant_id == tenant.id, AuditLog.agent_id == agent.id,
    ).limit(1))
    if not related or agent.status != "ACTIVE" or not agent.is_active:
        raise HTTPException(409, "Suspension requires an active agent linked through incident evidence")
    agent.status, agent.is_active = "SUSPENDED", False
    entry = _entry(row, user, "AGENT_SUSPENDED", details={"agent_id": str(agent.id)})
    db.add(entry)
    await _record_incident(db, row, user, "INCIDENT_AGENT_SUSPENDED", metadata={}, agent_id=agent.id)
    result = IncidentEntryView.model_validate(entry)
    await db.commit()
    return result


@router.get("/incidents/{incident_id}/export", response_class=Response, responses=report_content(IncidentEvidenceReport),
            dependencies=[Depends(require_permissions("incidents:read", "audit:read", "audit:export"))])
async def export_incident(incident_id: UUID, format: ReportFormat, auth: Auth, db: Db) -> Response:
    user, tenant, _ = auth
    row = await _incident(db, tenant.id, incident_id)
    records = (await db.execute(select(IncidentEntry, AuditLog).outerjoin(AuditLog, (
        (AuditLog.id == IncidentEntry.evidence_id) & (AuditLog.tenant_id == tenant.id)
    )).where(IncidentEntry.tenant_id == tenant.id, IncidentEntry.incident_id == row.id)
        .order_by(IncidentEntry.created_at, IncidentEntry.id).limit(101))).all()
    exported = [IncidentEvidenceItem(
        entry_id=entry.id, type=entry.kind, timestamp=entry.created_at,
        event_id=event.id if event else None, event_type=event.action if event else None,
        event_severity=event.severity if event else None, event_hash=event.record_signature if event else None,
    ) for entry, event in records[:100]]
    payload = IncidentEvidenceReport(
        incident_id=row.id, status=cast(IncidentStatus, row.status), severity=cast(IncidentSeverity, row.severity), priority=cast(IncidentPriority, row.priority),
        truncated=len(records) > 100, entries=exported,
    ).model_dump(mode="json")
    columns = ("entry_id", "type", "timestamp", "event_id", "event_type", "event_severity", "event_hash")
    result = report_response("incident-evidence", format, payload, ("incident_id", "truncated", *columns),
                             ((str(row.id), payload["truncated"], *(item[key] for key in columns)) for item in payload["entries"]))
    await _record_incident(db, row, user, "INCIDENT_EVIDENCE_EXPORTED", metadata={"count": len(exported)})
    await db.commit()
    return result
