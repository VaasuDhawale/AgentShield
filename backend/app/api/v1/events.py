"""Tenant-scoped event, audit, and trace queries and authenticated SSE replay."""

import hmac
import math
from datetime import datetime
from typing import Annotated, Literal, Self
from uuid import UUID

from fastapi import APIRouter, Depends, Header, HTTPException, Query, Request, Response
from fastapi.responses import StreamingResponse
from pydantic import BaseModel, Field, model_validator
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.auth.dependencies import AuthContext, get_current_user_and_tenant, require_permissions
from app.auth.session import session_store
from app.core.config import settings
from app.core.database import get_db
from app.models.audit import AuditLog, OutboxEvent
from app.observability.audit import to_record
from app.observability.contracts import AuditRecord, Severity, utc
from app.observability.stream import event_stream, stream_authorized
from app.observability.telemetry import metrics

router = APIRouter(tags=["Observability"])
metrics_router = APIRouter(include_in_schema=False)
_read_permission = require_permissions("audit:read")
_can_export = require_permissions("audit:export")
Auth = Annotated[AuthContext, Depends(get_current_user_and_tenant)]
Db = Annotated[AsyncSession, Depends(get_db)]
_STREAM_START = UUID(int=0)


async def _require_audit_read(request: Request, response: Response, auth: Auth, db: Db) -> None:
    await _read_permission(auth, db)
    session_id = getattr(request.state, "stream_session_id", None)
    if session_id:
        session = await session_store.get_session(session_id, authoritative=True)
        if session is None or session.user_id != str(auth[0].id):
            raise HTTPException(401, "Audit session is no longer active")
    response.headers["Cache-Control"] = "no-store"


_can_read = Depends(_require_audit_read)


class EventFilters(BaseModel):
    limit: int = Field(50, ge=1, le=100)
    after: UUID | None = None
    start: datetime | None = None
    end: datetime | None = None
    severity: Severity | None = None
    event_type: str | None = Field(None, pattern=r"^[A-Z][A-Z0-9_]{1,79}$")
    event_id: UUID | None = None
    detections_only: bool = False
    agent_id: UUID | None = None
    execution_id: UUID | None = None
    resource_id: UUID | None = None

    @model_validator(mode="after")
    def validate_window(self) -> Self:
        if self.start and self.end and utc(self.start) >= utc(self.end):
            raise ValueError("The start time must precede the end time")
        return self


class EventPage(BaseModel):
    items: list[AuditRecord]
    next_cursor: UUID | None


class TracePage(EventPage):
    trace_id: str


class FeedFilters(EventFilters):
    newest: bool = False


class AuditFilters(EventFilters):
    format: Literal["json", "ndjson"] = "json"


async def _cursor(db: Db, tenant_id: UUID, cursor: UUID) -> int:
    sequence = await db.scalar(select(AuditLog.sequence).where(
        AuditLog.tenant_id == tenant_id, AuditLog.id == cursor, AuditLog.sequence.is_not(None),
    ))
    if sequence is None:
        raise HTTPException(404, "Audit cursor not found")
    return sequence


async def _page(db: Db, tenant_id: UUID, filters: EventFilters, *, outbox: bool = False,
                trace_id: str | None = None, newest: bool = False) -> EventPage:
    query = select(AuditLog).where(AuditLog.tenant_id == tenant_id, AuditLog.sequence.is_not(None))
    if outbox:
        query = query.join(OutboxEvent, OutboxEvent.id == AuditLog.id).where(
            OutboxEvent.tenant_id == tenant_id, OutboxEvent.aggregate_type == "SECURITY_EVENT")
    if filters.after:
        sequence = await _cursor(db, tenant_id, filters.after)
        query = query.where(AuditLog.sequence < sequence if newest else AuditLog.sequence > sequence)
    if filters.start:
        query = query.where(AuditLog.created_at >= utc(filters.start))
    if filters.end:
        query = query.where(AuditLog.created_at < utc(filters.end))
    if filters.severity:
        query = query.where(AuditLog.severity == filters.severity)
    if filters.event_type:
        query = query.where(AuditLog.action == filters.event_type)
    if filters.event_id:
        query = query.where(AuditLog.id == filters.event_id)
    if filters.detections_only:
        query = query.where(AuditLog.action.startswith("SECURITY_DETECTION", autoescape=True))
    if filters.agent_id:
        query = query.where(AuditLog.agent_id == filters.agent_id)
    if filters.execution_id:
        query = query.where(AuditLog.execution_id == filters.execution_id)
    if filters.resource_id:
        query = query.where(AuditLog.sanitized_metadata["resource_id"].as_string() == str(filters.resource_id))
    if trace_id:
        query = query.where(AuditLog.trace_id == trace_id)
    order = AuditLog.sequence.desc() if newest else AuditLog.sequence
    rows = (await db.scalars(query.order_by(order).limit(filters.limit + 1))).all()
    cursor = rows[filters.limit - 1].id if len(rows) > filters.limit else None
    return EventPage(items=[to_record(row) for row in rows[:filters.limit]], next_cursor=cursor)


@router.get("/events", response_model=EventPage, dependencies=[_can_read])
async def events(auth: Auth, db: Db, filters: Annotated[FeedFilters, Query()]) -> EventPage:
    return await _page(db, auth[1].id, filters, outbox=True, newest=filters.newest)


@router.get("/events/stream", response_class=StreamingResponse, dependencies=[_can_read],
            responses={200: {"content": {"text/event-stream": {"schema": {"type": "string"}}}}})
async def stream(request: Request, auth: Auth, db: Db,
                 last_event_id: Annotated[UUID | None, Header(alias="Last-Event-ID")] = None,
                 after: UUID | None = None) -> StreamingResponse:
    user_id, tenant_id = auth[0].id, auth[1].id
    cursor = last_event_id or after
    initial_cursor = None
    if cursor is None:
        head = (await db.execute(select(AuditLog.sequence, AuditLog.id).where(
            AuditLog.tenant_id == tenant_id, AuditLog.sequence.is_not(None),
        ).order_by(AuditLog.sequence.desc()).limit(1))).one_or_none()
        sequence, initial_cursor = head if head else (0, _STREAM_START)
    else:
        sequence = 0 if cursor == _STREAM_START else await _cursor(db, tenant_id, cursor)
    if sequence is None:
        raise HTTPException(503, "Audit stream sequence is unavailable")
    session_id = getattr(request.state, "stream_session_id", None)
    bearer_expiry = getattr(request.state, "stream_bearer_expiry", None)
    if not session_id and (not isinstance(bearer_expiry, (int, float)) or isinstance(bearer_expiry, bool) or not math.isfinite(bearer_expiry)):
        raise HTTPException(403, "Streaming requires expiring credentials")
    if not await stream_authorized(db, tenant_id, user_id, session_id, bearer_expiry or 0):
        raise HTTPException(403, "Stream credentials or permissions are no longer active")
    await db.rollback()
    return StreamingResponse(event_stream(tenant_id, user_id, sequence, session_id, bearer_expiry or 0, initial_cursor),
                             media_type="text/event-stream", headers={"Cache-Control": "no-store", "X-Accel-Buffering": "no"})


@router.get("/audit", response_model=EventPage, dependencies=[_can_read])
async def audit(auth: Auth, db: Db, filters: Annotated[AuditFilters, Query()]) -> EventPage | Response:
    if filters.format == "ndjson":
        await _can_export(auth, db)
    page = await _page(db, auth[1].id, filters)
    if filters.format == "ndjson":
        headers = {"Cache-Control": "no-store", "Content-Disposition": 'attachment; filename="audit.ndjson"'}
        if page.next_cursor:
            headers["X-Next-Cursor"] = str(page.next_cursor)
        return Response("".join(item.model_dump_json() + "\n" for item in page.items),
                        media_type="application/x-ndjson", headers=headers)
    return page


@router.get("/traces/{trace_id}", dependencies=[_can_read])
async def trace(trace_id: str, auth: Auth, db: Db, filters: Annotated[EventFilters, Query()]) -> TracePage:
    if len(trace_id) != 32 or any(ch not in "0123456789abcdef" for ch in trace_id):
        raise HTTPException(404, "Audit trace not found")
    page = await _page(db, auth[1].id, filters, trace_id=trace_id)
    if not page.items and not await db.scalar(select(AuditLog.id).where(
        AuditLog.tenant_id == auth[1].id, AuditLog.trace_id == trace_id, AuditLog.sequence.is_not(None),
    ).limit(1)):
        raise HTTPException(404, "Audit trace not found")
    return TracePage(trace_id=trace_id, items=page.items, next_cursor=page.next_cursor)


@metrics_router.get("/metrics")
async def prometheus_metrics(authorization: Annotated[str | None, Header()] = None) -> Response:
    token = settings.OBSERVABILITY_METRICS_TOKEN
    if not settings.OBSERVABILITY_METRICS_ENABLED or (settings.ENVIRONMENT.value in ("staging", "production") and not token):
        raise HTTPException(404, "Metrics endpoint unavailable")
    if token and not hmac.compare_digest((authorization or "").encode(), f"Bearer {token}".encode()):
        raise HTTPException(403, "Metrics access denied")
    return Response(metrics.exposition(), headers={"Content-Type": "text/plain; version=0.0.4; charset=utf-8"})
