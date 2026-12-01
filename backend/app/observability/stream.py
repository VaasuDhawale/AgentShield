"""Replay committed tenant outbox entries through a bounded SSE feed."""

import asyncio
import time
from collections.abc import AsyncIterator
from threading import Lock
from uuid import UUID

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.auth.session import session_store
from app.core.config import settings
from app.core.database import bind_tenant_context, get_session_factory
from app.models.audit import AuditLog, OutboxEvent
from app.observability.audit import to_record
from app.observability.telemetry import metrics
from app.security.approvals.service import has_approval_permission

POLL_SECONDS = 0.25
IDLE_POLL_LIMIT_SECONDS = 1.0
HEARTBEAT_SECONDS = 10
BUSY_EVENT = "retry: 2000\nevent: busy\ndata: {}\n\n"
_slots = Lock()
_active_streams = 0


def try_open_stream() -> bool:
    global _active_streams
    with _slots:
        if _active_streams >= settings.AUDIT_STREAM_MAX_CONNECTIONS:
            return False
        _active_streams += 1
        return True


def release_stream() -> None:
    global _active_streams
    with _slots:
        _active_streams -= 1


async def stream_authorized(db: AsyncSession, tenant: UUID, actor: UUID, session_id: str | None, bearer_expiry: float,
                            *, permission: str = "audit:read") -> bool:
    if session_id:
        session = await session_store.get_session(session_id, authoritative=True)
        if session is None or session.user_id != str(actor) or session.active_tenant_id != str(tenant):
            return False
    elif time.time() >= bearer_expiry:
        return False
    return await has_approval_permission(db, tenant, actor, permission)


async def event_stream(tenant: UUID, actor: UUID, sequence: int,
                       session_id: str | None, bearer_expiry: float, initial_cursor: UUID | None = None) -> AsyncIterator[str]:
    if not try_open_stream():
        yield BUSY_EVENT
        return

    deadline = time.monotonic() + settings.AUDIT_STREAM_SECONDS
    last_heartbeat = 0.0
    poll_delay = POLL_SECONDS
    try:
        async with asyncio.timeout(settings.AUDIT_STREAM_SECONDS):
            while time.monotonic() < deadline:
                async with get_session_factory()() as db:
                    await bind_tenant_context(db, str(tenant))
                    if not await stream_authorized(db, tenant, actor, session_id, bearer_expiry):
                        return
                    rows = (await db.scalars(select(AuditLog).join(OutboxEvent, OutboxEvent.id == AuditLog.id).where(
                        AuditLog.tenant_id == tenant, OutboxEvent.tenant_id == tenant,
                        OutboxEvent.aggregate_type == "SECURITY_EVENT", AuditLog.sequence > sequence,
                    ).order_by(AuditLog.sequence).limit(settings.AUDIT_STREAM_BATCH_SIZE))).all()
                    batch = [to_record(row) for row in rows]
                if initial_cursor is not None:
                    yield f"retry: 2000\nid: {initial_cursor}\nevent: cursor\ndata: {{}}\n\n"
                    initial_cursor = None
                batch_started = time.monotonic()
                for row in batch:
                    if time.monotonic() - batch_started >= POLL_SECONDS:
                        # Re-check permissions before continuing a batch held by a slow client.
                        break
                    if not session_id and time.time() >= bearer_expiry:
                        return
                    yield f"id: {row.event_id}\nevent: security\ndata: {row.model_dump_json()}\n\n"
                    sequence = row.sequence
                if time.monotonic() - last_heartbeat >= HEARTBEAT_SECONDS:
                    yield ": heartbeat\n\n"
                    last_heartbeat = time.monotonic()
                if batch:
                    poll_delay = POLL_SECONDS
                if len(batch) < settings.AUDIT_STREAM_BATCH_SIZE:
                    await asyncio.sleep(poll_delay)
                    if not batch:
                        poll_delay = min(poll_delay * 2, IDLE_POLL_LIMIT_SECONDS)
    except TimeoutError:
        return
    except Exception:
        metrics.dependency("audit", False)
    finally:
        release_stream()
