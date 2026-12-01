"""Tenant-scoped server-sent notifications from the committed approval outbox."""

import asyncio
from collections.abc import AsyncIterator
from datetime import datetime
from time import monotonic, time
from uuid import UUID

from sqlalchemy import select, tuple_

from app.core.database import bind_tenant_context, get_session_factory
from app.core.exceptions import AgentShieldError
from app.models.audit import OutboxEvent
from app.observability.stream import BUSY_EVENT, release_stream, stream_authorized, try_open_stream
from app.security.approvals.service import canonicalize_json, expire_approvals

APPROVAL_STREAM_SECONDS = 60
APPROVAL_POLL_SECONDS = 1
APPROVAL_BATCH_SIZE = 100


async def approval_notifications(
    tenant_id: UUID, user_id: UUID, cursor: tuple[datetime, UUID], session_id: str | None, bearer_expiry: float,
) -> AsyncIterator[str]:
    if not try_open_stream():
        yield BUSY_EVENT
        return

    deadline = monotonic() + APPROVAL_STREAM_SECONDS
    try:
        async with asyncio.timeout(APPROVAL_STREAM_SECONDS + 1):
            while monotonic() < deadline:
                async with get_session_factory()() as db:
                    await bind_tenant_context(db, str(tenant_id))
                    if not await stream_authorized(db, tenant_id, user_id, session_id, bearer_expiry,
                                                   permission="approvals:read"):
                        return
                    await expire_approvals(db, tenant_id, batch_size=APPROVAL_BATCH_SIZE)
                    rows = (await db.execute(select(
                        OutboxEvent.id, OutboxEvent.created_at, OutboxEvent.aggregate_id, OutboxEvent.event_type,
                    ).where(
                        OutboxEvent.tenant_id == tenant_id, OutboxEvent.aggregate_type == "APPROVAL",
                        tuple_(OutboxEvent.created_at, OutboxEvent.id) > cursor,
                    ).order_by(OutboxEvent.created_at, OutboxEvent.id).limit(APPROVAL_BATCH_SIZE))).all()
                    await db.commit()

                batch_started = monotonic()
                for event in rows:
                    if not session_id and time() >= bearer_expiry:
                        return
                    if monotonic() - batch_started >= APPROVAL_POLL_SECONDS:
                        break
                    cursor = event.created_at, event.id
                    payload = canonicalize_json({
                        "approval_id": event.aggregate_id, "type": event.event_type,
                        "created_at": event.created_at.isoformat(),
                    })
                    yield f"id: {event.id}\nevent: approval\ndata: {payload}\n\n"
                if not rows:
                    yield ": keep-alive\n\n"
                if len(rows) < APPROVAL_BATCH_SIZE:
                    await asyncio.sleep(min(APPROVAL_POLL_SECONDS, max(0, deadline - monotonic())))
    except (TimeoutError, AgentShieldError):
        return
    finally:
        release_stream()
