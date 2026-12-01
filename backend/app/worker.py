"""Bounded background maintenance for the approval queue."""

import asyncio
import signal
from pathlib import Path
from tempfile import gettempdir
from uuid import UUID

from sqlalchemy import select

from app.core.database import (
    bind_tenant_context,
    check_db_health,
    close_database,
    get_session_factory,
)
from app.core.logging import logger
from app.models.tenant import Tenant
from app.security.approvals.service import expire_approvals

_READY = Path(gettempdir()) / "agentshield-worker-ready"
_TENANTS_PER_BATCH = 32
_EXPIRATIONS_PER_TENANT = 100


async def expire_tenant_batch(after: UUID | None, stopping: asyncio.Event) -> UUID | None:
    sessions = get_session_factory()
    query = select(Tenant.id).where(Tenant.status == "ACTIVE").order_by(Tenant.id).limit(_TENANTS_PER_BATCH)
    if after is not None:
        query = query.where(Tenant.id > after)
    async with sessions() as db:
        tenants = (await db.scalars(query)).all()
    for tenant in tenants:
        if stopping.is_set():
            break
        async with sessions.begin() as db:
            await bind_tenant_context(db, str(tenant))
            await expire_approvals(db, tenant, batch_size=_EXPIRATIONS_PER_TENANT)
    return tenants[-1] if len(tenants) == _TENANTS_PER_BATCH else None


async def main() -> None:
    stopping = asyncio.Event()
    loop = asyncio.get_running_loop()
    for signum in (signal.SIGTERM, signal.SIGINT):
        loop.add_signal_handler(signum, stopping.set)
    try:
        if not await check_db_health():
            raise RuntimeError("Worker database is unavailable")
        cursor = None
        while not stopping.is_set():
            async with asyncio.timeout(25):
                cursor = await expire_tenant_batch(cursor, stopping)
            _READY.touch()
            try:
                await asyncio.wait_for(stopping.wait(), timeout=0.25 if cursor else 15)
            except TimeoutError:
                continue
    except Exception as exc:
        logger.error("Approval maintenance stopped (%s)", type(exc).__name__)
        raise SystemExit(1) from None
    finally:
        _READY.unlink(missing_ok=True)
        await close_database()


if __name__ == "__main__":
    asyncio.run(main())
