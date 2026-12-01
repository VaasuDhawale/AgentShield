"""Request tracing and authentication evidence using verified identity only."""

import asyncio
import uuid
from typing import Any

from starlette.datastructures import MutableHeaders
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from app.core.database import bind_tenant_context, get_session_factory
from app.observability.audit import record_audit_evidence
from app.observability.telemetry import metrics, span, trace_id_ctx


class ObservabilityMiddleware:
    def __init__(self, app: ASGIApp) -> None:
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        status = 500

        async def capture(message: Message) -> None:
            nonlocal status
            if message["type"] == "http.response.start":
                status = message["status"]
                MutableHeaders(scope=message)["X-Trace-Id"] = trace_id
            await send(message)

        with span("http.request", root=True) as current:
            context = current.get_span_context() if current else None
            trace_id = f"{context.trace_id:032x}" if context and context.is_valid else uuid.uuid4().hex
            scope.setdefault("state", {})["trace_id"] = trace_id
            token = trace_id_ctx.set(trace_id)
            try:
                await self.app(scope, receive, capture)
            finally:
                if current is not None:
                    route = getattr(scope.get("route"), "path", None)
                    if route:
                        current.set_attribute("http.route", route)
                    current.set_attribute("http.response.status_code", status)
                metrics.request(scope.get("method", "other"), status)
                metrics.dependency("api", True)
                try:
                    await self._audit(scope.get("state", {}), status)
                finally:
                    trace_id_ctx.reset(token)

    async def _audit(self, state: dict[str, Any], status: int) -> None:
        mechanism = state.get("audit_auth_mechanism")
        identity = state.get("audit_identity")
        if mechanism is None and status not in (401, 403):
            return
        tenant_id, actor, agent_id = identity or state.get("audit_verified_principal") or (None, "anonymous", None)
        try:
            async with asyncio.timeout(2), get_session_factory()() as db:
                if tenant_id is not None:
                    await bind_tenant_context(db, str(tenant_id))
                if mechanism:
                    authenticated = identity is not None and status != 401
                    await record_audit_evidence(
                        db, tenant_id=tenant_id, actor_id=actor, actor_type="AGENT" if agent_id else "USER",
                        action="AUTHENTICATION_SUCCEEDED" if authenticated else "AUTHENTICATION_FAILED",
                        target_resource="system", payload={"mechanism": mechanism}, agent_id=agent_id,
                        severity="INFO" if authenticated else "LOW", decision="ALLOW" if authenticated else "DENY",
                    )
                if status == 403:
                    await record_audit_evidence(
                        db, tenant_id=tenant_id, actor_id=actor, actor_type="AGENT" if agent_id else "USER",
                        action="PERMISSION_VIOLATION", target_resource="system", payload={}, agent_id=agent_id,
                        severity="HIGH", decision="DENY",
                    )
                await db.commit()
                metrics.dependency("audit", True)
        except Exception:
            # Authorization of protected effects uses a separate, fail-closed transactional audit write.
            metrics.dependency("audit", False)
