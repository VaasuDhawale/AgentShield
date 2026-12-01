"""Enforce the HTTP input boundary and attach security headers to responses."""

import asyncio
import re
import time
import uuid
from contextvars import ContextVar

from fastapi.responses import JSONResponse
from starlette.datastructures import Headers, MutableHeaders
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from app.core.config import settings

correlation_id_ctx: ContextVar[str] = ContextVar("correlation_id", default="unknown")
tenant_id_ctx: ContextVar[str] = ContextVar("tenant_id", default="system")
user_id_ctx: ContextVar[str] = ContextVar("user_id", default="anonymous")
_CORRELATION = re.compile(r"[A-Za-z0-9_-]{1,64}")
_CSP = "default-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'"


class HTTPSecurityMiddleware:
    def __init__(self, app: ASGIApp) -> None:
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        start = time.perf_counter()
        locked_down = settings.ENVIRONMENT.value in ("staging", "production")
        headers = Headers(scope=scope)
        incoming = headers.get("X-Correlation-ID") or headers.get("X-Request-ID")
        correlation = incoming if incoming and _CORRELATION.fullmatch(incoming) and not locked_down else str(uuid.uuid4())
        state = scope.setdefault("state", {})
        state["correlation_id"] = correlation
        token = correlation_id_ctx.set(correlation)
        tenant_token = tenant_id_ctx.set("system")
        user_token = user_id_ctx.set("anonymous")
        response_started = False

        async def guarded_send(message: Message) -> None:
            nonlocal response_started
            if message["type"] == "http.response.start":
                response_started = True
                output = MutableHeaders(scope=message)
                output["X-Correlation-ID"] = correlation
                output["X-Process-Time-Ms"] = str(round((time.perf_counter() - start) * 1000, 2))
                output["X-Content-Type-Options"] = "nosniff"
                output["X-Frame-Options"] = "DENY"
                output["Referrer-Policy"] = "no-referrer"
                output["Permissions-Policy"] = "geolocation=(), microphone=(), camera=()"
                output.setdefault("Cache-Control", "no-store")
                if locked_down:
                    output["Strict-Transport-Security"] = "max-age=31536000"
                if locked_down or scope["path"] not in ("/docs", "/docs/oauth2-redirect", "/redoc"):
                    output["Content-Security-Policy"] = _CSP
            await send(message)

        async def reject(status_code: int, detail: str) -> None:
            response = JSONResponse({"detail": detail}, status_code=status_code)
            await response(scope, receive, guarded_send)

        limit = settings.HTTP_MAX_BODY_BYTES
        lengths = headers.getlist("content-length")
        try:
            if lengths and (len(lengths) != 1 or not re.fullmatch(r"[0-9]{1,20}", lengths[0])
                            or "transfer-encoding" in headers):
                await reject(400, "Invalid request framing")
                return
            declared = int(lengths[0]) if lengths else None
            if declared is not None and declared > limit:
                await reject(413, "Request body exceeds limit")
                return
            if headers.get("content-encoding", "identity").lower() != "identity":
                await reject(415, "Unsupported request content encoding")
                return

            chunks = bytearray()
            try:
                async with asyncio.timeout(settings.HTTP_BODY_TIMEOUT_SECONDS):
                    while True:
                        message = await receive()
                        if message["type"] == "http.disconnect":
                            return
                        chunk = message.get("body", b"")
                        if len(chunk) > limit - len(chunks):
                            await reject(413, "Request body exceeds limit")
                            return
                        chunks.extend(chunk)
                        if not message.get("more_body", False):
                            break
            except TimeoutError:
                await reject(408, "Request body timed out")
                return
            if declared is not None and declared != len(chunks):
                await reject(400, "Invalid request framing")
                return

            body: bytearray | None = chunks
            del chunks

            async def replay() -> Message:
                nonlocal body
                if body is None:
                    return await receive()
                payload = bytes(body)
                body = None
                return {"type": "http.request", "body": payload, "more_body": False}

            await self.app(scope, replay, guarded_send)
        except Exception as exc:
            from app.core.logging import logger

            logger.error("Unhandled HTTP failure (%s)", type(exc).__name__)
            if not response_started:
                from app.core.exceptions import internal_error_response

                response = internal_error_response(state)
                await response(scope, receive, guarded_send)
            else:
                # The response may be incomplete. Propagate only a fixed error to ASGI server logs.
                raise RuntimeError("HTTP response terminated") from None
        finally:
            user_id_ctx.reset(user_token)
            tenant_id_ctx.reset(tenant_token)
            correlation_id_ctx.reset(token)
