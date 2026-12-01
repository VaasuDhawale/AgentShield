"""Centralized exception hierarchy and HTTP error mappings for AgentShield.

Adheres to RFC 7807 (Problem Details for HTTP APIs) and enforces fail-closed semantics.
"""

from typing import Any, Dict, Optional

from fastapi import FastAPI, Request, status
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from starlette.exceptions import HTTPException as StarletteHTTPException

from app.core.config import settings


class AgentShieldError(Exception):
    """Base class for all AgentShield domain and security exceptions."""

    def __init__(
        self,
        message: str,
        code: str = "INTERNAL_ERROR",
        status_code: int = status.HTTP_500_INTERNAL_SERVER_ERROR,
        details: Optional[Dict[str, Any]] = None,
    ) -> None:
        super().__init__(message)
        self.message = message
        self.code = code
        self.status_code = status_code
        self.details = details or {}


class TenantAccessViolationError(AgentShieldError):
    """Raised when an operation attempts to access data outside the verified tenant context."""

    def __init__(self, message: str = "Tenant access violation: cross-tenant access prohibited.") -> None:
        super().__init__(
            message=message,
            code="CROSS_TENANT_ACCESS_DENIED",
            status_code=status.HTTP_403_FORBIDDEN,
        )


class EntityNotFoundError(AgentShieldError):
    """Raised when a requested resource does not exist within the tenant scope."""

    def __init__(self, entity_name: str, entity_id: str) -> None:
        super().__init__(
            message=f"{entity_name} with identifier '{entity_id}' not found.",
            code="RESOURCE_NOT_FOUND",
            status_code=status.HTTP_404_NOT_FOUND,
            details={"entity": entity_name, "id": entity_id},
        )


class PolicyViolationError(AgentShieldError):
    """Raised when an agent action is blocked by a security policy."""

    def __init__(self, policy_id: str, reason: str) -> None:
        super().__init__(
            message=f"Agent action denied by security policy: {reason}",
            code="POLICY_VIOLATION_BLOCKED",
            status_code=status.HTTP_403_FORBIDDEN,
            details={"policy_id": policy_id, "reason": reason},
        )


class FailClosedSecurityError(AgentShieldError):
    """Raised when an internal security check or scanner fails, forcing a fail-closed block."""

    def __init__(self, component: str, reason: str) -> None:
        super().__init__(
            message=f"Fail-closed block: security inspection by '{component}' failed ({reason}).",
            code="FAIL_CLOSED_INTERCEPTION_BLOCK",
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            details={"component": component, "reason": reason},
        )


class ApprovalRequiredError(AgentShieldError):
    """Raised when a tool execution is suspended awaiting Human-in-the-Loop authorization."""

    def __init__(self, approval_id: str, tool_name: str) -> None:
        super().__init__(
            message=f"Tool '{tool_name}' requires explicit Human-in-the-Loop authorization.",
            code="HUMAN_APPROVAL_REQUIRED",
            status_code=status.HTTP_202_ACCEPTED,
            details={"approval_id": approval_id, "tool": tool_name},
        )


def internal_error_response(state: dict[str, Any]) -> JSONResponse:
    trace_id = state.get("trace_id")
    return JSONResponse(status_code=500, headers={"X-Trace-Id": trace_id} if trace_id else None, content={
        "type": "https://agentshield.internal/errors/internal-server-error",
        "title": "INTERNAL_SERVER_ERROR",
        "status": 500,
        "detail": "An unexpected error occurred. Request terminated fail-closed.",
        "correlation_id": state.get("correlation_id", "unknown"),
    })


def register_exception_handlers(app: FastAPI) -> None:
    """Registers standard exception handlers converting exceptions to structured RFC 7807 JSON."""

    @app.exception_handler(AgentShieldError)
    async def agentshield_error_handler(request: Request, exc: AgentShieldError) -> JSONResponse:
        correlation_id = getattr(request.state, "correlation_id", "unknown")
        payload = {
            "type": f"https://agentshield.internal/errors/{exc.code.lower()}",
            "title": exc.code,
            "status": exc.status_code,
            "detail": exc.message,
            "instance": request.url.path,
            "correlation_id": correlation_id,
            "details": exc.details,
        }
        if settings.ENVIRONMENT.value in ("staging", "production"):
            payload.pop("instance")
            if exc.status_code >= 500:
                payload["detail"] = "The service could not complete the request."
                payload["details"] = {}
            elif exc.status_code == 401:
                payload["detail"] = "Authentication required."
                payload["details"] = {}
        headers = {"Retry-After": str(exc.details["retry_after_seconds"])} if exc.code == "RATE_LIMIT_EXCEEDED" else None
        return JSONResponse(status_code=exc.status_code, content=payload, headers=headers)

    @app.exception_handler(StarletteHTTPException)
    async def http_error_handler(request: Request, exc: StarletteHTTPException) -> JSONResponse:
        detail = exc.detail
        if settings.ENVIRONMENT.value in ("staging", "production") and exc.status_code >= 500:
            detail = "The service could not complete the request."
        return JSONResponse({"detail": detail}, status_code=exc.status_code, headers=exc.headers)

    @app.exception_handler(RequestValidationError)
    async def validation_error_handler(request: Request, exc: RequestValidationError) -> JSONResponse:
        correlation_id = getattr(request.state, "correlation_id", "unknown")
        # Sanitize error locations and messages
        errors = []
        for err in exc.errors():
            errors.append({
                "loc": err.get("loc"),
                "msg": err.get("msg"),
                "type": err.get("type"),
            })
        payload = {
            "type": "https://agentshield.internal/errors/validation-error",
            "title": "VALIDATION_ERROR",
            "status": status.HTTP_422_UNPROCESSABLE_ENTITY,
            "detail": "Request payload failed validation schema.",
            "instance": request.url.path,
            "correlation_id": correlation_id,
            "details": {"errors": errors},
        }
        if settings.ENVIRONMENT.value in ("staging", "production"):
            payload.pop("instance")
            payload["details"] = {}
        return JSONResponse(status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, content=payload)

    @app.exception_handler(Exception)
    async def unhandled_exception_handler(request: Request, exc: Exception) -> JSONResponse:
        return internal_error_response(request.scope.get("state", {}))
