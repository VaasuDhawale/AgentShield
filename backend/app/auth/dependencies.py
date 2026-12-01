"""FastAPI Security and Authorization Dependencies.

Implements:
- Default Deny security posture
- Session verification with CSRF protection for cookie writes
- Bearer token authentication for API requests
- Scoped API key authentication for autonomous agents
- Reconciles tenant memberships and roles against database (never trusts client headers)
- Sets PostgreSQL RLS tenant context (`tenant_id_ctx`)
"""

import hmac
import uuid
from collections.abc import Awaitable
from datetime import datetime, timezone
from typing import Annotated, Callable, Optional

from fastapi import Cookie, Depends, Header, Request, status
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.auth.crypto import verify_agent_secret
from app.auth.jwt import JWTValidationError, jwt_validator
from app.auth.rate_limiter import limit_authentication, limit_identity
from app.auth.roles import get_permissions_for_role
from app.auth.session import SessionData, session_store
from app.core.database import bind_actor_context, bind_tenant_context, get_db
from app.core.exceptions import AgentShieldError, TenantAccessViolationError
from app.core.middleware import tenant_id_ctx, user_id_ctx
from app.models.agent import Agent, AgentCredential
from app.models.tenant import Membership, Role, Tenant, User

AuthContext = tuple[User, Tenant, Membership]


class AuthenticationRequiredError(AgentShieldError):
    """Raised when authentication credentials are missing or invalid."""
    def __init__(self, message: str = "Authentication required") -> None:
        super().__init__(message=message, code="UNAUTHENTICATED", status_code=status.HTTP_401_UNAUTHORIZED)


class AccessForbiddenError(AgentShieldError):
    """Raised when user lacks required permission or role."""
    def __init__(self, message: str = "Access denied: insufficient permissions") -> None:
        super().__init__(message=message, code="FORBIDDEN", status_code=status.HTTP_403_FORBIDDEN)


class CSRFValidationError(AgentShieldError):
    """Raised when CSRF token is invalid on cookie-authenticated write."""
    def __init__(self, message: str = "Invalid or missing CSRF token") -> None:
        super().__init__(message=message, code="CSRF_VALIDATION_FAILED", status_code=status.HTTP_403_FORBIDDEN)


async def get_current_session(
    request: Request,
    ash_session: Optional[str] = Cookie(default=None),
) -> Optional[SessionData]:
    """Extracts session from secure HttpOnly cookie."""
    if not ash_session:
        return None
    session = await session_store.get_session(ash_session, authoritative=True)
    return session


async def guard_authentication(request: Request) -> None:
    await limit_authentication(request)


async def verify_csrf_token(
    request: Request,
    _limit: None = Depends(guard_authentication),
    session: Optional[SessionData] = Depends(get_current_session),
    x_csrf_token: Optional[str] = Header(default=None, alias="X-CSRF-Token"),
) -> None:
    """Enforces CSRF token check on cookie-authenticated mutating HTTP methods."""
    if session and request.method in ("POST", "PUT", "PATCH", "DELETE"):
        if not x_csrf_token or not hmac.compare_digest(x_csrf_token.encode(), session.csrf_token.encode()):
            raise CSRFValidationError()


async def get_current_user_and_tenant(
    request: Request,
    _limit: None = Depends(guard_authentication),
    session: Optional[SessionData] = Depends(get_current_session),
    authorization: Optional[str] = Header(default=None),
    x_tenant_id: Optional[str] = Header(default=None, alias="X-Tenant-ID"),
    db: AsyncSession = Depends(get_db),
) -> tuple[User, Tenant, Membership]:
    """Authenticates caller via BFF Session or Bearer JWT and resolves verified Tenant membership.

    Enforces: Never trusts client-supplied tenant IDs or roles. Always queries DB.
    """
    user_id: Optional[uuid.UUID] = None
    target_tenant_id: Optional[uuid.UUID] = None
    request.state.audit_auth_mechanism = "session" if session else "bearer" if authorization else "unknown"
    bearer_expiry = None

    # Option A: BFF Session
    if session:
        try:
            user_id = uuid.UUID(session.user_id)
            # Preference: header switch or session's active tenant
            tenant_str = x_tenant_id or session.active_tenant_id
            target_tenant_id = uuid.UUID(tenant_str)
        except (ValueError, TypeError):
            raise AuthenticationRequiredError("Invalid session credentials") from None

    # Option B: Bearer JWT
    elif authorization and authorization.startswith("Bearer "):
        token = authorization[7:].strip()
        # Don't treat agent keys (ash_live_) as user JWTs
        if token.startswith("ash_live_"):
            raise AuthenticationRequiredError("Agent API keys must be used on agent endpoints")
        try:
            claims = jwt_validator.decode_and_verify(token)
            bearer_expiry = claims.get("exp")
            # Subject linkage is established through the verified browser login flow.
            sub = claims["sub"]
            stmt = select(User).where(User.external_id == sub)
            res = await db.execute(stmt)
            user_obj = res.scalar_one_or_none()
            if not user_obj:
                raise AuthenticationRequiredError("User not registered in platform")

            user_id = user_obj.id
            if x_tenant_id:
                try:
                    target_tenant_id = uuid.UUID(x_tenant_id)
                except ValueError:
                    raise AuthenticationRequiredError("Malformed X-Tenant-ID header") from None
        except JWTValidationError:
            raise AuthenticationRequiredError("Invalid bearer credentials") from None
    else:
        raise AuthenticationRequiredError("Missing session cookie or Authorization Bearer header")

    # Load User from DB
    stmt_user = select(User).where(User.id == user_id, User.is_active.is_(True))
    res_user = await db.execute(stmt_user)
    current_user = res_user.scalar_one_or_none()
    if not current_user:
        raise AuthenticationRequiredError("User account is inactive or not found")
    request.state.audit_verified_principal = (None, str(current_user.id), None)

    # If target_tenant_id was not explicitly specified, pick user's first active membership
    if not target_tenant_id:
        await bind_actor_context(db, str(current_user.id))
        stmt_first_mem = (
            select(Membership).join(Tenant, Tenant.id == Membership.tenant_id)
            .where(Membership.user_id == current_user.id, Membership.status == "ACTIVE", Tenant.status == "ACTIVE")
            .order_by(Membership.created_at, Tenant.id)
            .limit(1)
        )
        res_mem = await db.execute(stmt_first_mem)
        first_mem = res_mem.scalar_one_or_none()
        if not first_mem:
            raise TenantAccessViolationError("User does not belong to any active tenant")
        target_tenant_id = first_mem.tenant_id

    # Scope the RLS query to the candidate tenant, then verify membership of the authenticated user.
    await bind_tenant_context(db, str(target_tenant_id))
    stmt_membership = (
        select(Membership)
        .where(
            Membership.user_id == current_user.id,
            Membership.tenant_id == target_tenant_id,
            Membership.status == "ACTIVE",
        )
    )
    res_membership = await db.execute(stmt_membership)
    membership = res_membership.scalar_one_or_none()
    if not membership:
        raise TenantAccessViolationError("Cross-tenant access prohibited: not an active member of requested tenant")

    # Load Tenant
    stmt_tenant = select(Tenant).where(Tenant.id == target_tenant_id, Tenant.status == "ACTIVE")
    res_tenant = await db.execute(stmt_tenant)
    tenant = res_tenant.scalar_one_or_none()
    if not tenant:
        raise TenantAccessViolationError("Tenant does not exist or is suspended")

    # Bind request context variables
    user_id_ctx.set(str(current_user.id))
    tenant_id_ctx.set(str(tenant.id))
    request.state.audit_identity = (tenant.id, str(current_user.id), None)
    request.state.stream_session_id = session.session_id if session else None
    request.state.stream_bearer_expiry = bearer_expiry
    await limit_identity(request, tenant.id, f"user:{current_user.id}")

    return current_user, tenant, membership


async def get_current_user(
    auth_tuple: tuple[User, Tenant, Membership] = Depends(get_current_user_and_tenant),
) -> User:
    """Returns authenticated active User."""
    return auth_tuple[0]


async def get_current_tenant(
    auth_tuple: tuple[User, Tenant, Membership] = Depends(get_current_user_and_tenant),
) -> Tenant:
    """Returns verified active Tenant."""
    return auth_tuple[1]


def require_permissions(*required_permissions: str) -> Callable[[AuthContext, AsyncSession], Awaitable[None]]:
    """Dependency factory checking that caller has all required permissions within the active tenant."""
    async def permission_dependency(
        auth_tuple: tuple[User, Tenant, Membership] = Depends(get_current_user_and_tenant),
        db: AsyncSession = Depends(get_db),
    ) -> None:
        user, tenant, membership = auth_tuple
        if user.is_superuser:
            return  # Platform superusers bypass fine-grained tenant permission checks

        if not membership.role_id:
            raise AccessForbiddenError("No role assigned to user in active tenant")

        # Load role
        stmt_role = select(Role).where(Role.id == membership.role_id,
                                       (Role.tenant_id == tenant.id) | (Role.tenant_id.is_(None) & Role.is_system.is_(True)))
        res_role = await db.execute(stmt_role)
        role = res_role.scalar_one_or_none()
        if not role:
            raise AccessForbiddenError("Assigned role not found")

        user_perms = get_permissions_for_role(role.name)
        for perm in required_permissions:
            if perm not in user_perms:
                raise AccessForbiddenError(f"Missing required permission: '{perm}'")

    return permission_dependency


def require_roles(*allowed_roles: str) -> Callable[[AuthContext, AsyncSession], Awaitable[None]]:
    """Dependency factory checking that caller has at least one of the allowed roles."""
    async def role_dependency(
        auth_tuple: tuple[User, Tenant, Membership] = Depends(get_current_user_and_tenant),
        db: AsyncSession = Depends(get_db),
    ) -> None:
        user, tenant, membership = auth_tuple
        if user.is_superuser:
            return

        if not membership.role_id:
            raise AccessForbiddenError("No role assigned to user in active tenant")

        stmt_role = select(Role).where(Role.id == membership.role_id,
                                       (Role.tenant_id == tenant.id) | (Role.tenant_id.is_(None) & Role.is_system.is_(True)))
        res_role = await db.execute(stmt_role)
        role = res_role.scalar_one_or_none()
        if not role or role.name not in allowed_roles:
            raise AccessForbiddenError(f"Operation requires one of roles: {allowed_roles}")

    return role_dependency


# -----------------------------------------------------------------------------
# Agent Authentication (Service Credentials)
# -----------------------------------------------------------------------------

async def authenticate_agent(
    authorization: Optional[str] = Header(default=None),
    x_agent_key: Optional[str] = Header(default=None, alias="X-Agent-Key"),
    db: AsyncSession = Depends(get_db),
    x_tenant_id: Annotated[Optional[uuid.UUID], Header(alias="X-Tenant-ID")] = None,
    request: Request = None,  # type: ignore[assignment]  # Injected by FastAPI.
) -> tuple[Agent, AgentCredential]:
    """Authenticates autonomous AI agent requests via scoped service key (`ash_live_...`)."""
    if request is not None:
        await limit_authentication(request)
        request.state.audit_auth_mechanism = "agent_key"
    raw_key = None
    if authorization and authorization.startswith("Bearer "):
        raw_key = authorization[7:].strip()
    elif x_agent_key:
        raw_key = x_agent_key.strip()

    if not raw_key or not raw_key.startswith("ash_live_"):
        raise AuthenticationRequiredError("Missing or invalid agent API key")

    # Format: ash_live_<prefix>_<secret>
    parts = raw_key.split("_", 3)
    if len(parts) < 4:
        raise AuthenticationRequiredError("Malformed agent API key format")

    prefix = f"ash_live_{parts[2]}"
    secret = parts[3]

    # The header selects the RLS partition. The credential still authenticates the agent.
    if x_tenant_id is None and db.get_bind().dialect.name == "postgresql":
        raise AuthenticationRequiredError("Agent authentication requires X-Tenant-ID")
    if x_tenant_id is not None:
        await bind_tenant_context(db, str(x_tenant_id))

    stmt = (
        select(AgentCredential)
        .where(
            AgentCredential.prefix == prefix,
            AgentCredential.is_revoked.is_(False),
        )
    )
    if x_tenant_id is not None:
        stmt = stmt.where(AgentCredential.tenant_id == x_tenant_id)
    res = await db.execute(stmt)
    credentials = res.scalars().fetchmany(2)
    if len(credentials) != 1:
        raise AuthenticationRequiredError("Agent API key not found or revoked")
    credential = credentials[0]

    # Verify secret hash
    if not verify_agent_secret(secret, credential.key_hash):
        raise AuthenticationRequiredError("Invalid agent API key secret")

    # Check expiration
    if credential.expires_at:
        expires_at = credential.expires_at
        if expires_at.tzinfo is None:
            expires_at = expires_at.replace(tzinfo=timezone.utc)
        if datetime.now(timezone.utc) >= expires_at:
            raise AuthenticationRequiredError("Agent API key has expired")
    if request is not None:
        request.state.audit_verified_principal = (credential.tenant_id, f"agent-credential:{credential.id}", credential.agent_id)

    stmt_agent = select(Agent).join(Tenant, Tenant.id == Agent.tenant_id).where(
        Agent.id == credential.agent_id,
        Agent.tenant_id == credential.tenant_id,
        Agent.is_active.is_(True),
        Tenant.status == "ACTIVE",
    )
    res_agent = await db.execute(stmt_agent)
    agent = res_agent.scalar_one_or_none()
    if not agent or agent.status != "ACTIVE":
        raise AccessForbiddenError("Target agent is inactive or decommissioned")

    if credential.delegated_run_id is not None:
        from app.agents.service import get_run, lineage
        try:
            run = await get_run(db, credential.tenant_id, credential.delegated_run_id)
            if run.agent_id != agent.id or run.claim_credential_id is None or run.parent_run_id is None:
                raise PermissionError("Invalid delegated identity")
            await lineage(db, run)
        except (LookupError, PermissionError):
            raise AccessForbiddenError("Delegated authority is no longer active") from None

    # Set execution context
    tenant_id_ctx.set(str(credential.tenant_id))
    if request is not None:
        request.state.audit_identity = (credential.tenant_id, f"agent-credential:{credential.id}", credential.agent_id)
        await limit_identity(request, credential.tenant_id, f"agent:{credential.agent_id}")

    return agent, credential


def require_agent_scope(required_scope: str) -> Callable[[tuple[Agent, AgentCredential]], Awaitable[None]]:
    """Verifies that the authenticated agent credential possesses the required capability scope."""
    async def scope_dependency(
        agent_tuple: tuple[Agent, AgentCredential] = Depends(authenticate_agent),
    ) -> None:
        agent, cred = agent_tuple
        if required_scope not in cred.scopes:
            raise AccessForbiddenError(f"Agent credential lacks capability scope: '{required_scope}'")
    return scope_dependency
