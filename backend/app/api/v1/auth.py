"""Browser OIDC and tenant-scoped BFF session endpoints."""

import hmac
from collections.abc import Sequence
from urllib.parse import urlsplit
from uuid import uuid4

from fastapi import APIRouter, Cookie, Depends, HTTPException, Request, Response
from sqlalchemy import func, select
from sqlalchemy.engine import Row
from sqlalchemy.ext.asyncio import AsyncSession

from app.auth.crypto import generate_secure_token
from app.auth.dependencies import (
    get_current_session,
    get_current_user_and_tenant,
    verify_csrf_token,
)
from app.auth.login_flow import FLOW_COOKIE, FLOW_TTL, LoginFlow, consume_flow, store_flow
from app.auth.oidc import VerifiedIdentity, oidc_client
from app.auth.pkce import generate_pkce_pair
from app.auth.rate_limiter import limit_authentication
from app.auth.roles import HumanRole, get_permissions_for_role
from app.auth.session import SessionData, session_store
from app.core.config import settings
from app.core.database import bind_actor_context, bind_tenant_context, get_db
from app.models.tenant import Membership, Role, Tenant, User
from app.schemas.auth import (
    AuthCallbackRequest,
    AvailableTenant,
    LoginUrlResponse,
    MessageResponse,
    SwitchTenantRequest,
    SwitchTenantResponse,
    UserProfileResponse,
)

router = APIRouter(prefix="/auth", tags=["Authentication"])


def _secure_cookies() -> bool:
    return settings.ENVIRONMENT.value in {"staging", "production"}


def _browser_redirect(redirect_uri: str | None) -> str:
    if not redirect_uri or redirect_uri not in settings.OIDC_REDIRECT_URIS:
        raise HTTPException(400, "Invalid sign-in redirect")
    try:
        uri = urlsplit(redirect_uri)
        secure = uri.scheme == "https" or (
            not _secure_cookies() and uri.scheme == "http" and uri.hostname in {"localhost", "127.0.0.1", "::1"}
        )
    except ValueError:
        secure = False
    if not secure or uri.username or uri.password or uri.fragment or uri.query:
        raise HTTPException(400, "Invalid sign-in redirect")
    return redirect_uri


@router.get("/login", response_model=LoginUrlResponse)
async def initiate_login(request: Request, response: Response, redirect_uri: str | None = None) -> LoginUrlResponse:
    await limit_authentication(request, login=True)
    callback_uri = _browser_redirect(redirect_uri or next(iter(settings.OIDC_REDIRECT_URIS), None))
    verifier, challenge = generate_pkce_pair()
    state = generate_secure_token(24)
    identifier = await store_flow(LoginFlow(state=state, verifier=verifier, redirect_uri=callback_uri))
    response.set_cookie(FLOW_COOKIE, identifier, httponly=True, secure=_secure_cookies(), samesite="lax",
                        max_age=FLOW_TTL, path="/")
    response.headers["Cache-Control"] = "no-store"
    return LoginUrlResponse(authorization_url=oidc_client.get_authorization_url(callback_uri, state, challenge), state=state)


async def _memberships(db: AsyncSession, user: User) -> Sequence[Row[tuple[Membership, Tenant]]]:
    await bind_actor_context(db, str(user.id))
    return (await db.execute(
        select(Membership, Tenant).join(Tenant, Tenant.id == Membership.tenant_id)
        .where(Membership.user_id == user.id, Membership.status == "ACTIVE", Tenant.status == "ACTIVE")
        .order_by(Membership.created_at, Tenant.id)
    )).all()


async def _reconcile(db: AsyncSession, identity: VerifiedIdentity) -> tuple[User, Tenant, Membership]:
    if db.get_bind().dialect.name == "postgresql":
        await db.execute(select(func.pg_advisory_xact_lock(761180113)))
    email = identity.email.lower()
    user = await db.scalar(select(User).where(User.external_id == identity.sub))
    if user is None:
        invited = await db.scalar(select(User).where(User.email == email))
        if invited is not None:
            if not invited.is_active or invited.external_id is not None:
                raise HTTPException(403, "Identity cannot be linked to this workspace account")
            invited.external_id = identity.sub
            user = invited
    if user is not None:
        if not user.is_active:
            raise HTTPException(403, "Workspace account is inactive")
        rows = await _memberships(db, user)
        if not rows:
            raise HTTPException(403, "User has no active tenant memberships")
        membership, tenant = rows[0]
        return user, tenant, membership

    name = (identity.name or email.split("@", 1)[0]).strip()[:150] or "Workspace operator"
    tenant = Tenant(name=f"{name[:85]} workspace", slug=f"org-{uuid4().hex}", status="ACTIVE")
    user = User(email=email, external_id=identity.sub, full_name=name)
    role = await db.scalar(select(Role).where(
        Role.name == HumanRole.TENANT_ADMIN.value, Role.tenant_id.is_(None), Role.is_system.is_(True)
    ).order_by(Role.id).limit(1))
    if role is None:
        role = Role(name=HumanRole.TENANT_ADMIN.value, is_system=True, description="Full tenant administrator")
        db.add(role)
    db.add_all([tenant, user])
    await db.flush()
    await bind_tenant_context(db, str(tenant.id))
    membership = Membership(tenant_id=tenant.id, user_id=user.id, role_id=role.id, status="ACTIVE")
    db.add(membership)
    await db.flush()
    return user, tenant, membership


async def _profile(db: AsyncSession, user: User, tenant: Tenant, membership: Membership) -> UserProfileResponse:
    role = await db.get(Role, membership.role_id) if membership.role_id else None
    role_name = role.name if role and role.tenant_id in (None, tenant.id) else None
    available = [AvailableTenant(id=row.id, name=row.name, slug=row.slug) for _, row in await _memberships(db, user)]
    return UserProfileResponse(
        id=user.id, email=user.email, full_name=user.full_name, is_superuser=user.is_superuser,
        active_tenant_id=tenant.id, active_tenant_name=tenant.name, active_role=role_name,
        permissions=sorted(get_permissions_for_role(role_name)) if role_name else [], available_tenants=available,
    )


@router.post("/callback", response_model=UserProfileResponse)
async def auth_callback(
    payload: AuthCallbackRequest,
    response: Response,
    request: Request,
    redirect_uri: str | None = None,
    ash_oidc: str | None = Cookie(default=None),
    db: AsyncSession = Depends(get_db),
) -> UserProfileResponse:
    await limit_authentication(request, login=True)
    request.state.audit_auth_mechanism = "oidc"
    flow = await consume_flow(ash_oidc)
    if flow is None or not hmac.compare_digest(payload.state.encode(), flow.state.encode()) or (
        redirect_uri is not None and redirect_uri != flow.redirect_uri
    ):
        raise HTTPException(403, "Sign-in flow is invalid or expired")
    tokens = await oidc_client.exchange_code_for_tokens(payload.code, flow.redirect_uri, flow.verifier)
    identity = await oidc_client.get_verified_identity(tokens.access_token)
    if not identity.email_verified:
        raise HTTPException(403, "A verified provider identity is required")
    user, tenant, membership = await _reconcile(db, identity)
    profile = await _profile(db, user, tenant, membership)
    await db.commit()

    ttl = min(session_store.default_ttl_seconds, tokens.expires_in)
    if ash_session := request.cookies.get("ash_session"):
        await session_store.revoke_session(ash_session)
    session = await session_store.create_session(str(user.id), user.email, str(tenant.id), tokens.access_token, tokens.refresh_token, ttl)
    response.delete_cookie(FLOW_COOKIE, path="/")
    response.set_cookie("ash_session", session.session_id, httponly=True, secure=_secure_cookies(), samesite="lax", max_age=ttl, path="/")
    response.set_cookie("ash_csrf", session.csrf_token, secure=_secure_cookies(), samesite="lax", max_age=ttl, path="/")
    response.headers["Cache-Control"] = "no-store"
    request.state.audit_identity = (tenant.id, str(user.id), None)
    return profile


@router.post("/logout", response_model=MessageResponse, dependencies=[Depends(verify_csrf_token)])
async def logout(response: Response, session: SessionData | None = Depends(get_current_session)) -> MessageResponse:
    if session:
        await session_store.revoke_session(session.session_id)
        if session.refresh_token:
            await oidc_client.logout(session.refresh_token)
    response.delete_cookie("ash_session", path="/")
    response.delete_cookie("ash_csrf", path="/")
    response.headers["Cache-Control"] = "no-store"
    return MessageResponse(message="Session terminated")


@router.get("/me", response_model=UserProfileResponse)
async def get_my_profile(
    response: Response,
    auth: tuple[User, Tenant, Membership] = Depends(get_current_user_and_tenant),
    db: AsyncSession = Depends(get_db),
) -> UserProfileResponse:
    response.headers["Cache-Control"] = "no-store"
    return await _profile(db, *auth)


@router.post("/switch-tenant", response_model=SwitchTenantResponse, dependencies=[Depends(verify_csrf_token)])
async def switch_tenant(
    payload: SwitchTenantRequest,
    session: SessionData | None = Depends(get_current_session),
    auth: tuple[User, Tenant, Membership] = Depends(get_current_user_and_tenant),
    db: AsyncSession = Depends(get_db),
) -> SwitchTenantResponse:
    if session is None:
        raise HTTPException(401, "Workspace switching requires a browser session")
    if not any(tenant.id == payload.tenant_id for _, tenant in await _memberships(db, auth[0])):
        raise HTTPException(403, "No active membership in the requested tenant")
    if not await session_store.update_tenant(session.session_id, str(payload.tenant_id)):
        raise HTTPException(401, "Session is no longer active")
    return SwitchTenantResponse(message="Active tenant updated", tenant_id=payload.tenant_id)
