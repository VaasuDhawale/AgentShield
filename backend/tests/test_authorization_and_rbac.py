"""Tests for authorization, roles, cross-tenant protection, and agent authentication."""

import uuid
import pytest
from app.auth.crypto import generate_agent_key_pair
from app.auth.roles import HumanRole, PermissionCode, get_permissions_for_role
from app.auth.session import session_store
from app.core.config import settings
from app.models.agent import Agent, AgentCredential
from app.models.tenant import Membership, Role, Tenant, User


def test_human_permissions_separate_from_agent_scopes():
    """Verifies that human administrative roles are strictly decoupled from machine agent capabilities."""
    tenant_admin_perms = get_permissions_for_role(HumanRole.TENANT_ADMIN.value)
    viewer_perms = get_permissions_for_role(HumanRole.VIEWER.value)

    assert PermissionCode.MEMBERS_WRITE.value in tenant_admin_perms
    assert PermissionCode.CREDENTIALS_MANAGE.value in tenant_admin_perms
    assert PermissionCode.MEMBERS_WRITE.value not in viewer_perms
    assert PermissionCode.CREDENTIALS_MANAGE.value not in viewer_perms


@pytest.mark.asyncio
async def test_unauthorized_endpoints_reject_anonymous_requests(async_client):
    """Verifies that endpoints without authentication reject requests with 401."""
    # Attempt to fetch profile without credentials
    res = await async_client.get("/v1/auth/me")
    assert res.status_code == 401

    # Attempt to list members without credentials
    res_members = await async_client.get("/v1/tenants/current/members")
    assert res_members.status_code == 401


@pytest.mark.asyncio
async def test_csrf_protection_on_mutating_requests(async_client):
    """Verifies that cookie-based sessions require matching X-CSRF-Token on POST."""
    user_id = str(uuid.uuid4())
    tenant_id = str(uuid.uuid4())
    session = await session_store.create_session(
        user_id=user_id,
        email="operator@test.internal",
        active_tenant_id=tenant_id,
        access_token="dummy",
    )

    # 1. Mutating request without X-CSRF-Token header -> 403
    async_client.cookies.set("ash_session", session.session_id)
    res_no_csrf = await async_client.post(
        "/v1/auth/switch-tenant",
        json={"tenant_id": str(uuid.uuid4())},
    )
    assert res_no_csrf.status_code == 403
    assert "csrf" in res_no_csrf.json().get("detail", "").lower()

    # 2. Mutating request with wrong X-CSRF-Token -> 403
    res_bad_csrf = await async_client.post(
        "/v1/auth/switch-tenant",
        json={"tenant_id": str(uuid.uuid4())},
        headers={"X-CSRF-Token": "invalid-csrf-token"},
    )
    assert res_bad_csrf.status_code == 403



@pytest.mark.asyncio
async def test_cross_tenant_access_blocked(async_client):
    """Verifies that a user belonging to Tenant A cannot access Tenant B by manipulating X-Tenant-ID."""
    from app.core.database import get_engine, get_session_factory
    from app.models.tenant import Membership, Role, Tenant, User

    session_factory = get_session_factory()
    async with session_factory() as db:
        # Create Tenant A and Tenant B
        tenant_a = Tenant(name="Tenant Alpha", slug=f"alpha-{uuid.uuid4().hex[:6]}", status="ACTIVE")
        tenant_b = Tenant(name="Tenant Beta", slug=f"beta-{uuid.uuid4().hex[:6]}", status="ACTIVE")
        db.add_all([tenant_a, tenant_b])
        await db.flush()

        # Create Role
        role = Role(name="Tenant Admin", description="Admin", is_system=True)
        db.add(role)
        await db.flush()

        # Create User in Tenant A only
        user = User(email=f"alpha-user-{uuid.uuid4().hex[:6]}@internal", full_name="Alpha User", is_active=True)
        db.add(user)
        await db.flush()

        membership_a = Membership(tenant_id=tenant_a.id, user_id=user.id, role_id=role.id, status="ACTIVE")
        db.add(membership_a)
        await db.commit()

        user_id = str(user.id)
        tenant_a_id = str(tenant_a.id)
        tenant_b_id = str(tenant_b.id)

    # User establishes session in Tenant A
    session = await session_store.create_session(
        user_id=user_id,
        email="alpha-user@internal",
        active_tenant_id=tenant_a_id,
        access_token="test-token",
    )

    async_client.cookies.set("ash_session", session.session_id)

    # 1. Normal access to current tenant succeeds
    res_ok = await async_client.get("/v1/tenants/current")
    assert res_ok.status_code == 200
    assert res_ok.json()["name"] == "Tenant Alpha"

    # 2. Tampered header attempting to query Tenant B -> 403 Forbidden
    res_cross = await async_client.get(
        "/v1/tenants/current",
        headers={"X-Tenant-ID": tenant_b_id},
    )
    assert res_cross.status_code == 403
    assert "cross-tenant" in res_cross.json().get("detail", "").lower()


@pytest.mark.asyncio
async def test_privilege_escalation_blocked(async_client):
    """Verifies that a user with Viewer role cannot perform administrative operations."""
    from app.core.database import get_session_factory
    from app.models.tenant import Membership, Role, Tenant, User

    session_factory = get_session_factory()
    async with session_factory() as db:
        tenant = Tenant(name="Viewer Test Org", slug=f"viewer-org-{uuid.uuid4().hex[:6]}", status="ACTIVE")
        db.add(tenant)
        await db.flush()

        viewer_role = Role(name="Viewer", description="Read-only", is_system=True)
        db.add(viewer_role)
        await db.flush()

        user = User(email=f"viewer-{uuid.uuid4().hex[:6]}@internal", full_name="Viewer User", is_active=True)
        db.add(user)
        await db.flush()

        membership = Membership(tenant_id=tenant.id, user_id=user.id, role_id=viewer_role.id, status="ACTIVE")
        db.add(membership)
        await db.commit()

        user_id = str(user.id)
        tenant_id = str(tenant.id)

    session = await session_store.create_session(
        user_id=user_id,
        email="viewer@internal",
        active_tenant_id=tenant_id,
        access_token="test-token",
    )

    async_client.cookies.set("ash_session", session.session_id)

    # Viewer attempts to add a member (requires members:write)
    res = await async_client.post(
        "/v1/tenants/current/members",
        json={
            "email": "newbie@internal.com",
            "full_name": "New User",
            "role_id": str(uuid.uuid4()),
        },
        headers={"X-CSRF-Token": session.csrf_token},
    )
    assert res.status_code == 403
    assert "insufficient permissions" in res.json().get("detail", "").lower() or "missing required permission" in res.json().get("detail", "").lower()


@pytest.mark.asyncio
async def test_agent_credential_authentication_and_revocation():
    """Verifies agent key authentication, scope checking, and rejection of revoked credentials."""
    from app.auth.dependencies import authenticate_agent, require_agent_scope
    from app.core.database import get_session_factory
    from app.models.agent import Agent, AgentCredential
    from app.models.tenant import Tenant

    session_factory = get_session_factory()
    async with session_factory() as db:
        tenant = Tenant(name="Agent Test Org", slug=f"agent-org-{uuid.uuid4().hex[:6]}", status="ACTIVE")
        db.add(tenant)
        await db.flush()

        agent = Agent(
            tenant_id=tenant.id,
            name="Security Sentinel Agent",
            slug=f"sentinel-{uuid.uuid4().hex[:6]}",
            model_name="llama-3-70b",
            status="ACTIVE",
        )
        db.add(agent)
        await db.flush()

        full_key, prefix, key_hash = generate_agent_key_pair()
        cred = AgentCredential(
            tenant_id=tenant.id,
            agent_id=agent.id,
            name="Production Key",
            prefix=prefix,
            key_hash=key_hash,
            scopes=["tools:execute"],
            is_revoked=False,
        )
        db.add(cred)
        await db.commit()

        agent_id = agent.id
        cred_id = cred.id

    async with session_factory() as db:
        # 1. Valid key authentication succeeds
        auth_agent, auth_cred = await authenticate_agent(
            authorization=f"Bearer {full_key}",
            x_agent_key=None,
            db=db,
        )
        assert auth_agent.id == agent_id
        assert auth_cred.id == cred_id

        # 2. Scope check succeeds for declared scope
        scope_dep = require_agent_scope("tools:execute")
        await scope_dep((auth_agent, auth_cred))

        # 3. Scope check fails for undeclared scope
        missing_scope_dep = require_agent_scope("mcp:proxy")
        from app.auth.dependencies import AccessForbiddenError
        with pytest.raises(AccessForbiddenError):
            await missing_scope_dep((auth_agent, auth_cred))

        # 4. Revoked key authentication fails
        auth_cred.is_revoked = True
        await db.commit()

        from app.auth.dependencies import AuthenticationRequiredError
        with pytest.raises(AuthenticationRequiredError):
            await authenticate_agent(
                authorization=f"Bearer {full_key}",
                x_agent_key=None,
                db=db,
            )
