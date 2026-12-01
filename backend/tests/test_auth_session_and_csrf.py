"""Tests for BFF Session management and CSRF protection."""

import pytest
from app.auth.session import session_store


@pytest.mark.asyncio
async def test_session_lifecycle():
    """Tests creating, fetching, and revoking a session."""
    user_id = "11111111-1111-1111-1111-111111111111"
    tenant_id = "22222222-2222-2222-2222-222222222222"

    session = await session_store.create_session(
        user_id=user_id,
        email="analyst@test.com",
        active_tenant_id=tenant_id,
        access_token="test-access-token",
        refresh_token="test-refresh-token",
        ttl_seconds=300,
    )

    assert session.session_id is not None
    assert session.csrf_token is not None
    assert session.active_tenant_id == tenant_id

    # Retrieve
    retrieved = await session_store.get_session(session.session_id)
    assert retrieved is not None
    assert retrieved.user_id == user_id
    assert retrieved.csrf_token == session.csrf_token

    # Switch tenant
    new_tenant_id = "33333333-3333-3333-3333-333333333333"
    updated = await session_store.update_tenant(session.session_id, new_tenant_id)
    assert updated.active_tenant_id == new_tenant_id

    # Revoke
    revoked = await session_store.revoke_session(session.session_id)
    assert revoked is True

    # After revocation, get returns None
    assert await session_store.get_session(session.session_id) is None


@pytest.mark.asyncio
async def test_expired_session_returns_none():
    """Tests that expired sessions are automatically invalidated."""
    session = await session_store.create_session(
        user_id="user-1",
        email="test@test.com",
        active_tenant_id="tenant-1",
        access_token="token",
        ttl_seconds=-1,  # Already expired
    )
    retrieved = await session_store.get_session(session.session_id)
    assert retrieved is None
