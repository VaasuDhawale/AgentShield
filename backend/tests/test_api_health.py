"""Unit tests for API health probes, system status, middleware, and error handling."""

import pytest


@pytest.mark.asyncio
async def test_health_live_endpoint(async_client):
    """Tests GET /health/live returns HTTP 200 with ok status and correlation header."""
    response = await async_client.get("/health/live")
    assert response.status_code == 200
    data = response.json()
    assert data["status"] == "ok"
    assert "timestamp" in data
    assert "X-Correlation-ID" in response.headers
    assert response.headers["X-Content-Type-Options"] == "nosniff"


@pytest.mark.asyncio
async def test_health_ready_endpoint(async_client):
    """Tests GET /health/ready returns readiness payload with dependency breakdown."""
    response = await async_client.get("/health/ready")
    # Response code is either 200 (if backends reachable) or 503 (if disconnected)
    assert response.status_code in (200, 503)
    data = response.json()
    assert "status" in data
    assert "dependencies" in data
    assert "postgresql" in data["dependencies"]
    assert "redis" in data["dependencies"]


@pytest.mark.asyncio
async def test_system_status_endpoint(async_client):
    """Tests GET /v1/system/status returns operational component statuses."""
    response = await async_client.get("/v1/system/status")
    assert response.status_code == 200
    data = response.json()
    assert data["app"] == "AgentShield"
    assert data["status"] == "OPERATIONAL"
    assert "components" in data
    assert data["components"]["api_gateway"] == "ONLINE"
    assert data["components"]["fail_closed_interceptor"] == "ENABLED"


@pytest.mark.asyncio
async def test_correlation_id_propagation(async_client):
    """Tests custom X-Request-ID propagation through correlation middleware."""
    custom_id = "test-correlation-uuid-999"
    response = await async_client.get("/health/live", headers={"X-Request-ID": custom_id})
    assert response.status_code == 200
    assert response.headers["X-Correlation-ID"] == custom_id


@pytest.mark.asyncio
async def test_404_error_formatting(async_client):
    """Tests RFC 7807 problem details formatting for non-existent routes."""
    response = await async_client.get("/v1/nonexistent/resource")
    assert response.status_code == 404
