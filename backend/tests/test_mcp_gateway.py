"""Network guard regressions and an opt-in real SDK integration test."""

import asyncio
import secrets
from uuid import UUID

import httpx
import pytest
from sqlalchemy import select

from app.core.config import EnvironmentType, settings
from app.integrations.mcp import client, registry
from app.integrations.mcp.transport import MCPEgressDenied, MCPTransport, PinnedNetworkBackend, checked_endpoint
from app.models.agent import AgentCredential, MCPToolReview
from app.models.audit import AuditLog
from app.models.execution import Execution
from app.schemas.risk_policy import RiskSeverity
from test_execution_and_approvals import FIXTURE_runtime


def test_endpoint_allowlist_and_tls_are_mandatory(monkeypatch):
    monkeypatch.setattr(settings, "MCP_ALLOWED_ORIGINS", ["https://registry.example.invalid", "https://127.0.0.1"])
    assert checked_endpoint("https://registry.example.invalid/mcp") == ("https", "registry.example.invalid", 443)
    for endpoint in ("http://registry.example.invalid/mcp", "https://127.0.0.1/mcp", "https://other.example.invalid/mcp"):
        with pytest.raises(MCPEgressDenied):
            checked_endpoint(endpoint)


@pytest.mark.asyncio
async def test_disallowed_dns_answer_blocks_before_connect(monkeypatch):
    backend = PinnedNetworkBackend(("https", "fixture.invalid", 443))
    loop = asyncio.get_running_loop()

    async def FIXTURE_dns(*args, **kwargs):
        return [(None, None, None, None, ("10.0.0.5", 443))]

    async def FIXTURE_no_connect(*args, **kwargs):
        pytest.fail("A prohibited DNS address reached the socket layer")

    monkeypatch.setattr(loop, "getaddrinfo", FIXTURE_dns)
    monkeypatch.setattr(backend.backend, "connect_tcp", FIXTURE_no_connect)
    with pytest.raises(MCPEgressDenied):
        await backend.connect_tcp("fixture.invalid", 443, timeout=1)


@pytest.mark.asyncio
async def test_socket_peer_must_match_pinned_address(monkeypatch):
    backend = PinnedNetworkBackend(("https", "fixture.invalid", 443))
    closed = False

    class FIXTURE_Stream:
        def get_extra_info(self, _):
            return "1.1.1.1", 443

        async def aclose(self):
            nonlocal closed
            closed = True

    async def FIXTURE_dns(*args, **kwargs):
        return [(None, None, None, None, ("8.8.8.8", 443))]

    async def FIXTURE_connect(host, port, *args):
        assert (host, port) == ("8.8.8.8", 443)
        return FIXTURE_Stream()

    monkeypatch.setattr(asyncio.get_running_loop(), "getaddrinfo", FIXTURE_dns)
    monkeypatch.setattr(backend.backend, "connect_tcp", FIXTURE_connect)
    with pytest.raises(MCPEgressDenied, match="differs from the pinned address"):
        await backend.connect_tcp("fixture.invalid", 443, timeout=1)
    assert closed


@pytest.mark.asyncio
async def test_loopback_peer_redirect_and_response_limits(monkeypatch):
    async def FIXTURE_http(reader, writer):
        request = await reader.readuntil(b"\r\n\r\n")
        if request.startswith(b"GET /redirect "):
            writer.write(b"HTTP/1.1 302 Found\r\nLocation: https://other.example.invalid/\r\nContent-Length: 0\r\n\r\n")
        else:
            writer.write(b"HTTP/1.1 200 OK\r\nContent-Length: 8192\r\n\r\n" + b"x" * 8192)
        await writer.drain()
        writer.close()
        await writer.wait_closed()

    server = await asyncio.start_server(FIXTURE_http, "127.0.0.1", 0)
    async with server:
        port = server.sockets[0].getsockname()[1]
        origin = f"http://mcp.loopback.test:{port}"
        monkeypatch.setattr(settings, "MCP_ALLOWED_ORIGINS", [origin])
        monkeypatch.setattr(settings, "MCP_TEST_LOOPBACK", True)
        monkeypatch.setattr(settings, "MCP_MAX_RESPONSE_BYTES", 4096)
        for path in ("redirect", "size"):
            url = f"{origin}/{path}"
            async with httpx.AsyncClient(transport=MCPTransport(url), trust_env=False) as session:
                with pytest.raises(MCPEgressDenied):
                    await session.get(url)
        monkeypatch.setattr(settings, "ENVIRONMENT", EnvironmentType.PRODUCTION)
        with pytest.raises(MCPEgressDenied):
            MCPTransport(f"{origin}/size")


@pytest.mark.asyncio
async def test_registry_is_fail_closed_and_redacts_credentials(async_client, FIXTURE_runtime, monkeypatch):
    fixture = FIXTURE_runtime
    tenant_id = fixture.tenant.id
    endpoint = "https://registry.example.invalid/mcp"
    monkeypatch.setattr(settings, "MCP_ALLOWED_ORIGINS", ["https://registry.example.invalid"])
    token = secrets.token_urlsafe(32)
    async with fixture.sessions() as db:
        row = await registry.register(db, tenant_id, fixture.users[0].id, "Fixture MCP", endpoint, token)
        integration_id = row.id
        assert token not in str(row.config_encrypted)
        with pytest.raises(PermissionError, match="not approved"):
            await registry.change_credential(db, tenant_id, integration_id, fixture.users[0].id, None)
        await db.rollback()
        with pytest.raises(PermissionError, match="distinct reviewer"):
            await registry.approve(db, tenant_id, integration_id, fixture.users[0].id)
        await db.rollback()
        row = await registry.approve(db, tenant_id, integration_id, fixture.users[1].id)
        row = await registry.change_credential(db, tenant_id, integration_id, fixture.users[0].id, secrets.token_urlsafe(32))
        assert row.mcp_configuration["credential_generation"] == 2
        row = await registry.change_credential(db, tenant_id, integration_id, fixture.users[0].id, None)
        assert row.status == "REVOKED" and row.config_encrypted == {}
    forbidden = await async_client.get("/api/v1/mcp/integrations", headers=fixture.agent_headers)
    assert forbidden.status_code == 401
    assert token not in forbidden.text


@pytest.mark.asyncio
async def test_review_versions_and_per_tool_capability_enforce_denial(async_client, FIXTURE_runtime, monkeypatch):
    fixture = FIXTURE_runtime
    tenant_id = fixture.tenant.id
    monkeypatch.setattr(settings, "MCP_ALLOWED_ORIGINS", ["https://registry.example.invalid"])
    schema = {"type": "object", "properties": {"label": {"type": "string"}}, "required": ["label"]}
    details = {"name": "fixture_read", "description": "Read a synthetic item", "inputSchema": schema,
               "outputSchema": schema, "annotations": {"readOnlyHint": True}}
    async with fixture.sessions() as db:
        row = await registry.register(db, tenant_id, fixture.users[0].id, "Fixture MCP", "https://registry.example.invalid/mcp",
                                      secrets.token_urlsafe(32))
        integration_id = row.id
        row = await registry.approve(db, tenant_id, integration_id, fixture.users[1].id)
        # Seed reviewed catalog data locally. The separate SDK test performs real discovery.
        row.mcp_configuration = {**row.mcp_configuration, "candidates": {
            "fixture_read": {"digest": "a" * 64, "protocol": "2025-11-25", "tool": details},
        }}
        credential = await db.get(AgentCredential, fixture.credential.id)
        credential.scopes = [*credential.scopes, "mcp:proxy"]
        await db.commit()
        tool = await registry.review_tool(db, tenant_id, integration_id, fixture.users[1].id,
                                          "fixture_read", "a" * 64, RiskSeverity.LOW, True)
        first_version = tool.version
        tool = await registry.review_tool(db, tenant_id, integration_id, fixture.users[1].id,
                                          "fixture_read", "a" * 64, RiskSeverity.HIGH, True)
        assert tool.version != first_version and tool.requires_approval
        assert len((await db.scalars(select(MCPToolReview))).all()) == 2
        request = {"tool_id": str(tool.id), "tool_version": tool.version,
                   "agent_id": str(fixture.agent.id), "arguments": {"label": "Fixture"}}
    response = await async_client.post("/api/v1/executions/evaluate", headers=fixture.agent_headers, json=request)
    assert response.status_code == 200 and response.json()["decision"] == "DENY"
    assert (await async_client.get("/api/v1/mcp/tools", headers=fixture.agent_headers)).json() == []


@pytest.mark.asyncio
async def test_real_isolated_mcp_gateway(async_client, FIXTURE_runtime, monkeypatch):
    pytest.importorskip("mcp", reason="Official MCP SDK is required for the real loopback demonstration")
    from fixtures.FIXTURE_mcp_server import FIXTURE_mcp_server

    assert "2025-11-25" in client.supported_protocols()
    fixture = FIXTURE_runtime
    tenant_id = fixture.tenant.id
    token = secrets.token_urlsafe(32)
    async with FIXTURE_mcp_server(token) as (port, comments, webhooks):
        origin = f"http://mcp.loopback.test:{port}"
        monkeypatch.setattr(settings, "MCP_ALLOWED_ORIGINS", [origin])
        monkeypatch.setattr(settings, "MCP_TEST_LOOPBACK", True)
        tools = {}
        async with fixture.sessions() as db:
            credential = await db.get(AgentCredential, fixture.credential.id)
            credential.scopes = [*credential.scopes, "mcp:proxy"]
            row = await registry.register(db, tenant_id, fixture.users[0].id, "Fixture MCP", f"{origin}/mcp", token)
            integration_id = row.id
            await registry.approve(db, tenant_id, integration_id, fixture.users[1].id)
            row = await registry.refresh_catalog(db, tenant_id, integration_id, fixture.users[1].id)
            assert row.mcp_configuration["health"] == "HEALTHY"
            for name, candidate in row.mcp_configuration["candidates"].items():
                read_only = name == "read_ticket"
                tool = await registry.review_tool(db, tenant_id, integration_id, fixture.users[1].id, name,
                                                  candidate["digest"], RiskSeverity.LOW, read_only)
                tools[name] = (tool.id, tool.version)
                await registry.set_capability(db, tenant_id, integration_id, fixture.users[0].id, tool.id, fixture.agent.id, True)
            from app.models.policy import PolicyVersion
            from app.security.policies.engine import activate_policy_version
            db.add(PolicyVersion(tenant_id=tenant_id, policy_id=fixture.policy.id, is_active=False, version_number=2,
                rule_definition={"rules": [{"rule_id": "FIXTURE-MCP", "name": "Fixture MCP", "scope": "TOOL",
                    "effect": "ALLOW", "reason": "Reviewed synthetic tools", "conditions": {"tool_names": list(tools)}}]}))
            await db.flush()
            await activate_policy_version(db, tenant_id, fixture.policy.id, 2)
            await db.commit()

        async def evaluate(name, arguments, **extra):
            tool_id, version = tools[name]
            response = await async_client.post("/api/v1/executions/evaluate", headers=fixture.agent_headers, json={
                "agent_id": str(fixture.agent.id), "tool_id": str(tool_id), "tool_version": version,
                "arguments": arguments, **extra,
            })
            assert response.status_code == 200, response.text
            return response.json()

        async def execute(execution, approval=None):
            return await async_client.post(f"/api/v1/executions/{execution['execution_id']}/execute",
                headers=fixture.agent_headers, json={"approval_id": approval})

        inventory = await async_client.get("/api/v1/mcp/tools", headers=fixture.agent_headers)
        assert len(inventory.json()) == 3 and token not in inventory.text
        async with httpx.AsyncClient(trust_env=False, timeout=2) as direct:
            denied = await direct.post(f"http://127.0.0.1:{port}/mcp", headers=fixture.agent_headers, json={})
            assert denied.status_code == 401

        read = await evaluate("read_ticket", {"ticket_id": "FIXTURE-1"})
        assert read["decision"] == "ALLOW"
        response = await execute(read)
        assert response.status_code == 200 and response.json()["result"]["body"] == "Synthetic ticket"
        write = await evaluate("add_ticket_comment", {"ticket_id": "FIXTURE-1", "comment": "Fixture note"})
        assert write["decision"] == "REQUIRE_APPROVAL"
        assert (await execute(write)).status_code == 403 and not comments
        approval = await async_client.post(f"/api/v1/approvals/{write['approval_id']}/approve",
                                           headers=fixture.reviewers[0], json={})
        assert approval.status_code == 200
        assert (await execute(write, write["approval_id"])).status_code == 200 and len(comments) == 1
        blocked = await evaluate("send_test_webhook", {"message": "Fixture"}, destination="https://other.example.invalid")
        assert blocked["decision"] == "DENY" and (await execute(blocked)).status_code == 403 and not webhooks
        delivery = await evaluate("send_test_webhook", {"message": "Fixture"})
        assert (await async_client.post(f"/api/v1/approvals/{delivery['approval_id']}/approve",
                                        headers=fixture.reviewers[0], json={})).status_code == 200
        assert (await execute(delivery, delivery["approval_id"])).status_code == 200
        assert webhooks == ["Fixture"]
        sensitive = await evaluate("read_ticket", {"ticket_id": "FIXTURE-2"})
        response = await execute(sensitive)
        assert response.status_code == 200 and "person@example.invalid" not in response.text
        async with fixture.sessions() as db:
            for action in (read, write, blocked, delivery, sensitive):
                record = await db.get(Execution, UUID(action["execution_id"]))
                assert record is not None
                assert await db.scalar(select(AuditLog.id).where(AuditLog.target_resource == f"execution:{record.id}").limit(1))
