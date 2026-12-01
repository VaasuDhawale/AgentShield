"""Phase 10 gateway, provider contracts, lease boundaries, and SDK integration."""

import asyncio
import json
import sys
from pathlib import Path
from uuid import UUID, uuid4

import httpx
import pytest
from pydantic import SecretStr
from sqlalchemy import select

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "sdk" / "python" / "src"))

from agentshield import Action, AgentRegistration, AgentShieldClient, Chat, GatewayError, Message
from app.auth.roles import HumanRole
from app.core.config import settings
from app.llm import providers
from app.models.agent import AgentCredential
from app.models.audit import AuditLog
from app.models.policy import PolicyVersion
from app.models.tenant import Membership, Role
from app.security.policies.engine import activate_policy_version
from test_execution_and_approvals import FIXTURE_runtime


@pytest.fixture
async def FIXTURE_operator(FIXTURE_runtime):
    fixture = FIXTURE_runtime
    async with fixture.sessions() as db:
        admin = Role(name=HumanRole.TENANT_ADMIN.value, is_system=True)
        db.add(admin)
        await db.flush()
        for user in fixture.users[:2]:
            membership = await db.scalar(select(Membership).where(Membership.user_id == user.id,
                                                                 Membership.tenant_id == fixture.tenant.id))
            membership.role_id = admin.id
        await db.commit()
    return fixture


def _sdk(client, fixture, *, key=None, operator=False):
    credentials = {}
    if operator:
        headers = fixture.reviewers[0]
        credentials = {"operator_session": SecretStr(headers["Cookie"].split("=", 1)[1]),
                       "csrf_token": SecretStr(headers["X-CSRF-Token"])}
    return AgentShieldClient("http://127.0.0.1", fixture.tenant.id, agent_key=key,
                             transport=httpx.ASGITransport(app=client._transport.app), **credentials)


@pytest.mark.parametrize(("provider", "reply", "text"), [
    (providers.ProviderKind.OLLAMA, {"done": True, "message": {"content": "Local"}, "prompt_eval_count": 2, "eval_count": 1}, "Local"),
    (providers.ProviderKind.OPENAI_COMPATIBLE, {"choices": [{"finish_reason": "stop", "message": {"content": "Compatible"}}],
                     "usage": {"prompt_tokens": 2, "completion_tokens": 1}}, "Compatible"),
    (providers.ProviderKind.OPENAI, {"choices": [{"finish_reason": "stop", "message": {"content": "OpenAI"}}],
                     "usage": {"prompt_tokens": 2, "completion_tokens": 1}}, "OpenAI"),
    (providers.ProviderKind.GEMINI, {"candidates": [{"finishReason": "STOP", "content": {"parts": [{"text": "Gemini"}]}}],
                     "usageMetadata": {"promptTokenCount": 2, "candidatesTokenCount": 1}}, "Gemini"),
    (providers.ProviderKind.ANTHROPIC, {"stop_reason": "end_turn", "content": [{"type": "text", "text": "Anthropic"}],
                     "usage": {"input_tokens": 2, "output_tokens": 1}}, "Anthropic"),
])
def test_provider_contracts(provider, reply, text):
    adapter = providers._ADAPTERS[provider]
    messages = [providers.Message(role="system", content="Synthetic instruction"), providers.Message(role="user", content="Hello")]
    request = adapter.body("fixture-model", messages, 16)
    assert "tools" not in request and adapter.path("fixture-model").startswith("/")
    result = adapter.parse(reply)
    assert (result.text, result.input_tokens, result.output_tokens) == (text, 2, 1)
    if provider == providers.ProviderKind.OPENAI:
        assert request["max_completion_tokens"] == 16
    if provider == providers.ProviderKind.GEMINI:
        assert request["systemInstruction"]["parts"][0]["text"] == "Synthetic instruction"
    if provider == providers.ProviderKind.ANTHROPIC:
        assert request["system"] == "Synthetic instruction"


def test_native_provider_keys_are_bound_to_their_https_origin(monkeypatch):
    monkeypatch.setattr(settings, "LLM_ALLOWED_ORIGINS", ["https://api.openai.com", "https://other.example.invalid"])
    assert providers.provider_origin("https://api.openai.com", providers.ProviderKind.OPENAI) == ("https", "api.openai.com", 443)
    with pytest.raises(ValueError):
        providers.provider_origin("https://other.example.invalid", providers.ProviderKind.OPENAI)
    with pytest.raises(ValueError):
        providers.provider_origin("http://api.openai.com", providers.ProviderKind.OPENAI)


@pytest.mark.asyncio
@pytest.mark.parametrize("outage", [None, "unavailable", "disconnect"])
async def test_ollama_http_contract_assignment_budgets_and_suspension(async_client, FIXTURE_operator, monkeypatch, outage):
    fixture = FIXTURE_operator
    calls = []

    async def FIXTURE_local_model(reader, writer):
        raw_headers = await reader.readuntil(b"\r\n\r\n")
        header_lines = raw_headers.decode().splitlines()
        length = int(next(line.split(":", 1)[1] for line in header_lines if line.lower().startswith("content-length:")))
        calls.append((header_lines[0], json.loads(await reader.readexactly(length))))
        if outage == "disconnect":
            writer.close()
            await writer.wait_closed()
            return
        status = "503 Service Unavailable" if outage else "200 OK"
        payload = (b"{}" if outage else json.dumps({"done": True, "message": {"content": "Synthetic local summary"},
                                                   "prompt_eval_count": 5, "eval_count": 4}).encode())
        writer.write(f"HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {len(payload)}\r\nConnection: close\r\n\r\n".encode() + payload)
        await writer.drain()
        writer.close()
        await writer.wait_closed()

    server = await asyncio.start_server(FIXTURE_local_model, "127.0.0.1", 0)
    async with server:
        endpoint = f"http://127.0.0.1:{server.sockets[0].getsockname()[1]}"
        monkeypatch.setattr(settings, "LLM_ALLOWED_ORIGINS", [endpoint])
        profile = await async_client.post("/api/v1/llm/profiles", headers=fixture.reviewers[0], json={
            "name": "fixture-local", "provider": "ollama", "endpoint": endpoint, "model": "fixture-model",
        })
        assert profile.status_code == 201 and profile.json()["approved"] is True
        async with fixture.sessions() as db:
            db.add(PolicyVersion(tenant_id=fixture.tenant.id, policy_id=fixture.policy.id, version_number=2, is_active=False,
                rule_definition={"rules": [fixture.allow, {"rule_id": "FIXTURE-LOCAL", "name": "Local model", "effect": "ALLOW",
                    "scope": "TOOL", "reason": "Approved local model", "conditions": {"tool_names": ["llm:fixture-local"]}}]}))
            await db.flush()
            await activate_policy_version(db, fixture.tenant.id, fixture.policy.id, 2)
            await db.commit()
        async with _sdk(async_client, fixture, operator=True) as admin:
            agent = await admin.register_agent(AgentRegistration(slug="fixture-chat", name="Fixture Chat",
                model_profile_id=UUID(profile.json()["id"]), scopes=["llm:generate", "prompts:intercept"],
                requests_per_minute=3, tokens_per_minute=115))
        async with _sdk(async_client, fixture, key=agent.api_key) as gateway:
            request = Chat(messages=[Message(role="user", content="Summarize the synthetic note")], max_tokens=8)
            if outage:
                with pytest.raises(GatewayError) as withheld:
                    await gateway.generate(request)
                assert withheld.value.status_code == 502 and len(calls) == 1
                async with fixture.sessions() as db:
                    action = await db.scalar(select(AuditLog.action).where(AuditLog.action == "MODEL_RESULT_WITHHELD"))
                    assert action == "MODEL_RESULT_WITHHELD"
                return
            result = await gateway.generate(request)
            assert result.text == "Synthetic local summary"
            assert calls[0][0] == "POST /api/chat HTTP/1.1" and calls[0][1]["options"]["num_predict"] == 8
            with pytest.raises(GatewayError) as rejected:
                await gateway.generate(request)
            assert rejected.value.status_code == 429 and len(calls) == 1
            assert (await gateway.scan_input("A synthetic inspection")).decision == "ALLOW"
            assert (await gateway.scan_output("A synthetic output")).sensitive is False
            with pytest.raises(GatewayError) as rejected:
                await gateway.scan_input("Over the request limit")
            assert rejected.value.status_code == 429
            suspended = await async_client.patch(f"/api/v1/agents/{agent.id}", headers=fixture.reviewers[0], json={"status": "SUSPENDED"})
            assert suspended.status_code == 200
            with pytest.raises(GatewayError) as rejected:
                await gateway.scan_input("Still suspended")
            assert rejected.value.status_code == 403


@pytest.mark.asyncio
async def test_external_sensitive_input_never_reaches_provider(async_client, FIXTURE_operator, monkeypatch):
    fixture = FIXTURE_operator
    monkeypatch.setattr(settings, "LLM_ALLOWED_ORIGINS", ["https://api.openai.com"])

    class FIXTURE_no_provider:
        async def generate(self, *args):
            pytest.fail("Sensitive text reached an external provider adapter")

    monkeypatch.setattr("app.api.v1.agents._provider", FIXTURE_no_provider())
    profile = await async_client.post("/api/v1/llm/profiles", headers=fixture.reviewers[0], json={
        "name": "fixture-external", "provider": "openai", "endpoint": "https://api.openai.com", "model": "fixture-model",
        "key": "fixture-external-credential",
    })
    assert profile.status_code == 201 and not profile.json()["approved"]
    profile_id = UUID(profile.json()["id"])
    approval = await async_client.post(f"/api/v1/llm/profiles/{profile_id}/approve", headers=fixture.reviewers[1])
    assert approval.status_code == 200
    async with fixture.sessions() as db:
        db.add(PolicyVersion(tenant_id=fixture.tenant.id, policy_id=fixture.policy.id, version_number=2, is_active=False,
            rule_definition={"rules": [{"rule_id": "FIXTURE-EXTERNAL", "name": "Permitted public dispatch", "effect": "ALLOW",
                "scope": "TOOL", "reason": "Fixture policy", "conditions": {"tool_names": ["llm:fixture-external"]}}]}))
        await db.flush()
        await activate_policy_version(db, fixture.tenant.id, fixture.policy.id, 2)
        await db.commit()
    async with _sdk(async_client, fixture, operator=True) as admin:
        agent = await admin.register_agent(AgentRegistration(slug="fixture-egress", name="Fixture Egress",
            model_profile_id=profile_id, scopes=["llm:generate"]))
    async with _sdk(async_client, fixture, key=agent.api_key) as gateway:
        for value in ("Contact synthetic.user@example.invalid", "Contact synthetic.user%40example.invalid"):
            with pytest.raises(GatewayError) as rejected:
                await gateway.generate(Chat(messages=[Message(role="user", content=value)]))
            assert rejected.value.status_code == 403


@pytest.mark.asyncio
async def test_delegation_isolation_attenuation_and_live_revocation(async_client, FIXTURE_operator, monkeypatch):
    fixture = FIXTURE_operator
    scopes = ["agents:delegate", "prompts:intercept", "tools:execute"]
    async with _sdk(async_client, fixture, operator=True) as admin:
        agents = [await admin.register_agent(AgentRegistration(slug=f"fixture-node-{i}", name=f"Fixture Node {i}",
                    scopes=scopes, capabilities=["fixture:read"])) for i in range(3)]
    parent, child, other = agents
    heartbeat = await async_client.post("/api/v1/agents/self/heartbeat", headers={
        "Authorization": f"Bearer {parent.api_key.get_secret_value()}", "X-Tenant-ID": str(parent.tenant_id),
    })
    assert heartbeat.status_code == 200 and heartbeat.json()["last_heartbeat_at"]
    grant = await async_client.put(f"/api/v1/agents/{parent.id}/delegation-grants/{child.id}", headers=fixture.reviewers[0],
                                    json={"scopes": scopes, "capabilities": []})
    assert grant.status_code == 200
    async with _sdk(async_client, fixture, key=parent.api_key) as root_client:
        root = await root_client.start_run()
        for message, requested in (("Synthetic work", ["llm:generate"]), ("Contact case@example.invalid", scopes)):
            with pytest.raises(GatewayError) as rejected:
                await root_client.delegate(root.id, child.id, message, scopes=requested, capabilities=[])
            assert rejected.value.status_code == 403
        child_run = await root_client.delegate(root.id, child.id, "Summarize a synthetic note", scopes=scopes, capabilities=[])
    assert child_run.parent_run_id == root.id and child_run.capabilities == []
    async with _sdk(async_client, fixture, key=other.api_key) as unrelated:
        with pytest.raises(GatewayError) as rejected:
            await unrelated.claim(child_run.id)
        assert rejected.value.status_code == 403
    async with _sdk(async_client, fixture, key=child.api_key) as recipient:
        claimed = await recipient.claim(child_run.id)
        assert claimed.message == "Summarize a synthetic note"
        with pytest.raises(GatewayError):
            await recipient.claim(child_run.id)

    async with _sdk(async_client, fixture, key=claimed.api_key) as delegated:
        assert (await delegated.scan_input("Synthetic material")).decision == "ALLOW"
        evaluated = await delegated.evaluate_action(Action(agent_id=child.id, tool_id=fixture.tool.id, arguments={"label": "Fixture"}))
        assert evaluated.run_id == child_run.id and evaluated.decision == "DENY"
        with pytest.raises(GatewayError) as rejected:
            await delegated.delegate(child_run.id, parent.id, "Synthetic work", scopes=scopes, capabilities=[])
        assert rejected.value.status_code == 403
        await async_client.put(f"/api/v1/agents/{child.id}/delegation-grants/{other.id}", headers=fixture.reviewers[0],
                               json={"scopes": scopes, "capabilities": []})
        monkeypatch.setattr(settings, "AGENT_MAX_DELEGATION_DEPTH", 1)
        with pytest.raises(GatewayError) as rejected:
            await delegated.delegate(child_run.id, other.id, "Synthetic work", scopes=scopes, capabilities=[])
        assert rejected.value.status_code == 403
        async with fixture.sessions() as db:
            root_key = await db.scalar(select(AgentCredential.id).where(AgentCredential.agent_id == parent.id))
        revoked = await async_client.delete(f"/api/v1/agents/{parent.id}/credentials/{root_key}", headers=fixture.reviewers[0])
        assert revoked.status_code == 204
        with pytest.raises(GatewayError) as rejected:
            await delegated.scan_input("Synthetic material after revocation")
        assert rejected.value.status_code == 403
    async with fixture.sessions() as db:
        assert await db.scalar(select(AuditLog.id).where(AuditLog.action == "AGENT_DELEGATED").limit(1))


@pytest.mark.asyncio
async def test_sdk_reuses_evaluation_idempotency_key_and_never_retries_execute():
    calls = []
    execution_id = str(uuid4())

    async def FIXTURE_gateway(request: httpx.Request):
        calls.append((request.url.path, json.loads(request.content)))
        if len(calls) == 2:
            return httpx.Response(200, json={"execution_id": execution_id, "decision": "ALLOW", "status": "AUTHORIZED",
                                  "risk_score": 0, "severity": "LOW", "policy_version": "fixture-v1", "reasons": []})
        return httpx.Response(503)

    async with AgentShieldClient("https://gateway.example.invalid", uuid4(), agent_key="fixture-agent-key",
                                 transport=httpx.MockTransport(FIXTURE_gateway)) as gateway:
        response = await gateway.evaluate_action(Action(agent_id=uuid4(), tool_id=uuid4()))
        assert calls[0][1]["idempotency_key"] == calls[1][1]["idempotency_key"]
        with pytest.raises(GatewayError):
            await gateway.execute_tool(response.execution_id)
    assert len(calls) == 3
