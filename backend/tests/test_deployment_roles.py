"""Verify the production process roles preserve protected execution authority."""

import asyncio
from datetime import datetime, timedelta, timezone
from uuid import UUID

from httpx import ASGITransport, AsyncClient
from test_execution_and_approvals import FIXTURE_runtime as _runtime_fixture
from test_execution_and_approvals import _approve, _evaluate, _execute

from app import worker
from app.core.config import Settings, settings
from app.execution.runtime import register_tool_handler
from app.main import create_app, create_executor
from app.models.execution import Approval

FIXTURE_runtime = _runtime_fixture


def test_deployment_can_provision_jwt_key_map_through_a_mounted_file(tmp_path):
    (tmp_path / "KEYCLOAK_JWT_PUBLIC_KEYS").write_text('{"fixture-key":"public-key-fixture"}', encoding="utf-8")
    config = Settings(ENVIRONMENT="development", SECRETS_DIRECTORY=tmp_path, _env_file=None)
    assert config.KEYCLOAK_JWT_PUBLIC_KEYS == {"fixture-key": "public-key-fixture"}


async def test_isolated_executor_keeps_scoped_dispatch_and_has_no_admin_routes(FIXTURE_runtime, monkeypatch):
    fixture = FIXTURE_runtime
    monkeypatch.setattr(settings, "EXECUTION_ISOLATED", True)
    calls = []

    async def FIXTURE_handler(*_args):
        calls.append(True)
        return {"status": "fixture-completed"}

    register_tool_handler(fixture.tool.id, FIXTURE_handler)
    async with (
        AsyncClient(transport=ASGITransport(app=create_app()), base_url="http://fixture-api") as api,
        AsyncClient(transport=ASGITransport(app=create_executor()), base_url="http://fixture-executor") as executor,
    ):
        action = await _evaluate(api, fixture)
        url = f"/api/v1/executions/{action['execution_id']}/execute"
        assert (await api.post(url, headers=fixture.agent_headers)).status_code == 404
        assert (await executor.get("/v1/auth/me")).status_code == 404
        assert (await executor.post("/api/v1/executions/evaluate", headers=fixture.agent_headers)).status_code == 404
        assert (await executor.post(url)).status_code == 401
        assert (await _execute(executor, fixture, action)).status_code == 403
        assert calls == []
        assert (await _approve(api, fixture, action)).status_code == 200
        result = await _execute(executor, fixture, action)
        assert result.status_code == 200 and result.json()["status"] == "COMPLETED"
        assert (await _execute(executor, fixture, action)).status_code == 403
        assert calls == [True]


async def test_worker_commits_expiration_and_leaves_current_approvals_unchanged(async_client, FIXTURE_runtime):
    fixture = FIXTURE_runtime
    first = UUID((await _evaluate(async_client, fixture, arguments={"label": "fixture expired"}))["approval_id"])
    second = UUID((await _evaluate(async_client, fixture, arguments={"label": "fixture current"}))["approval_id"])
    async with fixture.sessions.begin() as db:
        approval = await db.get(Approval, first)
        approval.expires_at = datetime.now(timezone.utc) - timedelta(minutes=1)
    assert await worker.expire_tenant_batch(None, asyncio.Event()) is None
    async with fixture.sessions() as db:
        assert (await db.get(Approval, first)).status == "EXPIRED"
        assert (await db.get(Approval, second)).status == "PENDING"
