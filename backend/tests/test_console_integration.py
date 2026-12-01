"""Console HTTP and persistence regressions with isolated database fixtures."""

from datetime import datetime, timezone
from urllib.parse import parse_qs, urlsplit
from uuid import UUID

from sqlalchemy import select

from app.auth.oidc import oidc_client
from app.auth.roles import HumanRole
from app.models.audit import Incident
from app.models.tenant import Membership, Role, User
from fixtures.FIXTURE_console_oidc import FIXTURE_EMAIL, FIXTURE_exchange, FIXTURE_identity
from test_execution_and_approvals import FIXTURE_runtime, _evaluate  # noqa: F401
from test_observability import _role, _write


async def test_console_login_uses_one_time_state_verified_subject_and_csrf(async_client, FIXTURE_runtime, monkeypatch):
    monkeypatch.setattr(oidc_client, "exchange_code_for_tokens", FIXTURE_exchange)
    monkeypatch.setattr(oidc_client, "get_verified_identity", FIXTURE_identity)
    query = {"redirect_uri": "http://127.0.0.1:3000/auth/callback"}
    assert (await async_client.get("/v1/auth/login", params={"redirect_uri": "https://untrusted.example.invalid/callback"})).status_code == 400
    init = await async_client.get("/v1/auth/login", params=query)
    assert init.status_code == 200
    authorization = parse_qs(urlsplit(init.json()["authorization_url"]).query)
    assert authorization["redirect_uri"] == [query["redirect_uri"]]
    assert "code_verifier" not in init.json()
    assert any("HttpOnly" in cookie for cookie in init.headers.get_list("Set-Cookie"))
    code = {"code": "fixture-authorization-code", "state": init.json()["state"]}
    assert (await async_client.post("/v1/auth/callback", params=query, json={**code, "state": "incorrect-fixture-state"})).status_code == 403
    assert (await async_client.post("/v1/auth/callback", params=query, json=code)).status_code == 403

    next_flow = await async_client.get("/v1/auth/login", params=query)
    code["state"] = next_flow.json()["state"]
    response = await async_client.post("/v1/auth/callback", params=query, json=code)
    assert response.status_code == 200, response.text
    assert response.json()["email"] == FIXTURE_EMAIL
    assert response.json()["active_role"] == HumanRole.TENANT_ADMIN.value
    assert "fixture-access-token" not in response.text
    async with FIXTURE_runtime.sessions() as db:
        user = await db.scalar(select(User).where(User.email == FIXTURE_EMAIL))
        assert user.external_id == "fixture-console-subject"
        role = await db.scalar(select(Role).where(Role.name == HumanRole.TENANT_ADMIN.value))
        db.add(Membership(tenant_id=FIXTURE_runtime.other.id, user_id=user.id, role_id=role.id, status="ACTIVE"))
        await db.commit()

    profile = await async_client.get("/v1/auth/me")
    assert profile.status_code == 200
    assert str(FIXTURE_runtime.other.id) in {tenant["id"] for tenant in profile.json()["available_tenants"]}
    csrf = {"X-CSRF-Token": async_client.cookies["ash_csrf"]}
    assert (await async_client.post("/v1/auth/logout")).status_code == 403
    switched = await async_client.post("/v1/auth/switch-tenant", headers=csrf, json={"tenant_id": str(FIXTURE_runtime.other.id)})
    assert switched.status_code == 200
    assert (await async_client.get("/v1/auth/me")).json()["active_tenant_id"] == str(FIXTURE_runtime.other.id)
    assert (await async_client.post("/v1/auth/logout", headers=csrf)).status_code == 200
    assert (await async_client.get("/v1/auth/me")).status_code == 401


async def test_incident_persistence_filters_audit_and_tenant_isolation(async_client, FIXTURE_runtime):
    fixture = FIXTURE_runtime
    await _role(fixture, 0, HumanRole.TENANT_ADMIN)
    await _role(fixture, 2, HumanRole.TENANT_ADMIN)
    admin, approver, outsider = fixture.reviewers
    api = "/api/v1/incidents"
    incident = {"title": "Fixture investigation", "severity": "HIGH", "description": "Fixture case narrative"}
    assert (await async_client.post(api, headers=approver, json=incident)).status_code == 403
    assert (await async_client.post(api, headers={"Cookie": admin["Cookie"]}, json=incident)).status_code == 403
    created = await async_client.post(api, headers=admin, json=incident)
    assert created.status_code == 201, created.text
    case_id = created.json()["id"]
    assert (await async_client.get(f"{api}/{case_id}", headers=outsider)).status_code == 404
    foreign = {"status": "INVESTIGATING", "assigned_user_id": str(fixture.users[2].id)}
    assert (await async_client.patch(f"{api}/{case_id}", headers=admin, json=foreign)).status_code == 422
    change = {"status": "INVESTIGATING", "assigned_user_id": str(fixture.users[1].id)}
    updated = await async_client.patch(f"{api}/{case_id}", headers=admin, json=change)
    assert updated.status_code == 200, updated.text
    async with fixture.sessions() as db:
        row = await db.get(Incident, UUID(case_id))
        assert row.status == "INVESTIGATING" and row.assigned_user_id == fixture.users[1].id
    listed = await async_client.get(api, headers=admin, params={"page_size": 1, "status": "INVESTIGATING"})
    assert listed.json()["total"] == 1 and listed.json()["items"][0]["id"] == case_id
    audit = await async_client.get("/api/v1/events", headers=admin, params={"resource_id": case_id, "newest": "true"})
    assert [row["event_type"] for row in audit.json()["items"]] == ["INCIDENT_UPDATED", "INCIDENT_CREATED"]
    assert incident["description"] not in audit.text


async def test_metrics_use_persisted_tenant_records_and_details_enforce_permissions(async_client, FIXTURE_runtime):
    fixture = FIXTURE_runtime
    await _role(fixture, 0, HumanRole.TENANT_ADMIN)
    await _role(fixture, 2, HumanRole.TENANT_ADMIN)
    admin, approver, outsider = fixture.reviewers
    evaluation = await _evaluate(async_client, fixture)
    await _write(fixture, fixture.tenant.id)
    await _write(fixture, fixture.other.id)
    url = "/api/v1/console/overview"
    assert (await async_client.get(url, headers=approver)).status_code == 403
    result = await async_client.get(url, headers=admin, params={"hours": 24})
    assert result.status_code == 200, result.text
    page = result.json()
    assert page["detections"] == 1 and page["monitored_executions"] == 1 and page["pending_approvals"] == 1
    assert page["detections_by_day"] == [{"day": datetime.now(timezone.utc).date().isoformat(), "count": 1}]
    other = (await async_client.get(url, headers=outsider)).json()
    assert other["detections"] == 1 and other["monitored_executions"] == 0 and other["average_risk_score"] is None
    assert (await async_client.get(f"/api/v1/approvals/{evaluation['approval_id']}", headers=outsider)).status_code == 404
    assert (await async_client.get(f"/api/v1/approvals/{evaluation['approval_id']}", headers=admin)).json()["status"] == "PENDING"
    detail = f"/api/v1/agents/{fixture.agent.id}"
    assert (await async_client.get(detail, headers=outsider)).status_code == 404
    assert (await async_client.get(detail, headers=admin)).json()["name"] == fixture.agent.name
    assert (await async_client.get(f"{detail}/capabilities", headers=admin)).json() == [{"capability": "fixture:read", "enabled": True}]


async def test_console_cors_preflight_allows_cookies_and_csrf_only_for_configured_origin(async_client):
    headers = {"Origin": "http://127.0.0.1:3000", "Access-Control-Request-Method": "POST",
               "Access-Control-Request-Headers": "X-CSRF-Token, X-Tenant-ID"}
    allowed = await async_client.options("/api/v1/incidents", headers=headers)
    assert allowed.status_code == 200 and allowed.headers["access-control-allow-credentials"] == "true"
    assert allowed.headers["access-control-allow-origin"] == headers["Origin"]
    denied = await async_client.options("/api/v1/incidents", headers={**headers, "Origin": "https://untrusted.example.invalid"})
    assert denied.status_code == 400 and "access-control-allow-origin" not in denied.headers
