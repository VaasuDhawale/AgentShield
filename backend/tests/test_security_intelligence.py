"""API and analytics integration checks with known isolated fixture events."""

import csv
from datetime import datetime, timedelta, timezone
from io import StringIO
from uuid import UUID, uuid4

from pydantic import SecretStr
from sqlalchemy import select
from sqlalchemy.dialects import postgresql

from app.api.v1 import intelligence
from app.auth.roles import HumanRole
from app.core.config import settings
from app.models.agent import Agent, Tool
from app.models.dlp import DLPEvent
from app.models.execution import Approval, Execution, SecurityScan
from app.models.policy import PolicyVersion
from app.models.risk import RiskEvent
from app.observability.audit import record_audit_evidence
from app.security.policies.engine import activate_policy_version
from app.services.behavior_baselines import closed_hour
from app.services.intelligence_analytics import category_counts
from app.services.report_exports import _csv_cell
from test_execution_and_approvals import FIXTURE_runtime, _approve, _evaluate  # noqa: F401
from test_observability import _role, _write

API = "/api/v1/intelligence"
INCIDENTS = "/api/v1/incidents"


async def test_analytics_reports_known_events_and_enforces_tenant_boundaries(async_client, FIXTURE_runtime):
    fixture = FIXTURE_runtime
    await _role(fixture, 0, HumanRole.TENANT_ADMIN)
    await _role(fixture, 2, HumanRole.TENANT_ADMIN)
    admin, approver, outsider = fixture.reviewers
    execution = await _evaluate(async_client, fixture)
    assert (await _approve(async_client, fixture, execution)).status_code == 200
    await _write(fixture, fixture.tenant.id)
    now = datetime.now(timezone.utc)
    scan_id = uuid4()
    async with fixture.sessions() as db:
        approval = await db.get(Approval, UUID(execution["approval_id"]))
        approval.created_at, approval.resolved_at = now - timedelta(minutes=2), now - timedelta(minutes=1)
        for tenant_id, duration, created_at in [
            (fixture.tenant.id, 50, now), (fixture.other.id, 150, now),
            (fixture.tenant.id, 999, now - timedelta(days=31)),
        ]:
            db.add(SecurityScan(
                tenant_id=tenant_id, created_at=created_at, detector_status="HEALTHY", disposition="CONFIRMED_THREAT",
                severity="HIGH", threat_categories=["DIRECT_PROMPT_INJECTION", "DIRECT_PROMPT_INJECTION", "TOOL_MISUSE"],
                processing_time_ms=duration, model_version="fixture.detector", input_sha256="0" * 64,
            ))
        for _ in range(2):
            db.add(DLPEvent(
                tenant_id=fixture.tenant.id, scan_id=scan_id, entity_type="FIXTURE", classification="INTERNAL",
                action_taken="REDACT", target_type="USER_PROMPT", score=1, fingerprint="1" * 64,
                recognizer_id="FIXTURE", start_offset=1, end_offset=2,
            ))
        db.add(Execution(
            tenant_id=fixture.tenant.id, agent_id=fixture.agent.id, tool_id=fixture.tool.id, session_id="fixture",
            risk_score=10, decision="ALLOW", status="COMPLETED", execution_metadata={"result_redacted": True},
        ))
        risk = await db.scalar(select(RiskEvent).where(RiskEvent.tenant_id == fixture.tenant.id))
        risk.matched_rules = ["FIXTURE-ALLOW", "FIXTURE-ALLOW", " \u200b=FIXTURE-FORMULA"]
        await db.commit()

    measurement = {
        "model_version": "fixture.detector", "dataset_sha256": "a" * 64,
        "true_positive": 6, "false_positive": 2, "true_negative": 8, "false_negative": 4,
    }
    assert (await async_client.post(f"{API}/model-evaluations", headers=admin, json=measurement)).status_code == 201
    assert (await async_client.post(f"{API}/model-evaluations", headers=admin, json=measurement)).status_code == 409
    assert (await async_client.get(f"{API}/analytics", headers=admin, params={"hours": 721})).status_code == 422
    assert (await async_client.get(f"{API}/analytics", headers=approver)).status_code == 403
    response = await async_client.get(f"{API}/analytics", headers=admin)
    assert response.status_code == 200, response.text
    data = response.json()
    assert (data["monitored_executions"], data["allowed_executions"], data["redacted_executions"]) == (2, 1, 1)
    assert data["redacted_dlp_scans"] == 1
    assert data["reviewed_approvals"] == 1 and abs(data["mean_approval_turnaround_ms"] - 60_000) < 1
    assert data["mean_scan_latency_ms"] == 50
    assert data["detections"] == 1 and data["detections_by_day"][0]["count"] == 1
    assert {(row["key"], row["count"]) for row in data["threat_categories"]} == {
        ("DIRECT_PROMPT_INJECTION", 1), ("TOOL_MISUSE", 1),
    }
    assert sum(row["count"] for row in data["risk_distribution"]) == 2
    assert data["agent_ranks"][0]["key"] == str(fixture.agent.id)
    assert data["tools"][0]["key"] == str(fixture.tool.id)
    assert data["policy_rule_matches"][1] == {"key": "FIXTURE-ALLOW", "count": 1}
    assert data["triggered_policies"] == [{"key": str(fixture.policy.id), "count": 1}]
    assert data["model_evaluations"][0]["precision"] == 0.75
    assert data["model_evaluations"][0]["recall"] == 0.6
    assert data["model_evaluations"][0]["false_positive_rate"] == 0.2
    other_data = (await async_client.get(f"{API}/analytics", headers=outsider)).json()
    assert other_data["monitored_executions"] == 0 and other_data["mean_scan_latency_ms"] == 150
    assert other_data["model_evaluations"] == []

    exported = await async_client.get(f"{API}/analytics/export", headers=admin, params={"format": "csv"})
    assert exported.status_code == 200
    assert exported.headers["cache-control"] == "no-store"
    assert any(row["metric"] == "' \u200b=FIXTURE-FORMULA" for row in csv.DictReader(StringIO(exported.text)))
    audited = await async_client.get("/api/v1/events", headers=admin, params={"event_type": "SECURITY_ANALYTICS_EXPORTED"})
    assert len(audited.json()["items"]) == 1


async def test_confirmed_policy_case_documents_investigation_and_suspends_related_agent(async_client, FIXTURE_runtime):
    fixture = FIXTURE_runtime
    await _role(fixture, 0, HumanRole.TENANT_ADMIN)
    await _role(fixture, 1, HumanRole.SECURITY_ANALYST)
    await _role(fixture, 2, HumanRole.TENANT_ADMIN)
    admin, analyst, outsider = fixture.reviewers
    async with fixture.sessions() as db:
        version = PolicyVersion(
            tenant_id=fixture.tenant.id, policy_id=fixture.policy.id, version_number=2, is_active=False,
            rule_definition={"rules": [{
                **fixture.allow, "rule_id": "FIXTURE-DENY", "effect": "DENY", "conditions": {"tool_names": ["fixture_read"]},
            }]},
        )
        db.add(version)
        await db.flush()
        await activate_policy_version(db, fixture.tenant.id, fixture.policy.id, 2)
        await db.commit()
    outcome = await _evaluate(async_client, fixture)
    assert outcome["decision"] == "DENY"
    evidence = (await async_client.get("/api/v1/events", headers=admin, params={
        "execution_id": outcome["execution_id"], "event_type": "EXECUTION_EVALUATED_DENY",
    })).json()["items"][0]
    assert evidence["metadata"]["policy_violation"] is True
    ordinary_detection = await _write(fixture, fixture.tenant.id)
    case = {"title": "Fixture case title", "severity": "HIGH", "priority": "P1", "description": "Fixture private description"}
    assert (await async_client.post(INCIDENTS, headers=admin, json={
        **case, "trigger_event_id": str(ordinary_detection.event_id),
    })).status_code == 422
    body = {**case, "trigger_event_id": evidence["event_id"]}
    assert (await async_client.post(INCIDENTS, headers=outsider, json=body)).status_code == 404
    created = await async_client.post(INCIDENTS, headers=admin, json=body)
    assert created.status_code == 201, created.text
    assert created.json()["owner_user_id"] == str(fixture.users[0].id)
    assert (await async_client.post(INCIDENTS, headers=admin, json=body)).status_code == 409
    path = f"{INCIDENTS}/{created.json()['id']}"
    assert (await async_client.patch(path, headers=admin, json={"status": "RESOLVED", "resolution": "Fixture"})).status_code == 409
    assert (await async_client.patch(path, headers=analyst, json={"status": "INVESTIGATING"})).status_code == 200
    assert (await async_client.post(f"{path}/notes", headers=analyst, json={"note": "Fixture private note"})).status_code == 201
    assert (await async_client.post(f"{path}/evidence", headers=analyst,
                                   json={"event_id": str(ordinary_detection.event_id)})).status_code == 201
    target = {"agent_id": str(fixture.agent.id), "confirm": True}
    assert (await async_client.post(f"{path}/suspend-agent", headers=analyst, json=target)).status_code == 403
    suspended = await async_client.post(f"{path}/suspend-agent", headers=admin, json=target)
    assert suspended.status_code == 200, suspended.text
    async with fixture.sessions() as db:
        agent = await db.get(Agent, fixture.agent.id)
        assert agent.status == "SUSPENDED" and not agent.is_active
    assert (await async_client.post("/api/v1/executions/evaluate", headers=fixture.agent_headers, json=fixture.request)).status_code == 403
    assert (await async_client.patch(path, headers=analyst, json={"status": "RESOLVED"})).status_code == 422
    resolved = await async_client.patch(path, headers=analyst, json={"status": "RESOLVED", "resolution": "Fixture private resolution"})
    assert resolved.status_code == 200 and resolved.json()["resolved_at"]
    timeline = await async_client.get(f"{path}/timeline", headers=analyst)
    assert [entry["kind"] for entry in timeline.json()["items"]] == [
        "UPDATED", "AGENT_SUSPENDED", "EVIDENCE_LINKED", "NOTE", "UPDATED", "CREATED",
    ]
    assert (await async_client.get(f"{path}/timeline", headers=outsider)).status_code == 404
    assert (await async_client.get(f"{path}/export", headers=analyst, params={"format": "json"})).status_code == 403
    for format in ("json", "csv"):
        exported = await async_client.get(f"{path}/export", headers=admin, params={"format": format})
        assert exported.status_code == 200, exported.text
        assert evidence["event_id"] in exported.text and evidence["record_hash"] in exported.text
        assert "Fixture private" not in exported.text and "Fixture case title" not in exported.text


async def test_alert_grouping_threshold_acknowledgment_and_approved_webhook(async_client, FIXTURE_runtime, monkeypatch):
    fixture = FIXTURE_runtime
    await _role(fixture, 0, HumanRole.TENANT_ADMIN)
    await _role(fixture, 1, HumanRole.SECURITY_ANALYST)
    await _role(fixture, 2, HumanRole.TENANT_ADMIN)
    admin, analyst, outsider = fixture.reviewers
    settings_path = f"{API}/alert-settings"
    assert (await async_client.put(settings_path, headers=analyst, json={"minimum_severity": "CRITICAL", "group_minutes": 10})).status_code == 403
    assert (await async_client.put(settings_path, headers=admin, json={"minimum_severity": "CRITICAL", "group_minutes": 10})).status_code == 200
    await _write(fixture, fixture.tenant.id)
    assert (await async_client.get(f"{API}/alerts", headers=admin)).json()["items"] == []
    assert (await async_client.put(settings_path, headers=admin, json={"minimum_severity": "HIGH", "group_minutes": 10})).status_code == 200
    first = await _write(fixture, fixture.tenant.id)
    last = await _write(fixture, fixture.tenant.id)
    await _write(fixture, fixture.tenant.id, commit=False)
    await _write(fixture, fixture.other.id)
    alerts = (await async_client.get(f"{API}/alerts", headers=admin)).json()
    assert not alerts["webhook_available"]
    row, = alerts["items"]
    assert row["count"] == 2 and row["first_event_id"] == str(first.event_id) and row["last_event_id"] == str(last.event_id)
    assert (await async_client.get(f"{API}/alerts", headers=outsider)).json()["items"][0]["count"] == 1
    deliver = f"{API}/alerts/{row['id']}/deliver"
    assert (await async_client.post(deliver, headers=admin, json={"confirm": True})).status_code == 409

    outbound = []

    async def FIXTURE_deliver(endpoint, alert):
        outbound.append((endpoint, alert.id, alert.count))
        return True

    endpoint = "https://notifications.example.invalid/fixture"
    monkeypatch.setattr(settings, "ALERT_WEBHOOK_ENDPOINTS", {fixture.tenant.id: SecretStr(endpoint)})
    monkeypatch.setattr(intelligence, "deliver_alert", FIXTURE_deliver)
    assert (await async_client.post(deliver, headers=admin, json={"confirm": False})).status_code == 422
    assert (await async_client.post(deliver, headers=admin, json={"confirm": 1})).status_code == 422
    assert (await async_client.post(deliver, headers=analyst, json={"confirm": True})).status_code == 403
    assert (await async_client.post(deliver, headers=admin, json={"confirm": True})).json()["webhook_status"] == "DELIVERED"
    assert (await async_client.post(deliver, headers=admin, json={"confirm": True})).status_code == 409
    assert outbound == [(endpoint, UUID(row["id"]), 2)]
    assert (await async_client.post(f"{API}/alerts/{row['id']}/acknowledge", headers=outsider)).status_code == 404
    assert (await async_client.post(f"{API}/alerts/{row['id']}/acknowledge", headers=analyst)).status_code == 200
    assert (await async_client.get(f"{API}/alerts", headers=admin, params={"acknowledged": False})).json()["items"] == []
    await _write(fixture, fixture.tenant.id)
    assert (await async_client.get(f"{API}/alerts", headers=admin, params={"acknowledged": False})).json()["items"][0]["count"] == 1


async def test_behavior_baselines_use_closed_windows_and_record_only_observed_deviations(async_client, FIXTURE_runtime):
    fixture = FIXTURE_runtime
    await _role(fixture, 0, HumanRole.TENANT_ADMIN)
    await _role(fixture, 2, HumanRole.TENANT_ADMIN)
    admin, _, outsider = fixture.reviewers
    path = f"{API}/agents/{fixture.agent.id}"
    no_data = await async_client.post(f"{path}/baseline", headers=admin)
    assert no_data.status_code == 201 and no_data.json()["execution_count"] == 0
    assessment = await async_client.post(f"{path}/assessment", headers=admin)
    assert {item["status"] for item in assessment.json()["observations"]} == {"INSUFFICIENT_BASELINE"}
    hour = closed_hour()
    async with fixture.sessions() as db:
        alternate_tool = Tool(tenant_id=fixture.tenant.id, integration_id=fixture.tool.integration_id,
                              name="FIXTURE-alternate", input_schema={"type": "object"})
        db.add(alternate_tool)
        await db.flush()
        for number in range(2, 23):
            for minute in (1, 2):
                db.add(Execution(
                    tenant_id=fixture.tenant.id, agent_id=fixture.agent.id, tool_id=fixture.tool.id,
                    session_id=f"fixture-{number}", created_at=hour - timedelta(hours=number, minutes=minute),
                    execution_metadata={"policy_violation": False, "request_bytes": 100}, destination="https://fixture.invalid",
                ))
        for minute, tool_id in ((15, fixture.tool.id), (10, alternate_tool.id), (5, fixture.tool.id)):
            db.add(Execution(
                tenant_id=fixture.tenant.id, agent_id=fixture.agent.id, tool_id=tool_id,
                session_id="fixture-observed", created_at=hour - timedelta(minutes=minute),
                execution_metadata={"policy_violation": True, "request_bytes": 300}, destination="203.0.113.9",
            ))
        await db.commit()
    trained = await async_client.post(f"{path}/baseline", headers=admin)
    assert trained.status_code == 201, trained.text
    assert trained.json()["version"] == 2 and trained.json()["execution_count"] == 42
    assessed = await async_client.post(f"{path}/assessment", headers=admin)
    assert assessed.status_code == 200, assessed.text
    observed = {item["signal"]: item for item in assessed.json()["observations"]}
    assert {item["signal"] for item in observed.values() if item["status"] == "DEVIATION"} == {
        "request_bursts", "tool_sequences", "destination_categories", "data_volumes", "policy_violations",
    }
    assert observed["tool_sequences"]["unseen_patterns"] == 2
    assert observed["data_volumes"]["upper_bound"] == 100 and observed["data_volumes"]["observed"] == 300
    repeat = await async_client.post(f"{path}/assessment", headers=admin)
    assert repeat.json()["id"] == assessed.json()["id"]
    assert (await async_client.get(f"{path}/baseline", headers=outsider)).status_code == 404
    assert (await async_client.get(f"{path}/baseline", headers=admin, params={"version": 1})).json()["execution_count"] == 0
    alerts = (await async_client.get(f"{API}/alerts", headers=admin)).json()["items"]
    assert len(alerts) == 1 and alerts[0]["event_type"] == "BEHAVIOR_DEVIATION"


def test_postgresql_category_aggregation_and_spreadsheet_formula_protection():
    statement = category_counts(True, SecurityScan, SecurityScan.threat_categories, (
        SecurityScan.tenant_id == uuid4(), SecurityScan.created_at >= datetime.now(timezone.utc),
    ))
    compiled = str(statement.compile(dialect=postgresql.dialect()))
    assert "jsonb_array_elements_text(security_scans.threat_categories)" in compiled
    assert "count(distinct(security_scans.id))" in compiled
    assert "security_scans.tenant_id =" in compiled and "LIMIT" in compiled
    for value in ("=FIXTURE", "  +FIXTURE", "\u200b-FIXTURE", "\tFIXTURE", "\n@FIXTURE"):
        assert _csv_cell(value) == "'" + value
    assert _csv_cell("fixture, ordinary text") == "fixture, ordinary text"
