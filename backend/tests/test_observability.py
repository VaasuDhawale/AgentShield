"""Phase 11 integration checks using synthetic identities and a SQLite test ledger."""

import asyncio
import json
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace
from uuid import UUID, uuid4

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from httpx import ASGITransport, AsyncClient
from sqlalchemy import event, select
from sqlalchemy.orm import Session

from app.api.v1 import events as events_api
from app.auth.roles import HumanRole
from app.auth.session import session_store
from app.core.config import settings
from app.core.database import _instrument_engine
from app.execution import runtime
from app.models.audit import AuditLog, OutboxEvent, SystemAuditLog, SystemAuditOutbox
from app.models.execution import Approval, Execution
from app.models.tenant import Membership, Role
from app.observability import stream
from app.observability import telemetry
from app.observability.audit import record_audit_evidence, to_record
from app.observability.checkpoints import sign_checkpoint, verify_chain
from app.observability.contracts import AuditRecord, GENESIS, hash_record
from app.observability.telemetry import trace_id_ctx
from test_execution_and_approvals import FIXTURE_runtime, _approve, _evaluate, _execute


FIXTURE_SECRET = "fixture-confidential-text@example.invalid"


async def _write(fixture, tenant_id, *, event_type="SECURITY_DETECTION_FIXTURE", commit=True):
    async with fixture.sessions() as db:
        event = await record_audit_evidence(
            db, tenant_id=tenant_id, actor_id=str(fixture.users[0].id), actor_type="USER",
            action=event_type, target_resource="system", severity="HIGH", decision="DENY",
            payload={"prompt": FIXTURE_SECRET, "email": FIXTURE_SECRET, "health": FIXTURE_SECRET, "finding_count": 1},
        )
        if commit:
            await db.commit()
        else:
            await db.rollback()
    return event


async def _role(fixture, user_index, role):
    tenant = fixture.other if user_index == 2 else fixture.tenant
    async with fixture.sessions() as db:
        role_id = await db.scalar(select(Role.id).where(Role.name == role.value))
        if role_id is None:
            row = Role(name=role.value, is_system=True)
            db.add(row)
            await db.flush()
            role_id = row.id
        membership = await db.scalar(select(Membership).where(Membership.tenant_id == tenant.id,
                                                              Membership.user_id == fixture.users[user_index].id))
        membership.role_id = role_id
        await db.commit()


async def test_concurrent_chain_rollback_and_signed_checkpoint(FIXTURE_runtime):
    fixture = FIXTURE_runtime
    tenant_id = fixture.tenant.id
    rolled_back = await _write(fixture, tenant_id, commit=False)
    events = await asyncio.gather(*(_write(fixture, tenant_id) for _ in range(8)))
    async with fixture.sessions() as db:
        rows = (await db.scalars(select(AuditLog).order_by(AuditLog.sequence))).all()
        records = [to_record(row) for row in rows]
        outbox = (await db.scalars(select(OutboxEvent))).all()
        assert len(outbox) == len(records) == len(events)
        assert {row.id for row in outbox} == {event.event_id for event in events}
        assert await db.get(AuditLog, rolled_back.event_id) is None
        assert await db.get(OutboxEvent, rolled_back.event_id) is None
        assert all(record.metadata == {"finding_count": 1} for record in records)
        rows[0].action = "ALTERED"
        with pytest.raises(ValueError, match="append-only"):
            await db.flush()
        await db.rollback()
        row = await db.get(AuditLog, records[0].event_id)
        await db.delete(row)
        with pytest.raises(ValueError, match="append-only"):
            await db.flush()

    key = Ed25519PrivateKey.generate()
    anchor = sign_checkpoint(records[-1], "fixture-signing-key", key)
    assert verify_chain(records, checkpoint=anchor, public_key=key.public_key()).sequence == 8
    with pytest.raises(ValueError, match="checkpoint signature"):
        verify_chain(records, checkpoint=anchor, public_key=Ed25519PrivateKey.generate().public_key())
    with pytest.raises(ValueError, match="ends before"):
        verify_chain(records[:-1], checkpoint=anchor, public_key=key.public_key())
    with pytest.raises(ValueError, match="sequence 1"):
        verify_chain(records[1:] + records[:1])
    with pytest.raises(ValueError, match="sequence 1"):
        verify_chain([records[0].model_copy(update={"metadata": {"finding_count": 2}}), *records[1:]])
    forged = []
    previous = GENESIS
    for record in records:
        changed = record.model_copy(update={"metadata": {}, "previous_hash": previous})
        previous = hash_record(changed, previous)
        forged.append(changed.model_copy(update={"record_hash": previous}))
    assert verify_chain(forged).record_hash != records[-1].record_hash
    with pytest.raises(ValueError, match="diverges"):
        verify_chain(forged, checkpoint=anchor, public_key=key.public_key())


async def test_queries_filters_export_and_trace_tenant_boundary(async_client, FIXTURE_runtime):
    fixture = FIXTURE_runtime
    await _role(fixture, 0, HumanRole.TENANT_ADMIN)
    await _role(fixture, 2, HumanRole.TENANT_ADMIN)
    base = "/api/v1"
    owner, approver, other = fixture.reviewers
    trace_id = uuid4().hex
    token = trace_id_ctx.set(trace_id)
    try:
        first = await _write(fixture, fixture.tenant.id)
        second = await _write(fixture, fixture.tenant.id)
        hidden = await _write(fixture, fixture.other.id)
    finally:
        trace_id_ctx.reset(token)
    assert (await async_client.get(f"{base}/audit")).status_code == 401
    assert (await async_client.get(f"{base}/audit", headers=approver)).status_code == 403
    params = {"limit": 1, "event_type": first.event_type, "severity": "HIGH", "start": first.timestamp.isoformat(),
              "end": (datetime.now(timezone.utc) + timedelta(seconds=10)).isoformat()}
    page = await async_client.get(f"{base}/events", headers=owner, params=params)
    assert page.status_code == 200, page.text
    assert page.json()["next_cursor"] == str(first.event_id)
    replay = await async_client.get(f"{base}/events", headers=owner, params={**params, "after": str(first.event_id)})
    assert replay.json()["items"][0]["event_id"] == str(second.event_id)
    assert (await async_client.get(f"{base}/events", headers=owner, params={"after": str(hidden.event_id)})).status_code == 404
    assert (await async_client.get(f"{base}/audit", headers=owner, params={**params, "end": params["start"]})).status_code == 422
    response = await async_client.get(f"{base}/traces/{trace_id}", headers=other)
    assert [item["event_id"] for item in response.json()["items"]] == [str(hidden.event_id)]
    absent = await async_client.get(f"{base}/traces/{uuid4().hex}", headers=other)
    assert absent.status_code == 404
    origin = "http://localhost:5173"
    export_headers = {**owner, "Origin": origin}
    export_params = {"format": "ndjson", "event_type": first.event_type, "limit": 1}
    export = await async_client.get(f"{base}/audit", headers=export_headers, params=export_params)
    assert export.status_code == 200, export.text
    assert export.headers["access-control-allow-origin"] == origin
    exposed = {header.strip().lower() for header in export.headers["access-control-expose-headers"].split(",")}
    assert {"x-next-cursor", "x-trace-id"} <= exposed
    assert export.headers["x-next-cursor"] == str(first.event_id)
    final = await async_client.get(f"{base}/audit", headers=export_headers,
                                   params={**export_params, "after": export.headers["x-next-cursor"]})
    assert final.status_code == 200 and "x-next-cursor" not in final.headers
    ndjson = export.text + final.text
    assert FIXTURE_SECRET not in ndjson
    assert verify_chain(AuditRecord.model_validate_json(line) for line in ndjson.splitlines()).event_id == second.event_id
    await _role(fixture, 0, HumanRole.SECURITY_ANALYST)
    assert (await async_client.get(f"{base}/audit", headers=owner)).status_code == 200
    assert (await async_client.get(f"{base}/audit", headers=owner, params={"format": "ndjson"})).status_code == 403
    await session_store.revoke_session(owner["Cookie"].split("=", 1)[1])
    assert (await async_client.get(f"{base}/events", headers=owner)).status_code == 401
    async with fixture.sessions() as db:
        actions = (await db.execute(select(AuditLog.tenant_id, AuditLog.action))).all()
        system_event = await db.scalar(select(SystemAuditLog).where(SystemAuditLog.action == "AUTHENTICATION_FAILED"))
        assert to_record(system_event).tenant_id is None
        assert await db.get(SystemAuditOutbox, system_event.id) is not None
        assert (fixture.tenant.id, "PERMISSION_VIOLATION") in actions
        assert (fixture.tenant.id, "AUTHENTICATION_SUCCEEDED") in actions


async def test_authenticated_scan_writes_sanitized_trace_evidence(async_client, FIXTURE_runtime):
    fixture = FIXTURE_runtime
    await _role(fixture, 0, HumanRole.TENANT_ADMIN)
    await _role(fixture, 2, HumanRole.TENANT_ADMIN)
    headers = fixture.reviewers[0]
    base = "/api/v1"
    # The Unicode normalization rule produces evidence without an external classifier.
    payload = {"content": f"\u202e{FIXTURE_SECRET}"}
    missing_csrf = await async_client.post(f"{base}/security/scan", headers={"Cookie": headers["Cookie"]},
                                          json=payload)
    assert missing_csrf.status_code == 403
    scan = await async_client.post(f"{base}/security/scan", headers=headers, json=payload)
    assert scan.status_code == 200, scan.text
    scan_id = scan.json()["scan_id"]
    trace_id = scan.headers["x-trace-id"]
    history = await async_client.get(f"{base}/security/scans", headers=headers)
    assert history.status_code == 200 and history.json()["items"][0]["scan_id"] == scan_id
    for prefix in {base, settings.API_V1_STR}:
        detail = await async_client.get(f"{prefix}/security/scans/{scan_id}", headers=headers)
        assert detail.status_code == 200

    filters = {"event_type": "SECURITY_DETECTION"}
    trace = await async_client.get(f"{base}/traces/{trace_id}", headers=headers, params=filters)
    assert trace.status_code == 200, trace.text
    assert trace.headers["cache-control"] == "no-store"
    assert FIXTURE_SECRET not in trace.text
    record, = trace.json()["items"]
    assert record["metadata"]["resource_id"] == scan_id
    assert record["actor_id"] == str(fixture.users[0].id)
    replay = await async_client.get(f"{base}/events", headers=headers, params=filters)
    assert replay.status_code == 200
    assert replay.headers["cache-control"] == "no-store"
    assert replay.json()["items"] == [record]
    assert (await async_client.get(f"{base}/traces/{trace_id}", headers=fixture.reviewers[2])).status_code == 404


async def test_failed_audit_read_returns_sanitized_error_with_trace(app, FIXTURE_runtime, monkeypatch):
    fixture = FIXTURE_runtime
    await _role(fixture, 0, HumanRole.TENANT_ADMIN)

    async def FIXTURE_failed_page(*args, **kwargs):
        raise RuntimeError(FIXTURE_SECRET)

    monkeypatch.setattr(events_api, "_page", FIXTURE_failed_page)
    transport = ASGITransport(app=app, raise_app_exceptions=False)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        response = await client.get("/api/v1/events", headers=fixture.reviewers[0])
    assert response.status_code == 500
    assert FIXTURE_SECRET not in response.text
    trace_id = response.headers["x-trace-id"]
    assert len(trace_id) == 32 and UUID(hex=trace_id).int != 0


async def test_live_sse_replay_heartbeat_and_tenant_isolation(async_client, FIXTURE_runtime, monkeypatch):
    fixture = FIXTURE_runtime
    await _role(fixture, 0, HumanRole.TENANT_ADMIN)
    await _role(fixture, 2, HumanRole.TENANT_ADMIN)
    monkeypatch.setattr(settings, "AUDIT_STREAM_SECONDS", 0.8)
    monkeypatch.setattr(stream, "POLL_SECONDS", 0.05)
    monkeypatch.setattr(settings, "AUDIT_STREAM_BATCH_SIZE", 1)
    before = await _write(fixture, fixture.tenant.id)
    hidden = await _write(fixture, fixture.other.id)
    url = "/api/v1/events/stream"
    assert (await async_client.get(url, headers={**fixture.reviewers[2], "Last-Event-ID": str(before.event_id)})).status_code == 404
    active = asyncio.Event()
    authorized = stream.stream_authorized

    async def signal_active(*args):
        result = await authorized(*args)
        if result:
            active.set()
        return result

    monkeypatch.setattr(stream, "stream_authorized", signal_active)
    headers = {**fixture.reviewers[0], "Last-Event-ID": str(before.event_id)}
    stream_task = asyncio.create_task(async_client.get(url, headers=headers))
    await asyncio.wait_for(active.wait(), timeout=2)
    live = await _write(fixture, fixture.tenant.id)
    response = await stream_task
    assert response.status_code == 200 and response.headers["content-type"].startswith("text/event-stream")
    assert f"id: {live.event_id}" in response.text
    assert ": heartbeat" in response.text
    assert str(hidden.event_id) not in response.text and str(before.event_id) not in response.text
    assert FIXTURE_SECRET not in response.text
    since = {**fixture.reviewers[0], "Last-Event-ID": str(live.event_id)}
    newer = await _write(fixture, fixture.tenant.id)
    resume = await async_client.get(url, headers=since)
    assert f"id: {newer.event_id}" in resume.text
    assert f"id: {live.event_id}" not in resume.text
    assert not any(json.loads(line[6:])["tenant_id"] != str(fixture.tenant.id)
                   for line in resume.text.splitlines() if line.startswith("data: "))
    checkpoint = await async_client.get(url, headers=fixture.reviewers[0])
    assert "event: cursor" in checkpoint.text
    assert f"id: {newer.event_id}" not in checkpoint.text


@pytest.mark.parametrize("revocation", ["session", "role"])
async def test_sse_revalidates_and_limits_connections(FIXTURE_runtime, monkeypatch, revocation):
    fixture = FIXTURE_runtime
    await _role(fixture, 0, HumanRole.TENANT_ADMIN)
    monkeypatch.setattr(settings, "AUDIT_STREAM_MAX_CONNECTIONS", 1)
    monkeypatch.setattr(settings, "AUDIT_STREAM_BATCH_SIZE", 1)
    session_id = fixture.reviewers[0]["Cookie"].split("=", 1)[1]
    first = await _write(fixture, fixture.tenant.id)
    args = fixture.tenant.id, fixture.users[0].id, 0, session_id, 0

    async def consume():
        async for frame in stream.event_stream(*args):
            yield frame

    subscriber = consume()
    try:
        assert f"id: {first.event_id}" in await anext(subscriber)
        rejected = stream.event_stream(*args)
        try:
            assert "event: busy" in await anext(rejected)
        finally:
            await rejected.aclose()
        if revocation == "session":
            await session_store.revoke_session(session_id)
        else:
            await _role(fixture, 0, HumanRole.APPROVER)
        await _write(fixture, fixture.tenant.id)
        remaining = [frame async for frame in subscriber]
        assert all(frame.startswith(": heartbeat") for frame in remaining)
    finally:
        await subscriber.aclose()


async def test_idle_outbox_polling_is_bounded_and_resumes_after_activity(FIXTURE_runtime, monkeypatch):
    fixture = FIXTURE_runtime
    await _role(fixture, 0, HumanRole.TENANT_ADMIN)
    session_id = fixture.reviewers[0]["Cookie"].split("=", 1)[1]
    waits = []

    async def FIXTURE_sleep(delay):
        waits.append(delay)

    monkeypatch.setattr(stream, "asyncio", SimpleNamespace(timeout=asyncio.timeout, sleep=FIXTURE_sleep))
    monkeypatch.setattr(stream, "HEARTBEAT_SECONDS", 0)
    feed = stream.event_stream(fixture.tenant.id, fixture.users[0].id, 0, session_id, 0)
    try:
        for _ in range(5):
            assert "heartbeat" in await anext(feed)
        assert waits == [0.25, 0.5, 1.0, 1.0]
        committed = await _write(fixture, fixture.tenant.id)
        assert str(committed.event_id) in await anext(feed)
        assert "heartbeat" in await anext(feed)
        assert "heartbeat" in await anext(feed)
        assert waits[-1] == 0.25
    finally:
        await feed.aclose()


async def test_no_tool_side_effect_when_durable_claim_write_fails(async_client, FIXTURE_runtime):
    fixture = FIXTURE_runtime
    action = await _evaluate(async_client, fixture)
    assert (await _approve(async_client, fixture, action)).status_code == 200
    calls = []

    async def fixture_handler(name, arguments, destination, context):
        async with fixture.sessions() as db:
            row = await db.scalar(select(AuditLog).where(AuditLog.execution_id == UUID(context), AuditLog.action == "EXECUTION_CLAIMED"))
            assert row is not None and row.decision == "ALLOW"
            assert await db.get(OutboxEvent, row.id) is not None
        calls.append(context)
        return {"ok": True}

    def fail_claim(session, flush_context, instances):
        if any(isinstance(row, OutboxEvent) and row.event_type == "EXECUTION_CLAIMED" for row in session.new):
            raise RuntimeError("Fixture outbox flush failure")

    runtime.register_tool_handler(fixture.tool.id, fixture_handler)
    event.listen(Session, "before_flush", fail_claim)
    try:
        response = await _execute(async_client, fixture, action)
    finally:
        event.remove(Session, "before_flush", fail_claim)
    assert response.status_code == 502, response.text
    assert calls == []
    async with fixture.sessions() as db:
        execution = await db.get(Execution, UUID(action["execution_id"]))
        approval = await db.get(Approval, UUID(action["approval_id"]))
        assert execution.status != "RUNNING"
        assert approval.status == "APPROVED"
    assert (await _execute(async_client, fixture, action)).status_code == 200
    assert calls == [action["execution_id"]]


async def test_metrics_with_bounded_labels_and_no_sensitive_data(async_client, FIXTURE_runtime, monkeypatch, caplog):
    fixture = FIXTURE_runtime
    await _write(fixture, fixture.tenant.id)
    assert (await async_client.get("/metrics")).status_code == 404
    monkeypatch.setattr(settings, "OBSERVABILITY_METRICS_ENABLED", True)
    monkeypatch.setattr(settings, "OBSERVABILITY_METRICS_TOKEN", FIXTURE_SECRET)
    assert (await async_client.get("/metrics")).status_code == 403
    probe = await async_client.get(f"/health/live?fixture={FIXTURE_SECRET}")
    assert probe.status_code == 200 and len(probe.headers["x-trace-id"]) == 32
    metrics = await async_client.get("/metrics", headers={"Authorization": f"Bearer {FIXTURE_SECRET}"})
    assert metrics.status_code == 200
    assert 'agentshield_requests_total{method="GET",status_class="2xx"}' in metrics.text
    assert 'agentshield_threats_total{severity="HIGH"}' in metrics.text
    assert 'agentshield_blocked_actions_total{stage="inspection"}' in metrics.text
    assert 'agentshield_service_available{service="api"} 1' in metrics.text
    assert FIXTURE_SECRET not in metrics.text and str(fixture.tenant.id) not in metrics.text
    assert FIXTURE_SECRET not in caplog.text


async def test_otel_spans_use_fixed_names_and_omit_request_data(async_client, FIXTURE_runtime, monkeypatch):
    pytest.importorskip("opentelemetry.sdk")
    from opentelemetry.sdk.trace import TracerProvider
    from opentelemetry.sdk.trace.export import SimpleSpanProcessor
    from opentelemetry.sdk.trace.export.in_memory_span_exporter import InMemorySpanExporter

    fixture = FIXTURE_runtime
    _instrument_engine(fixture.sessions.kw["bind"])
    provider = TracerProvider()
    exporter = InMemorySpanExporter()
    provider.add_span_processor(SimpleSpanProcessor(exporter))
    monkeypatch.setattr(telemetry, "_tracer", provider.get_tracer("agentshield-tests"))
    try:
        response = await async_client.post(
            f"/api/v1/executions/evaluate?fixture={FIXTURE_SECRET}", headers=fixture.agent_headers,
            json={**fixture.request, "arguments": {"label": FIXTURE_SECRET}},
        )
        assert response.status_code == 200, response.text
        spans = exporter.get_finished_spans()
        names = {span.name for span in spans}
        assert {"http.request", "db.statement", "execution.evaluate", "policy.evaluate"} <= names
        assert {f"{span.context.trace_id:032x}" for span in spans} == {response.headers["x-trace-id"]}
        assert all(FIXTURE_SECRET not in span.to_json() for span in spans)
    finally:
        provider.shutdown()
