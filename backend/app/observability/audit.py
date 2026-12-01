"""Append a tenant audit record and its durable outbox entry in one transaction."""

import hashlib
import math
import re
from collections.abc import Mapping
from datetime import datetime, timezone
from typing import Any, cast
from uuid import UUID, uuid4

from sqlalchemy import func, select
from sqlalchemy.dialects.sqlite import insert
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import InstrumentedAttribute

from app.models.audit import (
    AuditLog,
    AuditUnscopedLock,
    OutboxEvent,
    SystemAuditLog,
    SystemAuditOutbox,
)
from app.models.execution import Execution
from app.observability.contracts import (
    GENESIS,
    AuditEnvelope,
    AuditRecord,
    Decision,
    Severity,
    canonical_json,
    hash_record,
)
from app.observability.telemetry import metrics, trace_id_ctx
from app.security.policies.engine import lock_policy_tenant
from app.services.security_alerts import stage_security_alert

_EVENT_TYPE = re.compile(r"[A-Z][A-Z0-9_]{1,79}")
_VERSION = re.compile(r"(?:baseline-v1|draft-simulation|policy-set-[0-9a-f]{64}|v[0-9]{1,10})")
_ID_FIELDS = {"agent_id", "execution_id", "tool_id", "approval_id", "profile_id", "run_id", "child_run_id", "credential_id", "policy_id", "member_id", "role_id", "resource_id", "event_id"}
_RESOURCE_TYPES = {"agent", "execution", "approval", "integration", "llm", "policy", "credential", "scan", "tenant", "incident", "alert", "baseline", "evaluation"}
_NUMBERS = {"finding_count", "count", "generation", "approvals_count", "required_approvals", "duration_ms", "version_number"}
_FLAGS = {"sensitive", "blocked", "enabled", "policy_violation"}
_ENUMS = {
    "health": {"HEALTHY", "UNAVAILABLE", "UNKNOWN", "REVOKED", "SCHEMA_CHANGED"},
    "status": {"PENDING", "PARTIALLY_APPROVED", "APPROVED", "REJECTED", "EXPIRED", "CONSUMED", "CANCELLED",
               "OPEN", "INVESTIGATING", "MITIGATED", "RESOLVED"},
    "mechanism": {"session", "oidc", "agent_key", "bearer", "unknown"},
    "resource_type": _RESOURCE_TYPES,
}
_SEVERITIES = {"INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL"}
_DECISIONS = {"ALLOW", "DENY", "REQUIRE_APPROVAL"}


def _uuid(value: object) -> UUID | None:
    try:
        return value if isinstance(value, UUID) else UUID(value) if isinstance(value, str) else None
    except (ValueError, TypeError, AttributeError):
        return None


def _metadata(payload: Mapping[str, object]) -> dict[str, int | float | bool | str]:
    safe: dict[str, int | float | bool | str] = {}
    for name, value in payload.items():
        if name in _ID_FIELDS and (identifier := _uuid(value)) is not None:
            safe[name] = str(identifier)
        if name in _NUMBERS and isinstance(value, (float, int)) and not isinstance(value, bool) and 0 <= value <= 1_000_000_000 and math.isfinite(value):
            safe[name] = value
        if name in _FLAGS and isinstance(value, bool):
            safe[name] = value
        if name in _ENUMS and isinstance(value, str) and value in _ENUMS[name]:
            safe[name] = value
    return safe


async def _lock_chain(db: AsyncSession, tenant_id: UUID | None) -> None:
    if tenant_id is not None:
        await lock_policy_tenant(db, tenant_id)
    elif db.get_bind().dialect.name == "postgresql":
        await db.execute(select(func.set_config("app.audit_unscoped", "on", True)))
        await db.execute(select(func.pg_advisory_xact_lock(761180112)))
    else:
        await db.execute(insert(AuditUnscopedLock).values(id=1).on_conflict_do_nothing())


def to_record(row: AuditLog | SystemAuditLog) -> AuditRecord:
    return AuditRecord.model_validate(dict(
        event_id=row.id, tenant_id=row.tenant_id if isinstance(row, AuditLog) else None,
        actor_id=row.actor_id, agent_id=row.agent_id,
        execution_id=row.execution_id, trace_id=row.trace_id, event_type=row.action, timestamp=row.created_at,
        severity=row.severity, risk_score=row.risk_score, decision=row.decision, policy_version=row.policy_version,
        metadata=row.sanitized_metadata or {}, sequence=row.sequence,
        previous_hash=row.previous_record_hash, record_hash=row.record_signature,
    ))


async def record_audit_evidence(
    db: AsyncSession, *, tenant_id: UUID | None, actor_id: str, actor_type: str,
    action: str, target_resource: str, payload: Mapping[str, Any], agent_id: UUID | None = None,
    execution_id: UUID | None = None, severity: str | None = None,
    risk_score: float | None = None, decision: str | None = None, policy_version: str | None = None,
) -> AuditRecord:
    await _lock_chain(db, tenant_id)
    await db.flush()
    kind, _, identifier = target_resource.partition(":")
    target_id = _uuid(identifier)
    if target_id is not None and kind in _RESOURCE_TYPES:
        payload = {**payload, "resource_id": target_id, "resource_type": kind}
    if execution_id is None:
        execution_id = target_id if kind == "execution" else _uuid(payload.get("execution_id"))
    if agent_id is None:
        agent_id = target_id if kind == "agent" else _uuid(payload.get("agent_id"))
    if execution_id is not None and tenant_id is not None:
        execution = await db.scalar(select(Execution).where(Execution.tenant_id == tenant_id, Execution.id == execution_id))
        if execution is not None:
            agent_id = agent_id or execution.agent_id
            risk_score = risk_score if risk_score is not None else execution.risk_score
            decision = decision or execution.decision
            policy_version = policy_version or execution.policy_version
            severity = severity or (execution.execution_metadata or {}).get("risk_severity")
            payload = {"tool_id": execution.tool_id, **payload}
    if risk_score is None:
        risk_score = payload.get("risk_score")
    if not isinstance(risk_score, (float, int)) or isinstance(risk_score, bool) or not 0 <= risk_score <= 100:
        risk_score = None
    decision = decision or payload.get("decision")
    policy_version = policy_version or payload.get("policy_version")
    ledger: type[SystemAuditLog] | type[AuditLog] = SystemAuditLog if tenant_id is None else AuditLog
    if tenant_id is None:
        sequence_column = cast(InstrumentedAttribute[int | None], SystemAuditLog.sequence)
        digest_column = SystemAuditLog.record_signature
    else:
        sequence_column, digest_column = AuditLog.sequence, AuditLog.record_signature
    head = select(sequence_column, digest_column).where(sequence_column.is_not(None))
    if tenant_id is not None:
        head = head.where(AuditLog.tenant_id == tenant_id)
    prior = (await db.execute(head.order_by(sequence_column.desc()).limit(1))).one_or_none()
    previous_hash = prior[1] if prior else GENESIS
    if prior and prior[0] is None:
        raise ValueError("Invalid audit sequence")
    sequence = (prior[0] or 0) + 1 if prior else 1
    clean_actor = _uuid(actor_id.removeprefix("agent-credential:"))
    if clean_actor:
        actor_id = f"agent-credential:{clean_actor}" if actor_id.startswith("agent-credential:") else str(clean_actor)
    else:
        actor_id = "system" if actor_type == "SYSTEM" else "anonymous"
    event = AuditEnvelope(
        event_id=uuid4(), tenant_id=tenant_id, actor_id=actor_id, agent_id=agent_id, execution_id=execution_id,
        trace_id=trace_id_ctx.get() or uuid4().hex, event_type=action if _EVENT_TYPE.fullmatch(action) else "AUDIT_EVENT",
        timestamp=datetime.now(timezone.utc), severity=cast(Severity, severity) if severity in _SEVERITIES else "INFO",
        risk_score=risk_score, decision=cast(Decision, decision) if isinstance(decision, str) and decision in _DECISIONS else None,
        policy_version=policy_version if isinstance(policy_version, str) and _VERSION.fullmatch(policy_version) else None,
        metadata=_metadata(payload), sequence=sequence,
    )
    digest = hash_record(event, previous_hash)
    stored = ledger(id=event.event_id, actor_id=actor_id,
                 actor_type=actor_type if actor_type in {"USER", "AGENT", "SYSTEM"} else "SYSTEM", action=event.event_type,
                 target_resource=f"{kind}:{target_id}" if target_id and kind in _RESOURCE_TYPES else "system",
                 payload_hash=hashlib.sha256(canonical_json(event.metadata).encode()).hexdigest(),
                 previous_record_hash=previous_hash, record_signature=digest, created_at=event.timestamp,
                 sequence=sequence, agent_id=event.agent_id, execution_id=event.execution_id, trace_id=event.trace_id,
                 severity=event.severity, risk_score=event.risk_score, decision=event.decision,
                 policy_version=event.policy_version, sanitized_metadata=event.metadata)
    pending: SystemAuditOutbox | OutboxEvent
    if tenant_id is None:
        pending = SystemAuditOutbox(id=event.event_id, event_type=event.event_type, sequence=sequence)
    else:
        cast(AuditLog, stored).tenant_id = tenant_id
        pending = OutboxEvent(id=event.event_id, tenant_id=tenant_id, aggregate_type="SECURITY_EVENT",
                              aggregate_id=str(event.event_id), event_type=event.event_type, payload={"sequence": sequence})
    db.add_all([stored, pending])
    if tenant_id is not None:
        await stage_security_alert(db, event)
    if event.event_type.startswith("SECURITY_DETECTION"):
        metrics.threat(event.severity)
    if event.decision == "DENY":
        if event.event_type in {"EXECUTION_EVALUATED_DENY", "EXECUTION_BLOCKED_ON_REVALIDATION", "MODEL_DISPATCH_DENIED"}:
            metrics.blocked("authorization")
        elif event.event_type != "SECURITY_DETECTION_EXECUTION" and event.event_type.startswith("SECURITY_DETECTION"):
            metrics.blocked("inspection")
    return AuditRecord(**event.model_dump(), previous_hash=previous_hash, record_hash=digest)
