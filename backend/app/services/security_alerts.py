"""Stage a grouped in-app alert in the evidence transaction."""

from datetime import timedelta
from hashlib import sha256

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.intelligence import AlertSetting, SecurityAlert
from app.observability.contracts import AuditEnvelope, Severity

SEVERITY_ORDER = {"INFO": 0, "LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}
DEFAULT_MINIMUM_SEVERITY: Severity = "HIGH"
DEFAULT_GROUP_MINUTES = 15
POLICY_VIOLATION_EVENTS = {"EXECUTION_EVALUATED_DENY", "EXECUTION_BLOCKED_ON_REVALIDATION"}


async def stage_security_alert(db: AsyncSession, event: AuditEnvelope) -> None:
    if not (
        event.event_type.startswith("SECURITY_DETECTION")
        or event.event_type == "BEHAVIOR_DEVIATION"
        or (event.event_type in POLICY_VIOLATION_EVENTS and event.metadata.get("policy_violation") is True)
    ):
        return
    setting = await db.get(AlertSetting, event.tenant_id)
    minimum = setting.minimum_severity if setting else DEFAULT_MINIMUM_SEVERITY
    minutes = setting.group_minutes if setting else DEFAULT_GROUP_MINUTES
    if SEVERITY_ORDER[event.severity] < SEVERITY_ORDER[minimum]:
        return
    await db.flush()
    fingerprint = sha256(f"{event.event_type}|{event.severity}|{event.agent_id}".encode()).hexdigest()
    existing = await db.scalar(select(SecurityAlert).where(
        SecurityAlert.tenant_id == event.tenant_id, SecurityAlert.fingerprint == fingerprint,
        SecurityAlert.created_at > event.timestamp - timedelta(minutes=minutes),
        SecurityAlert.acknowledged_at.is_(None),
    ).order_by(SecurityAlert.created_at.desc(), SecurityAlert.id.desc()).limit(1))
    if existing:
        existing.last_event_id = event.event_id
        existing.last_event_at = event.timestamp
        existing.count += 1
        existing.updated_at = event.timestamp
    else:
        db.add(SecurityAlert(
            tenant_id=event.tenant_id, fingerprint=fingerprint, event_type=event.event_type,
            severity=event.severity, agent_id=event.agent_id, count=1,
            first_event_id=event.event_id, last_event_id=event.event_id,
            last_event_at=event.timestamp, created_at=event.timestamp, updated_at=event.timestamp,
        ))
