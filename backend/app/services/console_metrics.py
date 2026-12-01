"""Aggregate persisted tenant executions and security evidence over bounded periods."""

from datetime import date, datetime, timedelta, timezone
from typing import cast
from uuid import UUID

from sqlalchemy import case, func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.agent import Agent
from app.models.audit import AuditLog
from app.models.execution import Approval, Execution, SecurityScan
from app.observability.contracts import Severity
from app.schemas.console import ConsoleMetrics, DetectionDay
from app.schemas.risk_policy import EnforcementDecision


async def load_console_metrics(
    db: AsyncSession, tenant_id: UUID, hours: int, *, read_agents: bool, read_approvals: bool,
) -> ConsoleMetrics:
    end = datetime.now(timezone.utc)
    start = end - timedelta(hours=hours)
    execution_window = (Execution.tenant_id == tenant_id, Execution.created_at >= start, Execution.created_at < end)
    execution_count, blocked, average_risk, policies = (await db.execute(select(
        func.count(Execution.id), func.sum(case((Execution.status == "BLOCKED", 1), else_=0)),
        func.avg(Execution.risk_score), func.count(func.distinct(Execution.policy_version)),
    ).where(*execution_window))).one()
    decisions = {EnforcementDecision(key): count for key, count in (await db.execute(select(Execution.decision, func.count()).where(*execution_window)
                                        .group_by(Execution.decision))).tuples().all()}

    timestamp = AuditLog.created_at
    day = func.date(func.timezone("UTC", timestamp)) if db.get_bind().dialect.name == "postgresql" else func.date(timestamp)
    threat_rows = (await db.execute(select(day, AuditLog.severity, AuditLog.action, func.count()).where(
        AuditLog.tenant_id == tenant_id, AuditLog.sequence.is_not(None),
        timestamp >= start, timestamp < end, AuditLog.action.startswith("SECURITY_DETECTION", autoescape=True),
    ).group_by(day, AuditLog.severity, AuditLog.action))).all()
    dates: dict[date, int] = {}
    severities: dict[Severity, int] = {}
    sources: dict[str, int] = {}
    for day_value, severity, source, count in threat_rows:
        dates[day_value] = dates.get(day_value, 0) + count
        known_severity = cast(Severity, severity)
        severities[known_severity] = severities.get(known_severity, 0) + count
        sources[source] = sources.get(source, 0) + count

    agents = None
    if read_agents:
        agents = await db.scalar(select(func.count()).select_from(Agent).where(
            Agent.tenant_id == tenant_id, Agent.status == "ACTIVE", Agent.is_active.is_(True),
        ))
    approvals = None
    if read_approvals:
        approvals = await db.scalar(select(func.count()).select_from(Approval).where(
            Approval.tenant_id == tenant_id, Approval.status.in_(("PENDING", "PARTIALLY_APPROVED")), Approval.expires_at > end,
        ))
    mean_latency = await db.scalar(select(func.avg(SecurityScan.processing_time_ms)).where(
        SecurityScan.tenant_id == tenant_id, SecurityScan.created_at >= start, SecurityScan.created_at < end,
    ))
    return ConsoleMetrics(
        start=start, end=end, active_agents=agents, monitored_executions=execution_count, blocked_executions=blocked or 0,
        pending_approvals=approvals, average_risk_score=average_risk, detections=sum(sources.values()),
        detections_by_day=[DetectionDay(day=value, count=count) for value, count in sorted(dates.items())],
        detections_by_severity=severities, detections_by_source=sources, execution_decisions=decisions,
        policy_versions=policies, mean_scan_latency_ms=mean_latency,
    )
