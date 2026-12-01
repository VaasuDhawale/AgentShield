"""Run bounded, tenant-filtered aggregations against persisted security evidence."""

from datetime import datetime
from typing import Any, cast
from uuid import UUID

from sqlalchemy import ColumnElement, Select, SQLColumnExpression, case, func, or_, select, true
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import InstrumentedAttribute

from app.models.dlp import DLPEvent
from app.models.execution import Approval, Execution, SecurityScan
from app.models.intelligence import ModelEvaluation
from app.models.risk import RiskEvent
from app.schemas.intelligence import (
    CountMetric,
    ExecutionMetric,
    IntelligenceMetrics,
    ModelEvaluationMetric,
)
from app.services.console_metrics import load_console_metrics

_RANK_LIMIT = 20


def evaluation_metric(row: ModelEvaluation) -> ModelEvaluationMetric:
    positive = row.true_positive + row.false_negative
    negative = row.true_negative + row.false_positive
    flagged = row.true_positive + row.false_positive
    return ModelEvaluationMetric(
        id=row.id, created_at=row.created_at, model_version=row.model_version, dataset_sha256=row.dataset_sha256,
        true_positive=row.true_positive, false_positive=row.false_positive,
        true_negative=row.true_negative, false_negative=row.false_negative,
        precision=row.true_positive / flagged if flagged else None,
        recall=row.true_positive / positive if positive else None,
        false_positive_rate=row.false_positive / negative if negative else None,
    )


def category_counts(postgres: bool, model: type[SecurityScan] | type[RiskEvent], column: SQLColumnExpression[Any], filters: tuple[ColumnElement[bool], ...]) -> Select[tuple[Any, int]]:
    entries = (
        func.jsonb_array_elements_text(column).table_valued("value").render_derived()
        if postgres else func.json_each(column).table_valued("value")
    )
    count = func.count(func.distinct(model.id))
    return select(entries.c.value, count).select_from(model).join(entries, true()).where(
        *filters, entries.c.value.is_not(None),
    ).group_by(entries.c.value).order_by(count.desc(), entries.c.value).limit(_RANK_LIMIT)


async def _execution_ranks(db: AsyncSession, key: SQLColumnExpression[Any], filters: tuple[ColumnElement[bool], ...], ordering: str) -> list[ExecutionMetric]:
    count = func.count(Execution.id)
    blocked = func.count(Execution.id).filter(Execution.status == "BLOCKED")
    risk = func.avg(Execution.risk_score)
    rows = (await db.execute(select(key, count, blocked, risk).where(
        *filters, key.is_not(None),
    ).group_by(key).order_by((risk if ordering == "risk" else count).desc(), key).limit(_RANK_LIMIT))).all()
    return [ExecutionMetric(key=str(value), count=total, blocked=denied, average_risk=score)
            for value, total, denied, score in rows]


async def load_intelligence_metrics(
    db: AsyncSession, tenant_id: UUID, hours: int, *,
    read_agents: bool, read_approvals: bool, read_policies: bool,
) -> IntelligenceMetrics:
    summary = await load_console_metrics(db, tenant_id, hours, read_agents=read_agents, read_approvals=read_approvals)
    postgres = db.get_bind().dialect.name == "postgresql"

    def window(model: type[Execution] | type[DLPEvent] | type[SecurityScan] | type[RiskEvent] | type[Approval] | type[ModelEvaluation], timestamp: SQLColumnExpression[Any] | None=None) -> tuple[ColumnElement[bool], ...]:
        created_at = cast(InstrumentedAttribute[datetime], model.created_at) if timestamp is None else timestamp
        tenant_column = cast(InstrumentedAttribute[UUID], model.tenant_id)
        return tenant_column == tenant_id, created_at >= summary.start, created_at < summary.end

    execution_window = window(Execution)
    allowed, redacted = (await db.execute(select(
        func.count(Execution.id).filter(
            or_(Execution.decision == "ALLOW", Execution.status.in_(("RUNNING", "COMPLETED", "FAILED"))),
            Execution.status != "BLOCKED",
        ),
        func.count(Execution.id).filter(Execution.execution_metadata["result_redacted"].as_boolean().is_(True)),
    ).where(*execution_window))).one()
    redacted_dlp_scans = await db.scalar(select(func.count(func.distinct(DLPEvent.scan_id))).where(
        *window(DLPEvent), DLPEvent.action_taken == "REDACT",
    ))
    bucket = case(
        (Execution.risk_score < 25, "0–<25"), (Execution.risk_score < 50, "25–<50"),
        (Execution.risk_score < 75, "50–<75"), else_="75–100",
    )
    risk_rows = dict((await db.execute(select(bucket, func.count()).where(*execution_window).group_by(bucket))).tuples().all())
    categories = (await db.execute(category_counts(
        postgres, SecurityScan, SecurityScan.threat_categories, window(SecurityScan),
    ))).all()
    agent_ranks = await _execution_ranks(db, Execution.agent_id, execution_window, "risk") if read_agents else None
    tool_ranks = await _execution_ranks(db, Execution.tool_id, execution_window, "volume") if read_agents else None
    rule_matches = None
    triggered_policies = None
    if read_policies:
        rows = (await db.execute(category_counts(postgres, RiskEvent, RiskEvent.matched_rules, window(RiskEvent)))).all()
        rule_matches = [CountMetric(key=key, count=count) for key, count in rows if key != "CAPABILITY_CHECK_FAILED"]
        rows = (await db.execute(category_counts(
            postgres, RiskEvent, RiskEvent.matched_policy_ids, window(RiskEvent),
        ))).all()
        triggered_policies = [CountMetric(key=key, count=count) for key, count in rows]
    turnaround = reviewed = None
    if read_approvals:
        interval = (
            func.extract("epoch", Approval.resolved_at - Approval.created_at) * 1000
            if postgres else (func.julianday(Approval.resolved_at) - func.julianday(Approval.created_at)) * 86_400_000
        )
        reviewed, turnaround = (await db.execute(select(func.count(Approval.id), func.avg(interval)).where(
            *window(Approval, Approval.resolved_at), Approval.resolved_at >= Approval.created_at,
            Approval.reviewer_user_id.is_not(None), Approval.status.in_(("APPROVED", "REJECTED", "CONSUMED")),
        ))).one()
    evaluations = (await db.scalars(select(ModelEvaluation).where(*window(ModelEvaluation)).order_by(
        ModelEvaluation.created_at.desc(), ModelEvaluation.id,
    ).limit(_RANK_LIMIT))).all()
    return IntelligenceMetrics(
        **summary.model_dump(),
        allowed_executions=allowed, redacted_executions=redacted, redacted_dlp_scans=redacted_dlp_scans or 0,
        threat_categories=[CountMetric(key=key, count=count) for key, count in categories],
        risk_distribution=[CountMetric(key=key, count=risk_rows.get(key, 0))
                           for key in ("0–<25", "25–<50", "50–<75", "75–100")],
        agent_ranks=agent_ranks, tools=tool_ranks, policy_rule_matches=rule_matches, triggered_policies=triggered_policies,
        mean_approval_turnaround_ms=turnaround, reviewed_approvals=reviewed,
        model_evaluations=[evaluation_metric(row) for row in evaluations],
    )
