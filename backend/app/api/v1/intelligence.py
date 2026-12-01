"""Evidence-backed intelligence, alert triage and behavioral assessment routes."""

from datetime import datetime, timedelta, timezone
from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Query, Response
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.auth.dependencies import (
    get_current_user_and_tenant,
    require_permissions,
    verify_csrf_token,
)
from app.auth.roles import get_permissions_for_role
from app.core.database import bind_tenant_context, get_db
from app.models.agent import Agent
from app.models.intelligence import (
    AlertSetting,
    BehaviorAssessment,
    BehaviorBaseline,
    ModelEvaluation,
    SecurityAlert,
)
from app.models.tenant import Membership, Role, Tenant, User
from app.observability.audit import record_audit_evidence
from app.observability.contracts import Severity
from app.schemas.intelligence import (
    AlertSettings,
    ApproveWebhookDelivery,
    AssessmentView,
    BaselineView,
    IntelligenceMetrics,
    ModelEvaluationCreate,
    ModelEvaluationMetric,
    ReportFormat,
    SecurityAlertPage,
    SecurityAlertView,
)
from app.security.policies.engine import lock_policy_tenant
from app.services.alert_webhooks import approved_endpoint, deliver_alert
from app.services.behavior_baselines import (
    ALGORITHM_VERSION,
    TRAINING_DAYS,
    closed_hour,
    compare,
    execution_sample,
    summarize,
    utc,
)
from app.services.intelligence_analytics import evaluation_metric, load_intelligence_metrics
from app.services.report_exports import report_content, report_response
from app.services.security_alerts import DEFAULT_GROUP_MINUTES, DEFAULT_MINIMUM_SEVERITY

router = APIRouter(prefix="/intelligence", tags=["Security intelligence"])
Auth = Annotated[tuple[User, Tenant, Membership], Depends(get_current_user_and_tenant)]
Db = Annotated[AsyncSession, Depends(get_db)]
_read = Depends(require_permissions("audit:read"))
_csrf = Depends(verify_csrf_token)
_manage = Depends(require_permissions("audit:read", "incidents:write"))
_settings = Depends(require_permissions("audit:read", "tenant:write"))
_behavior_read = Depends(require_permissions("audit:read", "agents:read"))
_behavior_write = Depends(require_permissions("audit:read", "agents:read", "incidents:write"))


async def _audit(db: AsyncSession, auth: Auth, action: str, target: str, *, payload: dict[str, object] | None=None, agent_id: UUID | None=None, severity: str | None=None) -> None:
    await record_audit_evidence(
        db, tenant_id=auth[1].id, actor_id=str(auth[0].id), actor_type="USER",
        action=action, target_resource=target, payload=payload or {}, agent_id=agent_id, severity=severity,
    )


async def _metrics(db: AsyncSession, auth: Auth, hours: int) -> IntelligenceMetrics:
    user, tenant, membership = auth
    role = await db.get(Role, membership.role_id) if membership.role_id else None
    permissions = get_permissions_for_role(role.name) if role and role.tenant_id in (None, tenant.id) else set()
    return await load_intelligence_metrics(
        db, tenant.id, hours, read_agents=user.is_superuser or "agents:read" in permissions,
        read_approvals=user.is_superuser or "approvals:read" in permissions,
        read_policies=user.is_superuser or "policies:read" in permissions,
    )


@router.get("/analytics", dependencies=[_read])
async def analytics(response: Response, auth: Auth, db: Db, hours: int = Query(24, ge=1, le=720)) -> IntelligenceMetrics:
    response.headers["Cache-Control"] = "no-store"
    return await _metrics(db, auth, hours)


@router.get("/analytics/export", response_class=Response, responses=report_content(IntelligenceMetrics),
            dependencies=[Depends(require_permissions("audit:read", "audit:export"))])
async def export_analytics(format: ReportFormat, auth: Auth, db: Db, hours: int = Query(24, ge=1, le=720)) -> Response:
    metrics = await _metrics(db, auth, hours)
    rows = [
        ("executions", "monitored", metrics.monitored_executions, None, None),
        ("executions", "allowed", metrics.allowed_executions, None, None),
        ("executions", "blocked", metrics.blocked_executions, None, None),
        ("executions", "redacted", metrics.redacted_executions, None, None),
        ("dlp", "redacted_scans", metrics.redacted_dlp_scans, None, None),
        ("detections", "total", metrics.detections, None, None),
        ("detections", "mean_scan_latency_ms", metrics.mean_scan_latency_ms, None, None),
        ("approvals", "reviewed", metrics.reviewed_approvals, None, None),
        ("approvals", "mean_turnaround_ms", metrics.mean_approval_turnaround_ms, None, None),
    ]
    for group, values in (
        ("threat_category", metrics.threat_categories), ("risk_distribution", metrics.risk_distribution),
        ("policy", metrics.triggered_policies), ("policy_rule", metrics.policy_rule_matches),
        ("agent", metrics.agent_ranks), ("tool", metrics.tools),
    ):
        rows.extend((group, item.key, item.count, getattr(item, "blocked", None), getattr(item, "average_risk", None))
                    for item in values or [])
    rows.extend(("detection_day", str(item.day), item.count, None, None) for item in metrics.detections_by_day)
    for item in metrics.model_evaluations:
        for key in ("true_positive", "false_positive", "true_negative", "false_negative",
                    "precision", "recall", "false_positive_rate"):
            rows.append(("model_evaluation", f"{item.model_version}/{item.dataset_sha256}/{key}", getattr(item, key), None, None))
    result = report_response(
        "security-analytics", format, metrics.model_dump(mode="json"),
        ("start", "end", "group", "metric", "value", "blocked", "average_risk"),
        ((metrics.start.isoformat(), metrics.end.isoformat(), *row) for row in rows),
    )
    await _audit(db, auth, "SECURITY_ANALYTICS_EXPORTED", f"tenant:{auth[1].id}", payload={"count": len(rows)})
    await db.commit()
    return result


@router.post("/model-evaluations", status_code=201, dependencies=[_csrf, _settings])
async def record_evaluation(payload: ModelEvaluationCreate, auth: Auth, db: Db) -> ModelEvaluationMetric:
    tenant_id = auth[1].id
    await lock_policy_tenant(db, tenant_id)
    if await db.scalar(select(ModelEvaluation.id).where(
        ModelEvaluation.tenant_id == tenant_id, ModelEvaluation.model_version == payload.model_version,
        ModelEvaluation.dataset_sha256 == payload.dataset_sha256,
    )):
        raise HTTPException(409, "This model and dataset evaluation is already recorded")
    row = ModelEvaluation(tenant_id=tenant_id, **payload.model_dump())
    db.add(row)
    await db.flush()
    await _audit(db, auth, "MODEL_EVALUATION_RECORDED", f"evaluation:{row.id}")
    result = evaluation_metric(row)
    await db.commit()
    return result


@router.get("/alerts", dependencies=[_read])
async def list_alerts(response: Response, auth: Auth, db: Db, page: int = Query(1, ge=1, le=100),
                      severity: Severity | None = None, acknowledged: bool | None = None) -> SecurityAlertPage:
    response.headers["Cache-Control"] = "no-store"
    statement = select(SecurityAlert).where(SecurityAlert.tenant_id == auth[1].id)
    if severity:
        statement = statement.where(SecurityAlert.severity == severity)
    if acknowledged is not None:
        statement = statement.where(SecurityAlert.acknowledged_at.is_not(None) if acknowledged
                                    else SecurityAlert.acknowledged_at.is_(None))
    rows = (await db.scalars(statement.order_by(SecurityAlert.updated_at.desc(), SecurityAlert.id.desc())
                            .offset((page - 1) * 20).limit(21))).all()
    return SecurityAlertPage(items=[SecurityAlertView.model_validate(row) for row in rows[:20]], has_more=len(rows) > 20,
                             webhook_available=approved_endpoint(auth[1].id) is not None)


@router.post("/alerts/{alert_id}/acknowledge", dependencies=[_csrf, _manage])
async def acknowledge_alert(alert_id: UUID, auth: Auth, db: Db) -> SecurityAlertView:
    user, tenant, _ = auth
    await lock_policy_tenant(db, tenant.id)
    row = await db.scalar(select(SecurityAlert).where(SecurityAlert.tenant_id == tenant.id, SecurityAlert.id == alert_id))
    if row is None:
        raise HTTPException(404, "Alert not found")
    if row.acknowledged_at is None:
        row.acknowledged_at, row.acknowledged_by = datetime.now(timezone.utc), user.id
        await _audit(db, auth, "SECURITY_ALERT_ACKNOWLEDGED", f"alert:{row.id}", payload={"count": row.count})
    result = SecurityAlertView.model_validate(row)
    await db.commit()
    return result


@router.post("/alerts/{alert_id}/deliver", dependencies=[
    _csrf, Depends(require_permissions("audit:read", "tenant:write", "approvals:action")),
])
async def deliver_webhook(alert_id: UUID, payload: ApproveWebhookDelivery, auth: Auth, db: Db) -> SecurityAlertView:
    tenant_id = auth[1].id
    endpoint = approved_endpoint(tenant_id)
    if endpoint is None:
        raise HTTPException(409, "No approved alert webhook is configured for this workspace")
    await lock_policy_tenant(db, tenant_id)
    row = await db.scalar(select(SecurityAlert).where(SecurityAlert.tenant_id == tenant_id, SecurityAlert.id == alert_id))
    if row is None:
        raise HTTPException(404, "Alert not found")
    if row.webhook_status is not None:
        raise HTTPException(409, "This alert already has a delivery attempt")
    row.webhook_status = "SENDING"
    await _audit(db, auth, "SECURITY_ALERT_WEBHOOK_APPROVED", f"alert:{row.id}", payload={"count": row.count})
    await db.commit()
    try:
        delivered = await deliver_alert(endpoint, row)
    except Exception:
        # Network and transport exceptions can include the configured endpoint.
        delivered = False
    await bind_tenant_context(db, str(tenant_id))
    await lock_policy_tenant(db, tenant_id)
    row.webhook_status = "DELIVERED" if delivered else "UNCONFIRMED"
    await _audit(db, auth, "SECURITY_ALERT_WEBHOOK_DELIVERED" if delivered else "SECURITY_ALERT_WEBHOOK_UNCONFIRMED",
                 f"alert:{row.id}")
    result = SecurityAlertView.model_validate(row)
    await db.commit()
    return result


@router.get("/alert-settings", dependencies=[_read])
async def alert_settings(auth: Auth, db: Db) -> AlertSettings:
    row = await db.get(AlertSetting, auth[1].id)
    if row:
        return AlertSettings.model_validate(row)
    return AlertSettings(minimum_severity=DEFAULT_MINIMUM_SEVERITY, group_minutes=DEFAULT_GROUP_MINUTES)


@router.put("/alert-settings", dependencies=[_csrf, _settings])
async def update_alert_settings(payload: AlertSettings, auth: Auth, db: Db) -> AlertSettings:
    tenant_id = auth[1].id
    await lock_policy_tenant(db, tenant_id)
    row = await db.get(AlertSetting, tenant_id)
    if row is None:
        db.add(AlertSetting(tenant_id=tenant_id, **payload.model_dump()))
    else:
        row.minimum_severity, row.group_minutes = payload.minimum_severity, payload.group_minutes
    await _audit(db, auth, "SECURITY_ALERT_SETTINGS_UPDATED", f"tenant:{tenant_id}", payload={"count": payload.group_minutes})
    await db.commit()
    return payload


async def _agent(db: AsyncSession, tenant_id: UUID, agent_id: UUID) -> None:
    if not await db.scalar(select(Agent.id).where(Agent.tenant_id == tenant_id, Agent.id == agent_id)):
        raise HTTPException(404, "Agent not found")


async def _baseline(db: AsyncSession, tenant_id: UUID, agent_id: UUID) -> BehaviorBaseline | None:
    initial = await db.scalars(select(BehaviorBaseline).where(
        BehaviorBaseline.tenant_id == tenant_id, BehaviorBaseline.agent_id == agent_id,
    ).order_by(BehaviorBaseline.version.desc()).limit(1))
    return initial.first()


@router.get("/agents/{agent_id}/baseline", dependencies=[_behavior_read])
async def get_baseline(agent_id: UUID, auth: Auth, db: Db,
                       version: int | None = Query(None, ge=1)) -> BaselineView | None:
    tenant_id = auth[1].id
    await _agent(db, tenant_id, agent_id)
    if version is None:
        row = await _baseline(db, tenant_id, agent_id)
    else:
        row = await db.scalar(select(BehaviorBaseline).where(
            BehaviorBaseline.tenant_id == tenant_id, BehaviorBaseline.agent_id == agent_id,
            BehaviorBaseline.version == version,
        ))
    return BaselineView.model_validate(row) if row else None


@router.post("/agents/{agent_id}/baseline", status_code=201, dependencies=[_csrf, _behavior_write])
async def train_baseline(agent_id: UUID, auth: Auth, db: Db) -> BaselineView:
    tenant_id = auth[1].id
    await lock_policy_tenant(db, tenant_id)
    await _agent(db, tenant_id, agent_id)
    end = closed_hour() - timedelta(hours=1)
    start = end - timedelta(days=TRAINING_DAYS)
    rows = await execution_sample(db, tenant_id, agent_id, start, end)
    latest = await _baseline(db, tenant_id, agent_id)
    record = BehaviorBaseline(
        tenant_id=tenant_id, agent_id=agent_id, version=latest.version + 1 if latest else 1,
        algorithm_version=ALGORITHM_VERSION, start=start, end=end, execution_count=len(rows), statistics=summarize(rows),
    )
    db.add(record)
    await db.flush()
    await _audit(db, auth, "BEHAVIOR_BASELINE_TRAINED", f"baseline:{record.id}",
                 agent_id=agent_id, payload={"count": len(rows), "version_number": record.version})
    result = BaselineView.model_validate(record)
    await db.commit()
    return result


@router.get("/agents/{agent_id}/assessment", dependencies=[_behavior_read])
async def get_assessment(agent_id: UUID, auth: Auth, db: Db) -> AssessmentView | None:
    tenant_id = auth[1].id
    await _agent(db, tenant_id, agent_id)
    baseline = await _baseline(db, tenant_id, agent_id)
    if baseline is None:
        return None
    row = await db.scalar(select(BehaviorAssessment).where(
        BehaviorAssessment.tenant_id == tenant_id, BehaviorAssessment.baseline_id == baseline.id,
    ).order_by(BehaviorAssessment.start.desc()).limit(1))
    return AssessmentView.model_validate(row) if row else None


@router.post("/agents/{agent_id}/assessment", dependencies=[_csrf, _behavior_write])
async def assess_baseline(agent_id: UUID, auth: Auth, db: Db) -> AssessmentView:
    tenant_id = auth[1].id
    await lock_policy_tenant(db, tenant_id)
    await _agent(db, tenant_id, agent_id)
    baseline = await _baseline(db, tenant_id, agent_id)
    if baseline is None or baseline.algorithm_version != ALGORITHM_VERSION:
        raise HTTPException(409, "Train a baseline with the current algorithm before assessment")
    end = closed_hour()
    start = end - timedelta(hours=1)
    if start < utc(baseline.end):
        raise HTTPException(409, "The evaluation hour overlaps the training window")
    previous = await db.scalar(select(BehaviorAssessment).where(
        BehaviorAssessment.tenant_id == tenant_id, BehaviorAssessment.baseline_id == baseline.id,
        BehaviorAssessment.start == start,
    ))
    if previous:
        return AssessmentView.model_validate(previous)
    rows = await execution_sample(db, tenant_id, agent_id, start, end)
    observations = compare(baseline.statistics, rows)
    record = BehaviorAssessment(tenant_id=tenant_id, baseline_id=baseline.id, start=start, end=end,
                                observations=[item.model_dump() for item in observations])
    db.add(record)
    deviations = sum(item.status == "DEVIATION" for item in observations)
    await _audit(db, auth, "BEHAVIOR_DEVIATION" if deviations else "BEHAVIOR_ASSESSED", f"baseline:{baseline.id}",
                 agent_id=agent_id, payload={"count": deviations, "version_number": baseline.version},
                 severity="HIGH" if deviations else "INFO")
    result = AssessmentView.model_validate(record)
    await db.commit()
    return result
