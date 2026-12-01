"""Human-in-the-Loop (HITL) Approval Service — Phase 8.

Implements:
  - Deterministic canonical serialization + SHA-256 digest binding
  - Exact action binding across tenant_id, agent_id, requesting_principal,
    tool_id, tool_version, canonical_arguments, destination, policy_version,
    execution_id, expiry, and single-use nonce
  - Separation of duties (requesting principal cannot approve own request)
  - Optional dual approval (2 distinct approvers required)
  - Expiry enforcement & emergency cancellation
  - Real-time OutboxEvent notifications
  - Atomic single-use consumption in a DB transaction
"""

from __future__ import annotations

import hashlib
import hmac
import json
import secrets
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, Optional

from cryptography.exceptions import InvalidTag
from sqlalchemy import func, select, update
from sqlalchemy.ext.asyncio import AsyncSession

from app.auth.crypto import decrypt_integration_credential, encrypt_integration_credential
from app.auth.roles import get_permissions_for_role
from app.models.audit import OutboxEvent
from app.models.execution import Approval, Execution
from app.models.tenant import Membership, Role, Tenant, User
from app.observability.audit import record_audit_evidence
from app.observability.telemetry import metrics, observed
from app.schemas.dlp import DLPAction, DLPScanStatus
from app.security.dlp.actions import redact_text
from app.security.dlp.engine import run_dlp_scan
from app.security.dlp.policies import get_default_policy_rules
from app.security.policies.engine import lock_policy_tenant

_OPEN_STATES = ("PENDING", "PARTIALLY_APPROVED", "APPROVED")
_REVIEWABLE_STATES = ("PENDING", "PARTIALLY_APPROVED")


def canonicalize_json(data: Dict[str, Any]) -> str:
    """Deterministic canonical JSON serialization (sorted keys, compact separators)."""
    return json.dumps(data, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False)


def compute_action_digest(
    *,
    tenant_id: uuid.UUID,
    agent_id: uuid.UUID,
    requesting_principal: str,
    tool_id: uuid.UUID,
    tool_version: str,
    canonical_arguments: Dict[str, Any],
    destination: Optional[str],
    policy_version: str,
    execution_id: uuid.UUID,
    expires_at: Optional[datetime],
    nonce: str,
) -> str:
    """Compute SHA-256 digest binding all security-critical execution parameters."""
    exp_iso = (
        _ensure_utc(expires_at).isoformat()
        if expires_at is not None
        else ""
    )
    payload = {
        "tenant_id": str(tenant_id),
        "agent_id": str(agent_id),
        "requesting_principal": requesting_principal,
        "tool_id": str(tool_id),
        "tool_version": tool_version,
        "canonical_arguments": canonical_arguments,
        "destination": destination,
        "policy_version": policy_version,
        "execution_id": str(execution_id),
        "expiry": exp_iso,
        "nonce": nonce,
    }
    return hashlib.sha256(canonicalize_json(payload).encode("utf-8")).hexdigest()


def _ensure_utc(dt: datetime) -> datetime:
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


async def has_approval_permission(
    db: AsyncSession, tenant_id: uuid.UUID, user_id: uuid.UUID, permission: str,
    *, lock: bool = False,
) -> bool:
    query = (
        select(User.is_superuser, Role.name)
        .join(Membership, Membership.user_id == User.id)
        .join(Tenant, Tenant.id == Membership.tenant_id)
        .outerjoin(Role, (Role.id == Membership.role_id)
                   & ((Role.tenant_id == tenant_id) | (Role.tenant_id.is_(None) & Role.is_system.is_(True))))
        .where(User.id == user_id, User.is_active.is_(True), Tenant.status == "ACTIVE",
               Membership.tenant_id == tenant_id, Membership.status == "ACTIVE")
    )
    if lock:
        query = query.with_for_update(of=(User.id, Membership.id))
    result = await db.execute(query)
    row = result.one_or_none()
    return row is not None and (row.is_superuser or permission in get_permissions_for_role(row.name))


async def _approval_event(
    db: AsyncSession, approval: Approval, event_type: str, actor_id: str, actor_type: str,
) -> None:
    details = {
        "approval_id": str(approval.id), "execution_id": str(approval.execution_id),
        "status": approval.status, "required_approvals": approval.required_approvals,
        "approvals_count": len(approval.approver_ids or []),
        "expires_at": _ensure_utc(approval.expires_at).isoformat(),
    }
    created_at = (
        await db.scalar(select(func.clock_timestamp()))
        if db.get_bind().dialect.name == "postgresql" else datetime.now(timezone.utc)
    )
    db.add(OutboxEvent(
        tenant_id=approval.tenant_id, aggregate_type="APPROVAL", aggregate_id=str(approval.id),
        event_type=event_type, payload=details, created_at=created_at,
    ))
    await record_audit_evidence(
        db, tenant_id=approval.tenant_id, actor_id=actor_id, actor_type=actor_type,
        action=event_type, target_resource=f"approval:{approval.id}", payload=details,
        agent_id=approval.agent_id, execution_id=approval.execution_id, risk_score=approval.risk_score,
        policy_version=approval.policy_version,
        decision={"APPROVAL_GRANTED": "ALLOW", "APPROVAL_REJECTED": "DENY", "APPROVAL_EXPIRED": "DENY",
                  "APPROVAL_EMERGENCY_CANCELLED": "DENY", "APPROVAL_REQUESTED": "REQUIRE_APPROVAL"}.get(event_type),
    )
    if event_type in {"APPROVAL_GRANTED", "APPROVAL_REJECTED", "APPROVAL_EXPIRED", "APPROVAL_EMERGENCY_CANCELLED"}:
        metrics.observe("approval_latency_seconds", (datetime.now(timezone.utc) - _ensure_utc(approval.created_at)).total_seconds())


async def create_approval_request(
    db: AsyncSession,
    *,
    tenant_id: uuid.UUID,
    execution_id: uuid.UUID,
    agent_id: uuid.UUID,
    tool_id: uuid.UUID,
    requesting_principal: str,
    tool_version: str,
    canonical_arguments: Dict[str, Any],
    destination: Optional[str],
    policy_version: str,
    risk_score: float,
    required_approvals: int = 1,
    ttl_seconds: int = 300,
    argument_preview: Optional[dict[str, Any]] = None,
    destination_preview: Optional[str] = None,
) -> Approval:
    """Create a cryptographically bound Approval record and emit an OutboxEvent."""
    now = datetime.now(timezone.utc)
    expires_at = now + timedelta(seconds=ttl_seconds)
    nonce = secrets.token_hex(16)

    digest = compute_action_digest(
        tenant_id=tenant_id,
        agent_id=agent_id,
        requesting_principal=requesting_principal,
        tool_id=tool_id,
        tool_version=tool_version,
        canonical_arguments=canonical_arguments,
        destination=destination,
        policy_version=policy_version,
        execution_id=execution_id,
        expires_at=expires_at,
        nonce=nonce,
    )

    approval = Approval(
        tenant_id=tenant_id,
        execution_id=execution_id,
        agent_id=agent_id,
        tool_id=tool_id,
        requested_arguments={"encrypted_preview": encrypt_integration_credential(
            canonicalize_json(argument_preview or {}),
            associated_data=f"agentshield:approval-preview:{tenant_id}:{execution_id}".encode(),
        )},
        requesting_principal=requesting_principal,
        tool_version=tool_version,
        destination=destination_preview,
        policy_version=policy_version,
        action_digest=digest,
        nonce=nonce,
        required_approvals=required_approvals,
        approver_ids=[],
        status="PENDING",
        risk_score=risk_score,
        expires_at=expires_at,
    )
    db.add(approval)
    await db.flush()

    await _approval_event(db, approval, "APPROVAL_REQUESTED", requesting_principal, "AGENT")
    return approval


def approval_review_preview(approval: Approval) -> dict[str, Any]:
    try:
        preview = json.loads(decrypt_integration_credential(
            approval.requested_arguments["encrypted_preview"],
            associated_data=f"agentshield:approval-preview:{approval.tenant_id}:{approval.execution_id}".encode(),
        ))
        if isinstance(preview, dict):
            return preview
    except (KeyError, ValueError, TypeError, InvalidTag):
        pass
    return {"preview": "Inspection preview unavailable"}


@observed("approval.approve")
async def approve_request(
    db: AsyncSession,
    *,
    tenant_id: uuid.UUID,
    approval_id: uuid.UUID,
    approver_user_id: uuid.UUID,
) -> Approval:
    """Approve an active HITL request with separation-of-duties and dual-approval support."""
    approval = await _locked_approval(db, tenant_id, approval_id)
    if not await has_approval_permission(db, tenant_id, approver_user_id, "approvals:action"):
        raise PermissionError("Approval permission required")
    if str(approver_user_id) == approval.requesting_principal:
        raise PermissionError("Separation of duties violation: requester cannot approve own action")

    existing_approvers = list(approval.approver_ids or [])
    if str(approver_user_id) in existing_approvers:
        raise PermissionError("Duplicate approval: same approver cannot approve twice")
    await _require_reviewable(db, approval, _REVIEWABLE_STATES)

    existing_approvers.append(str(approver_user_id))
    approval.approver_ids = existing_approvers
    approval.reviewer_user_id = approver_user_id

    if len(existing_approvers) >= approval.required_approvals:
        approval.status = "APPROVED"
        approval.resolved_at = datetime.now(timezone.utc)
        event_type = "APPROVAL_GRANTED"
    else:
        approval.status = "PARTIALLY_APPROVED"
        event_type = "APPROVAL_PARTIALLY_GRANTED"

    await _approval_event(db, approval, event_type, str(approver_user_id), "USER")
    await db.commit()
    return approval


@observed("approval.reject")
async def reject_request(
    db: AsyncSession,
    *,
    tenant_id: uuid.UUID,
    approval_id: uuid.UUID,
    reviewer_user_id: uuid.UUID,
    reason: Optional[str] = None,
) -> Approval:
    """Reject a pending/partially-approved HITL request and block its execution."""
    approval = await _locked_approval(db, tenant_id, approval_id)
    if not await has_approval_permission(db, tenant_id, reviewer_user_id, "approvals:action"):
        raise PermissionError("Approval permission required")
    await _require_reviewable(db, approval, _REVIEWABLE_STATES)
    await _close_approval(db, approval, "REJECTED", reviewer_user_id, reason)
    await db.commit()
    return approval


@observed("approval.cancel")
async def emergency_cancel_approval(
    db: AsyncSession,
    *,
    tenant_id: uuid.UUID,
    approval_id: uuid.UUID,
    actor_user_id: uuid.UUID,
    reason: str = "Emergency cancellation",
) -> Approval:
    """Emergency-cancel an approval (even if APPROVED but not yet CONSUMED)."""
    approval = await _locked_approval(db, tenant_id, approval_id)
    if not await has_approval_permission(db, tenant_id, actor_user_id, "approvals:action"):
        raise PermissionError("Approval permission required")
    await _require_reviewable(db, approval, _OPEN_STATES)
    await _close_approval(db, approval, "CANCELLED", actor_user_id, reason)
    await db.commit()
    return approval


async def _locked_approval(db: AsyncSession, tenant_id: uuid.UUID, approval_id: uuid.UUID) -> Approval:
    await lock_policy_tenant(db, tenant_id)
    approval = await db.scalar(
        select(Approval).where(Approval.id == approval_id, Approval.tenant_id == tenant_id)
        .with_for_update().execution_options(populate_existing=True)
    )
    if approval is None:
        raise LookupError("Approval request not found")
    return approval


async def _close_approval(
    db: AsyncSession, approval: Approval, state: str,
    reviewer: uuid.UUID | None = None, reason: str | None = None,
) -> None:
    now = datetime.now(timezone.utc)
    approval.status = state
    approval.resolved_at = now
    if reviewer is not None:
        approval.reviewer_user_id = reviewer
    if state == "CANCELLED":
        approval.emergency_cancelled_at = now
    if reason:
        scan = run_dlp_scan(reason, approval.tenant_id, policy_rules=get_default_policy_rules())
        if scan.status == DLPScanStatus.ERROR_FAIL_CLOSED or scan.action_taken == DLPAction.BLOCK:
            approval.rejection_reason = "Reviewer comment withheld by inspection"
        else:
            approval.rejection_reason = redact_text(reason, scan.findings)[:500]

    await db.execute(update(Execution).where(
        Execution.id == approval.execution_id, Execution.tenant_id == approval.tenant_id,
        Execution.status == "PENDING_APPROVAL",
    ).values(status="BLOCKED", decision="DENY", completed_at=now))
    event_type = "APPROVAL_EMERGENCY_CANCELLED" if state == "CANCELLED" else f"APPROVAL_{state}"
    await _approval_event(db, approval, event_type, str(reviewer) if reviewer else "system", "USER" if reviewer else "SYSTEM")


async def _require_reviewable(db: AsyncSession, approval: Approval, states: tuple[str, ...]) -> None:
    if approval.status in _OPEN_STATES and _ensure_utc(approval.expires_at) <= datetime.now(timezone.utc):
        await _close_approval(db, approval, "EXPIRED")
        await db.commit()
        raise ValueError("Approval request has expired")
    if approval.status not in states:
        raise ValueError(f"Approval cannot be reviewed from state '{approval.status}'")


async def expire_approvals(db: AsyncSession, tenant_id: uuid.UUID, *, batch_size: int | None = None) -> None:
    """Materialize expired approvals and their notifications in the caller's transaction."""
    query = select(Approval).where(
        Approval.tenant_id == tenant_id, Approval.status.in_(_OPEN_STATES),
        Approval.expires_at <= datetime.now(timezone.utc),
    )
    if await db.scalar(query.with_only_columns(Approval.id).limit(1)) is None:
        return
    await lock_policy_tenant(db, tenant_id)
    if batch_size is not None:
        query = query.order_by(Approval.expires_at, Approval.id).limit(batch_size)
    for approval in (await db.scalars(query.with_for_update().execution_options(populate_existing=True))).all():
        await _close_approval(db, approval, "EXPIRED")


@observed("approval.consume")
async def verify_and_consume_approval_atomically(
    db: AsyncSession,
    *,
    tenant_id: uuid.UUID,
    approval_id: uuid.UUID,
    execution_id: uuid.UUID,
    agent_id: uuid.UUID,
    requesting_principal: str,
    tool_id: uuid.UUID,
    tool_version: str,
    canonical_arguments: Dict[str, Any],
    destination: Optional[str],
    policy_version: str,
    minimum_approvals: int = 1,
) -> Approval:
    """Verify exact cryptographic binding and atomically consume a single-use approval."""
    approval = await _locked_approval(db, tenant_id, approval_id)

    if approval.execution_id != execution_id:
        raise PermissionError("Approval is bound to a different execution_id")

    try:
        await _require_reviewable(db, approval, ("APPROVED",))
        approvers = {uuid.UUID(value) for value in approval.approver_ids}
    except ValueError as exc:
        raise PermissionError("Approval is expired, invalid, or awaiting review") from exc
    if len(approvers) < max(approval.required_approvals, minimum_approvals):
        raise PermissionError("Required independent approvals are missing")
    for approver in approvers:
        if str(approver) == requesting_principal or not await has_approval_permission(
            db, tenant_id, approver, "approvals:action", lock=True
        ):
            raise PermissionError("An approver is no longer eligible")

    # Recompute exact canonical digest to detect parameter substitution,
    # destination tampering, tool version drift, or policy version change
    expected_digest = compute_action_digest(
        tenant_id=tenant_id,
        agent_id=agent_id,
        requesting_principal=requesting_principal,
        tool_id=tool_id,
        tool_version=tool_version,
        canonical_arguments=canonical_arguments,
        destination=destination,
        policy_version=policy_version,
        execution_id=execution_id,
        expires_at=approval.expires_at,
        nonce=approval.nonce,
    )
    if not hmac.compare_digest(expected_digest, approval.action_digest):
        raise PermissionError(
            "Approval binding mismatch: parameters, destination, tool version, or policy version changed"
        )

    # Atomic single-use consumption (prevents replay / concurrent double-consumption)
    now = datetime.now(timezone.utc)
    consume_stmt = (
        update(Approval)
        .where(
            Approval.id == approval_id,
            Approval.tenant_id == tenant_id,
            Approval.status == "APPROVED",
            Approval.expires_at > now,
        )
        .values(status="CONSUMED", consumed_at=now)
        .returning(Approval.id)
        .execution_options(synchronize_session=False)
    )
    result = await db.execute(consume_stmt)
    if result.scalar_one_or_none() is None:
        await db.rollback()
        raise PermissionError("Approval already consumed or concurrently modified")

    await db.refresh(approval)
    await _approval_event(db, approval, "APPROVAL_CONSUMED", requesting_principal, "AGENT")
    return approval
