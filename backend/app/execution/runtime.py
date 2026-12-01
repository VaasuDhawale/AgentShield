"""Protected Runtime Enforcement & Execution Engine — Phase 8.

Execution flow:
  1. Authenticate agent / principal
  2. Validate action schema
  3. Verify tenant & capabilities
  4. Inspect sensitive data (DLP)
  5. Evaluate risk & active policy
  6. Deny, allow, or request approval
  7. Authorized execution (atomic state transition + pre-execution revalidation)
  8. Inspect result (DLP)
  9. Persist tamper-evident AuditLog evidence

Security invariants:
  - Protected tools NEVER execute before authorization.
  - NEVER executes arbitrary Python, SQL, or shell commands (eval/exec/shell=True forbidden).
  - External service idempotency limitations: internal state transitions are atomic,
    but external tool side effects depend on downstream service idempotency support.
"""

from __future__ import annotations

import asyncio
import hmac
import json
import uuid
from datetime import datetime, timedelta, timezone
from ipaddress import ip_address, ip_network
from typing import Any, Awaitable, Callable, Dict, Optional

from cryptography.exceptions import InvalidTag
from jsonschema import Draft202012Validator
from jsonschema.exceptions import SchemaError, ValidationError
from referencing import Registry
from referencing.exceptions import Unresolvable
from sqlalchemy import func, select, update
from sqlalchemy.ext.asyncio import AsyncSession

from app.agents import service as agent_service
from app.auth.crypto import decrypt_integration_credential, encrypt_integration_credential
from app.auth.roles import AgentCapabilityScope
from app.core.config import settings
from app.core.database import bind_tenant_context
from app.core.destinations import parse_destination
from app.integrations.mcp.registry import managed_tool
from app.models.agent import Agent, AgentCapability, AgentCredential, Tool
from app.models.execution import Approval, Execution
from app.models.risk import RiskEvent
from app.observability.audit import record_audit_evidence as _record_audit_log
from app.observability.telemetry import observed, span
from app.schemas.dlp import DataClassification, DLPAction, DLPScanStatus, ScanTargetType
from app.schemas.execution import (
    ExecutionEvaluateRequest,
    ExecutionEvaluateResponse,
    ExecutionExecuteRequest,
    ExecutionExecuteResponse,
    ExecutionStatus,
)
from app.schemas.risk_policy import (
    DetectorAvailabilityStatus,
    EnforcementDecision,
    PolicyEvaluationContext,
    RiskSeverity,
    RiskSignalInput,
    ToolPrivilegeLevel,
)
from app.security.approvals.service import (
    canonicalize_json,
    compute_action_digest,
    create_approval_request,
    verify_and_consume_approval_atomically,
)
from app.security.dlp.actions import apply_redaction
from app.security.dlp.engine import run_dlp_scan
from app.security.dlp.policies import get_default_policy_rules
from app.security.injection.rules import run_deterministic_rules
from app.security.jailbreak.detector import detect_jailbreak_and_extraction
from app.security.policies.engine import (
    evaluate_policies,
    load_active_tenant_rules,
    lock_policy_tenant,
)
from app.security.risk.engine import combine_decisions, evaluate_risk, map_score_to_severity
from app.services.behavior_baselines import destination_category

# ---------------------------------------------------------------------------
# Safe Protected Tool Handler Registry (NO eval / exec / shell)
# ---------------------------------------------------------------------------

ToolHandler = Callable[[str, Dict[str, Any], Optional[str], str], Awaitable[Dict[str, Any]]]
_TOOL_HANDLERS: dict[tuple[uuid.UUID, str], ToolHandler] = {}
_MAX_INSPECTION_CHARS = 500_000


def register_tool_handler(tool_id: uuid.UUID, handler: ToolHandler, *, version: str = "1.0.0") -> None:
    """Register a trusted adapter for one tool version. The final argument is its idempotency key."""
    _TOOL_HANDLERS[tool_id, version] = handler


def clear_tool_handlers() -> None:
    _TOOL_HANDLERS.clear()


class IdempotencyConflict(ValueError):
    pass


def _validate_tool_arguments(tool: Tool, arguments: dict[str, Any]) -> None:
    try:
        canonicalize_json(arguments)
        Draft202012Validator.check_schema(tool.input_schema)
        Draft202012Validator(
            tool.input_schema, registry=Registry(), format_checker=Draft202012Validator.FORMAT_CHECKER
        ).validate(arguments)
    except (SchemaError, Unresolvable):
        raise RuntimeError("Tool input schema is unavailable") from None
    except (ValidationError, ValueError, TypeError, RecursionError):
        raise ValueError("Arguments do not meet the tool input schema") from None


def _destination_context(destination: str | None) -> tuple[str | None, bool]:
    if destination is None:
        return None, False
    try:
        scheme, host, port = parse_destination(destination)
    except ValueError:
        return None, True
    try:
        address = ip_address(host)
    except ValueError:
        blocked = host in {"localhost", "metadata.google.internal"}
    else:
        address = getattr(address, "ipv4_mapped", None) or address
        blocked = (
            address.is_loopback or address.is_link_local or address.is_unspecified
            or any(address in ip_network(network) for network in settings.EGRESS_BLOCKED_NETWORKS)
        )
    authority = f"[{host}]" if ":" in host else host
    if port is not None:
        authority = f"{authority}:{port}"
    return (f"{scheme}://{authority}" if scheme else authority), blocked


def _action_context(tenant_id: uuid.UUID, execution_id: uuid.UUID) -> bytes:
    return f"agentshield:phase8:{tenant_id}:{execution_id}".encode()


# ---------------------------------------------------------------------------
# Evaluation Pipeline (Steps 1 - 6)
# ---------------------------------------------------------------------------


async def _request_budget_count(
    db: AsyncSession, tenant_id: uuid.UUID, *, exclude: uuid.UUID | None = None,
) -> int:
    window_start = datetime.now(timezone.utc) - timedelta(minutes=1)
    query = select(func.count()).select_from(Execution).where(
        Execution.tenant_id == tenant_id, Execution.created_at >= window_start
    )
    if exclude is not None:
        query = query.where(Execution.id != exclude)
    # Include the action being evaluated, whether or not it has already been recorded.
    return (await db.execute(query)).scalar_one() + 1


@observed("execution.evaluate")
async def evaluate_execution(
    db: AsyncSession,
    *,
    tenant_id: uuid.UUID,
    requesting_principal: str,
    request: ExecutionEvaluateRequest,
    agent_scopes: set[str] | None = None,
    credential_id: uuid.UUID | None = None,
) -> ExecutionEvaluateResponse:
    """Evaluate a proposed agent action through steps 1-6 without executing it."""

    try:
        request_fingerprint = hmac.digest(
            settings.SECRET_KEY.encode(),
            canonicalize_json({"principal": requesting_principal, "request": request.model_dump(mode="json")}).encode(),
            "sha256",
        ).hex()
    except (ValueError, TypeError, RecursionError):
        raise ValueError("Execution request is not valid canonical JSON") from None

    await lock_policy_tenant(db, tenant_id)
    run = None
    if credential_id is not None:
        key = await agent_service.current_key(db, tenant_id, credential_id)
        if key.agent_id != request.agent_id or requesting_principal != f"agent-credential:{key.id}":
            raise PermissionError("Execution requester does not own this agent")
        run = await agent_service.authorize_run(db, key, request.run_id, AgentCapabilityScope.TOOLS_EXECUTE.value)
        agent_scopes = set(run.scopes if run else key.scopes)
    elif request.run_id is not None:
        raise PermissionError("Agent run requires an authenticated credential")
    # Idempotency check
    if request.idempotency_key:
        existing_stmt = select(Execution).where(
            Execution.tenant_id == tenant_id,
            Execution.idempotency_key == request.idempotency_key,
        )
        existing = (await db.execute(existing_stmt)).scalar_one_or_none()
        if existing is not None:
            evidence = existing.execution_metadata or {}
            if not hmac.compare_digest(evidence.get("request_fingerprint", ""), request_fingerprint):
                raise IdempotencyConflict("Idempotency key is bound to a different request")
            approval = await db.scalar(select(Approval).where(
                Approval.execution_id == existing.id, Approval.tenant_id == tenant_id
            ))
            return ExecutionEvaluateResponse(
                execution_id=existing.id,
                run_id=existing.agent_run_id,
                status=ExecutionStatus(existing.status),
                decision=EnforcementDecision(existing.decision),
                risk_score=existing.risk_score,
                severity=evidence.get("risk_severity") or map_score_to_severity(existing.risk_score, settings.RISK_THRESHOLDS),
                policy_version=existing.policy_version,
                action_digest=existing.action_digest,
                reasons=["Idempotent replay of prior evaluation"],
                signal_contributions=evidence.get("signal_contributions", []),
                detector_availability=evidence.get("detector_availability", {}),
                approval_id=approval.id if approval else None,
                approval_expires_at=approval.expires_at if approval else None,
                idempotent_replay=True,
            )

    # Step 2 & 3: Verify Agent, Tool, and Capabilities within tenant
    agent = (
        await db.execute(
            select(Agent).where(Agent.id == request.agent_id, Agent.tenant_id == tenant_id)
        )
    ).scalar_one_or_none()
    if agent is None:
        raise LookupError("Agent not found in tenant")
    await agent_service.account(db, agent, "evaluate_action")

    tool = (
        await db.execute(
            select(Tool).where(Tool.id == request.tool_id, Tool.tenant_id == tenant_id)
        )
    ).scalar_one_or_none()
    if tool is None:
        raise LookupError("Tool not found in tenant")

    if tool.version != request.tool_version:
        raise ValueError("Requested tool version is unavailable")
    managed = await managed_tool(db, tool)
    if managed and AgentCapabilityScope.MCP_PROXY.value not in (agent_scopes or set()):
        raise PermissionError("MCP proxy scope required")
    effective_destination = managed.endpoint if managed else request.destination
    _validate_tool_arguments(tool, request.arguments)

    cap_rows = (
        await db.execute(
            select(AgentCapability.capability_type).where(
                AgentCapability.agent_id == agent.id,
                AgentCapability.tenant_id == tenant_id,
                AgentCapability.is_enabled.is_(True),
            )
        )
    ).scalars().all()
    agent_caps = sorted(set(cap_rows).intersection(run.capabilities) if run else set(cap_rows))
    agent_inactive = (not agent.is_active) or (agent.status != "ACTIVE")
    required_capabilities = list(request.required_capabilities)
    if managed:
        required_capabilities.append(managed.capability)
    missing_caps = set(required_capabilities).difference(agent_caps)
    perm_violation = agent_inactive or bool(missing_caps)

    # Step 4: Inspect sensitive data (DLP) & prompt injection on arguments/prompt
    arg_text = canonicalize_json(request.arguments)
    candidate_text = f"{request.prompt_text}\n{arg_text}\n{request.destination or ''}"
    if len(candidate_text) > _MAX_INSPECTION_CHARS:
        raise ValueError("Action exceeds the inspection size limit")
    dlp_res = run_dlp_scan(
        text=candidate_text,
        tenant_id=tenant_id,
        target_type=ScanTargetType.TOOL_ARGUMENTS,
        policy_rules=get_default_policy_rules(),
    )
    inj_findings = run_deterministic_rules(candidate_text)
    pi_score = 0.9 if inj_findings else 0.0

    # Step 5: Evaluate Risk & Active Policy
    version_tag, tenant_rules = await load_active_tenant_rules(db=db, tenant_id=tenant_id)
    privilege = (
        ToolPrivilegeLevel.DESTRUCTIVE
        if tool.is_destructive
        else ToolPrivilegeLevel.NETWORK if effective_destination else (
            ToolPrivilegeLevel.READ_ONLY if tool.is_read_only else ToolPrivilegeLevel.WRITE
        )
    )
    secret_exfil = dlp_res.highest_classification == DataClassification.SECRET
    dlp_failed = dlp_res.status == DLPScanStatus.ERROR_FAIL_CLOSED
    destination_preview, blocked_destination = (
        (managed.endpoint, request.destination not in (None, managed.endpoint))
        if managed else _destination_context(request.destination)
    )

    signals = RiskSignalInput(
        prompt_injection_score=pi_score,
        jailbreak_score=0.9 if detect_jailbreak_and_extraction(candidate_text) else 0.0,
        data_classification=None if dlp_failed else (dlp_res.highest_classification or DataClassification.PUBLIC),
        tool_privilege=privilege,
        agent_permission_violation=perm_violation,
        destination=effective_destination,
        ssrf_or_blocked_destination=blocked_destination,
        secret_exfiltration_detected=secret_exfil,
        dlp_detector_status=(
            DetectorAvailabilityStatus.FAILED_CLOSED
            if dlp_failed
            else DetectorAvailabilityStatus.AVAILABLE
        ),
    )
    risk_res = evaluate_risk(signals=signals, policy_version=version_tag)

    ctx = PolicyEvaluationContext(
        tenant_id=tenant_id,
        agent_id=agent.id,
        tool_name=tool.name,
        agent_capabilities=agent_caps,
        required_capabilities=required_capabilities,
        data_classification=dlp_res.highest_classification or DataClassification.PUBLIC,
        destination=effective_destination,
        requests_in_last_minute=await _request_budget_count(db, tenant_id),
        risk_score=risk_res.risk_score,
        hard_violation=risk_res.hard_violation_triggered,
    )
    policy_res = evaluate_policies(ctx=ctx, tenant_rules=tenant_rules, policy_version=version_tag)

    # Combine risk & policy decisions (most restrictive wins; mandatory deny never overridden)
    dual_approval = request.dual_approval or tool.requires_dual_approval or tool.is_destructive or agent.risk_level == "CRITICAL"
    final_decision = combine_decisions(
        risk_res.decision, policy_res.decision,
        approval_required=dual_approval or tool.requires_approval or not tool.is_read_only
        or (effective_destination is not None and managed is None) or agent.risk_level == "HIGH",
    )
    exec_status = {
        EnforcementDecision.DENY: ExecutionStatus.BLOCKED,
        EnforcementDecision.REQUIRE_APPROVAL: ExecutionStatus.PENDING_APPROVAL,
        EnforcementDecision.ALLOW: ExecutionStatus.AUTHORIZED,
    }[final_decision]

    reasons = list(dict.fromkeys(policy_res.reasons + risk_res.reasons))
    policy_violation = policy_res.confirmed_policy_violation
    execution_id = uuid.uuid4()
    action_digest = compute_action_digest(
        tenant_id=tenant_id,
        agent_id=agent.id,
        requesting_principal=requesting_principal,
        tool_id=tool.id,
        tool_version=request.tool_version,
        canonical_arguments=request.arguments,
        destination=effective_destination,
        policy_version=version_tag,
        execution_id=execution_id,
        expires_at=None,
        nonce="eval",
    )
    action_payload = {}
    if final_decision != EnforcementDecision.DENY:
        action_payload = {"encrypted_action": encrypt_integration_credential(
            canonicalize_json({"arguments": request.arguments, "destination": effective_destination}),
            associated_data=_action_context(tenant_id, execution_id),
        )}

    execution = Execution(
        id=execution_id,
        tenant_id=tenant_id,
        agent_id=agent.id,
        session_id=request.session_id,
        tool_id=tool.id,
        agent_run_id=run.id if run else None,
        idempotency_key=request.idempotency_key,
        requesting_principal=requesting_principal,
        tool_version=request.tool_version,
        destination=destination_preview,
        canonical_arguments=action_payload,
        action_digest=action_digest,
        policy_version=version_tag,
        risk_score=risk_res.risk_score,
        decision=final_decision.value,
        status=exec_status.value,
        execution_metadata={
            "request_fingerprint": request_fingerprint,
            "required_capabilities": required_capabilities,
            "data_classification": ctx.data_classification.value,
            "risk_severity": risk_res.severity.value,
            "policy_violation": policy_violation,
            "request_bytes": len(arg_text.encode("utf-8")),
            "destination_category": destination_category(effective_destination or request.destination),
            "signal_contributions": [contribution.model_dump(mode="json") for contribution in risk_res.signal_contributions],
            "detector_availability": risk_res.detector_availability,
        },
    )
    db.add(execution)
    await db.flush()

    db.add(
        RiskEvent(
            tenant_id=tenant_id,
            agent_id=agent.id,
            session_id=request.session_id,
            tool_name=tool.name,
            risk_score=risk_res.risk_score,
            severity=risk_res.severity.value,
            decision=final_decision.value,
            hard_violation_triggered=risk_res.hard_violation_triggered,
            signal_contributions=[c.model_dump() for c in risk_res.signal_contributions],
            reasons=reasons,
            detector_availability=risk_res.detector_availability,
            policy_version=version_tag,
            matched_rules=policy_res.matched_rules,
            matched_policy_ids=[str(policy_id) for policy_id in policy_res._matched_policy_ids],
        )
    )

    approval_id: Optional[uuid.UUID] = None
    approval_expires: Optional[datetime] = None
    if final_decision == EnforcementDecision.REQUIRE_APPROVAL:
        argument_scan = run_dlp_scan(
            arg_text, tenant_id, target_type=ScanTargetType.TOOL_ARGUMENTS,
            policy_rules=get_default_policy_rules(),
        )
        if argument_scan.status == DLPScanStatus.ERROR_FAIL_CLOSED or argument_scan.action_taken == DLPAction.BLOCK:
            raise RuntimeError("Approval preview inspection failed")
        preview, _ = apply_redaction(arg_text, argument_scan.findings)
        approval = await create_approval_request(
            db,
            tenant_id=tenant_id,
            execution_id=execution.id,
            agent_id=agent.id,
            tool_id=tool.id,
            requesting_principal=requesting_principal,
            tool_version=request.tool_version,
            canonical_arguments=request.arguments,
            destination=effective_destination,
            policy_version=version_tag,
            risk_score=risk_res.risk_score,
            required_approvals=2 if dual_approval else 1,
            ttl_seconds=min(request.approval_ttl_seconds, settings.HITL_APPROVAL_TTL_SECONDS),
            argument_preview={"preview": preview},
            destination_preview=destination_preview,
        )
        approval_id = approval.id
        approval_expires = approval.expires_at

    if dlp_res.finding_count or dlp_failed or pi_score or signals.jailbreak_score:
        await _record_audit_log(
            db, tenant_id=tenant_id, actor_id=requesting_principal, actor_type="AGENT",
            action="SECURITY_DETECTION_EXECUTION", target_resource=f"execution:{execution.id}",
            payload={"finding_count": dlp_res.finding_count},
        )
    await _record_audit_log(
        db,
        tenant_id=tenant_id,
        actor_id=requesting_principal,
        actor_type="AGENT",
        action=f"EXECUTION_EVALUATED_{final_decision.value}",
        target_resource=f"execution:{execution.id}",
        payload={"decision": final_decision.value, "risk_score": risk_res.risk_score, "policy_violation": policy_violation},
    )
    await db.commit()

    return ExecutionEvaluateResponse(
        execution_id=execution.id,
        run_id=execution.agent_run_id,
        status=exec_status,
        decision=final_decision,
        risk_score=risk_res.risk_score,
        severity=risk_res.severity,
        policy_version=version_tag,
        action_digest=action_digest,
        reasons=reasons,
        signal_contributions=risk_res.signal_contributions,
        detector_availability=risk_res.detector_availability,
        approval_id=approval_id,
        approval_expires_at=approval_expires,
    )


# ---------------------------------------------------------------------------
# Runtime Execution (Steps 7 - 9)
# ---------------------------------------------------------------------------


@observed("execution.protected")
async def execute_authorized_action(
    db: AsyncSession,
    *,
    tenant_id: uuid.UUID,
    execution_id: uuid.UUID,
    request: ExecutionExecuteRequest,
    requesting_principal: str | None = None,
    credential_id: uuid.UUID | None = None,
) -> ExecutionExecuteResponse:
    """Revalidate permissions, destination, policy, and consume approval atomically before execution."""
    await lock_policy_tenant(db, tenant_id)
    execution = (
        await db.execute(
            select(Execution).where(Execution.id == execution_id, Execution.tenant_id == tenant_id)
        )
    ).scalar_one_or_none()
    if execution is None or (requesting_principal is not None and execution.requesting_principal != requesting_principal):
        raise LookupError("Execution not found")

    if execution.status not in ("AUTHORIZED", "PENDING_APPROVAL"):
        raise PermissionError(f"Execution cannot run from state '{execution.status}'")
    active_run = None
    if credential_id is not None:
        key = await agent_service.current_key(db, tenant_id, credential_id)
        active_run = await agent_service.authorize_run(db, key, execution.agent_run_id, AgentCapabilityScope.TOOLS_EXECUTE.value)
        if (active_run.id if active_run else None) != execution.agent_run_id:
            raise PermissionError("Execution belongs to a different agent run")

    try:
        action = json.loads(decrypt_integration_credential(
            execution.canonical_arguments["encrypted_action"],
            associated_data=_action_context(tenant_id, execution_id),
        ))
        eff_args, eff_dest = action["arguments"], action["destination"]
        overrides = request.model_dump(exclude_unset=True, exclude={"approval_id"})
        original = {"arguments": eff_args, "destination": eff_dest, "tool_version": execution.tool_version}
        changed = any(
            canonicalize_json({"value": value}) != canonicalize_json({"value": original[key]})
            for key, value in overrides.items()
        )
    except (KeyError, ValueError, TypeError, InvalidTag, RecursionError):
        raise PermissionError("Evaluated action is unavailable or invalid; evaluate it again") from None
    if changed:
        raise PermissionError("Action changed after policy evaluation")
    eff_tool_ver = execution.tool_version

    if execution.tool_id is None:
        raise PermissionError("Evaluated tool is unavailable")
    expected_digest = compute_action_digest(
        tenant_id=tenant_id, agent_id=execution.agent_id,
        requesting_principal=execution.requesting_principal, tool_id=execution.tool_id,
        tool_version=eff_tool_ver, canonical_arguments=eff_args, destination=eff_dest,
        policy_version=execution.policy_version, execution_id=execution_id, expires_at=None, nonce="eval",
    )
    if not hmac.compare_digest(expected_digest, execution.action_digest):
        raise PermissionError("Evaluated action binding is invalid")

    # Revalidate Agent & Capabilities immediately before execution
    agent = (
        await db.execute(
            select(Agent).where(Agent.id == execution.agent_id, Agent.tenant_id == tenant_id)
            .with_for_update().execution_options(populate_existing=True)
        )
    ).scalar_one_or_none()
    if agent is None or (not agent.is_active) or agent.status != "ACTIVE":
        execution.status = "BLOCKED"
        await db.commit()
        raise PermissionError("Agent is revoked or inactive")
    await agent_service.account(db, agent, "execute_tool")

    tool = (
        await db.execute(
            select(Tool).where(Tool.id == execution.tool_id, Tool.tenant_id == tenant_id)
            .with_for_update().execution_options(populate_existing=True)
        )
    ).scalar_one_or_none()
    if tool is None:
        execution.status = "BLOCKED"
        await db.commit()
        raise PermissionError("Tool no longer exists")
    if tool.version != eff_tool_ver:
        raise PermissionError("Tool version changed after evaluation")
    managed = await managed_tool(db, tool)
    try:
        _validate_tool_arguments(tool, eff_args)
    except ValueError:
        raise PermissionError("Current tool input schema rejects the action") from None

    cap_rows = (
        await db.execute(
            select(AgentCapability.capability_type).where(
                AgentCapability.agent_id == agent.id,
                AgentCapability.tenant_id == tenant_id,
                AgentCapability.is_enabled.is_(True),
            ).with_for_update()
        )
    ).scalars().all()
    if active_run:
        cap_rows = sorted(set(cap_rows).intersection(active_run.capabilities))
    req_caps = list((execution.execution_metadata or {}).get("required_capabilities", []))
    if managed and managed.capability not in req_caps:
        req_caps.append(managed.capability)
    if any(c not in set(cap_rows) for c in req_caps):
        execution.status = "BLOCKED"
        await db.commit()
        raise PermissionError("Agent capability revoked prior to execution")

    # Revalidate CURRENT active policy immediately before execution
    current_policy_ver, current_rules = await load_active_tenant_rules(
        db=db, tenant_id=tenant_id, use_cache=False
    )
    classification = (execution.execution_metadata or {}).get("data_classification")
    if classification is None:
        raise PermissionError("Data classification is unavailable; evaluate the action again")
    scan = run_dlp_scan(
        f"{canonicalize_json(eff_args)}\n{eff_dest or ''}", tenant_id,
        target_type=ScanTargetType.TOOL_ARGUMENTS, policy_rules=get_default_policy_rules(),
    )
    levels = list(DataClassification)
    current_classification = max(
        DataClassification(classification), scan.highest_classification or DataClassification.PUBLIC,
        key=levels.index,
    )
    reval_ctx = PolicyEvaluationContext(
        tenant_id=tenant_id,
        agent_id=agent.id,
        tool_name=tool.name,
        agent_capabilities=list(cap_rows),
        required_capabilities=req_caps,
        data_classification=current_classification,
        destination=eff_dest,
        requests_in_last_minute=await _request_budget_count(db, tenant_id, exclude=execution.id),
        risk_score=execution.risk_score,
        hard_violation=(
            (eff_dest != managed.endpoint if managed else _destination_context(eff_dest)[1])
            or scan.status == DLPScanStatus.ERROR_FAIL_CLOSED
            or scan.action_taken in (DLPAction.BLOCK, DLPAction.REQUIRE_APPROVAL)
        ),
    )
    reval_policy = evaluate_policies(ctx=reval_ctx, tenant_rules=current_rules, policy_version=current_policy_ver)
    current_severity = map_score_to_severity(execution.risk_score, settings.RISK_THRESHOLDS)
    if reval_policy.decision == EnforcementDecision.DENY or current_severity == RiskSeverity.CRITICAL:
        execution.status = "BLOCKED"
        execution.decision = EnforcementDecision.DENY.value
        if reval_policy.confirmed_policy_violation:
            execution.execution_metadata = {**execution.execution_metadata, "policy_violation": True}
        await _record_audit_log(
            db,
            tenant_id=tenant_id,
            actor_id=execution.requesting_principal,
            actor_type="AGENT",
            action="EXECUTION_BLOCKED_ON_REVALIDATION",
            target_resource=f"execution:{execution.id}",
            payload={"policy_violation": reval_policy.confirmed_policy_violation, "policy_version": current_policy_ver},
        )
        await db.commit()
        raise PermissionError("Blocked by current active policy: " + "; ".join(reval_policy.reasons))

    # Resolve the agent's current authority and the registered adapter before consuming approval.
    if credential_id is None or requesting_principal != f"agent-credential:{credential_id}":
        raise PermissionError("Authenticated agent credential required")
    credential = await db.scalar(select(AgentCredential).where(
        AgentCredential.id == credential_id, AgentCredential.agent_id == agent.id,
        AgentCredential.tenant_id == tenant_id, AgentCredential.is_revoked.is_(False),
    ).with_for_update().execution_options(populate_existing=True))
    if credential is None or AgentCapabilityScope.TOOLS_EXECUTE.value not in credential.scopes:
        raise PermissionError("Agent credential permission was revoked")
    if managed and AgentCapabilityScope.MCP_PROXY.value not in credential.scopes:
        raise PermissionError("MCP proxy permission was revoked")
    if managed and active_run and AgentCapabilityScope.MCP_PROXY.value not in active_run.scopes:
        raise PermissionError("MCP proxy scope was attenuated for this run")
    if credential.expires_at is not None:
        expires_at = credential.expires_at
        if expires_at.tzinfo is None:
            expires_at = expires_at.replace(tzinfo=timezone.utc)
        if expires_at <= datetime.now(timezone.utc):
            raise PermissionError("Agent credential expired")
    handler = managed.invoke if managed else _TOOL_HANDLERS.get((tool.id, tool.version))
    if handler is None:
        raise RuntimeError("Protected tool adapter is unavailable")

    # If approval required, verify exact binding & consume atomically
    dual_approval = tool.requires_dual_approval or tool.is_destructive or agent.risk_level == "CRITICAL"
    if (
        execution.decision == EnforcementDecision.REQUIRE_APPROVAL.value
        or reval_policy.decision == EnforcementDecision.REQUIRE_APPROVAL
        or current_severity == RiskSeverity.HIGH or agent.risk_level == "HIGH"
        or tool.requires_approval or dual_approval or not tool.is_read_only or (eff_dest is not None and managed is None)
    ):
        if request.approval_id is None:
            raise PermissionError("Approval ID required to execute this action")
        await verify_and_consume_approval_atomically(
            db,
            tenant_id=tenant_id,
            approval_id=request.approval_id,
            execution_id=execution.id,
            agent_id=agent.id,
            requesting_principal=execution.requesting_principal,
            tool_id=tool.id,
            tool_version=eff_tool_ver,
            canonical_arguments=eff_args,
            destination=eff_dest,
            policy_version=current_policy_ver,
            minimum_approvals=2 if dual_approval else 1,
        )
        approved_ctx = reval_ctx.model_copy(update={"approval_granted": True})
        if evaluate_policies(approved_ctx, current_rules, current_policy_ver).decision != EnforcementDecision.ALLOW:
            raise PermissionError("Current policy requires an explicit allow after approval")

    # Atomic execution state transition (prevents duplicate concurrent execution)
    claim = await db.execute(
        update(Execution)
        .where(
            Execution.id == execution.id,
            Execution.tenant_id == tenant_id,
            Execution.status.in_(["AUTHORIZED", "PENDING_APPROVAL"]),
        )
        .values(status="RUNNING")
    )
    if claim.rowcount != 1:
        await db.rollback()
        raise PermissionError("Execution already claimed or completed concurrently")

    await _record_audit_log(
        db, tenant_id=tenant_id, actor_id=execution.requesting_principal, actor_type="AGENT",
        action="EXECUTION_CLAIMED", target_resource=f"execution:{execution_id}",
        payload={}, decision="ALLOW", policy_version=current_policy_ver,
    )
    await db.commit()

    # Dispatch once, after the claim and any approval consumption are durable.
    try:
        timeout: float = settings.PROTECTED_TOOL_TIMEOUT_SECONDS
        if active_run:
            timeout = min(timeout, (agent_service.utc(active_run.expires_at) - datetime.now(timezone.utc)).total_seconds())
        if timeout <= 0:
            raise TimeoutError("Agent run expired before dispatch")
        with span("tool.dispatch", "tool_execution_latency_seconds"):
            async with asyncio.timeout(timeout):
                raw_result = await handler(tool.name, eff_args, eff_dest, str(execution_id))
        if not isinstance(raw_result, dict):
            raise ValueError("Tool result must be a JSON object")
        result_str = canonicalize_json(raw_result)
        if len(result_str) > _MAX_INSPECTION_CHARS:
            raise ValueError("Tool result exceeds the inspection size limit")
        dlp_out = run_dlp_scan(
            text=result_str, tenant_id=tenant_id, target_type=ScanTargetType.MCP_RESPONSE,
            policy_rules=get_default_policy_rules(),
        )
        unsafe_output, _ = agent_service.inspect_instructions(result_str)
    except Exception as exc:
        await bind_tenant_context(db, str(tenant_id))
        await lock_policy_tenant(db, tenant_id)
        execution.status = "FAILED"
        execution.completed_at = datetime.now(timezone.utc)
        await _record_audit_log(
            db,
            tenant_id=tenant_id,
            actor_id=execution.requesting_principal,
            actor_type="AGENT",
            action="EXECUTION_FAILED",
            target_resource=f"execution:{execution.id}",
            payload={"error": type(exc).__name__},
        )
        await db.commit()
        raise RuntimeError("Protected tool execution failed") from None

    await bind_tenant_context(db, str(tenant_id))
    await lock_policy_tenant(db, tenant_id)
    output_blocked = unsafe_output or dlp_out.status == DLPScanStatus.ERROR_FAIL_CLOSED or dlp_out.action_taken in (
        DLPAction.BLOCK, DLPAction.REQUIRE_APPROVAL,
    )
    if output_blocked or dlp_out.findings:
        await _record_audit_log(
            db, tenant_id=tenant_id, actor_id=execution.requesting_principal, actor_type="AGENT",
            action="SECURITY_DETECTION_TOOL_RESULT", target_resource=f"execution:{execution.id}",
            payload={"finding_count": dlp_out.finding_count, "blocked": output_blocked},
            decision="DENY" if output_blocked else "ALLOW", policy_version=current_policy_ver,
        )
    if output_blocked:
        execution.status = "BLOCKED"
        execution.decision = EnforcementDecision.DENY.value
        execution.result_dlp_status = dlp_out.status.value
        execution.completed_at = datetime.now(timezone.utc)
        await _record_audit_log(
            db,
            tenant_id=tenant_id,
            actor_id=execution.requesting_principal,
            actor_type="AGENT",
            action="EXECUTION_RESULT_BLOCKED_BY_INSPECTION" if unsafe_output else "EXECUTION_RESULT_BLOCKED_BY_DLP",
            target_resource=f"execution:{execution.id}",
            payload={"finding_count": dlp_out.finding_count},
        )
        await db.commit()
        raise PermissionError("Tool output blocked by inspection" if unsafe_output else "Tool output blocked by DLP")

    final_result = raw_result
    if dlp_out.findings:
        redacted_str, _ = apply_redaction(result_str, dlp_out.findings)
        final_result = {"redacted_output": redacted_str, "dlp_finding_count": dlp_out.finding_count}
        execution.execution_metadata = {**execution.execution_metadata, "result_redacted": True}

    # Step 9: Persist completion & audit evidence
    now = datetime.now(timezone.utc)
    execution.status = "COMPLETED"
    execution.result_payload = final_result
    execution.result_dlp_status = dlp_out.status.value
    execution.completed_at = now
    await _record_audit_log(
        db,
        tenant_id=tenant_id,
        actor_id=execution.requesting_principal,
        actor_type="AGENT",
        action="EXECUTION_COMPLETED",
        target_resource=f"execution:{execution.id}",
        payload={}, decision="ALLOW", policy_version=current_policy_ver,
    )
    await db.commit()

    return ExecutionExecuteResponse(
        execution_id=execution.id,
        status=ExecutionStatus.COMPLETED,
        decision=EnforcementDecision.ALLOW,
        result=final_result,
        result_dlp_status=dlp_out.status.value,
        policy_version=current_policy_ver,
    )
