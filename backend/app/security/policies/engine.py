"""Declarative Policy Engine, Conflict Validator, Transactional Versioning & Cache — Phase 7.

Strictly declarative: NEVER uses eval(), exec(), or executable expressions.

Precedence order:
  1. Mandatory deny (platform-wide mandatory rules, emergency lockdown, hard violations)
  2. Explicit deny
  3. Authorization and capability checks
  4. Approval requirement (can NEVER override a mandatory deny)
  5. Explicit allow
  6. Default deny
"""

from __future__ import annotations

import time
import uuid
from datetime import datetime, timezone
from hashlib import sha256
from typing import Dict, List, Optional, Tuple

from sqlalchemy import select, update
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import settings
from app.core.destinations import Destination, destination_matches, parse_destination
from app.models.policy import Policy, PolicyVersion
from app.models.tenant import Tenant
from app.observability.telemetry import observed
from app.schemas.dlp import DataClassification
from app.schemas.risk_policy import (
    DeclarativePolicyDefinition,
    DeclarativePolicyRule,
    EnforcementDecision,
    PolicyCondition,
    PolicyEffect,
    PolicyEvaluationContext,
    PolicyEvaluationResult,
    PolicyScope,
)

_CLASSIFICATION_RANK: Dict[DataClassification, int] = {
    DataClassification.PUBLIC: 0,
    DataClassification.INTERNAL: 1,
    DataClassification.CONFIDENTIAL: 2,
    DataClassification.RESTRICTED: 3,
    DataClassification.SECRET: 4,
}


# ---------------------------------------------------------------------------
# Built-in Platform-Wide Mandatory Baseline Rules
# ---------------------------------------------------------------------------


def get_platform_mandatory_rules() -> List[DeclarativePolicyRule]:
    """Platform-wide mandatory deny rules that cannot be overridden by tenants or approvals."""
    return [
        DeclarativePolicyRule(
            rule_id="PLAT-MAND-LOCKDOWN-001",
            name="Emergency Lockdown Enforcement",
            scope=PolicyScope.PLATFORM_MANDATORY,
            effect=PolicyEffect.MANDATORY_DENY,
            priority=1,
            reason="Platform emergency lockdown is active; all agent executions are denied.",
            conditions=PolicyCondition(emergency_lockdown=True),
        ),
        DeclarativePolicyRule(
            rule_id="PLAT-MAND-SECRET-002",
            name="Block SECRET Classification Egress",
            scope=PolicyScope.PLATFORM_MANDATORY,
            effect=PolicyEffect.MANDATORY_DENY,
            priority=2,
            reason="Mandatory deny: SECRET classification data cannot be transmitted.",
            conditions=PolicyCondition(blocked_classifications=[DataClassification.SECRET]),
        ),
        DeclarativePolicyRule(
            rule_id="PLAT-MAND-SSRF-003",
            name="Block Cloud Metadata SSRF Destinations",
            scope=PolicyScope.PLATFORM_MANDATORY,
            effect=PolicyEffect.MANDATORY_DENY,
            priority=3,
            reason="Mandatory deny: cloud metadata and loopback destinations are prohibited.",
            conditions=PolicyCondition(blocked_destinations=["169.254.169.254", "metadata.google.internal", "127.0.0.1", "localhost", "::1"]),
        ),
    ]


# ---------------------------------------------------------------------------
# Stale-Safe Policy Cache (in-memory TTL + explicit invalidation)
# ---------------------------------------------------------------------------


class PolicyCache:
    """Tenant-scoped in-memory policy cache with explicit invalidation and TTL."""

    def __init__(self, ttl_seconds: float = 30.0) -> None:
        self._ttl = ttl_seconds
        # tenant_id -> (loaded_at_monotonic, version_tag, rules)
        self._store: Dict[uuid.UUID, Tuple[float, str, List[DeclarativePolicyRule]]] = {}

    def get(self, tenant_id: uuid.UUID) -> Optional[Tuple[str, List[DeclarativePolicyRule]]]:
        entry = self._store.get(tenant_id)
        if entry is None:
            return None
        loaded_at, version_tag, rules = entry
        if (time.monotonic() - loaded_at) >= self._ttl:
            # Stale cache entry -> evict so caller reloads from DB
            self._store.pop(tenant_id, None)
            return None
        return version_tag, [rule.model_copy(deep=True) for rule in rules]

    def set(self, tenant_id: uuid.UUID, version_tag: str, rules: List[DeclarativePolicyRule]) -> None:
        self._store[tenant_id] = (time.monotonic(), version_tag, [rule.model_copy(deep=True) for rule in rules])

    def invalidate(self, tenant_id: uuid.UUID) -> None:
        self._store.pop(tenant_id, None)

    def clear(self) -> None:
        self._store.clear()


policy_cache = PolicyCache()


# ---------------------------------------------------------------------------
# Conflict Validation
# ---------------------------------------------------------------------------


def validate_policy_conflicts(
    candidate_rules: List[DeclarativePolicyRule],
    existing_active_rules: Optional[List[DeclarativePolicyRule]] = None,
) -> List[str]:
    """Detect conflicts within candidate rules or against existing active rules.

    Returns a list of human-readable conflict descriptions (empty = valid).
    """
    conflicts: List[str] = []
    combined = list(candidate_rules) + list(existing_active_rules or [])

    # 1. Check rules attempting to ALLOW or REQUIRE_APPROVAL on SECRET classification
    for r in candidate_rules:
        if r.scope == PolicyScope.PLATFORM_MANDATORY:
            conflicts.append("Platform mandatory rules are managed by the platform")
        if r.effect in (PolicyEffect.ALLOW, PolicyEffect.REQUIRE_APPROVAL):
            if r.conditions.blocked_classifications and DataClassification.SECRET in r.conditions.blocked_classifications:
                conflicts.append(
                    f"Rule '{r.rule_id}' cannot use effect {r.effect.value} with blocked_classifications=[SECRET]."
                )
            if r.conditions.emergency_lockdown:
                conflicts.append(
                    f"Rule '{r.rule_id}' cannot use effect {r.effect.value} during emergency_lockdown."
                )

    # 2. Check contradictory ALLOW vs DENY / MANDATORY_DENY with identical scope, priority, and tool/agent target
    for i, r1 in enumerate(combined):
        if not r1.enabled:
            continue
        for r2 in combined[i + 1:]:
            if not r2.enabled:
                continue
            if r1.rule_id == r2.rule_id:
                conflicts.append(f"Duplicate active rule_id '{r1.rule_id}'.")
                continue
            same_scope = r1.scope == r2.scope
            same_priority = r1.priority == r2.priority
            same_tools = set(r1.conditions.tool_names or []) == set(r2.conditions.tool_names or [])
            same_agents = set(r1.conditions.agent_ids or []) == set(r2.conditions.agent_ids or [])
            opposite_effects = {r1.effect, r2.effect} in (
                {PolicyEffect.ALLOW, PolicyEffect.DENY},
                {PolicyEffect.ALLOW, PolicyEffect.MANDATORY_DENY},
            )
            if same_scope and same_priority and same_tools and same_agents and opposite_effects:
                conflicts.append(
                    f"Conflicting rules '{r1.rule_id}' ({r1.effect.value}) and '{r2.rule_id}' ({r2.effect.value}) "
                    f"at scope={r1.scope.value}, priority={r1.priority}."
                )

    return conflicts


# ---------------------------------------------------------------------------
# Rule Matching (Pure Declarative — No eval/exec)
# ---------------------------------------------------------------------------


def _rule_matches(
    rule: DeclarativePolicyRule,
    ctx: PolicyEvaluationContext,
    destination: Destination | None,
    hour: int,
) -> bool:
    """Evaluate all declarative conditions against context (logical AND)."""
    if not rule.enabled:
        return False

    c = rule.conditions

    if c.emergency_lockdown and not (ctx.emergency_lockdown or settings.POLICY_EMERGENCY_LOCKDOWN):
        return False

    if c.agent_ids is not None:
        if ctx.agent_id is None or ctx.agent_id not in c.agent_ids:
            return False

    if c.tool_names is not None:
        if ctx.tool_name is None or ctx.tool_name not in c.tool_names:
            return False

    if c.blocked_classifications is not None:
        if ctx.data_classification not in c.blocked_classifications:
            return False

    if c.min_data_classification is not None:
        if _CLASSIFICATION_RANK[ctx.data_classification] < _CLASSIFICATION_RANK[c.min_data_classification]:
            return False

    if c.required_capabilities and rule.effect in (PolicyEffect.DENY, PolicyEffect.MANDATORY_DENY):
        if set(c.required_capabilities).issubset(ctx.agent_capabilities):
            return False

    if c.blocked_destinations is not None:
        if destination is None or not any(
            destination_matches(destination, parse_destination(entry, policy_entry=True))
            for entry in c.blocked_destinations
        ):
            return False

    if c.destination_allowlist is not None:
        in_allowlist = destination is not None and any(
            destination_matches(destination, parse_destination(entry, policy_entry=True))
            for entry in c.destination_allowlist
        )
        if in_allowlist != (rule.effect == PolicyEffect.ALLOW):
            return False

    if c.max_requests_per_minute is not None:
        within_budget = (
            ctx.requests_in_last_minute is not None
            and ctx.requests_in_last_minute <= c.max_requests_per_minute
        )
        if within_budget != (rule.effect == PolicyEffect.ALLOW):
            return False

    if c.allowed_hours_utc is not None:
        start_h, end_h = c.allowed_hours_utc
        in_window = (
            start_h <= hour <= end_h
            if start_h <= end_h
            else (hour >= start_h or hour <= end_h)
        )
        if rule.effect in (PolicyEffect.DENY, PolicyEffect.MANDATORY_DENY, PolicyEffect.REQUIRE_APPROVAL):
            if in_window:
                return False
        else:
            if not in_window:
                return False

    if c.min_risk_score is not None:
        if ctx.risk_score < c.min_risk_score:
            return False

    return True


def _matched_result(
    rules: list[DeclarativePolicyRule], *, decision: EnforcementDecision, precedence_stage: str,
    reasons: list[str], policy_version: str,
) -> PolicyEvaluationResult:
    result = PolicyEvaluationResult(
        decision=decision, precedence_stage=precedence_stage, policy_version=policy_version,
        matched_rules=[rule.rule_id for rule in rules], reasons=reasons,
    )
    result._matched_policy_ids = tuple(sorted({rule._source_policy_id for rule in rules if rule._source_policy_id}))
    return result


# ---------------------------------------------------------------------------
# Precedence Evaluator
# ---------------------------------------------------------------------------


@observed("policy.evaluate", "policy_latency_seconds")
def evaluate_policies(
    ctx: PolicyEvaluationContext,
    tenant_rules: Optional[List[DeclarativePolicyRule]] = None,
    policy_version: str = "baseline-v1",
) -> PolicyEvaluationResult:
    """Evaluate declarative policies using strict precedence:

    1. Mandatory deny (platform-wide + rule effect MANDATORY_DENY + hard_violation)
    2. Explicit deny
    3. Authorization and capability checks
    4. Approval requirement (NEVER overrides mandatory deny)
    5. Explicit allow
    6. Default deny
    """
    all_rules = sorted(
        get_platform_mandatory_rules() + list(tenant_rules or []),
        key=lambda r: r.priority,
    )

    matched_mandatory_deny: List[DeclarativePolicyRule] = []
    matched_deny: List[DeclarativePolicyRule] = []
    matched_approval: List[DeclarativePolicyRule] = []
    matched_allow: List[DeclarativePolicyRule] = []

    try:
        destination = parse_destination(ctx.destination) if ctx.destination is not None else None
    except ValueError:
        return PolicyEvaluationResult(
            decision=EnforcementDecision.DENY,
            precedence_stage="MANDATORY_DENY",
            matched_rules=[],
            reasons=["Destination could not be validated."],
            policy_version=policy_version,
        )
    hour = ctx.current_hour_utc if ctx.current_hour_utc is not None else datetime.now(timezone.utc).hour
    for rule in all_rules:
        if not _rule_matches(rule, ctx, destination, hour):
            continue
        if rule.effect == PolicyEffect.MANDATORY_DENY or rule.scope == PolicyScope.PLATFORM_MANDATORY:
            if rule.effect == PolicyEffect.MANDATORY_DENY:
                matched_mandatory_deny.append(rule)
            elif rule.effect == PolicyEffect.DENY:
                matched_deny.append(rule)
        elif rule.effect == PolicyEffect.DENY:
            matched_deny.append(rule)
        elif rule.effect == PolicyEffect.REQUIRE_APPROVAL:
            matched_approval.append(rule)
        elif rule.effect == PolicyEffect.ALLOW:
            matched_allow.append(rule)

    # 1. MANDATORY DENY (approval NEVER overrides)
    if ctx.hard_violation or matched_mandatory_deny:
        reasons = [r.reason for r in matched_mandatory_deny]
        if ctx.hard_violation and not reasons:
            reasons.append("Mandatory deny: hard security violation detected.")
        return _matched_result(
            matched_mandatory_deny,
            decision=EnforcementDecision.DENY,
            precedence_stage="MANDATORY_DENY",
            reasons=reasons,
            policy_version=policy_version,
        )

    # 2. EXPLICIT DENY
    if matched_deny:
        return _matched_result(
            matched_deny,
            decision=EnforcementDecision.DENY,
            precedence_stage="EXPLICIT_DENY",
            reasons=[r.reason for r in matched_deny],
            policy_version=policy_version,
        )

    # 3. AUTHORIZATION & CAPABILITY CHECKS
    required = set(ctx.required_capabilities)
    for rule in matched_approval + matched_allow:
        required.update(rule.conditions.required_capabilities or [])
    missing_caps = sorted(required.difference(ctx.agent_capabilities))
    if missing_caps:
        return PolicyEvaluationResult(
            decision=EnforcementDecision.DENY,
            precedence_stage="CAPABILITY_CHECK",
            matched_rules=["CAPABILITY_CHECK_FAILED"],
            reasons=[f"Agent lacks required capability scope(s): {', '.join(missing_caps)}"],
            policy_version=policy_version,
        )

    # 4. APPROVAL REQUIREMENT
    if matched_approval:
        if not ctx.approval_granted:
            return _matched_result(
                matched_approval,
                decision=EnforcementDecision.REQUIRE_APPROVAL,
                precedence_stage="APPROVAL_REQUIREMENT",
                reasons=[r.reason for r in matched_approval],
                policy_version=policy_version,
            )

    # 5. EXPLICIT ALLOW
    if matched_allow:
        return _matched_result(
            matched_allow,
            decision=EnforcementDecision.ALLOW,
            precedence_stage="EXPLICIT_ALLOW",
            reasons=[r.reason for r in matched_allow],
            policy_version=policy_version,
        )

    # 6. DEFAULT DENY
    return PolicyEvaluationResult(
        decision=EnforcementDecision.DENY,
        precedence_stage="DEFAULT_DENY",
        matched_rules=[],
        reasons=["Default deny: no explicit allow policy matched the request."],
        policy_version=policy_version,
    )


# ---------------------------------------------------------------------------
# Transactional DB Loading, Activation & Rollback
# ---------------------------------------------------------------------------


async def load_active_tenant_rules(
    db: AsyncSession,
    tenant_id: uuid.UUID,
    use_cache: bool = True,
) -> Tuple[str, List[DeclarativePolicyRule]]:
    """Load active immutable policy versions for a tenant, using stale-safe cache."""
    stmt = (
        select(Policy.id, PolicyVersion.id, PolicyVersion.rule_definition)
        .select_from(Policy)
        .join(PolicyVersion, PolicyVersion.policy_id == Policy.id)
        .where(
            Policy.tenant_id == tenant_id,
            PolicyVersion.tenant_id == tenant_id,
            Policy.status == "ACTIVE",
            PolicyVersion.is_active.is_(True),
        )
        .order_by(Policy.priority.asc(), PolicyVersion.id.asc())
    )
    rows = (await db.execute(stmt)).all()

    version_tag = (
        "policy-set-" + sha256(b"".join(version_id.bytes for _, version_id, _ in rows)).hexdigest()
        if rows else "baseline-v1"
    )
    if use_cache:
        cached = policy_cache.get(tenant_id)
        if cached is not None and cached[0] == version_tag:
            return cached

    rules = []
    for policy_id, _, definition in rows:
        for rule in DeclarativePolicyDefinition.model_validate(definition).rules:
            rule._source_policy_id = policy_id
            rules.append(rule)
    if any(rule.scope == PolicyScope.PLATFORM_MANDATORY for rule in rules):
        raise ValueError("Tenant policy contains a platform rule")
    if use_cache:
        policy_cache.set(tenant_id, version_tag, rules)
    return version_tag, rules


async def lock_policy_tenant(db: AsyncSession, tenant_id: uuid.UUID) -> None:
    """Serialize policy writes and budget checks for one tenant's transaction."""
    if db.get_bind().dialect.name == "sqlite":
        statement = (
            update(Tenant).where(Tenant.id == tenant_id)
            .values(updated_at=Tenant.updated_at).returning(Tenant.id)
        )
        result = await db.execute(statement)
    else:
        result = await db.execute(select(Tenant.id).where(Tenant.id == tenant_id).with_for_update())
    if result.scalar_one_or_none() is None:
        raise LookupError("Tenant not found")


async def activate_policy_version(
    db: AsyncSession,
    tenant_id: uuid.UUID,
    policy_id: uuid.UUID,
    version_number: Optional[int] = None,
) -> PolicyVersion:
    """Stage activation or rollback in the caller's transaction."""
    await lock_policy_tenant(db, tenant_id)
    policy_res = await db.execute(
        select(Policy).where(Policy.id == policy_id, Policy.tenant_id == tenant_id)
    )
    policy = policy_res.scalar_one_or_none()
    if policy is None:
        raise ValueError("Policy not found for tenant")

    ver_stmt = select(PolicyVersion).where(
        PolicyVersion.policy_id == policy.id,
        PolicyVersion.tenant_id == tenant_id,
    )
    if version_number is not None:
        ver_stmt = ver_stmt.where(PolicyVersion.version_number == version_number)
    else:
        ver_stmt = ver_stmt.order_by(PolicyVersion.version_number.desc()).limit(1)

    target_ver = (await db.execute(ver_stmt)).scalar_one_or_none()
    if target_ver is None:
        raise ValueError("Requested policy version not found")

    candidate_def = DeclarativePolicyDefinition.model_validate(target_ver.rule_definition)

    # Load other active policies' rules for conflict validation
    other_stmt = (
        select(PolicyVersion)
        .join(Policy, PolicyVersion.policy_id == Policy.id)
        .where(
            Policy.tenant_id == tenant_id,
            PolicyVersion.tenant_id == tenant_id,
            Policy.id != policy.id,
            Policy.status == "ACTIVE",
            PolicyVersion.is_active.is_(True),
        )
    )
    other_vers = (await db.execute(other_stmt)).scalars().all()
    other_rules: List[DeclarativePolicyRule] = []
    for ov in other_vers:
        other_rules.extend(DeclarativePolicyDefinition.model_validate(ov.rule_definition).rules)

    conflicts = validate_policy_conflicts(candidate_def.rules, other_rules)
    if conflicts:
        raise ValueError("Policy conflict detected: " + "; ".join(conflicts))

    # Deactivate existing versions for this policy and activate target_ver
    all_vers = (
        await db.execute(
            select(PolicyVersion).where(
                PolicyVersion.policy_id == policy.id,
                PolicyVersion.tenant_id == tenant_id,
                PolicyVersion.is_active.is_(True),
            )
        )
    ).scalars().all()
    for version in all_vers:
        if version.id != target_ver.id:
            version.is_active = False
    await db.flush()
    target_ver.is_active = True
    policy.status = "ACTIVE"
    await db.flush()
    return target_ver
