"""Phase 7 tests: Explainable Risk Engine & Declarative Policy Engine.

Covers:
  - 0-100 risk scoring across all 8 signals + signal contributions & reasons
  - Severity threshold boundaries (LOW 0-34, MEDIUM 35-64, HIGH 65-84, CRITICAL 85-100)
  - Hard security violations overriding low numerical scores
  - Missing signals & unavailable detector dependencies (fail-closed when required)
  - Declarative policy language rejecting eval()/exec()
  - Strict precedence: Mandatory deny -> Explicit deny -> Capability check -> Approval -> Allow -> Default deny
  - Approval NEVER overriding mandatory deny
  - Conflict validation, immutable policy versions, transactional activation & rollback
  - Stale cache TTL expiry & invalidation on activation
  - API endpoints: GET/POST /v1/policies, POST /v1/policies/{id}/activate, POST /v1/policies/simulate, GET /v1/risk/events
"""

from __future__ import annotations

import time
import uuid
from unittest.mock import patch

import pytest
from pydantic import ValidationError
from sqlalchemy import select
from sqlalchemy.exc import OperationalError

from app.auth.roles import HumanRole, ROLE_PERMISSIONS_MAP
from app.auth.session import session_store
from app.core.database import get_session_factory
from app.core.config import settings
from app.execution.runtime import evaluate_execution, execute_authorized_action
from app.models.agent import Agent, Integration, Tool
from app.models.base import Base
from app.models.risk import RiskEvent
from app.models.policy import Policy, PolicyVersion
from app.models.tenant import Membership, Role, Tenant, User
from app.schemas.dlp import DataClassification
from app.schemas.execution import ExecutionEvaluateRequest, ExecutionExecuteRequest
from app.schemas.risk_policy import (
    DeclarativePolicyDefinition,
    DeclarativePolicyRule,
    DetectorAvailabilityStatus,
    EnforcementDecision,
    PolicyCondition,
    PolicyEffect,
    PolicyEvaluationContext,
    PolicyScope,
    RiskSeverity,
    RiskSignalInput,
    RiskThresholds,
    RiskWeights,
    ToolPrivilegeLevel,
)
from app.security.policies.engine import (
    PolicyCache,
    evaluate_policies,
    load_active_tenant_rules,
    validate_policy_conflicts,
)
from app.security.risk.engine import evaluate_risk, map_score_to_severity


# ===========================================================================
# 1. Explainable Risk Engine Tests
# ===========================================================================


class TestExplainableRiskEngine:
    def test_threshold_boundaries(self):
        assert map_score_to_severity(0.0) == RiskSeverity.LOW
        assert map_score_to_severity(34.99) == RiskSeverity.LOW
        assert map_score_to_severity(35.0) == RiskSeverity.MEDIUM
        assert map_score_to_severity(64.99) == RiskSeverity.MEDIUM
        assert map_score_to_severity(65.0) == RiskSeverity.HIGH
        assert map_score_to_severity(84.99) == RiskSeverity.HIGH
        assert map_score_to_severity(85.0) == RiskSeverity.CRITICAL
        assert map_score_to_severity(100.0) == RiskSeverity.CRITICAL

    def test_invalid_weights_and_thresholds_rejected(self):
        with pytest.raises(ValidationError, match="sum to 100.0"):
            RiskWeights(prompt_injection=50.0)  # sum != 100

        with pytest.raises(ValidationError, match="Thresholds must satisfy"):
            RiskThresholds(medium_min=70.0, high_min=60.0, critical_min=85.0)

    def test_all_signals_explainable_breakdown(self):
        signals = RiskSignalInput(
            prompt_injection_score=0.8,
            jailbreak_score=0.6,
            data_classification=DataClassification.RESTRICTED,
            tool_privilege=ToolPrivilegeLevel.NETWORK,
            agent_permission_violation=False,
            destination="https://external.example.invalid",
            destination_trust_risk=0.8,
            behavioral_anomaly_score=0.4,
            execution_context_risk=0.5,
        )
        res = evaluate_risk(signals, policy_version="v2")
        assert res.is_heuristic_threshold is True
        assert res.policy_version == "v2"
        assert len(res.signal_contributions) == 8
        assert sum(c.contribution for c in res.signal_contributions) == pytest.approx(res.risk_score, abs=0.05)
        assert res.risk_score == pytest.approx(20.0 + 12.0 + 16.0 + 6.0 + 0.0 + 4.0 + 2.0 + 2.5, abs=0.05)
        assert res.severity == RiskSeverity.MEDIUM
        assert res.decision == EnforcementDecision.ALLOW
        assert any("prompt injection" in r.lower() for r in res.reasons)

    def test_hard_security_violations_override_low_score(self):
        # Low numerical score (~1.0), but hard violation -> CRITICAL + DENY
        for kwargs in (
            {"emergency_lockdown": True},
            {"agent_permission_violation": True},
            {"ssrf_or_blocked_destination": True},
            {"secret_exfiltration_detected": True},
            {"prompt_detector_status": DetectorAvailabilityStatus.FAILED_CLOSED},
        ):
            sig = RiskSignalInput(**kwargs)
            res = evaluate_risk(sig)
            assert res.hard_violation_triggered is True
            assert res.severity == RiskSeverity.CRITICAL
            assert res.decision == EnforcementDecision.DENY

    def test_missing_signals_and_unavailable_dependencies(self):
        # Optional mode: missing signals recorded as UNAVAILABLE
        sig_opt = RiskSignalInput(
            prompt_injection_score=None,
            jailbreak_score=None,
            data_classification=None,
            behavioral_anomaly_score=None,
            require_all_detectors=False,
        )
        res_opt = evaluate_risk(sig_opt)
        assert res_opt.detector_availability["prompt_injection"] == "UNAVAILABLE"
        assert res_opt.detector_availability["dlp"] == "UNAVAILABLE"
        assert res_opt.detector_availability["behavioral_anomaly"] == "UNAVAILABLE"

        # Strict mode: missing required detector fails closed -> CRITICAL + DENY
        sig_strict = RiskSignalInput(
            prompt_injection_score=None,
            require_all_detectors=True,
        )
        res_strict = evaluate_risk(sig_strict)
        assert res_strict.hard_violation_triggered is True
        assert res_strict.severity == RiskSeverity.CRITICAL
        assert res_strict.decision == EnforcementDecision.DENY

    def test_runtime_risk_configuration_and_missing_signal_status(self, monkeypatch):
        monkeypatch.setattr(settings, "RISK_THRESHOLDS", RiskThresholds(high_min=40, critical_min=70))
        monkeypatch.setattr(settings, "RISK_WEIGHTS", RiskWeights(
            prompt_injection=100, jailbreak=0, data_sensitivity=0, tool_privilege=0,
            permission_violation=0, destination_trust=0, behavioral_anomaly=0, execution_context=0,
        ))
        result = evaluate_risk(RiskSignalInput(prompt_injection_score=0.4))
        assert result.risk_score == 40
        assert result.severity == RiskSeverity.HIGH
        assert result.detector_availability["jailbreak"] == "UNAVAILABLE"
        failed = evaluate_risk(RiskSignalInput(prompt_detector_status=DetectorAvailabilityStatus.FAILED_CLOSED))
        assert failed.detector_availability["prompt_injection"] == "FAILED_CLOSED"
        assert failed.decision == EnforcementDecision.DENY


# ===========================================================================
# 2. Declarative Policy Engine, Precedence, Conflicts & Cache Tests
# ===========================================================================


class TestDeclarativePolicyEngine:
    def test_rejects_executable_expressions_and_invalid_policies(self):
        with pytest.raises(ValidationError, match="forbidden"):
            DeclarativePolicyRule(
                rule_id="BAD-001",
                name="eval('os.system(1)')",
                effect=PolicyEffect.ALLOW,
                reason="bad",
            )

        with pytest.raises(ValidationError, match="between 0 and 23"):
            PolicyCondition(allowed_hours_utc=(8, 25))

        with pytest.raises(ValidationError, match="both allowlist and blocklist"):
            PolicyCondition(
                destination_allowlist=["api.internal"],
                blocked_destinations=["api.internal"],
            )

        with pytest.raises(ValidationError, match="Duplicate rule_id"):
            DeclarativePolicyDefinition(
                rules=[
                    DeclarativePolicyRule(rule_id="DUP-1", name="R1", effect=PolicyEffect.ALLOW, reason="ok"),
                    DeclarativePolicyRule(rule_id="DUP-1", name="R2", effect=PolicyEffect.DENY, reason="no"),
                ]
            )

    def test_precedence_and_approval_never_overrides_mandatory_deny(self):
        tenant_id = uuid.uuid4()
        allow_rule = DeclarativePolicyRule(
            rule_id="ALLOW-TOOL",
            name="Allow Search",
            scope=PolicyScope.TOOL,
            effect=PolicyEffect.ALLOW,
            priority=50,
            conditions=PolicyCondition(tool_names=["web_search"]),
            reason="Search allowed",
        )
        approval_rule = DeclarativePolicyRule(
            rule_id="APPROVE-TOOL",
            name="Approve Search",
            scope=PolicyScope.TOOL,
            effect=PolicyEffect.REQUIRE_APPROVAL,
            priority=40,
            conditions=PolicyCondition(tool_names=["web_search"]),
            reason="Approval needed",
        )
        deny_rule = DeclarativePolicyRule(
            rule_id="DENY-TOOL",
            name="Deny Search",
            scope=PolicyScope.TOOL,
            effect=PolicyEffect.DENY,
            priority=30,
            conditions=PolicyCondition(tool_names=["web_search"]),
            reason="Explicitly denied",
        )

        # 1. Platform mandatory deny (SECRET) + approval_granted=True -> still MANDATORY_DENY
        ctx_mand = PolicyEvaluationContext(
            tenant_id=tenant_id,
            tool_name="web_search",
            data_classification=DataClassification.SECRET,
            approval_granted=True,
        )
        res_mand = evaluate_policies(ctx_mand, tenant_rules=[allow_rule, approval_rule])
        assert res_mand.decision == EnforcementDecision.DENY
        assert res_mand.precedence_stage == "MANDATORY_DENY"
        assert res_mand.approval_overridden_mandatory_deny is False

        # 2. Explicit deny beats capability/approval/allow
        ctx_deny = PolicyEvaluationContext(
            tenant_id=tenant_id,
            tool_name="web_search",
            approval_granted=True,
        )
        res_deny = evaluate_policies(ctx_deny, tenant_rules=[allow_rule, approval_rule, deny_rule])
        assert res_deny.decision == EnforcementDecision.DENY
        assert res_deny.precedence_stage == "EXPLICIT_DENY"

        # 3. Capability check beats approval & allow
        ctx_cap = PolicyEvaluationContext(
            tenant_id=tenant_id,
            tool_name="web_search",
            agent_capabilities=["tools:read"],
            required_capabilities=["tools:execute"],
        )
        res_cap = evaluate_policies(ctx_cap, tenant_rules=[allow_rule, approval_rule])
        assert res_cap.decision == EnforcementDecision.DENY
        assert res_cap.precedence_stage == "CAPABILITY_CHECK"

        # 4. Approval requirement (when not granted -> REQUIRE_APPROVAL; when granted -> falls through to ALLOW)
        ctx_need_app = PolicyEvaluationContext(
            tenant_id=tenant_id,
            tool_name="web_search",
            agent_capabilities=["tools:execute"],
            required_capabilities=["tools:execute"],
            approval_granted=False,
        )
        res_need_app = evaluate_policies(ctx_need_app, tenant_rules=[allow_rule, approval_rule])
        assert res_need_app.decision == EnforcementDecision.REQUIRE_APPROVAL
        assert res_need_app.precedence_stage == "APPROVAL_REQUIREMENT"

        ctx_has_app = ctx_need_app.model_copy(update={"approval_granted": True})
        res_has_app = evaluate_policies(ctx_has_app, tenant_rules=[allow_rule, approval_rule])
        assert res_has_app.decision == EnforcementDecision.ALLOW
        assert res_has_app.precedence_stage == "EXPLICIT_ALLOW"

        # 5. Default deny when no allow rule matches
        ctx_default = PolicyEvaluationContext(tenant_id=tenant_id, tool_name="unknown_tool")
        res_default = evaluate_policies(ctx_default, tenant_rules=[allow_rule])
        assert res_default.decision == EnforcementDecision.DENY
        assert res_default.precedence_stage == "DEFAULT_DENY"

    def test_budgets_time_restrictions_and_destination_allowlists(self):
        tenant_id = uuid.uuid4()
        rules = [
            DeclarativePolicyRule(
                rule_id="BUDGET-01",
                name="Rate budget",
                effect=PolicyEffect.DENY,
                priority=10,
                conditions=PolicyCondition(max_requests_per_minute=60),
                reason="Request budget exceeded (>60 rpm)",
            ),
            DeclarativePolicyRule(
                rule_id="HOURS-01",
                name="Business hours only",
                effect=PolicyEffect.DENY,
                priority=11,
                conditions=PolicyCondition(allowed_hours_utc=(8, 18)),
                reason="Outside allowed UTC hours (08:00-18:00)",
            ),
            DeclarativePolicyRule(
                rule_id="DEST-01",
                name="Allowlisted API only",
                effect=PolicyEffect.DENY,
                priority=12,
                conditions=PolicyCondition(destination_allowlist=["api.trusted.internal"]),
                reason="Destination not in allowlist",
            ),
            DeclarativePolicyRule(
                rule_id="ALLOW-ALL",
                name="Allow valid",
                effect=PolicyEffect.ALLOW,
                priority=100,
                reason="Within budget, hours, and allowlist",
            ),
        ]

        ok_ctx = PolicyEvaluationContext(
            tenant_id=tenant_id,
            requests_in_last_minute=10,
            current_hour_utc=12,
            destination="https://api.trusted.internal/v1",
        )
        assert evaluate_policies(ok_ctx, rules).decision == EnforcementDecision.ALLOW

        over_budget = ok_ctx.model_copy(update={"requests_in_last_minute": 61})
        assert evaluate_policies(over_budget, rules).decision == EnforcementDecision.DENY

        after_hours = ok_ctx.model_copy(update={"current_hour_utc": 22})
        assert evaluate_policies(after_hours, rules).decision == EnforcementDecision.DENY

        bad_dest = ok_ctx.model_copy(update={"destination": "https://untrusted.example.invalid"})
        assert evaluate_policies(bad_dest, rules).decision == EnforcementDecision.DENY
        different_host = ok_ctx.model_copy(update={"destination": "https://example.invalid/api.trusted.internal"})
        assert evaluate_policies(different_host, rules).decision == EnforcementDecision.DENY
        unknown_budget = ok_ctx.model_copy(update={"requests_in_last_minute": None})
        assert evaluate_policies(unknown_budget, rules).decision == EnforcementDecision.DENY

    def test_invalid_fields_and_unscoped_rules_are_rejected(self):
        with pytest.raises(ValidationError, match="Extra inputs"):
            PolicyCondition.model_validate({"expression": "value"})
        with pytest.raises(ValidationError, match="AGENT rules require agent_ids"):
            DeclarativePolicyRule(rule_id="fixture", name="Fixture", scope="AGENT", effect="ALLOW", reason="Fixture")
        with pytest.raises(ValidationError, match="both allowlist and blocklist"):
            PolicyCondition(destination_allowlist=["https://APP.example.invalid:443"], blocked_destinations=["app.example.invalid"])

    def test_agent_capability_and_lockdown_precede_approval(self, monkeypatch):
        agent_id = uuid.uuid4()
        rule = DeclarativePolicyRule(
            rule_id="fixture-agent", name="Fixture", effect="ALLOW", scope="AGENT", reason="Fixture",
            conditions={"agent_ids": [agent_id], "required_capabilities": ["tools:read"]},
        )
        context = PolicyEvaluationContext(tenant_id=uuid.uuid4(), agent_id=agent_id, approval_granted=True)
        assert evaluate_policies(context, [rule]).precedence_stage == "CAPABILITY_CHECK"
        authorized = context.model_copy(update={"agent_capabilities": ["tools:read"]})
        assert evaluate_policies(authorized, [rule]).decision == EnforcementDecision.ALLOW
        other_agent = authorized.model_copy(update={"agent_id": uuid.uuid4()})
        assert evaluate_policies(other_agent, [rule]).precedence_stage == "DEFAULT_DENY"
        monkeypatch.setattr(settings, "POLICY_EMERGENCY_LOCKDOWN", True)
        assert evaluate_policies(authorized, [rule]).precedence_stage == "MANDATORY_DENY"

    def test_conflict_validation(self):
        r_allow = DeclarativePolicyRule(
            rule_id="R-A",
            name="Allow tool",
            scope=PolicyScope.TOOL,
            effect=PolicyEffect.ALLOW,
            priority=50,
            conditions=PolicyCondition(tool_names=["sql_query"]),
            reason="allow",
        )
        r_deny = DeclarativePolicyRule(
            rule_id="R-D",
            name="Deny tool",
            scope=PolicyScope.TOOL,
            effect=PolicyEffect.DENY,
            priority=50,
            conditions=PolicyCondition(tool_names=["sql_query"]),
            reason="deny",
        )
        conflicts = validate_policy_conflicts([r_allow], [r_deny])
        assert len(conflicts) == 1
        assert "Conflicting rules" in conflicts[0]

    def test_stale_policy_cache_eviction_and_invalidation(self):
        cache = PolicyCache(ttl_seconds=0.05)
        tid = uuid.uuid4()
        rule = DeclarativePolicyRule(rule_id="R1", name="R1", effect=PolicyEffect.ALLOW, reason="ok")
        cache.set(tid, "v1", [rule])
        assert cache.get(tid) is not None

        # Wait past TTL -> stale cache evicted
        time.sleep(0.07)
        assert cache.get(tid) is None

        # Explicit invalidation
        cache.set(tid, "v2", [rule])
        cache.invalidate(tid)
        assert cache.get(tid) is None


# ===========================================================================
# 3. API, Transactional Versioning, Rollback & Tenant Isolation Tests
# ===========================================================================


class TestPolicyAndRiskAPI:
    def test_risk_events_table_in_metadata(self):
        assert "risk_events" in Base.metadata.tables

    @pytest.mark.asyncio
    async def test_policy_and_risk_endpoints_require_auth(self, async_client):
        assert (await async_client.get("/v1/policies")).status_code == 401
        assert (await async_client.post("/v1/policies", json={})).status_code == 401
        assert (await async_client.post(f"/v1/policies/{uuid.uuid4()}/activate", json={})).status_code == 401
        assert (await async_client.post("/v1/policies/simulate", json={})).status_code == 401
        assert (await async_client.get("/v1/risk/events")).status_code == 401
        assert (await async_client.get("/api/v1/policies")).status_code == 401
        assert (await async_client.post("/api/v1/policies", json={})).status_code == 401
        assert (await async_client.post(f"/api/v1/policies/{uuid.uuid4()}/activate", json={})).status_code == 401
        assert (await async_client.post("/api/v1/policies/simulate", json={})).status_code == 401
        assert (await async_client.get("/api/v1/risk/events")).status_code == 401

    @pytest.mark.asyncio
    async def test_policy_versioning_activation_rollback_simulation_and_risk_events(self, async_client, monkeypatch):
        session_factory = get_session_factory()
        async with session_factory() as db:
            tenant_a = Tenant(name="Pol Tenant A", slug=f"pol-a-{uuid.uuid4().hex[:6]}", status="ACTIVE")
            tenant_b = Tenant(name="Pol Tenant B", slug=f"pol-b-{uuid.uuid4().hex[:6]}", status="ACTIVE")
            db.add_all([tenant_a, tenant_b])
            await db.flush()

            admin_role = Role(name=HumanRole.TENANT_ADMIN.value, description="Admin", is_system=True)
            viewer_role = Role(name=HumanRole.VIEWER.value, description="Viewer", is_system=True)
            db.add_all([admin_role, viewer_role])
            await db.flush()

            admin_a = User(email=f"pol-a-{uuid.uuid4().hex[:6]}@internal", full_name="Admin A", is_active=True)
            admin_b = User(email=f"pol-b-{uuid.uuid4().hex[:6]}@internal", full_name="Admin B", is_active=True)
            viewer_a = User(email=f"pol-v-{uuid.uuid4().hex[:6]}@internal", full_name="Viewer A", is_active=True)
            db.add_all([admin_a, admin_b, viewer_a])
            await db.flush()

            db.add_all([
                Membership(tenant_id=tenant_a.id, user_id=admin_a.id, role_id=admin_role.id, status="ACTIVE"),
                Membership(tenant_id=tenant_b.id, user_id=admin_b.id, role_id=admin_role.id, status="ACTIVE"),
                Membership(tenant_id=tenant_a.id, user_id=viewer_a.id, role_id=viewer_role.id, status="ACTIVE"),
            ])

            # Seed one RiskEvent per tenant to test /v1/risk/events isolation
            db.add(
                RiskEvent(
                    tenant_id=tenant_a.id,
                    tool_name="sql_query",
                    risk_score=72.0,
                    severity="HIGH",
                    decision="REQUIRE_APPROVAL",
                    hard_violation_triggered=False,
                    signal_contributions=[],
                    reasons=["High-privilege tool"],
                    detector_availability={"prompt_injection": "AVAILABLE"},
                    policy_version="v1",
                    matched_rules=["R1"],
                )
            )
            db.add(
                RiskEvent(
                    tenant_id=tenant_b.id,
                    tool_name="shell",
                    risk_score=95.0,
                    severity="CRITICAL",
                    decision="DENY",
                    hard_violation_triggered=True,
                    signal_contributions=[],
                    reasons=["Lockdown"],
                    detector_availability={"prompt_injection": "AVAILABLE"},
                    policy_version="v1",
                    matched_rules=["PLAT-MAND-LOCKDOWN-001"],
                )
            )
            await db.commit()
            ta_id, aa_id = str(tenant_a.id), str(admin_a.id)
            tb_id, ab_id = str(tenant_b.id), str(admin_b.id)
            va_id = str(viewer_a.id)

        # Viewer cannot create policies (403)
        sess_v = await session_store.create_session(
            user_id=va_id, email="v@internal", active_tenant_id=ta_id, access_token="tv"
        )
        async_client.cookies.set("ash_session", sess_v.session_id)
        r_forbid = await async_client.post(
            "/v1/policies",
            json={
                "name": "ViewerPolicy",
                "rule_definition": {
                    "rules": [{"rule_id": "R1", "name": "R1", "effect": "ALLOW", "reason": "ok"}]
                },
            },
            headers={"X-CSRF-Token": sess_v.csrf_token},
        )
        assert r_forbid.status_code == 403

        # Admin A creates v1 (Allow web_search) and activates it
        sess_a = await session_store.create_session(
            user_id=aa_id, email="a@internal", active_tenant_id=ta_id, access_token="ta"
        )
        headers_a = {"X-CSRF-Token": sess_a.csrf_token}
        async_client.cookies.set("ash_session", sess_a.session_id)

        fixture_draft = {
            "name": "FixturePolicy",
            "activate": True,
            "rule_definition": {"rules": [{"rule_id": "FIXTURE-DRAFT", "name": "Fixture", "effect": "ALLOW", "reason": "Fixture"}]},
        }
        assert (await async_client.post("/api/v1/policies", json=fixture_draft)).status_code == 403
        with monkeypatch.context() as restricted:
            restricted.setitem(
                ROLE_PERMISSIONS_MAP, HumanRole.TENANT_ADMIN.value,
                ROLE_PERMISSIONS_MAP[HumanRole.TENANT_ADMIN.value] - {"policies:publish"},
            )
            response = await async_client.post("/api/v1/policies", json=fixture_draft, headers=headers_a)
            assert response.status_code == 403

        r_v1 = await async_client.post(
            "/v1/policies",
            json={
                "name": "SearchPolicy",
                "description": "Controls web_search",
                "policy_type": "GUARDRAIL",
                "target_type": "TOOL",
                "priority": 50,
                "activate": True,
                "rule_definition": {
                    "rules": [
                        {
                            "rule_id": "ALLOW-SEARCH",
                            "name": "Allow Search",
                            "scope": "TOOL",
                            "effect": "ALLOW",
                            "priority": 50,
                            "conditions": {"tool_names": ["web_search"]},
                            "reason": "Search allowed in v1",
                        }
                    ]
                },
            },
            headers=headers_a,
        )
        assert r_v1.status_code == 201
        p_body = r_v1.json()
        policy_id = p_body["id"]
        assert p_body["active_version"] == 1

        # Simulate with active v1 -> ALLOW
        r_sim1 = await async_client.post(
            "/api/v1/policies/simulate",
            json={"tool_name": "web_search"},
            headers=headers_a,
        )
        assert r_sim1.status_code == 200
        assert r_sim1.json()["policy"]["decision"] == "ALLOW"
        r_high_risk = await async_client.post(
            "/api/v1/policies/simulate", headers=headers_a,
            json={"tool_name": "web_search", "signals": {"ssrf_or_blocked_destination": True}, "approval_granted": True},
        )
        assert r_high_risk.status_code == 200
        assert r_high_risk.json()["decision"] == "DENY"
        assert r_high_risk.json()["risk"]["hard_violation_triggered"] is True

        # Append v2 (DENY web_search) and activate
        r_v2 = await async_client.post(
            "/v1/policies",
            json={
                "name": "SearchPolicy",
                "activate": True,
                "rule_definition": {
                    "rules": [
                        {
                            "rule_id": "DENY-SEARCH",
                            "name": "Deny Search",
                            "scope": "TOOL",
                            "effect": "DENY",
                            "priority": 50,
                            "conditions": {"tool_names": ["web_search"]},
                            "reason": "Search denied in v2",
                        }
                    ]
                },
            },
            headers=headers_a,
        )
        assert r_v2.status_code == 201
        assert r_v2.json()["active_version"] == 2
        assert len(r_v2.json()["versions"]) == 2
        assert r_v2.json()["versions"][0]["rule_definition"] == p_body["versions"][0]["rule_definition"]

        # Simulate with active v2 -> DENY (cache was invalidated on activation!)
        r_sim2 = await async_client.post(
            "/v1/policies/simulate",
            json={"tool_name": "web_search"},
            headers=headers_a,
        )
        assert r_sim2.status_code == 200
        assert r_sim2.json()["policy"]["decision"] == "DENY"

        # Roll back to v1 via /activate
        r_rb = await async_client.post(
            f"/v1/policies/{policy_id}/activate",
            json={"version_number": 1},
            headers=headers_a,
        )
        assert r_rb.status_code == 200
        assert r_rb.json()["version_number"] == 1
        assert r_rb.json()["is_active"] is True

        # Simulate after rollback -> ALLOW again!
        r_sim_rb = await async_client.post(
            "/v1/policies/simulate",
            json={"tool_name": "web_search"},
            headers=headers_a,
        )
        assert r_sim_rb.status_code == 200
        assert r_sim_rb.json()["policy"]["decision"] == "ALLOW"

        # Conflicting policy against active SearchPolicy -> 409 Conflict on activate
        r_conflict = await async_client.post(
            "/v1/policies",
            json={
                "name": "ConflictingSearchPolicy",
                "activate": True,
                "rule_definition": {
                    "rules": [
                        {
                            "rule_id": "CONFLICT-DENY",
                            "name": "Conflict Deny",
                            "scope": "TOOL",
                            "effect": "DENY",
                            "priority": 50,
                            "conditions": {"tool_names": ["web_search"]},
                            "reason": "Conflicts with ALLOW-SEARCH at scope=TOOL priority=50",
                        }
                    ]
                },
            },
            headers=headers_a,
        )
        assert r_conflict.status_code == 409

        # GET /v1/policies & GET /v1/risk/events (tenant A sees only tenant A)
        r_list = await async_client.get("/v1/policies")
        assert r_list.status_code == 200
        assert any(p["name"] == "SearchPolicy" for p in r_list.json())
        assert not any(p["name"] in ("FixturePolicy", "ConflictingSearchPolicy") for p in r_list.json())

        r_risk_a = await async_client.get("/api/v1/risk/events?severity=HIGH")
        assert r_risk_a.status_code == 200
        assert r_risk_a.json()["total"] == 1
        assert r_risk_a.json()["items"][0]["tool_name"] == "sql_query"
        assert r_risk_a.json()["items"][0]["detector_availability"]["prompt_injection"] == "AVAILABLE"

        # Tenant B cannot see Tenant A's policies or HIGH risk events
        sess_b = await session_store.create_session(
            user_id=ab_id, email="b@internal", active_tenant_id=tb_id, access_token="tb"
        )
        async_client.cookies.set("ash_session", sess_b.session_id)
        r_list_b = await async_client.get("/v1/policies")
        assert r_list_b.status_code == 200
        assert r_list_b.json() == []

        r_risk_b = await async_client.get("/v1/risk/events?severity=HIGH")
        assert r_risk_b.status_code == 200
        assert r_risk_b.json()["total"] == 0


@pytest.mark.asyncio
async def test_policy_snapshot_cache_checks_database_even_with_warm_entry():
    async with get_session_factory()() as db:
        tenant = Tenant(name="Fixture snapshot tenant", slug="fixture-snapshot")
        db.add(tenant)
        await db.flush()
        policy = Policy(tenant_id=tenant.id, name="Fixture snapshots", policy_type="GUARDRAIL", target_type="TENANT")
        db.add(policy)
        await db.flush()
        original = PolicyVersion(tenant_id=tenant.id, policy_id=policy.id, version_number=1, is_active=True,
            rule_definition={"rules": [{"rule_id": "FIXTURE-ALLOW", "name": "Fixture", "effect": "ALLOW", "reason": "Fixture"}]})
        db.add(original)
        await db.commit()
        old_tag, rules = await load_active_tenant_rules(db, tenant.id)
        rules[0].reason = "Locally modified"
        assert (await load_active_tenant_rules(db, tenant.id))[1][0].reason == "Fixture"

        # Publish a replacement without local cache invalidation, as another worker would.
        original.is_active = False
        await db.flush()
        db.add(PolicyVersion(tenant_id=tenant.id, policy_id=policy.id, version_number=2, is_active=True,
            rule_definition={"rules": [{"rule_id": "FIXTURE-DENY", "name": "Fixture", "effect": "DENY", "reason": "Fixture"}]}))
        await db.commit()
        new_tag, new_rules = await load_active_tenant_rules(db, tenant.id)
        assert new_tag != old_tag
        assert len(new_tag) <= 80
        assert evaluate_policies(PolicyEvaluationContext(tenant_id=tenant.id), new_rules).decision == EnforcementDecision.DENY
        with patch.object(db, "execute", side_effect=OperationalError("SELECT", None, RuntimeError("fixture"))):
            with pytest.raises(OperationalError):
                await load_active_tenant_rules(db, tenant.id)


@pytest.mark.asyncio
async def test_execution_uses_tenant_budget_and_rechecks_lockdown(monkeypatch):
    async with get_session_factory()() as db:
        tenant = Tenant(name="Fixture runtime tenant", slug="fixture-runtime")
        db.add(tenant)
        await db.flush()
        agent = Agent(tenant_id=tenant.id, name="Fixture", slug="fixture", model_name="fixture-model")
        integration = Integration(tenant_id=tenant.id, name="Fixture", integration_type="MCP", endpoint_url="https://fixture.invalid")
        policy = Policy(tenant_id=tenant.id, name="Fixture budget", policy_type="GUARDRAIL", target_type="TENANT")
        db.add_all([agent, integration, policy])
        await db.flush()
        tool = Tool(tenant_id=tenant.id, integration_id=integration.id, name="fixture_read")
        db.add_all([tool, PolicyVersion(
            tenant_id=tenant.id, policy_id=policy.id, version_number=1, is_active=True,
            rule_definition={"rules": [
                {"rule_id": "FIXTURE-BUDGET", "name": "Fixture", "effect": "DENY", "reason": "Budget exceeded", "conditions": {"max_requests_per_minute": 1}},
                {"rule_id": "FIXTURE-ALLOW", "name": "Fixture", "effect": "ALLOW", "priority": 200, "reason": "Fixture"},
            ]},
        )])
        await db.commit()
        request = ExecutionEvaluateRequest(agent_id=agent.id, tool_id=tool.id)
        first = await evaluate_execution(db, tenant_id=tenant.id, requesting_principal="fixture-principal", request=request)
        assert first.decision == EnforcementDecision.ALLOW
        assert len(first.signal_contributions) == 8
        assert first.detector_availability["jailbreak"] == "AVAILABLE"

        monkeypatch.setattr(settings, "POLICY_EMERGENCY_LOCKDOWN", True)
        with pytest.raises(PermissionError, match="lockdown"):
            await execute_authorized_action(db, tenant_id=tenant.id, execution_id=first.execution_id,
                request=ExecutionExecuteRequest(approval_id=uuid.uuid4()))

        monkeypatch.setattr(settings, "POLICY_EMERGENCY_LOCKDOWN", False)
        second = await evaluate_execution(db, tenant_id=tenant.id, requesting_principal="fixture-principal", request=request)
        assert second.decision == EnforcementDecision.DENY
        assert "Budget exceeded" in second.reasons
        event = (await db.scalars(select(RiskEvent).where(RiskEvent.decision == "DENY"))).one()
        assert event.matched_rules == ["FIXTURE-BUDGET"]
