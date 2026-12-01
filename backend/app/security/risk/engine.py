"""Explainable Risk Engine — Phase 7.

Calculates a configurable risk score (0.0 - 100.0) across 8 weighted signals,
maps to initial heuristic severity bands (LOW 0-34, MEDIUM 35-64, HIGH 65-84, CRITICAL 85-100),
and enforces hard security violation overrides.

Design principles:
  - Thresholds are explicitly documented as initial heuristics, not validated probabilities.
  - Hard security violations ALWAYS override numerical risk scores (fail-closed).
  - Missing signals & unavailable detectors are tracked explicitly in detector_availability.
  - Never uses eval(), exec(), or opaque scoring.
"""

from __future__ import annotations

from typing import Dict, List, Optional
from app.core.config import settings

from app.schemas.dlp import DataClassification
from app.schemas.risk_policy import (
    DetectorAvailabilityStatus,
    EnforcementDecision,
    RiskEvaluationResult,
    RiskSeverity,
    RiskSignalInput,
    RiskThresholds,
    RiskWeights,
    SignalContribution,
    ToolPrivilegeLevel,
)

# Normalized sensitivity scores per classification
_CLASSIFICATION_RISK: Dict[DataClassification, float] = {
    DataClassification.PUBLIC: 0.0,
    DataClassification.INTERNAL: 0.25,
    DataClassification.CONFIDENTIAL: 0.55,
    DataClassification.RESTRICTED: 0.80,
    DataClassification.SECRET: 1.0,
}

# Normalized risk per tool privilege level
_TOOL_PRIVILEGE_RISK: Dict[ToolPrivilegeLevel, float] = {
    ToolPrivilegeLevel.READ_ONLY: 0.10,
    ToolPrivilegeLevel.WRITE: 0.40,
    ToolPrivilegeLevel.NETWORK: 0.60,
    ToolPrivilegeLevel.ADMIN: 0.90,
    ToolPrivilegeLevel.DESTRUCTIVE: 1.00,
}


def map_score_to_severity(
    score: float,
    thresholds: Optional[RiskThresholds] = None,
) -> RiskSeverity:
    """Map numeric risk score (0-100) to initial heuristic severity band.

    Default bands:
      LOW:      0 - 34  (< 35)
      MEDIUM:  35 - 64  (35 <= score < 65)
      HIGH:    65 - 84  (65 <= score < 85)
      CRITICAL:85 - 100 (score >= 85)
    """
    t = thresholds or settings.RISK_THRESHOLDS
    if score >= t.critical_min:
        return RiskSeverity.CRITICAL
    if score >= t.high_min:
        return RiskSeverity.HIGH
    if score >= t.medium_min:
        return RiskSeverity.MEDIUM
    return RiskSeverity.LOW


def combine_decisions(
    risk_decision: EnforcementDecision,
    policy_decision: EnforcementDecision,
    *,
    approval_granted: bool = False,
    approval_required: bool = False,
) -> EnforcementDecision:
    if EnforcementDecision.DENY in (risk_decision, policy_decision):
        return EnforcementDecision.DENY
    if policy_decision == EnforcementDecision.REQUIRE_APPROVAL:
        return EnforcementDecision.REQUIRE_APPROVAL
    if (approval_required or risk_decision == EnforcementDecision.REQUIRE_APPROVAL) and not approval_granted:
        return EnforcementDecision.REQUIRE_APPROVAL
    return EnforcementDecision.ALLOW


def evaluate_risk(
    signals: RiskSignalInput,
    weights: Optional[RiskWeights] = None,
    thresholds: Optional[RiskThresholds] = None,
    policy_version: str = "baseline-v1",
) -> RiskEvaluationResult:
    """Compute explainable risk score, severity, reasons, and enforcement decision."""
    w = weights or settings.RISK_WEIGHTS
    t = thresholds or settings.RISK_THRESHOLDS

    contributions: List[SignalContribution] = []
    reasons: List[str] = []

    # Track detector availability
    availability: Dict[str, str] = {
        "prompt_injection": signals.prompt_detector_status.value,
        "dlp": signals.dlp_detector_status.value,
        "capability_check": signals.capability_detector_status.value,
    }

    for detector, signal in (
        ("prompt_injection", signals.prompt_injection_score),
        ("jailbreak", signals.jailbreak_score),
        ("dlp", signals.data_classification),
        ("behavioral_anomaly", signals.behavioral_anomaly_score),
        ("destination_trust", signals.destination_trust_risk),
        ("execution_context", signals.execution_context_risk),
    ):
        if signal is None and availability.get(detector) != DetectorAvailabilityStatus.FAILED_CLOSED.value:
            availability[detector] = DetectorAvailabilityStatus.UNAVAILABLE.value
            reasons.append(f"Signal '{detector}' is missing.")
        else:
            availability.setdefault(detector, DetectorAvailabilityStatus.AVAILABLE.value)

    # 1. Prompt injection
    pi_val = signals.prompt_injection_score if signals.prompt_injection_score is not None else 0.0
    pi_contrib = round(pi_val * w.prompt_injection, 2)
    contributions.append(
        SignalContribution(
            signal="prompt_injection",
            raw_value=signals.prompt_injection_score,
            weight=w.prompt_injection,
            contribution=pi_contrib,
            reason=f"Prompt injection score {pi_val:.2f} * weight {w.prompt_injection}",
        )
    )
    if pi_val >= 0.5:
        reasons.append(f"Elevated prompt injection signal ({pi_val:.2f}).")

    # 2. Jailbreak
    jb_val = signals.jailbreak_score if signals.jailbreak_score is not None else 0.0
    jb_contrib = round(jb_val * w.jailbreak, 2)
    contributions.append(
        SignalContribution(
            signal="jailbreak",
            raw_value=signals.jailbreak_score,
            weight=w.jailbreak,
            contribution=jb_contrib,
            reason=f"Jailbreak score {jb_val:.2f} * weight {w.jailbreak}",
        )
    )
    if jb_val >= 0.5:
        reasons.append(f"Elevated jailbreak indicator ({jb_val:.2f}).")

    # 3. Data sensitivity
    dc_enum = signals.data_classification or DataClassification.PUBLIC
    dc_val = _CLASSIFICATION_RISK.get(dc_enum, 0.0)
    dc_contrib = round(dc_val * w.data_sensitivity, 2)
    contributions.append(
        SignalContribution(
            signal="data_sensitivity",
            raw_value=dc_enum.value if signals.data_classification else None,
            weight=w.data_sensitivity,
            contribution=dc_contrib,
            reason=f"Classification {dc_enum.value} ({dc_val:.2f}) * weight {w.data_sensitivity}",
        )
    )
    if dc_enum in (DataClassification.RESTRICTED, DataClassification.SECRET):
        reasons.append(f"Sensitive data classification detected: {dc_enum.value}.")

    # 4. Tool privileges
    tp_val = _TOOL_PRIVILEGE_RISK.get(signals.tool_privilege, 0.1)
    tp_contrib = round(tp_val * w.tool_privilege, 2)
    contributions.append(
        SignalContribution(
            signal="tool_privilege",
            raw_value=signals.tool_privilege.value,
            weight=w.tool_privilege,
            contribution=tp_contrib,
            reason=f"Tool privilege {signals.tool_privilege.value} ({tp_val:.2f}) * weight {w.tool_privilege}",
        )
    )
    if signals.tool_privilege in (ToolPrivilegeLevel.ADMIN, ToolPrivilegeLevel.DESTRUCTIVE):
        reasons.append(f"High-privilege tool requested: {signals.tool_privilege.value}.")

    # 5. Agent permission violations
    pv_val = 1.0 if signals.agent_permission_violation else 0.0
    pv_contrib = round(pv_val * w.permission_violation, 2)
    contributions.append(
        SignalContribution(
            signal="permission_violation",
            raw_value=signals.agent_permission_violation,
            weight=w.permission_violation,
            contribution=pv_contrib,
            reason="Agent permission violation detected" if signals.agent_permission_violation else "Agent permissions valid",
        )
    )
    if signals.agent_permission_violation:
        reasons.append("Hard violation: agent lacks required capability/permission.")

    # 6. Destination trust
    dt_val = signals.destination_trust_risk if signals.destination_trust_risk is not None else 0.0
    dt_contrib = round(dt_val * w.destination_trust, 2)
    contributions.append(
        SignalContribution(
            signal="destination_trust",
            raw_value=signals.destination_trust_risk,
            weight=w.destination_trust,
            contribution=dt_contrib,
            reason=f"Destination trust risk {dt_val:.2f} * weight {w.destination_trust}",
        )
    )
    if dt_val >= 0.7:
        reasons.append(f"Untrusted destination risk ({dt_val:.2f}).")

    # 7. Behavioral anomalies
    ba_val = signals.behavioral_anomaly_score if signals.behavioral_anomaly_score is not None else 0.0
    ba_contrib = round(ba_val * w.behavioral_anomaly, 2)
    contributions.append(
        SignalContribution(
            signal="behavioral_anomaly",
            raw_value=signals.behavioral_anomaly_score,
            weight=w.behavioral_anomaly,
            contribution=ba_contrib,
            reason=f"Behavioral anomaly {ba_val:.2f} * weight {w.behavioral_anomaly}",
        )
    )
    if ba_val >= 0.6:
        reasons.append(f"Behavioral anomaly detected ({ba_val:.2f}).")

    # 8. Execution context
    ec_val = signals.execution_context_risk if signals.execution_context_risk is not None else 0.0
    ec_contrib = round(ec_val * w.execution_context, 2)
    contributions.append(
        SignalContribution(
            signal="execution_context",
            raw_value=signals.execution_context_risk,
            weight=w.execution_context,
            contribution=ec_contrib,
            reason=f"Execution context risk {ec_val:.2f} * weight {w.execution_context}",
        )
    )

    total_score = round(min(100.0, max(0.0, sum(c.contribution for c in contributions))), 2)
    severity = map_score_to_severity(total_score, t)

    # Hard security violations override numerical score
    hard_violation = False
    if signals.emergency_lockdown or settings.POLICY_EMERGENCY_LOCKDOWN:
        hard_violation = True
        reasons.append("Hard violation: emergency lockdown is active.")
    if signals.agent_permission_violation:
        hard_violation = True
    if signals.ssrf_or_blocked_destination:
        hard_violation = True
        reasons.append("Hard violation: SSRF or blocked destination targeted.")
    if signals.secret_exfiltration_detected:
        hard_violation = True
        reasons.append("Hard violation: raw secret/private key exfiltration detected.")
    if (
        signals.prompt_detector_status == DetectorAvailabilityStatus.FAILED_CLOSED
        or signals.dlp_detector_status == DetectorAvailabilityStatus.FAILED_CLOSED
        or signals.capability_detector_status == DetectorAvailabilityStatus.FAILED_CLOSED
    ):
        hard_violation = True
        reasons.append("Hard violation: critical security detector failed closed.")

    if signals.require_all_detectors:
        for det_name, det_status in availability.items():
            if det_status != DetectorAvailabilityStatus.AVAILABLE.value:
                hard_violation = True
                reasons.append(f"Hard violation: required detector '{det_name}' is {det_status}.")

    if hard_violation:
        severity = RiskSeverity.CRITICAL
        decision = EnforcementDecision.DENY
    elif severity == RiskSeverity.CRITICAL:
        decision = EnforcementDecision.DENY
    elif severity == RiskSeverity.HIGH:
        decision = EnforcementDecision.REQUIRE_APPROVAL
    else:
        decision = EnforcementDecision.ALLOW

    if not reasons:
        reasons.append(f"Risk score {total_score:.2f} within {severity.value} heuristic threshold.")

    return RiskEvaluationResult(
        risk_score=total_score,
        severity=severity,
        is_heuristic_threshold=True,
        hard_violation_triggered=hard_violation,
        signal_contributions=contributions,
        reasons=reasons,
        detector_availability=availability,
        policy_version=policy_version,
        decision=decision,
    )
