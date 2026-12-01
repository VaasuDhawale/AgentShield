"""DLP policy evaluation — matches findings against tenant-configured rules.

Policy rules determine which action to apply to each finding based on:
  - Entity type(s) the rule covers
  - Minimum data classification that triggers the rule
  - Target type restrictions (e.g. only apply to LLM responses)
  - Confidence score threshold

Evaluation order: rules are evaluated top-to-bottom; first matching rule wins.
If no rule matches, the policy's default_action is applied.
"""

from __future__ import annotations

import logging
from typing import Any, List, Optional

from app.schemas.dlp import (
    DataClassification,
    DLPAction,
    DLPFinding,
    ScanTargetType,
)

logger = logging.getLogger(__name__)

# Classification comparison order
_CLASSIFICATION_ORDER = {
    DataClassification.PUBLIC: 0,
    DataClassification.INTERNAL: 1,
    DataClassification.CONFIDENTIAL: 2,
    DataClassification.RESTRICTED: 3,
    DataClassification.SECRET: 4,
}


def evaluate_policy(
    findings: List[DLPFinding],
    rules: Optional[List[dict[str, Any]]] = None,
    default_action: DLPAction = DLPAction.REDACT,
    target_type: ScanTargetType = ScanTargetType.USER_PROMPT,
) -> List[DLPFinding]:
    """Apply DLP policy rules to each finding and set action_taken.

    Args:
        findings: Sanitized DLPFinding objects from the scan engine.
        rules: List of rule dicts (from DLPPolicyConfig.rules or database).
                Each rule has: entity_types, min_classification, action,
                target_types, score_threshold.
        default_action: Fallback action when no rule matches.
        target_type: The type of content being scanned.

    Returns:
        Updated findings with action_taken set on each.
    """
    if not findings:
        return findings

    for finding in findings:
        action = _match_rule(finding, rules or [], target_type)
        if action is None:
            action = default_action
        finding.action_taken = action

    return findings


def _match_rule(
    finding: DLPFinding,
    rules: List[dict[str, Any]],
    target_type: ScanTargetType,
) -> Optional[DLPAction]:
    """Match a finding against ordered rules; return the first match's action."""
    for rule in rules:
        # Check entity type match
        rule_entity_types = rule.get("entity_types", [])
        if rule_entity_types and finding.entity_type.value not in rule_entity_types:
            continue

        # Check classification threshold
        min_classification_str = rule.get("min_classification", "CONFIDENTIAL")
        try:
            min_classification = DataClassification(min_classification_str)
        except ValueError:
            min_classification = DataClassification.CONFIDENTIAL

        finding_rank = _CLASSIFICATION_ORDER.get(finding.classification, 0)
        required_rank = _CLASSIFICATION_ORDER.get(min_classification, 0)
        if finding_rank < required_rank:
            continue

        # Check target type restriction
        rule_target_types = rule.get("target_types")
        if rule_target_types and target_type.value not in rule_target_types:
            continue

        # Check score threshold
        score_threshold = rule.get("score_threshold", 0.5)
        if finding.score < score_threshold:
            continue

        # Rule matches — return its action
        try:
            return DLPAction(rule.get("action", "REDACT"))
        except ValueError:
            return DLPAction.REDACT

    return None


def get_default_policy_rules() -> List[dict[str, Any]]:
    """Return the built-in default DLP policy rules.

    Applied when a tenant has no custom DLP policy configured.
    """
    return [
        # Block private keys and secrets in all contexts
        {
            "entity_types": ["PRIVATE_KEY", "AWS_SECRET_KEY", "DATABASE_CREDENTIAL"],
            "min_classification": "SECRET",
            "action": "BLOCK",
            "score_threshold": 0.7,
        },
        # Redact restricted credentials
        {
            "entity_types": [
                "AWS_ACCESS_KEY", "GITHUB_TOKEN", "API_KEY",
                "CONNECTION_STRING", "AUTHORIZATION_HEADER",
            ],
            "min_classification": "RESTRICTED",
            "action": "REDACT",
            "score_threshold": 0.6,
        },
        # Redact financial data
        {
            "entity_types": ["CREDIT_CARD", "IBAN", "BANK_ACCOUNT"],
            "min_classification": "CONFIDENTIAL",
            "action": "REDACT",
            "score_threshold": 0.7,
        },
        # Redact government IDs
        {
            "entity_types": ["US_SSN", "US_ITIN", "NATIONAL_ID", "PASSPORT_NUMBER"],
            "min_classification": "CONFIDENTIAL",
            "action": "REDACT",
            "score_threshold": 0.6,
        },
        # Allow PII in user prompts (internal classification) but redact in responses
        {
            "entity_types": ["EMAIL_ADDRESS", "PHONE_NUMBER"],
            "min_classification": "INTERNAL",
            "action": "REDACT",
            "target_types": ["LLM_RESPONSE", "MCP_RESPONSE", "EXPORTED_DATA"],
            "score_threshold": 0.7,
        },
        # Generic secrets — redact
        {
            "entity_types": ["GENERIC_SECRET"],
            "min_classification": "SECRET",
            "action": "REDACT",
            "score_threshold": 0.6,
        },
    ]
