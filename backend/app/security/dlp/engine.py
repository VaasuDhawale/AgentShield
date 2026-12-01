"""DLP scanning engine — orchestrates recognizers, resolves spans, applies policies.

Handles:
  - Running all recognizers (built-in + optional Presidio)
  - Resolving overlapping entity spans (longest match priority, highest score tiebreak)
  - Fingerprinting detected values (SHA-256 keyed; raw values never stored)
  - Applying tenant DLP policies to determine actions
  - Producing sanitized scan results
"""

from __future__ import annotations

import logging
import time
import uuid
from typing import Any, Dict, List, Optional, Tuple

from app.observability.telemetry import observed
from app.schemas.dlp import (
    DataClassification,
    DLPAction,
    DLPEntityType,
    DLPFinding,
    DLPScanResponse,
    DLPScanStatus,
    ScanTargetType,
)
from app.security.dlp.recognizers import (
    RawFinding,
    fingerprint_value,
    get_all_recognizers,
    redacted_preview,
)

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Classification mapping — entity type → default data classification
# ---------------------------------------------------------------------------

_DEFAULT_CLASSIFICATION: Dict[str, DataClassification] = {
    # Secrets — highest sensitivity
    "PRIVATE_KEY": DataClassification.SECRET,
    "AWS_SECRET_KEY": DataClassification.SECRET,
    "DATABASE_CREDENTIAL": DataClassification.SECRET,
    "GENERIC_SECRET": DataClassification.SECRET,
    # Restricted
    "AWS_ACCESS_KEY": DataClassification.RESTRICTED,
    "GITHUB_TOKEN": DataClassification.RESTRICTED,
    "API_KEY": DataClassification.RESTRICTED,
    "CONNECTION_STRING": DataClassification.RESTRICTED,
    "AUTHORIZATION_HEADER": DataClassification.RESTRICTED,
    # Confidential
    "CREDIT_CARD": DataClassification.CONFIDENTIAL,
    "IBAN": DataClassification.CONFIDENTIAL,
    "BANK_ACCOUNT": DataClassification.CONFIDENTIAL,
    "US_SSN": DataClassification.CONFIDENTIAL,
    "US_ITIN": DataClassification.CONFIDENTIAL,
    "NATIONAL_ID": DataClassification.CONFIDENTIAL,
    "PASSPORT_NUMBER": DataClassification.CONFIDENTIAL,
    "DRIVERS_LICENSE": DataClassification.CONFIDENTIAL,
    "DATE_OF_BIRTH": DataClassification.CONFIDENTIAL,
    # Internal
    "EMAIL_ADDRESS": DataClassification.INTERNAL,
    "PHONE_NUMBER": DataClassification.INTERNAL,
    "PERSON_NAME": DataClassification.INTERNAL,
    "PHYSICAL_ADDRESS": DataClassification.INTERNAL,
    # Custom — defaults to CONFIDENTIAL; tenant policy can override
    "CUSTOM_PATTERN": DataClassification.CONFIDENTIAL,
}


def classify_entity(entity_type: str) -> DataClassification:
    """Return the default data classification for an entity type."""
    return _DEFAULT_CLASSIFICATION.get(entity_type, DataClassification.INTERNAL)


# ---------------------------------------------------------------------------
# Overlapping span resolver
# ---------------------------------------------------------------------------


def resolve_overlapping_spans(findings: List[RawFinding]) -> List[RawFinding]:
    """Resolve overlapping entity spans using highest-score-first, longest-match tiebreak.

    When two findings overlap, the higher confidence score wins (e.g. a specific
    GITHUB_TOKEN recognizer beats a generic catch-all). On equal scores, the
    longer span wins. Returned findings are ordered by start offset.
    """
    if not findings:
        return []

    sorted_findings = sorted(
        findings,
        key=lambda f: (-f.score, -(f.end - f.start), f.start),
    )

    resolved: List[RawFinding] = []
    for f in sorted_findings:
        if not any(f.start < k.end and f.end > k.start for k in resolved):
            resolved.append(f)

    resolved.sort(key=lambda f: f.start)
    return resolved


# ---------------------------------------------------------------------------
# Main scan function
# ---------------------------------------------------------------------------


def scan_text(
    text: str,
    tenant_id: uuid.UUID,
    target_type: ScanTargetType = ScanTargetType.USER_PROMPT,
    tenant_salt: Optional[str] = None,
    entity_type_filter: Optional[List[DLPEntityType]] = None,
) -> Tuple[List[DLPFinding], List[RawFinding]]:
    """Scan text with all recognizers, resolve overlaps, produce sanitized findings.

    Returns:
        Tuple of (sanitized DLPFinding list, raw findings for internal use)
    """
    salt = tenant_salt or str(tenant_id)
    recognizers = get_all_recognizers()

    # Run all recognizers
    all_raw: List[RawFinding] = []
    for rec in recognizers:
        all_raw.extend(rec.analyze(text))

    # Resolve overlapping spans
    resolved = resolve_overlapping_spans(all_raw)

    # Apply entity type filter if specified
    if entity_type_filter:
        allowed_types = {et.value for et in entity_type_filter}
        resolved = [f for f in resolved if f.entity_type in allowed_types]

    # Convert to sanitized DLPFinding objects (fingerprint, never store raw)
    sanitized: List[DLPFinding] = []
    for raw in resolved:
        try:
            entity_enum = DLPEntityType(raw.entity_type)
        except ValueError:
            entity_enum = DLPEntityType.CUSTOM_PATTERN

        classification = classify_entity(raw.entity_type)
        fp = fingerprint_value(raw.matched_text, tenant_salt=salt)
        preview = redacted_preview(raw.matched_text, raw.entity_type)

        sanitized.append(
            DLPFinding(
                entity_type=entity_enum,
                start=raw.start,
                end=raw.end,
                score=raw.score,
                classification=classification,
                fingerprint=fp,
                redacted_preview=preview,
                recognizer_id=raw.recognizer_id,
                metadata=raw.metadata,
            )
        )

    return sanitized, resolved


# ---------------------------------------------------------------------------
# High-level pipeline entry-point
# ---------------------------------------------------------------------------

_CLASSIFICATION_ORDER = [
    DataClassification.PUBLIC,
    DataClassification.INTERNAL,
    DataClassification.CONFIDENTIAL,
    DataClassification.RESTRICTED,
    DataClassification.SECRET,
]


@observed("scanner.dlp", "scanner_latency_seconds")
def run_dlp_scan(
    text: str,
    tenant_id: uuid.UUID,
    target_type: ScanTargetType = ScanTargetType.USER_PROMPT,
    policy_rules: Optional[List[dict[str, Any]]] = None,
    default_action: DLPAction = DLPAction.REDACT,
) -> DLPScanResponse:
    """Execute a full DLP scan pipeline and return a structured response.

    Never raises for internal errors — returns ERROR_FAIL_CLOSED status.
    """
    scan_id = uuid.uuid4()
    t_start = time.perf_counter()

    try:
        findings, _raw = scan_text(
            text=text,
            tenant_id=tenant_id,
            target_type=target_type,
        )

        # Apply policy actions
        from app.security.dlp.policies import evaluate_policy
        findings = evaluate_policy(
            findings=findings,
            rules=policy_rules,
            default_action=default_action,
            target_type=target_type,
        )

        # Determine status and highest classification
        classifications_found = sorted(
            {f.classification for f in findings},
            key=lambda c: _CLASSIFICATION_ORDER.index(c),
        )
        highest = classifications_found[-1] if classifications_found else None

        # Overall action = highest severity action across all findings
        action_priority = {
            DLPAction.ALLOW: 0,
            DLPAction.REDACT: 1,
            DLPAction.TOKENIZE: 2,
            DLPAction.REQUIRE_APPROVAL: 3,
            DLPAction.BLOCK: 4,
        }
        overall_action = default_action
        if findings:
            overall_action = max(
                (f.action_taken or DLPAction.ALLOW for f in findings),
                key=lambda a: action_priority.get(a, 0),
            )

        status = DLPScanStatus.CLEAN
        if findings:
            if overall_action == DLPAction.BLOCK:
                status = DLPScanStatus.BLOCKED
            else:
                status = DLPScanStatus.FINDINGS_DETECTED

        from app.security.dlp import _PRESIDIO_AVAILABLE

        return DLPScanResponse(
            scan_id=scan_id,
            tenant_id=tenant_id,
            status=status,
            findings=findings,
            finding_count=len(findings),
            classifications_found=classifications_found,
            highest_classification=highest,
            action_taken=overall_action,
            target_type=target_type,
            processing_time_ms=(time.perf_counter() - t_start) * 1000.0,
            presidio_available=_PRESIDIO_AVAILABLE,
        )

    except Exception:  # noqa: BLE001
        logger.error("DLP scan failed; blocking content")
        from app.security.dlp import _PRESIDIO_AVAILABLE
        return DLPScanResponse(
            scan_id=scan_id,
            tenant_id=tenant_id,
            status=DLPScanStatus.ERROR_FAIL_CLOSED,
            findings=[],
            finding_count=0,
            classifications_found=[],
            highest_classification=None,
            action_taken=DLPAction.BLOCK,
            target_type=target_type,
            processing_time_ms=(time.perf_counter() - t_start) * 1000.0,
            presidio_available=_PRESIDIO_AVAILABLE,
        )
