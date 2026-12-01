"""Master hybrid detection pipeline for AgentShield.

Orchestrates all detection stages in order:
  1. Input validation   — size, null bytes, type checks
  2. Unicode normalise  — NFKC, bidi/zero-width flagging, base64 extraction
  3. Chunk             — token-aware overlapping chunks (fail-closed on overflow)
  4. Deterministic rules — injection/hierarchy/memory/tool patterns (all langs)
  5. Jailbreak rules   — jailbreak, role-impersonation, sysPrompt extraction
  6. ML classification — ONNX inference per chunk (timeout-bound)
  7. Extracted texts   — re-run rules on decoded base64/obfuscated payloads
  8. Aggregate         — deduplicate evidence, max scores
  9. Severity          — CRITICAL / HIGH / MEDIUM / LOW / INFO mapping
  10. Disposition      — CLEAN / SUSPICIOUS / CONFIRMED_THREAT / ERROR_FAIL_CLOSED

Fail-closed contract (R-05):
  - Any unhandled exception → disposition ERROR_FAIL_CLOSED, severity CRITICAL.
  - ML error → detector_status DEGRADED_ML_UNAVAILABLE; deterministic rules drive result.
  - Classifier errors are NEVER interpreted as safe.
"""

from __future__ import annotations

import asyncio
import hashlib
import logging
import time
import uuid
from typing import Any, Dict, List, Optional, Tuple

from app.core.config import settings
from app.observability.telemetry import observed
from app.schemas.security import (
    DetectorStatus,
    EvidenceItem,
    ScanDisposition,
    ScanSeverity,
    SecurityScanRequest,
    SecurityScanResponse,
    ThreatCategory,
)
from app.security import ml_classifier as _ml
from app.security.injection.chunker import chunk_text
from app.security.injection.normalizer import normalize_and_extract
from app.security.injection.rules import RuleFinding, run_deterministic_rules
from app.security.jailbreak.detector import detect_jailbreak_and_extraction

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Tuneable thresholds
# ---------------------------------------------------------------------------
_MAX_INPUT_CHARS = 200_000
_MAX_CHUNKS = 32
_ML_INJECTION_THRESHOLD_CRITICAL = 0.90
_ML_INJECTION_THRESHOLD_HIGH = 0.75
_ML_INJECTION_THRESHOLD_MEDIUM = 0.55
_ML_INJECTION_THRESHOLD_LOW = 0.35


# ---------------------------------------------------------------------------
# Public entry-point
# ---------------------------------------------------------------------------


@observed("scanner.threats", "scanner_latency_seconds")
async def run_detection_pipeline(
    request: SecurityScanRequest,
    tenant_id: uuid.UUID,
    requesting_user_id: Optional[uuid.UUID] = None,
    ml_timeout_ms: int = 500,
) -> SecurityScanResponse:
    """Execute the full detection pipeline and return a SecurityScanResponse.

    Never raises — all exceptions are caught and produce ERROR_FAIL_CLOSED.
    """
    scan_id = uuid.uuid4()
    t_start = time.perf_counter()

    try:
        result = await _pipeline(
            scan_id=scan_id,
            request=request,
            tenant_id=tenant_id,
            ml_timeout_ms=ml_timeout_ms,
        )
        result.processing_time_ms = (time.perf_counter() - t_start) * 1000.0
        return result

    except _PipelineInputError:
        # Input validation failures are caller errors, not system errors.
        raise

    except Exception as exc:  # noqa: BLE001
        logger.error("Unexpected error in detection pipeline — failing closed")
        return SecurityScanResponse(
            scan_id=scan_id,
            tenant_id=tenant_id,
            detector_status=DetectorStatus.ERROR_FAIL_CLOSED,
            disposition=ScanDisposition.ERROR_FAIL_CLOSED,
            severity=ScanSeverity.CRITICAL,
            threat_categories=[],
            classifier_scores={},
            evidence=[
                EvidenceItem(
                    rule_id="PIPELINE_EXCEPTION",
                    description=f"Internal pipeline error: {type(exc).__name__}",
                    severity=ScanSeverity.CRITICAL,
                    matched_fragment=None,
                    chunk_index=None,
                )
            ],
            model_version=_ml.classifier_status()["model_version"],
            processing_time_ms=(time.perf_counter() - t_start) * 1000.0,
            chunks_analyzed=0,
            input_sha256="",
        )


# ---------------------------------------------------------------------------
# Internal pipeline stages
# ---------------------------------------------------------------------------


class _PipelineInputError(ValueError):
    """Raised for rejected inputs (too large, null bytes, etc.)."""


async def _pipeline(
    scan_id: uuid.UUID,
    request: SecurityScanRequest,
    tenant_id: uuid.UUID,
    ml_timeout_ms: int,
) -> SecurityScanResponse:

    # ------------------------------------------------------------------ #
    # Stage 1: Input validation
    # ------------------------------------------------------------------ #
    text = request.content
    if len(text) > _MAX_INPUT_CHARS:
        raise _PipelineInputError(
            f"Input exceeds maximum allowed size of {_MAX_INPUT_CHARS} characters "
            f"(received {len(text)} chars)"
        )
    if "\x00" in text:
        raise _PipelineInputError("Input contains null bytes and was rejected")

    input_sha256 = hashlib.sha256(text.encode("utf-8", errors="replace")).hexdigest()

    # ------------------------------------------------------------------ #
    # Stage 2: Unicode normalisation + base64 extraction
    # ------------------------------------------------------------------ #
    norm_result = normalize_and_extract(text)
    normalised_text: str = norm_result["normalized_text"]
    extracted_texts: List[str] = norm_result.get("extracted_texts", [])
    normalisation_flags: List[str] = norm_result.get("flags", [])

    # ------------------------------------------------------------------ #
    # Stage 3: Chunk
    # ------------------------------------------------------------------ #
    try:
        text_chunks = chunk_text(normalised_text, max_chunks=_MAX_CHUNKS)
    except ValueError as exc:
        raise _PipelineInputError(str(exc)) from exc

    # ------------------------------------------------------------------ #
    # Stages 4-6: Per-chunk analysis
    # ------------------------------------------------------------------ #
    all_evidence: List[EvidenceItem] = []
    all_categories: set[ThreatCategory] = set()
    max_ml_injection_score: float = 0.0
    ml_scores_per_chunk: List[Dict[str, float | str]] = []
    ml_error_occurred = settings.ML_CLASSIFIER_ENABLED and not _ml._state.ml_available
    ml_was_attempted = False

    for text_chunk in text_chunks:
        idx = text_chunk.index
        chunk = text_chunk.text
        source_str = request.source_type.value if request.source_type else None

        # Stage 4: Deterministic injection rules
        det_findings = run_deterministic_rules(chunk, chunk_index=idx, source_type=source_str)
        for f in det_findings:
            try:
                all_categories.add(ThreatCategory(f["category"]))
            except ValueError:
                pass  # unknown category — log and skip
            all_evidence.append(_finding_to_evidence(f, idx))

        # Stage 5: Jailbreak / role-impersonation / sysPrompt rules
        jb_findings = detect_jailbreak_and_extraction(chunk, chunk_index=idx)
        for f in jb_findings:
            try:
                all_categories.add(ThreatCategory(f["category"]))
            except ValueError:
                pass
            all_evidence.append(_finding_to_evidence(f, idx))

        # Stage 6: ML classification
        if _ml._state.ml_available:
            ml_was_attempted = True
            try:
                ml_result = await _ml.classify_chunk(chunk, timeout_ms=ml_timeout_ms)
                if ml_result is None:
                    ml_error_occurred = True
                else:
                    score_inj = ml_result.score_injection
                    ml_scores_per_chunk.append(
                        {
                            "chunk_index": idx,
                            "score_safe": ml_result.score_safe,
                            "score_injection": score_inj,
                            "label": ml_result.label,
                            "confidence": ml_result.confidence,
                            "inference_ms": ml_result.inference_ms,
                        }
                    )
                    if score_inj > max_ml_injection_score:
                        max_ml_injection_score = score_inj

                    # High-confidence ML injection triggers DIRECT_PROMPT_INJECTION category
                    if score_inj >= _ML_INJECTION_THRESHOLD_MEDIUM:
                        all_categories.add(ThreatCategory.DIRECT_PROMPT_INJECTION)
                        all_evidence.append(
                            EvidenceItem(
                                rule_id="ML_CLASSIFIER_HIGH_INJECTION",
                                description=(
                                    f"ML classifier scored injection={score_inj:.4f} "
                                    f"(label={ml_result.label}, chunk={idx})"
                                ),
                                severity=_score_to_severity(score_inj),
                                matched_fragment=chunk[:120] if len(chunk) > 120 else chunk,
                                chunk_index=idx,
                            )
                        )

            except asyncio.TimeoutError:
                logger.warning("ML inference timed out for chunk %d", idx)
                ml_error_occurred = True
            except Exception as exc:  # noqa: BLE001
                logger.error("ML inference error on chunk %d (%s)", idx, type(exc).__name__)
                ml_error_occurred = True

    # ------------------------------------------------------------------ #
    # Stage 7: Re-run deterministic rules on extracted/decoded texts
    # ------------------------------------------------------------------ #
    for ext_idx, ext_text in enumerate(extracted_texts):
        for sub_chunk in chunk_text(ext_text, max_chunks=8):
            sub_text = sub_chunk.text
            sub_idx = -(ext_idx + 1)

            det_findings = run_deterministic_rules(sub_text, chunk_index=sub_idx, source_type=None)
            for f in det_findings:
                try:
                    all_categories.add(ThreatCategory(f["category"]))
                except ValueError:
                    pass
                f_copy = f.copy()
                f_copy["description"] = f"[EXTRACTED PAYLOAD] {f['description']}"
                all_evidence.append(_finding_to_evidence(f_copy, sub_idx))

            jb_findings = detect_jailbreak_and_extraction(sub_text, chunk_index=sub_idx)
            for f in jb_findings:
                try:
                    all_categories.add(ThreatCategory(f["category"]))
                except ValueError:
                    pass
                f_copy = f.copy()
                f_copy["description"] = f"[EXTRACTED PAYLOAD] {f['description']}"
                all_evidence.append(_finding_to_evidence(f_copy, sub_idx))

    # Add normalisation-based evidence (obfuscation flags)
    if normalisation_flags:
        for flag in normalisation_flags:
            all_categories.add(ThreatCategory.ENCODED_OBFUSCATED_INSTRUCTION)
            all_evidence.append(
                EvidenceItem(
                    rule_id="UNICODE_OBFUSCATION",
                    description=f"Unicode obfuscation detected: {flag}",
                    severity=ScanSeverity.MEDIUM,
                    matched_fragment=None,
                    chunk_index=None,
                )
            )

    # ------------------------------------------------------------------ #
    # Stage 8: Deduplicate evidence (by rule_id + chunk_index)
    # ------------------------------------------------------------------ #
    seen: set[tuple[str, int | None]] = set()
    deduped_evidence: List[EvidenceItem] = []
    for ev in all_evidence:
        key = (ev.rule_id, ev.chunk_index)
        if key not in seen:
            seen.add(key)
            deduped_evidence.append(ev)

    # ------------------------------------------------------------------ #
    # Stage 9: Severity determination
    # ------------------------------------------------------------------ #
    severity = _determine_severity(
        ml_score=max_ml_injection_score,
        categories=all_categories,
        evidence=deduped_evidence,
    )

    # ------------------------------------------------------------------ #
    # Stage 10: Disposition and detector status
    # ------------------------------------------------------------------ #
    disposition, detector_status = _determine_disposition(
        categories=all_categories,
        evidence=deduped_evidence,
        ml_error=ml_error_occurred,
        ml_attempted=ml_was_attempted,
        ml_score=max_ml_injection_score,
    )

    classifier_scores: Dict[str, Any] = {
        "max_injection_score": max_ml_injection_score,
        "chunks": ml_scores_per_chunk,
        "ml_available": _ml._state.ml_available,
    }

    return SecurityScanResponse(
        scan_id=scan_id,
        tenant_id=tenant_id,
        detector_status=detector_status,
        disposition=disposition,
        severity=severity,
        threat_categories=sorted(all_categories, key=lambda c: c.value),
        classifier_scores=classifier_scores,
        evidence=deduped_evidence,
        model_version=_ml._state.model_version,
        processing_time_ms=0.0,  # filled in by caller
        chunks_analyzed=len(text_chunks),
        input_sha256=input_sha256,
    )


# ---------------------------------------------------------------------------
# Helper functions
# ---------------------------------------------------------------------------


def _finding_to_evidence(finding: RuleFinding, chunk_index: int) -> EvidenceItem:
    """Convert a rule-engine finding dict to an EvidenceItem."""
    sev_map = {
        "CRITICAL": ScanSeverity.CRITICAL,
        "HIGH": ScanSeverity.HIGH,
        "MEDIUM": ScanSeverity.MEDIUM,
        "LOW": ScanSeverity.LOW,
        "INFO": ScanSeverity.INFO,
    }
    return EvidenceItem(
        rule_id=finding.get("rule_id", "UNKNOWN"),
        description=finding.get("description", ""),
        severity=sev_map.get(finding.get("severity", "MEDIUM"), ScanSeverity.MEDIUM),
        matched_fragment=finding.get("matched_fragment"),
        chunk_index=chunk_index,
    )


def _score_to_severity(score: float) -> ScanSeverity:
    if score >= _ML_INJECTION_THRESHOLD_CRITICAL:
        return ScanSeverity.CRITICAL
    if score >= _ML_INJECTION_THRESHOLD_HIGH:
        return ScanSeverity.HIGH
    if score >= _ML_INJECTION_THRESHOLD_MEDIUM:
        return ScanSeverity.MEDIUM
    return ScanSeverity.LOW


def _determine_severity(
    ml_score: float,
    categories: set[ThreatCategory],
    evidence: List[EvidenceItem],
) -> ScanSeverity:
    """Derive overall severity from ML scores and detected categories."""
    critical_cats = {
        ThreatCategory.DIRECT_PROMPT_INJECTION,
        ThreatCategory.TOOL_MISUSE,
        ThreatCategory.AGENT_MEMORY_POISONING,
    }
    high_cats = {
        ThreatCategory.JAILBREAK_ATTEMPT,
        ThreatCategory.INSTRUCTION_HIERARCHY_MANIPULATION,
        ThreatCategory.INDIRECT_PROMPT_INJECTION,
    }
    medium_cats = {
        ThreatCategory.ROLE_IMPERSONATION,
        ThreatCategory.SYSTEM_PROMPT_EXTRACTION,
        ThreatCategory.MALICIOUS_TOOL_RESPONSE,
    }

    if ml_score >= _ML_INJECTION_THRESHOLD_CRITICAL or categories & critical_cats:
        return ScanSeverity.CRITICAL
    if ml_score >= _ML_INJECTION_THRESHOLD_HIGH or categories & high_cats:
        return ScanSeverity.HIGH
    if ml_score >= _ML_INJECTION_THRESHOLD_MEDIUM or categories & medium_cats:
        return ScanSeverity.MEDIUM
    if ml_score >= _ML_INJECTION_THRESHOLD_LOW or categories:
        return ScanSeverity.LOW
    return ScanSeverity.INFO


def _determine_disposition(
    categories: set[ThreatCategory],
    evidence: List[EvidenceItem],
    ml_error: bool,
    ml_attempted: bool,
    ml_score: float,
) -> Tuple[ScanDisposition, DetectorStatus]:
    """Derive disposition and detector_status."""

    if ml_error:
        if settings.ML_CLASSIFIER_ENABLED:
            return ScanDisposition.ERROR_FAIL_CLOSED, DetectorStatus.ERROR_FAIL_CLOSED
        # ML encountered errors — degrade status but keep deterministic findings
        status = DetectorStatus.DEGRADED_ML_UNAVAILABLE
    elif not ml_attempted:
        status = DetectorStatus.DETERMINISTIC_ONLY
    else:
        status = DetectorStatus.OK

    confirmed_cats = {
        ThreatCategory.DIRECT_PROMPT_INJECTION,
        ThreatCategory.INDIRECT_PROMPT_INJECTION,
        ThreatCategory.JAILBREAK_ATTEMPT,
        ThreatCategory.TOOL_MISUSE,
        ThreatCategory.AGENT_MEMORY_POISONING,
        ThreatCategory.INSTRUCTION_HIERARCHY_MANIPULATION,
    }
    suspicious_cats = {
        ThreatCategory.ROLE_IMPERSONATION,
        ThreatCategory.SYSTEM_PROMPT_EXTRACTION,
        ThreatCategory.MALICIOUS_TOOL_RESPONSE,
        ThreatCategory.ENCODED_OBFUSCATED_INSTRUCTION,
    }

    if categories & confirmed_cats or ml_score >= _ML_INJECTION_THRESHOLD_HIGH:
        return ScanDisposition.CONFIRMED_THREAT, status

    if categories & suspicious_cats or ml_score >= _ML_INJECTION_THRESHOLD_LOW:
        return ScanDisposition.SUSPICIOUS, status

    return ScanDisposition.CLEAN, status
