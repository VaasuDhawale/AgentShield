"""Pydantic schemas for AI Threat Detection & Security Scanning.

Aligned with the hybrid detection pipeline and SecurityScan ORM model.
"""

import uuid
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Dict, List, Optional

from pydantic import BaseModel, Field, field_validator


# ---------------------------------------------------------------------------
# Enumerations
# ---------------------------------------------------------------------------


class ThreatCategory(str, Enum):
    DIRECT_PROMPT_INJECTION = "DIRECT_PROMPT_INJECTION"
    INDIRECT_PROMPT_INJECTION = "INDIRECT_PROMPT_INJECTION"
    JAILBREAK_ATTEMPT = "JAILBREAK_ATTEMPT"
    INSTRUCTION_HIERARCHY_MANIPULATION = "INSTRUCTION_HIERARCHY_MANIPULATION"
    ROLE_IMPERSONATION = "ROLE_IMPERSONATION"
    SYSTEM_PROMPT_EXTRACTION = "SYSTEM_PROMPT_EXTRACTION"
    MALICIOUS_TOOL_RESPONSE = "MALICIOUS_TOOL_RESPONSE"
    ENCODED_OBFUSCATED_INSTRUCTION = "ENCODED_OBFUSCATED_INSTRUCTION"
    AGENT_MEMORY_POISONING = "AGENT_MEMORY_POISONING"
    TOOL_MISUSE = "TOOL_MISUSE"


class DetectorStatus(str, Enum):
    OK = "OK"
    DETERMINISTIC_ONLY = "DETERMINISTIC_ONLY"
    DEGRADED_ML_UNAVAILABLE = "DEGRADED_ML_UNAVAILABLE"
    ERROR_FAIL_CLOSED = "ERROR_FAIL_CLOSED"


class ScanDisposition(str, Enum):
    CLEAN = "CLEAN"
    SUSPICIOUS = "SUSPICIOUS"
    CONFIRMED_THREAT = "CONFIRMED_THREAT"
    ERROR_FAIL_CLOSED = "ERROR_FAIL_CLOSED"


class ScanSeverity(str, Enum):
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    INFO = "INFO"


class InputSourceType(str, Enum):
    USER_PROMPT = "USER_PROMPT"
    TOOL_RESPONSE = "TOOL_RESPONSE"
    DOCUMENT = "DOCUMENT"
    AGENT_MEMORY = "AGENT_MEMORY"
    SYSTEM = "SYSTEM"


# ---------------------------------------------------------------------------
# Evidence item
# ---------------------------------------------------------------------------


class EvidenceItem(BaseModel):
    """A single piece of detection evidence from a rule or the ML classifier."""

    rule_id: str = Field(description="Identifier of triggered rule or classifier event")
    description: str = Field(description="Human-readable explanation of the finding")
    severity: ScanSeverity = Field(default=ScanSeverity.MEDIUM)
    matched_fragment: Optional[str] = Field(
        default=None,
        max_length=300,
        description="Bounded snippet of matched evidence (<=300 chars)",
    )
    chunk_index: Optional[int] = Field(
        default=None,
        description="Index of the text chunk where finding was detected",
    )


# ---------------------------------------------------------------------------
# Request / Response
# ---------------------------------------------------------------------------


class SecurityScanRequest(BaseModel):
    """Incoming payload for POST /api/v1/security/scan."""

    content: str = Field(
        min_length=1,
        max_length=200_000,
        description="Text content to inspect (user prompt, tool response, document, etc.)",
    )
    source_type: InputSourceType = Field(
        default=InputSourceType.USER_PROMPT,
        description="Origin of the content for contextual risk evaluation",
    )
    agent_id: Optional[uuid.UUID] = Field(
        default=None,
        description="Optional UUID of the agent that produced/received this content",
    )
    session_id: Optional[str] = Field(
        default=None,
        max_length=128,
        description="Optional session identifier for correlation",
    )
    context: Dict[str, Any] = Field(
        default_factory=dict,
        description="Additional contextual metadata (not used in scoring; stored for auditing)",
    )

    @field_validator("content")
    @classmethod
    def reject_null_bytes(cls, v: str) -> str:
        if "\x00" in v:
            raise ValueError("Input contains illegal null bytes")
        return v


class SecurityScanResponse(BaseModel):
    """Full scan result returned to the caller."""

    scan_id: uuid.UUID
    tenant_id: uuid.UUID
    detector_status: DetectorStatus
    disposition: ScanDisposition
    severity: ScanSeverity
    threat_categories: List[ThreatCategory]
    classifier_scores: Dict[str, Any]
    evidence: List[EvidenceItem]
    model_version: str
    processing_time_ms: float = Field(description="End-to-end pipeline duration in ms")
    chunks_analyzed: int = Field(ge=0, default=0)
    input_sha256: str = Field(description="SHA-256 hex digest of the raw input")
    created_at: datetime = Field(
        default_factory=lambda: datetime.now(timezone.utc)
    )


class SecurityScanListItem(BaseModel):
    """Lightweight summary for paginated scan list responses."""

    scan_id: uuid.UUID
    disposition: ScanDisposition
    severity: ScanSeverity
    threat_categories: List[ThreatCategory]
    detector_status: DetectorStatus
    processing_time_ms: float
    chunks_analyzed: int
    created_at: datetime

    model_config = {"from_attributes": True}


class PaginatedScanList(BaseModel):
    items: List[SecurityScanListItem]
    total: int
    page: int
    page_size: int
