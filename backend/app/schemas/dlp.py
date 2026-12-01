"""Pydantic schemas for Data Loss Prevention (DLP) — Phase 6.

Covers scan requests/responses, redaction, DLP events, policies,
data classification, and enforcement actions.
"""

from __future__ import annotations

import uuid
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Dict, List, Literal, Optional

from pydantic import BaseModel, Field, field_validator

# ---------------------------------------------------------------------------
# Enumerations
# ---------------------------------------------------------------------------


class DataClassification(str, Enum):
    """Classification levels for detected data, ordered by sensitivity."""
    PUBLIC = "PUBLIC"
    INTERNAL = "INTERNAL"
    CONFIDENTIAL = "CONFIDENTIAL"
    RESTRICTED = "RESTRICTED"
    SECRET = "SECRET"  # noqa: S105


class DLPAction(str, Enum):
    """Actions the DLP engine can take on detected sensitive data."""
    ALLOW = "ALLOW"
    REDACT = "REDACT"
    TOKENIZE = "TOKENIZE"
    REQUIRE_APPROVAL = "REQUIRE_APPROVAL"
    BLOCK = "BLOCK"


class DLPEntityType(str, Enum):
    """Types of sensitive data the DLP engine can detect."""
    # PII
    EMAIL_ADDRESS = "EMAIL_ADDRESS"
    PHONE_NUMBER = "PHONE_NUMBER"
    PERSON_NAME = "PERSON_NAME"
    PHYSICAL_ADDRESS = "PHYSICAL_ADDRESS"
    DATE_OF_BIRTH = "DATE_OF_BIRTH"
    # Government identifiers
    US_SSN = "US_SSN"
    US_ITIN = "US_ITIN"
    NATIONAL_ID = "NATIONAL_ID"
    PASSPORT_NUMBER = "PASSPORT_NUMBER"
    DRIVERS_LICENSE = "DRIVERS_LICENSE"
    # Financial
    CREDIT_CARD = "CREDIT_CARD"
    IBAN = "IBAN"
    BANK_ACCOUNT = "BANK_ACCOUNT"
    # Secrets
    API_KEY = "API_KEY"
    PRIVATE_KEY = "PRIVATE_KEY"
    DATABASE_CREDENTIAL = "DATABASE_CREDENTIAL"
    CONNECTION_STRING = "CONNECTION_STRING"
    AUTHORIZATION_HEADER = "AUTHORIZATION_HEADER"
    AWS_ACCESS_KEY = "AWS_ACCESS_KEY"
    AWS_SECRET_KEY = "AWS_SECRET_KEY"  # noqa: S105
    GITHUB_TOKEN = "GITHUB_TOKEN"  # noqa: S105
    GENERIC_SECRET = "GENERIC_SECRET"  # noqa: S105
    # Custom tenant-defined
    CUSTOM_PATTERN = "CUSTOM_PATTERN"


class ScanTargetType(str, Enum):
    """What type of content is being scanned."""
    USER_PROMPT = "USER_PROMPT"
    EXTERNAL_DOCUMENT = "EXTERNAL_DOCUMENT"
    LLM_RESPONSE = "LLM_RESPONSE"
    TOOL_ARGUMENTS = "TOOL_ARGUMENTS"
    MCP_RESPONSE = "MCP_RESPONSE"
    INTER_AGENT_MESSAGE = "INTER_AGENT_MESSAGE"
    AUDIT_METADATA = "AUDIT_METADATA"
    EXPORTED_DATA = "EXPORTED_DATA"


class DLPScanStatus(str, Enum):
    CLEAN = "CLEAN"
    FINDINGS_DETECTED = "FINDINGS_DETECTED"
    BLOCKED = "BLOCKED"
    ERROR_FAIL_CLOSED = "ERROR_FAIL_CLOSED"


# ---------------------------------------------------------------------------
# Finding — a single detected entity (never stores raw value)
# ---------------------------------------------------------------------------


class DLPFinding(BaseModel):
    """A single DLP finding. Raw detected values are NEVER stored."""
    entity_type: DLPEntityType
    start: int = Field(ge=0, description="Start character offset in input")
    end: int = Field(ge=0, description="End character offset in input")
    score: float = Field(ge=0.0, le=1.0, description="Confidence score")
    classification: DataClassification
    fingerprint: str = Field(
        description="SHA-256 keyed fingerprint of detected value (not the raw value)",
        min_length=16,
        max_length=64,
    )
    redacted_preview: Optional[str] = Field(
        default=None,
        max_length=60,
        description="Partially redacted preview (e.g. j***@example.com)",
    )
    recognizer_id: str = Field(description="ID of the recognizer that produced this finding")
    action_taken: Optional[DLPAction] = None
    metadata: Dict[str, Any] = Field(default_factory=dict)


# ---------------------------------------------------------------------------
# Request / Response schemas
# ---------------------------------------------------------------------------


class DLPScanRequest(BaseModel):
    """Request body for POST /v1/dlp/scan."""
    content: str = Field(
        min_length=1,
        max_length=500_000,
        description="Text content to scan for sensitive data",
    )
    target_type: ScanTargetType = Field(
        default=ScanTargetType.USER_PROMPT,
        description="What kind of content is being scanned",
    )
    policy_id: Optional[uuid.UUID] = Field(
        default=None,
        description="Specific DLP policy to apply; uses tenant default if not specified",
    )
    context: Dict[str, Any] = Field(
        default_factory=dict,
        description="Additional metadata for policy evaluation",
    )

    @field_validator("content")
    @classmethod
    def reject_null_bytes(cls, v: str) -> str:
        if "\x00" in v:
            raise ValueError("Input contains illegal null bytes")
        return v


class DLPScanResponse(BaseModel):
    """Response from POST /v1/dlp/scan."""
    scan_id: uuid.UUID
    tenant_id: uuid.UUID
    status: DLPScanStatus
    findings: List[DLPFinding]
    finding_count: int = Field(ge=0)
    classifications_found: List[DataClassification]
    highest_classification: Optional[DataClassification] = None
    action_taken: DLPAction = Field(
        description="Overall action taken (highest severity action across all findings)"
    )
    target_type: ScanTargetType
    processing_time_ms: float
    presidio_available: bool = Field(
        description="Whether Presidio NLP engine was used for this scan"
    )
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))


class DLPRedactRequest(BaseModel):
    """Request body for POST /v1/dlp/redact."""
    content: str = Field(min_length=1, max_length=500_000)
    target_type: ScanTargetType = Field(default=ScanTargetType.LLM_RESPONSE)
    policy_id: Optional[uuid.UUID] = None
    entity_types: Optional[List[DLPEntityType]] = Field(
        default=None,
        description="Specific entity types to redact; None = redact all detected",
    )
    replacement_strategy: Literal[DLPAction.REDACT, DLPAction.TOKENIZE] = Field(
        default=DLPAction.REDACT,
        description="REDACT (mask chars) or TOKENIZE (reversible placeholder)",
    )

    @field_validator("content")
    @classmethod
    def reject_null_bytes(cls, v: str) -> str:
        if "\x00" in v:
            raise ValueError("Input contains illegal null bytes")
        return v


class DLPRedactResponse(BaseModel):
    """Response from POST /v1/dlp/redact."""
    scan_id: uuid.UUID
    redacted_content: str
    findings: List[DLPFinding]
    finding_count: int = Field(ge=0)
    processing_time_ms: float


class DLPEventListItem(BaseModel):
    """Lightweight summary for paginated DLP event listings."""
    event_id: uuid.UUID
    scan_id: uuid.UUID
    entity_type: DLPEntityType
    classification: DataClassification
    action_taken: DLPAction
    target_type: ScanTargetType
    score: float
    created_at: datetime

    model_config = {"from_attributes": True}


class PaginatedDLPEvents(BaseModel):
    items: List[DLPEventListItem]
    total: int
    page: int
    page_size: int


# ---------------------------------------------------------------------------
# Policy schemas
# ---------------------------------------------------------------------------


class DLPPolicyRule(BaseModel):
    """A single rule within a DLP policy."""
    entity_types: List[DLPEntityType] = Field(
        description="Entity types this rule applies to"
    )
    min_classification: DataClassification = Field(
        default=DataClassification.CONFIDENTIAL,
        description="Minimum classification that triggers this rule",
    )
    action: DLPAction = Field(description="Action to take when rule matches")
    target_types: Optional[List[ScanTargetType]] = Field(
        default=None,
        description="Restrict rule to these target types; None = all",
    )
    score_threshold: float = Field(
        default=0.5,
        ge=0.0,
        le=1.0,
        description="Minimum confidence score to trigger action",
    )


class DLPPolicyConfig(BaseModel):
    """Full DLP policy configuration for a tenant."""
    policy_id: uuid.UUID = Field(default_factory=uuid.uuid4)
    name: str = Field(min_length=1, max_length=200)
    description: str = Field(default="")
    enabled: bool = True
    default_action: DLPAction = Field(
        default=DLPAction.REDACT,
        description="Default action for findings without a specific rule",
    )
    rules: List[DLPPolicyRule] = Field(default_factory=list)
    allow_external_detection: bool = Field(
        default=False,
        description="Whether to send content to external detection services "
        "(Presidio runs locally by default; this controls future cloud integrations)",
    )
    buffer_streaming_output: bool = Field(
        default=True,
        description="Buffer LLM streaming output for inspection before forwarding",
    )
