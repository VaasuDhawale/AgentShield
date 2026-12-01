"""Public audit envelope and deterministic serialization."""

import hashlib
import json
from datetime import datetime, timezone
from typing import Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, field_serializer

Severity = Literal["INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL"]
Decision = Literal["ALLOW", "DENY", "REQUIRE_APPROVAL"]
GENESIS = "0" * 64


def utc(value: datetime) -> datetime:
    return value.astimezone(timezone.utc) if value.tzinfo else value.replace(tzinfo=timezone.utc)


def canonical_json(value: object) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False)


class AuditEnvelope(BaseModel):
    model_config = ConfigDict(extra="forbid")

    event_id: UUID
    tenant_id: UUID | None
    actor_id: str
    agent_id: UUID | None
    execution_id: UUID | None
    trace_id: str = Field(pattern=r"^[0-9a-f]{32}$")
    event_type: str
    timestamp: datetime
    severity: Severity
    risk_score: float | None = Field(ge=0, le=100)
    decision: Decision | None
    policy_version: str | None
    metadata: dict[str, int | float | bool | str]
    sequence: int = Field(ge=1)

    @field_serializer("timestamp")
    def canonical_timestamp(self, value: datetime) -> str:
        return utc(value).isoformat(timespec="microseconds")


class AuditRecord(AuditEnvelope):
    previous_hash: str = Field(pattern=r"^[0-9a-f]{64}$")
    record_hash: str = Field(pattern=r"^[0-9a-f]{64}$")


def hash_record(event: AuditEnvelope, previous_hash: str) -> str:
    envelope = event.model_dump(mode="json", exclude={"previous_hash", "record_hash"})
    return hashlib.sha256(canonical_json({"format": 1, "previous_hash": previous_hash, "event": envelope}).encode()).hexdigest()
