"""SDK request and response contracts independent of the gateway installation."""

from datetime import datetime
from typing import Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, JsonValue, SecretStr

Scope = Literal["prompts:intercept", "tools:read", "tools:execute", "executions:log", "mcp:proxy", "llm:generate", "agents:delegate"]
Decision = Literal["ALLOW", "DENY", "REQUIRE_APPROVAL"]
Severity = Literal["LOW", "MEDIUM", "HIGH", "CRITICAL"]


class Request(BaseModel):
    model_config = ConfigDict(extra="forbid")


class AgentRegistration(Request):
    slug: str
    name: str
    model_profile_id: UUID | None = None
    risk: Severity = "LOW"
    requests_per_minute: int = Field(60, ge=1)
    tokens_per_minute: int = Field(64_000, ge=1)
    scopes: list[Scope] = Field(min_length=1)
    capabilities: list[str] = Field(default_factory=list)


class RegisteredAgent(BaseModel):
    id: UUID
    tenant_id: UUID
    api_key: SecretStr
    scopes: list[Scope]
    capabilities: list[str]


class Action(Request):
    agent_id: UUID
    tool_id: UUID
    tool_version: str = "1.0.0"
    run_id: UUID | None = None
    arguments: dict[str, JsonValue] = Field(default_factory=dict)
    destination: str | None = None
    idempotency_key: str | None = None
    prompt_text: str = ""


class Evaluation(BaseModel):
    execution_id: UUID
    run_id: UUID | None = None
    decision: Decision
    status: str
    risk_score: float
    severity: Severity
    policy_version: str
    reasons: list[str]
    approval_id: UUID | None = None
    idempotent_replay: bool = False


class ExecutionResult(BaseModel):
    execution_id: UUID
    decision: Decision
    status: str
    result: dict[str, JsonValue] | None = None


class Inspection(BaseModel):
    decision: Literal["ALLOW", "DENY"]
    sensitive: bool


class Receipt(BaseModel):
    accepted: bool


class Message(Request):
    role: Literal["system", "user", "assistant"]
    content: str = Field(min_length=1, max_length=24_000)


class Chat(Request):
    messages: list[Message] = Field(min_length=1, max_length=20)
    max_tokens: int = Field(256, ge=1, le=2048)
    run_id: UUID | None = None


class Generation(BaseModel):
    text: str
    input_tokens: int
    output_tokens: int


class Run(BaseModel):
    id: UUID
    agent_id: UUID
    parent_run_id: UUID | None
    expires_at: datetime
    scopes: list[Scope]
    capabilities: list[str]


class ClaimedRun(Run):
    api_key: SecretStr
    message: str
