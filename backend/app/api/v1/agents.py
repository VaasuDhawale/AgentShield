"""Governed identities, model profiles, scans, and delegated runs."""

import asyncio
from datetime import datetime, timezone
from typing import Annotated, Literal
from uuid import UUID, uuid4

from fastapi import APIRouter, Depends, HTTPException, Query, Response
from pydantic import BaseModel, ConfigDict, Field, SecretStr
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.agents import service
from app.auth.crypto import (
    decrypt_integration_credential,
    encrypt_integration_credential,
    generate_agent_key_pair,
)
from app.auth.dependencies import (
    AuthContext,
    authenticate_agent,
    get_current_user_and_tenant,
    require_permissions,
    verify_csrf_token,
)
from app.auth.roles import AgentCapabilityScope
from app.core.database import bind_tenant_context, get_db
from app.llm.providers import (
    Generation,
    GenerationError,
    HTTPProvider,
    LLMProvider,
    Message,
    ModelConfig,
    ProviderKind,
    provider_origin,
)
from app.models.agent import Agent, AgentCapability, AgentCredential
from app.models.agent_runtime import AgentRun, DelegationGrant, LLMProfile
from app.models.execution import Execution
from app.observability.audit import record_audit_evidence
from app.schemas.dlp import DataClassification
from app.schemas.risk_policy import EnforcementDecision, PolicyEvaluationContext, RiskSeverity
from app.security.policies.engine import (
    evaluate_policies,
    load_active_tenant_rules,
    lock_policy_tenant,
)

router = APIRouter(tags=["Agents and LLMs"])
_csrf = Depends(verify_csrf_token)
_write = Depends(require_permissions("agents:write"))
_read = Depends(require_permissions("agents:read"))
_keys = Depends(require_permissions("credentials:manage"))
_publish = Depends(require_permissions("policies:publish"))
_provider: LLMProvider = HTTPProvider()
AgentAuth = Annotated[tuple[Agent, AgentCredential], Depends(authenticate_agent)]
UserAuth = Annotated[AuthContext, Depends(get_current_user_and_tenant)]
Db = Annotated[AsyncSession, Depends(get_db)]
Capability = Annotated[str, Field(pattern=r"^[A-Za-z0-9:_-]{1,60}$")]


class StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid")


class ProfileRequest(StrictModel):
    name: str = Field(pattern=r"^[a-z][a-z0-9_-]{1,79}$")
    provider: ProviderKind
    endpoint: str = Field(max_length=300)
    model: str = Field(pattern=r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,149}$")
    key: SecretStr | None = None


class Registration(StrictModel):
    slug: str = Field(pattern=r"^[a-z][a-z0-9_-]{1,79}$")
    name: str = Field(min_length=1, max_length=100)
    model_profile_id: UUID | None = None
    risk: RiskSeverity = RiskSeverity.LOW
    requests_per_minute: int = Field(60, ge=1, le=10_000)
    tokens_per_minute: int = Field(64_000, ge=1, le=10_000_000)
    scopes: list[AgentCapabilityScope] = Field(min_length=1, max_length=8)
    capabilities: list[Capability] = Field(default_factory=list, max_length=64)


class AgentUpdate(StrictModel):
    model_profile_id: UUID | None = None
    status: Literal["ACTIVE", "SUSPENDED"] | None = None
    risk: RiskSeverity | None = None
    requests_per_minute: int | None = Field(None, ge=1, le=10_000)
    tokens_per_minute: int | None = Field(None, ge=1, le=10_000_000)


class Grant(StrictModel):
    scopes: list[AgentCapabilityScope] = Field(min_length=1, max_length=8)
    capabilities: list[Capability] = Field(default_factory=list, max_length=64)
    enabled: bool = True


class CapabilityUpdate(StrictModel):
    enabled: bool


class NewRun(StrictModel):
    seconds: int = Field(120, ge=1, le=900)


class Delegate(NewRun):
    child_agent_id: UUID
    message: str = Field(min_length=1, max_length=16_000)
    scopes: list[AgentCapabilityScope] = Field(min_length=1, max_length=8)
    capabilities: list[Capability] = Field(default_factory=list, max_length=64)


class Chat(StrictModel):
    messages: list[Message] = Field(min_length=1, max_length=20)
    max_tokens: int = Field(256, ge=1, le=2048)
    run_id: UUID | None = None


class Scan(StrictModel):
    text: str = Field(min_length=1, max_length=64_000)
    run_id: UUID | None = None


class Event(StrictModel):
    kind: Literal["STARTED", "COMPLETED", "FAILED", "CANCELLED"]
    run_id: UUID | None = None


class AgentResponse(StrictModel):
    id: UUID
    tenant_id: UUID
    slug: str
    name: str
    status: str
    model_profile_id: UUID | None
    risk: RiskSeverity
    last_heartbeat_at: datetime | None
    requests_per_minute: int | None
    tokens_per_minute: int | None


class AgentRegistrationResponse(AgentResponse):
    api_key: str
    scopes: list[AgentCapabilityScope]
    capabilities: list[str]


class AgentExecutionResponse(StrictModel):
    id: UUID
    run_id: UUID | None
    status: str
    decision: EnforcementDecision
    created_at: datetime


class AgentRunResponse(StrictModel):
    id: UUID
    agent_id: UUID
    parent_run_id: UUID | None
    expires_at: datetime
    scopes: list[str]
    capabilities: list[str]


class CapabilityResponse(StrictModel):
    capability: str
    enabled: bool


class ModelProfileResponse(StrictModel):
    id: UUID
    name: str
    provider: ProviderKind
    approved: bool


def _agent(row: Agent) -> dict[str, object]:
    return {"id": row.id, "tenant_id": row.tenant_id, "slug": row.slug, "name": row.name, "status": row.status,
            "model_profile_id": row.model_profile_id, "risk": row.risk_level, "last_heartbeat_at": row.last_heartbeat_at,
            "requests_per_minute": row.requests_per_minute, "tokens_per_minute": row.tokens_per_minute}


def _run(row: AgentRun) -> dict[str, object]:
    return {"id": row.id, "agent_id": row.agent_id, "parent_run_id": row.parent_run_id, "expires_at": row.expires_at,
            "scopes": row.scopes, "capabilities": row.capabilities}


async def _profile(db: Db, tenant_id: UUID, profile_id: UUID) -> LLMProfile:
    profile = await db.scalar(select(LLMProfile).where(LLMProfile.tenant_id == tenant_id, LLMProfile.id == profile_id)
                              .execution_options(populate_existing=True))
    if profile is None:
        raise HTTPException(404, "Model profile not found")
    return profile


def _key_context(profile: LLMProfile) -> bytes:
    return f"agentshield:llm:{profile.tenant_id}:{profile.id}:{profile.endpoint}".encode()


async def _access(db: AsyncSession, auth: tuple[Agent, AgentCredential], scope: str, run_id: UUID | None, operation: str, tokens: int = 0) -> tuple[Agent, AgentCredential, AgentRun | None]:
    agent_id, tenant_id, credential_id = auth[0].id, auth[0].tenant_id, auth[1].id
    await lock_policy_tenant(db, tenant_id)
    try:
        credential = await service.current_key(db, tenant_id, credential_id)
        agent = await db.get(Agent, agent_id, populate_existing=True)
        if agent is None:
            raise LookupError("Agent is unavailable")
        run = await service.authorize_run(db, credential, run_id, scope)
        await service.account(db, agent, operation, tokens)
    except service.BudgetExceeded as exc:
        raise HTTPException(429, str(exc)) from None
    except (LookupError, PermissionError):
        raise HTTPException(403, "Agent authority does not cover this operation") from None
    return agent, credential, run


async def _human_audit(db: AsyncSession, auth: AuthContext, action: str, target: str) -> None:
    await record_audit_evidence(db, tenant_id=auth[1].id, actor_id=str(auth[0].id), actor_type="USER",
                                action=action, target_resource=target, payload={})


@router.get("/llm/profiles", response_model=list[ModelProfileResponse], dependencies=[_read])
async def list_profiles(auth: UserAuth, db: Db, page: int = Query(1, ge=1)) -> list[dict[str, object]]:
    rows = await db.scalars(select(LLMProfile).where(LLMProfile.tenant_id == auth[1].id)
                            .order_by(LLMProfile.name, LLMProfile.id).offset((page - 1) * 50).limit(50))
    return [{"id": row.id, "name": row.name, "provider": row.provider, "approved": row.approved} for row in rows]


@router.post("/llm/profiles", status_code=201, response_model=ModelProfileResponse, dependencies=[_csrf, _keys])
async def register_profile(body: ProfileRequest, auth: UserAuth, db: Db) -> dict[str, object]:
    tenant_id = auth[1].id
    try:
        provider_origin(body.endpoint, body.provider)
    except ValueError:
        raise HTTPException(422, "Invalid or unapproved provider origin") from None
    key = body.key.get_secret_value() if body.key else None
    if body.provider != ProviderKind.OLLAMA and (not key or len(key) > 4096 or any(ch.isspace() for ch in key)):
        raise HTTPException(422, "A valid provider credential is required")
    if body.provider == ProviderKind.OLLAMA and key:
        raise HTTPException(422, "The loopback Ollama profile accepts no credential")
    await lock_policy_tenant(db, tenant_id)
    if await db.scalar(select(LLMProfile.id).where(LLMProfile.tenant_id == tenant_id, LLMProfile.name == body.name)):
        raise HTTPException(409, "Model profile name is already registered")
    row = LLMProfile(id=uuid4(), tenant_id=tenant_id, name=body.name, endpoint=body.endpoint.rstrip("/"),
                     provider=body.provider.value, model=body.model, registered_by=auth[0].id,
                     approved=body.provider == ProviderKind.OLLAMA)
    if key:
        row.sealed_key = encrypt_integration_credential(key, associated_data=_key_context(row))
    db.add(row)
    await _human_audit(db, auth, "MODEL_PROFILE_REGISTERED", f"llm:{row.id}")
    return {"id": row.id, "name": row.name, "provider": row.provider, "approved": row.approved}


@router.post("/llm/profiles/{profile_id}/approve", dependencies=[_csrf, _publish], response_model=None)
async def approve_profile(profile_id: UUID, auth: UserAuth, db: Db) -> dict[str, object]:
    await lock_policy_tenant(db, auth[1].id)
    profile = await _profile(db, auth[1].id, profile_id)
    if profile.registered_by == auth[0].id and not profile.approved:
        raise HTTPException(403, "An independent publisher must approve this provider")
    profile.approved = True
    await _human_audit(db, auth, "MODEL_PROFILE_APPROVED", f"llm:{profile.id}")
    return {"id": profile.id, "approved": profile.approved}


@router.post("/agents", status_code=201, response_model=AgentRegistrationResponse, dependencies=[_csrf, _write, _keys])
async def register_agent(body: Registration, auth: UserAuth, db: Db, response: Response) -> dict[str, object]:
    tenant_id = auth[1].id
    await lock_policy_tenant(db, tenant_id)
    if any(capability.startswith("mcp:") for capability in body.capabilities):
        raise HTTPException(422, "MCP capability grants require a reviewed tool")
    if await db.scalar(select(Agent.id).where(Agent.tenant_id == tenant_id, Agent.slug == body.slug)):
        raise HTTPException(409, "Agent slug is already registered")
    profile = await _profile(db, tenant_id, body.model_profile_id) if body.model_profile_id else None
    row = Agent(id=uuid4(), tenant_id=tenant_id, slug=body.slug, name=body.name, model_name=profile.model if profile else "UNASSIGNED",
                model_profile_id=body.model_profile_id, risk_level=body.risk.value,
                requests_per_minute=body.requests_per_minute, tokens_per_minute=body.tokens_per_minute)
    db.add(row)
    await db.flush()
    for capability in set(body.capabilities):
        db.add(AgentCapability(tenant_id=tenant_id, agent_id=row.id, capability_type=capability))
    secret, prefix, key_hash = generate_agent_key_pair()
    scopes = sorted({scope.value for scope in body.scopes})
    db.add(AgentCredential(tenant_id=tenant_id, agent_id=row.id, name="Registration", prefix=prefix, key_hash=key_hash, scopes=scopes))
    await _human_audit(db, auth, "AGENT_REGISTERED", f"agent:{row.id}")
    response.headers["Cache-Control"] = "no-store"
    return {**_agent(row), "api_key": secret, "scopes": scopes, "capabilities": body.capabilities}


@router.patch("/agents/{agent_id}", response_model=AgentResponse, dependencies=[_csrf, _write])
async def update_agent(agent_id: UUID, body: AgentUpdate, auth: UserAuth, db: Db) -> dict[str, object]:
    await lock_policy_tenant(db, auth[1].id)
    row = await db.scalar(select(Agent).where(Agent.id == agent_id, Agent.tenant_id == auth[1].id))
    if row is None:
        raise HTTPException(404, "Agent not found")
    if "model_profile_id" in body.model_fields_set:
        profile = await _profile(db, row.tenant_id, body.model_profile_id) if body.model_profile_id else None
        row.model_profile_id, row.model_name = body.model_profile_id, profile.model if profile else "UNASSIGNED"
    if body.status:
        row.status, row.is_active = body.status, body.status == "ACTIVE"
    if body.risk:
        row.risk_level = body.risk.value
    if body.requests_per_minute is not None:
        row.requests_per_minute = body.requests_per_minute
    if body.tokens_per_minute is not None:
        row.tokens_per_minute = body.tokens_per_minute
    await _human_audit(db, auth, "AGENT_UPDATED", f"agent:{row.id}")
    return _agent(row)


@router.put("/agents/{agent_id}/capabilities/{name}", response_model=CapabilityResponse, dependencies=[_csrf, _write])
async def update_capability(agent_id: UUID, name: Capability, body: CapabilityUpdate, auth: UserAuth, db: Db) -> dict[str, object]:
    tenant_id = auth[1].id
    if name.startswith("mcp:"):
        raise HTTPException(422, "MCP capability grants require a reviewed tool")
    await lock_policy_tenant(db, tenant_id)
    if not await db.scalar(select(Agent.id).where(Agent.id == agent_id, Agent.tenant_id == tenant_id)):
        raise HTTPException(404, "Agent not found")
    capability = await db.scalar(select(AgentCapability).where(AgentCapability.tenant_id == tenant_id,
                                 AgentCapability.agent_id == agent_id, AgentCapability.capability_type == name))
    if capability is None:
        capability = AgentCapability(tenant_id=tenant_id, agent_id=agent_id, capability_type=name)
        db.add(capability)
    capability.is_enabled = body.enabled
    await _human_audit(db, auth, "AGENT_CAPABILITY_UPDATED", f"agent:{agent_id}")
    return {"capability": name, "enabled": body.enabled}


@router.get("/agents", response_model=list[AgentResponse], dependencies=[_read])
async def list_agents(auth: UserAuth, db: Db, page: int = Query(1, ge=1)) -> list[dict[str, object]]:
    agents = await db.scalars(select(Agent).where(Agent.tenant_id == auth[1].id).order_by(Agent.slug).offset((page-1)*50).limit(50))
    return [_agent(agent) for agent in agents]


@router.get("/agents/{agent_id}", response_model=AgentResponse, dependencies=[_read])
async def agent_detail(agent_id: UUID, auth: UserAuth, db: Db) -> dict[str, object]:
    row = await db.scalar(select(Agent).where(Agent.tenant_id == auth[1].id, Agent.id == agent_id))
    if row is None:
        raise HTTPException(404, "Agent not found")
    return _agent(row)


@router.get("/agents/{agent_id}/capabilities", response_model=list[CapabilityResponse], dependencies=[_read])
async def list_capabilities(agent_id: UUID, auth: UserAuth, db: Db, page: int = Query(1, ge=1)) -> list[dict[str, object]]:
    await agent_detail(agent_id, auth, db)
    rows = await db.scalars(select(AgentCapability).where(AgentCapability.tenant_id == auth[1].id, AgentCapability.agent_id == agent_id)
                            .order_by(AgentCapability.capability_type).offset((page - 1) * 100).limit(100))
    return [{"capability": row.capability_type, "enabled": row.is_enabled} for row in rows]


@router.get("/agents/{agent_id}/executions", response_model=list[AgentExecutionResponse], dependencies=[_read])
async def executions(agent_id: UUID, auth: UserAuth, db: Db, page: int = Query(1, ge=1)) -> list[dict[str, object]]:
    items = await db.scalars(select(Execution).where(Execution.tenant_id == auth[1].id, Execution.agent_id == agent_id)
                             .order_by(Execution.created_at.desc(), Execution.id).offset((page-1)*50).limit(50))
    return [{"id": row.id, "run_id": row.agent_run_id, "status": row.status, "decision": row.decision,
             "created_at": row.created_at} for row in items]


@router.get("/agents/{agent_id}/runs", response_model=list[AgentRunResponse], dependencies=[_read])
async def agent_runs(agent_id: UUID, auth: UserAuth, db: Db, page: int = Query(1, ge=1)) -> list[dict[str, object]]:
    runs = await db.scalars(select(AgentRun).where(AgentRun.tenant_id == auth[1].id, AgentRun.agent_id == agent_id)
                            .order_by(AgentRun.created_at.desc(), AgentRun.id).offset((page-1)*50).limit(50))
    return [_run(row) for row in runs]


@router.put("/agents/{parent_id}/delegation-grants/{child_id}", dependencies=[_csrf, _write], response_model=None)
async def delegation_grant(parent_id: UUID, child_id: UUID, body: Grant, auth: UserAuth, db: Db) -> dict[str, bool]:
    tenant_id = auth[1].id
    await lock_policy_tenant(db, tenant_id)
    ids = set((await db.scalars(select(Agent.id).where(Agent.tenant_id == tenant_id,
                    Agent.id.in_((parent_id, child_id))))).all())
    if len(ids) != 2:
        raise HTTPException(404, "Two distinct tenant agents are required")
    row = await db.scalar(select(DelegationGrant).where(DelegationGrant.tenant_id == tenant_id,
                          DelegationGrant.parent_agent_id == parent_id, DelegationGrant.child_agent_id == child_id))
    if row is None:
        row = DelegationGrant(tenant_id=tenant_id, parent_agent_id=parent_id, child_agent_id=child_id)
        db.add(row)
    row.scopes, row.capabilities, row.enabled = [scope.value for scope in body.scopes], body.capabilities, body.enabled
    await _human_audit(db, auth, "DELEGATION_GRANT_UPDATED", f"agent:{parent_id}")
    return {"enabled": row.enabled}


@router.post("/agents/self/heartbeat", response_model=None)
async def heartbeat(auth: AgentAuth, db: Db) -> dict[str, object]:
    if auth[1].delegated_run_id:
        raise HTTPException(403, "Heartbeat requires a direct agent credential")
    await lock_policy_tenant(db, auth[0].tenant_id)
    agent = await db.get(Agent, auth[0].id, populate_existing=True)
    if agent is None:
        raise HTTPException(403, "Agent is no longer active")
    try:
        await service.current_key(db, agent.tenant_id, auth[1].id)
        await service.account(db, agent, "heartbeat")
    except service.BudgetExceeded as exc:
        raise HTTPException(429, str(exc)) from None
    except PermissionError:
        raise HTTPException(403, "Agent credential is no longer active") from None
    agent.last_heartbeat_at = datetime.now(timezone.utc)
    await service.audit(db, agent, "AGENT_HEARTBEAT")
    return _agent(agent)


@router.post("/agents/self/runs", status_code=201, response_model=None)
async def start_run(body: NewRun, auth: AgentAuth, db: Db) -> dict[str, object]:
    agent, key, _ = await _access(db, auth, "agents:delegate", None, "start_run")
    try:
        row = await service.new_root(db, agent, key, body.seconds)
    except PermissionError as exc:
        raise HTTPException(403, str(exc)) from None
    await service.audit(db, agent, "AGENT_RUN_STARTED", run_id=str(row.id))
    return _run(row)


@router.post("/agents/self/runs/{run_id}/delegate", status_code=201, response_model=None)
async def delegate(run_id: UUID, body: Delegate, auth: AgentAuth, db: Db) -> dict[str, object]:
    agent, key, _ = await _access(db, auth, "agents:delegate", run_id, "delegate")
    try:
        child = await service.delegate(db, key, run_id, body.child_agent_id, [s.value for s in body.scopes],
                                       body.capabilities, body.message, body.seconds)
    except (LookupError, PermissionError, ValueError):
        await service.audit(db, agent, "AGENT_DELEGATION_DENIED", run_id=str(run_id))
        await db.commit()
        raise HTTPException(403, "Delegation or inter-agent message was denied") from None
    await service.audit(db, agent, "AGENT_DELEGATED", run_id=str(run_id), child_run_id=str(child.id))
    return _run(child)


@router.post("/agents/self/runs/{run_id}/claim", response_model=None)
async def claim(run_id: UUID, auth: AgentAuth, db: Db, response: Response) -> dict[str, object]:
    await lock_policy_tenant(db, auth[0].tenant_id)
    try:
        key = await service.current_key(db, auth[0].tenant_id, auth[1].id)
        await service.account(db, auth[0], "claim")
        secret, message, row = await service.claim(db, key, run_id)
    except service.BudgetExceeded as exc:
        raise HTTPException(429, str(exc)) from None
    except (LookupError, PermissionError, ValueError):
        raise HTTPException(403, "Delegation cannot be claimed") from None
    await service.audit(db, auth[0], "AGENT_DELEGATION_CLAIMED", run_id=str(row.id))
    response.headers["Cache-Control"] = "no-store"
    return {**_run(row), "api_key": secret, "message": message}


async def _scan(body: Scan, auth: AgentAuth, db: Db, operation: str) -> dict[str, str | bool]:
    agent, _, _ = await _access(db, auth, "prompts:intercept", body.run_id, operation)
    try:
        blocked, sensitive = service.inspect_text(agent.tenant_id, body.text)
    except ValueError:
        raise HTTPException(422, "Invalid inspection input") from None
    await service.audit(db, agent, operation.upper(), blocked=blocked, sensitive=sensitive)
    return {"decision": "DENY" if blocked else "ALLOW", "sensitive": sensitive}


@router.post("/agents/self/scan-input", response_model=None)
async def scan_input(body: Scan, auth: AgentAuth, db: Db) -> dict[str, str | bool]:
    return await _scan(body, auth, db, "scan_input")


@router.post("/agents/self/scan-output", response_model=None)
async def scan_output(body: Scan, auth: AgentAuth, db: Db) -> dict[str, str | bool]:
    return await _scan(body, auth, db, "scan_output")


@router.post("/agents/self/events", status_code=201, response_model=None)
async def report_event(body: Event, auth: AgentAuth, db: Db) -> dict[str, bool]:
    agent, _, run = await _access(db, auth, "executions:log", body.run_id, "report_event")
    await service.audit(db, agent, "AGENT_REPORTED_EVENT", kind=body.kind, run_id=str(run.id) if run else None)
    return {"accepted": True}


@router.post("/agents/self/generate", response_model=Generation)
async def generate(body: Chat, auth: AgentAuth, db: Db) -> Generation:
    if not any(message.role == "user" for message in body.messages):
        raise HTTPException(422, "A user message is required")
    combined = "\n".join(message.content for message in body.messages)
    estimated_input = sum(len(message.content.encode("utf-8")) + 32 for message in body.messages) + 32
    if len(combined) > 64_000:
        raise HTTPException(422, "Model input exceeds the inspection limit")
    agent, credential, run = await _access(db, auth, "llm:generate", body.run_id, "generate", estimated_input + body.max_tokens)
    if not agent.model_profile_id:
        raise HTTPException(403, "No model is assigned")
    profile = await _profile(db, agent.tenant_id, agent.model_profile_id)
    kind = ProviderKind(profile.provider)
    external = kind != ProviderKind.OLLAMA
    try:
        blocked, sensitive = service.inspect_text(agent.tenant_id, combined)
    except ValueError:
        raise HTTPException(422, "Invalid model inspection input") from None
    if blocked or sensitive:
        await service.audit(db, agent, "SECURITY_DETECTION_MODEL_INPUT", blocked=blocked, sensitive=sensitive)
    version, rules = await load_active_tenant_rules(db, agent.tenant_id)
    agent_caps = await service.capabilities(db, agent.tenant_id, agent.id)
    if run:
        agent_caps.intersection_update(run.capabilities)
    policy = evaluate_policies(PolicyEvaluationContext(
        tenant_id=agent.tenant_id, agent_id=agent.id, tool_name=f"llm:{profile.name}",
        destination=profile.endpoint if external else None, agent_capabilities=sorted(agent_caps),
        data_classification=DataClassification.CONFIDENTIAL if sensitive else DataClassification.PUBLIC,
        hard_violation=blocked or (external and (sensitive or agent.risk_level in ("HIGH", "CRITICAL"))),
    ), rules, version)
    if not profile.approved or policy.decision != EnforcementDecision.ALLOW:
        await service.audit(db, agent, "MODEL_DISPATCH_DENIED", profile_id=str(profile.id), policy_version=version, decision="DENY")
        await db.commit()
        raise HTTPException(403, "Model dispatch denied by inspection or policy")
    key = decrypt_integration_credential(profile.sealed_key, associated_data=_key_context(profile)) if profile.sealed_key else None
    config = ModelConfig(kind, profile.endpoint, profile.model)
    await service.audit(db, agent, "MODEL_DISPATCH_AUTHORIZED", profile_id=str(profile.id), policy_version=version, decision="ALLOW",
                        run_id=str(run.id) if run else None)
    await db.commit()
    result: Generation | None
    try:
        timeout = (service.utc(run.expires_at) - datetime.now(timezone.utc)).total_seconds() if run else None
        if timeout is not None and timeout <= 0:
            raise TimeoutError("Agent run expired before dispatch")
        async with asyncio.timeout(timeout):
            result = await _provider.generate(config, body.messages, body.max_tokens, key)
        blocked, sensitive = service.inspect_text(agent.tenant_id, result.text)
        if blocked or sensitive or result.input_tokens > estimated_input or result.output_tokens > body.max_tokens:
            result = None
    except (GenerationError, TimeoutError, ValueError):
        result = None
    await bind_tenant_context(db, str(agent.tenant_id))
    await lock_policy_tenant(db, agent.tenant_id)
    try:
        await service.current_key(db, agent.tenant_id, credential.id)
        await service.authorize_run(db, credential, body.run_id, "llm:generate")
    except (LookupError, PermissionError):
        result = None
    await service.audit(db, agent, "MODEL_COMPLETED" if result else "MODEL_RESULT_WITHHELD", profile_id=str(profile.id),
                        decision="ALLOW" if result else "DENY", policy_version=version)
    await db.commit()
    if result is None:
        raise HTTPException(502, "Model result is unavailable or was withheld")
    return result
