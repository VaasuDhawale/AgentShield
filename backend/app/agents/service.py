"""Agent budgets, current authority, and tenant-scoped delegation leases."""

from datetime import datetime, timedelta, timezone
from urllib.parse import unquote
from uuid import UUID, uuid4

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.auth.crypto import (
    decrypt_integration_credential,
    encrypt_integration_credential,
    generate_agent_key_pair,
)
from app.core.config import settings
from app.models.agent import Agent, AgentCapability, AgentCredential
from app.models.agent_runtime import AgentRun, AgentUsage, DelegationGrant
from app.observability.audit import record_audit_evidence
from app.schemas.dlp import DLPAction, DLPScanStatus
from app.security.dlp.engine import run_dlp_scan
from app.security.dlp.policies import get_default_policy_rules
from app.security.injection.normalizer import normalize_and_extract
from app.security.injection.rules import run_deterministic_rules
from app.security.jailbreak.detector import detect_jailbreak_and_extraction


class BudgetExceeded(PermissionError):
    pass


def utc(value: datetime) -> datetime:
    return value if value.tzinfo is not None else value.replace(tzinfo=timezone.utc)


async def account(db: AsyncSession, agent: Agent, operation: str, tokens: int = 0) -> None:
    """Reserve a request and its token allowance in the locked tenant transaction."""
    if agent.requests_per_minute is None and agent.tokens_per_minute is None:
        return
    since = datetime.now(timezone.utc) - timedelta(minutes=1)
    count, used = (await db.execute(select(func.count(), func.coalesce(func.sum(AgentUsage.reserved_tokens), 0)).where(
        AgentUsage.tenant_id == agent.tenant_id, AgentUsage.agent_id == agent.id, AgentUsage.created_at >= since,
    ))).one()
    if (agent.requests_per_minute is not None and count >= agent.requests_per_minute) or (
        agent.tokens_per_minute is not None and used + tokens > agent.tokens_per_minute
    ):
        raise BudgetExceeded("Agent budget exhausted")
    db.add(AgentUsage(tenant_id=agent.tenant_id, agent_id=agent.id, operation=operation, reserved_tokens=tokens))


async def capabilities(db: AsyncSession, tenant_id: UUID, agent_id: UUID) -> set[str]:
    return set((await db.scalars(select(AgentCapability.capability_type).where(
        AgentCapability.tenant_id == tenant_id, AgentCapability.agent_id == agent_id,
        AgentCapability.is_enabled.is_(True),
    ))).all())


async def current_key(db: AsyncSession, tenant_id: UUID, credential_id: UUID) -> AgentCredential:
    key = await db.scalar(select(AgentCredential).join(Agent, Agent.id == AgentCredential.agent_id).where(
        AgentCredential.tenant_id == tenant_id, AgentCredential.id == credential_id,
        AgentCredential.is_revoked.is_(False), Agent.tenant_id == tenant_id,
        Agent.status == "ACTIVE", Agent.is_active.is_(True),
    ).execution_options(populate_existing=True))
    if key is None or (key.expires_at is not None and utc(key.expires_at) <= datetime.now(timezone.utc)):
        raise PermissionError("Agent authority is no longer active")
    return key


async def get_run(db: AsyncSession, tenant_id: UUID, run_id: UUID) -> AgentRun:
    run = await db.scalar(select(AgentRun).where(AgentRun.tenant_id == tenant_id, AgentRun.id == run_id)
                          .execution_options(populate_existing=True))
    if run is None:
        raise LookupError("Agent run not found")
    return run


async def _grant(db: AsyncSession, tenant_id: UUID, parent_id: UUID, child_id: UUID) -> DelegationGrant:
    grant = await db.scalar(select(DelegationGrant).where(
        DelegationGrant.tenant_id == tenant_id, DelegationGrant.parent_agent_id == parent_id,
        DelegationGrant.child_agent_id == child_id, DelegationGrant.enabled.is_(True),
    ).execution_options(populate_existing=True))
    if grant is None:
        raise PermissionError("No active grant authorizes this delegation")
    return grant


async def lineage(db: AsyncSession, run: AgentRun) -> list[AgentRun]:
    """Validate the live ancestor chain and return it from leaf to root."""
    tenant_id = run.tenant_id
    chain: list[AgentRun] = []
    agents: set[UUID] = set()
    now = datetime.now(timezone.utc)
    while True:
        if run.agent_id in agents or len(chain) > settings.AGENT_MAX_DELEGATION_DEPTH:
            raise PermissionError("Delegation loop or depth limit reached")
        if utc(run.expires_at) <= now:
            raise PermissionError("Agent run expired")
        agents.add(run.agent_id)
        chain.append(run)
        if not set(run.capabilities).issubset(await capabilities(db, tenant_id, run.agent_id)):
            raise PermissionError("Agent capability no longer covers the run")
        if run.claim_credential_id:
            claim_key = await current_key(db, tenant_id, run.claim_credential_id)
            if claim_key.agent_id != run.agent_id or not set(run.scopes).issubset(claim_key.scopes):
                raise PermissionError("The recipient's authority changed")
        issuer = await current_key(db, tenant_id, run.source_credential_id)
        if not set(run.scopes).issubset(issuer.scopes):
            raise PermissionError("The issuing credential no longer covers the run")
        if run.parent_run_id is None:
            if issuer.agent_id != run.agent_id or issuer.delegated_run_id is not None:
                raise PermissionError("Invalid root run authority")
            return chain
        parent = await get_run(db, tenant_id, run.parent_run_id)
        grant = await _grant(db, tenant_id, parent.agent_id, run.agent_id)
        if (issuer.agent_id != parent.agent_id or issuer.delegated_run_id not in (None, parent.id)
            or not set(run.scopes).issubset(set(grant.scopes) & set(parent.scopes))
            or not set(run.capabilities).issubset(set(grant.capabilities) & set(parent.capabilities))
            or utc(run.expires_at) > utc(parent.expires_at)):
            raise PermissionError("Delegation exceeds the current parent or grant authority")
        run = parent


async def authorize_run(db: AsyncSession, credential: AgentCredential, run_id: UUID | None,
                        scope: str) -> AgentRun | None:
    if scope not in credential.scopes:
        raise PermissionError("Agent scope is required")
    if credential.delegated_run_id and run_id not in (None, credential.delegated_run_id):
        raise PermissionError("The credential is bound to a different run")
    effective_id = credential.delegated_run_id or run_id
    if effective_id is None:
        return None
    run = await get_run(db, credential.tenant_id, effective_id)
    if run.agent_id != credential.agent_id or (
        run.parent_run_id is not None and credential.delegated_run_id != run.id
    ) or (run.parent_run_id is None and run.source_credential_id != credential.id):
        raise PermissionError("The credential does not own this run")
    await lineage(db, run)
    if scope not in run.scopes:
        raise PermissionError("Scope was attenuated for this run")
    return run


def inspect_instructions(text: str) -> tuple[bool, tuple[str, ...]]:
    """Check raw and normalized instructions and return the text variants used."""
    representations = {text: None}
    blocked = False
    for raw in dict.fromkeys((text, unquote(text))):
        normalized = normalize_and_extract(raw)
        blocked |= any(flag.startswith(("bidi_override:", "zero_width:")) for flag in normalized["flags"])
        representations.update(dict.fromkeys((raw, normalized["normalized_text"], *normalized["extracted_texts"])))
    candidates = tuple(candidate for candidate in representations if candidate)
    return blocked or any(run_deterministic_rules(candidate) or detect_jailbreak_and_extraction(candidate)
                          for candidate in candidates), candidates


def inspect_text(tenant_id: UUID, text: str) -> tuple[bool, bool]:
    """Return whether inspection blocked the value and whether it found sensitive data."""
    blocked, candidates = inspect_instructions(text)
    sensitive = False
    for candidate in candidates:
        findings = run_dlp_scan(candidate, tenant_id, policy_rules=get_default_policy_rules())
        sensitive |= bool(findings.findings)
        blocked |= findings.status == DLPScanStatus.ERROR_FAIL_CLOSED or findings.action_taken == DLPAction.BLOCK
    return blocked, sensitive


async def new_root(db: AsyncSession, agent: Agent, credential: AgentCredential, seconds: int) -> AgentRun:
    if credential.delegated_run_id or "agents:delegate" not in credential.scopes:
        raise PermissionError("Creating a root run requires a direct delegation credential")
    expires_at = datetime.now(timezone.utc) + timedelta(seconds=min(seconds, settings.AGENT_MAX_RUN_SECONDS))
    if credential.expires_at:
        expires_at = min(expires_at, utc(credential.expires_at))
    run = AgentRun(id=uuid4(), tenant_id=agent.tenant_id, agent_id=agent.id, source_credential_id=credential.id,
                   scopes=list(credential.scopes), capabilities=sorted(await capabilities(db, agent.tenant_id, agent.id)),
                   expires_at=expires_at)
    db.add(run)
    return run


def _message_context(tenant_id: UUID, run_id: UUID) -> bytes:
    return f"agentshield:message:{tenant_id}:{run_id}".encode()


async def delegate(db: AsyncSession, credential: AgentCredential, parent_id: UUID, child_id: UUID, scopes: list[str], requested_capabilities: list[str], message: str, seconds: int) -> AgentRun:
    parent = await authorize_run(db, credential, parent_id, "agents:delegate")
    if parent is None:
        raise PermissionError("An active parent run is required")
    chain = await lineage(db, parent)
    if child_id in {run.agent_id for run in chain} or len(chain) > settings.AGENT_MAX_DELEGATION_DEPTH:
        raise PermissionError("Delegation loop or depth limit reached")
    grant = await _grant(db, credential.tenant_id, parent.agent_id, child_id)
    child = await db.scalar(select(Agent.id).where(Agent.id == child_id, Agent.tenant_id == credential.tenant_id,
                            Agent.status == "ACTIVE", Agent.is_active.is_(True)))
    if child is None:
        raise PermissionError("Recipient is not an active tenant agent")
    if (not set(scopes).issubset(set(parent.scopes) & set(grant.scopes))
        or not set(requested_capabilities).issubset(set(parent.capabilities) & set(grant.capabilities)
                                                    & await capabilities(db, credential.tenant_id, child_id))):
        raise PermissionError("Requested delegation exceeds the parent, grant, or recipient authority")
    if any(inspect_text(credential.tenant_id, message)):
        raise PermissionError("Inter-agent inspection withheld the message")
    run_id = uuid4()
    run = AgentRun(id=run_id, tenant_id=credential.tenant_id, agent_id=child_id, parent_run_id=parent.id,
                   source_credential_id=credential.id, scopes=list(scopes), capabilities=list(requested_capabilities),
                   expires_at=min(utc(parent.expires_at), datetime.now(timezone.utc) + timedelta(seconds=seconds)),
                   sealed_message=encrypt_integration_credential(message, associated_data=_message_context(credential.tenant_id, run_id)))
    db.add(run)
    return run


async def claim(db: AsyncSession, credential: AgentCredential, run_id: UUID) -> tuple[str, str, AgentRun]:
    run = await get_run(db, credential.tenant_id, run_id)
    if credential.delegated_run_id or run.agent_id != credential.agent_id or run.parent_run_id is None:
        raise PermissionError("The credential is not the intended recipient")
    if run.claim_credential_id is not None or not set(run.scopes).issubset(credential.scopes):
        raise PermissionError("Delegation is already claimed or exceeds recipient authority")
    await lineage(db, run)
    if run.sealed_message is None:
        raise PermissionError("Delegated message is unavailable")
    message = decrypt_integration_credential(run.sealed_message, associated_data=_message_context(run.tenant_id, run.id))
    if any(inspect_text(run.tenant_id, message)):
        raise PermissionError("Inter-agent inspection withheld the message")
    key, prefix, digest = generate_agent_key_pair()
    run.claim_credential_id = credential.id
    db.add(AgentCredential(tenant_id=run.tenant_id, agent_id=run.agent_id, name="Delegated run", prefix=prefix,
                           key_hash=digest, scopes=run.scopes, expires_at=run.expires_at, delegated_run_id=run.id))
    return key, message, run


async def audit(db: AsyncSession, agent: Agent, action: str, **details: object) -> None:
    await record_audit_evidence(db, tenant_id=agent.tenant_id, actor_id=str(agent.id), actor_type="AGENT",
                                action=action, target_resource=f"agent:{agent.id}", payload=details)
