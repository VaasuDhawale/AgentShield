"""Tenant-scoped MCP integration registry and the protected runtime adapter."""

import hashlib
import re
import uuid
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any

import httpx
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.auth.crypto import decrypt_integration_credential, encrypt_integration_credential
from app.core.database import bind_tenant_context, get_session_factory
from app.integrations.mcp import client
from app.integrations.mcp.transport import MCPEgressDenied, checked_endpoint
from app.models.agent import Agent, AgentCapability, Integration, MCPToolReview, Tool
from app.observability.audit import record_audit_evidence
from app.schemas.risk_policy import RiskSeverity
from app.security.approvals.service import canonicalize_json
from app.security.policies.engine import lock_policy_tenant


def _credential_context(integration: Integration) -> bytes:
    return f"mcp:{integration.tenant_id}:{integration.id}:{integration.endpoint_url}".encode()


def _set_token(integration: Integration, token: str) -> None:
    if not re.fullmatch(r"[A-Za-z0-9._~+/=-]{20,4096}", token):
        raise ValueError("MCP bearer credential format is invalid")
    integration.config_encrypted = {"mcp_bearer": encrypt_integration_credential(
        token, associated_data=_credential_context(integration),
    )}


def _token(integration: Integration) -> str:
    checked_endpoint(integration.endpoint_url)
    if integration.status != "APPROVED" or not integration.config_encrypted.get("mcp_bearer"):
        raise PermissionError("MCP integration approval or credential is unavailable")
    return decrypt_integration_credential(integration.config_encrypted["mcp_bearer"],
                                          associated_data=_credential_context(integration))


async def _audit(db: AsyncSession, integration: Integration, actor: uuid.UUID | None, action: str, **evidence: object) -> None:
    await record_audit_evidence(
        db, tenant_id=integration.tenant_id, actor_id=str(actor), actor_type="USER" if actor else "SYSTEM",
        action=action, target_resource=f"integration:{integration.id}", payload=evidence,
    )


async def get_integration(db: AsyncSession, tenant_id: uuid.UUID, integration_id: uuid.UUID, *, lock: bool=False) -> Integration:
    if lock:
        await lock_policy_tenant(db, tenant_id)
    row = await db.scalar(select(Integration).where(
        Integration.id == integration_id, Integration.tenant_id == tenant_id, Integration.integration_type == "MCP",
    ).execution_options(populate_existing=True))
    if row is None:
        raise LookupError("MCP integration not found")
    return row


async def register(db: AsyncSession, tenant_id: uuid.UUID, actor: uuid.UUID, name: str, endpoint: str, token: str) -> Integration:
    checked_endpoint(endpoint)
    endpoint = str(httpx.URL(endpoint))
    await lock_policy_tenant(db, tenant_id)
    if await db.scalar(select(Integration.id).where(Integration.tenant_id == tenant_id, Integration.name == name)):
        raise ValueError("Integration name already exists")
    row = Integration(id=uuid.uuid4(), tenant_id=tenant_id, name=name,
                      endpoint_url=endpoint, integration_type="MCP", status="PENDING_APPROVAL",
                      mcp_configuration={"registered_by": str(actor), "credential_generation": 1})
    _set_token(row, token)
    db.add(row)
    await _audit(db, row, actor, "MCP_INTEGRATION_REGISTERED")
    await db.commit()
    return row


async def approve(db: AsyncSession, tenant_id: uuid.UUID, integration_id: uuid.UUID, actor: uuid.UUID) -> Integration:
    row = await get_integration(db, tenant_id, integration_id, lock=True)
    if row.status != "PENDING_APPROVAL":
        raise ValueError("MCP integration is not awaiting approval")
    if row.mcp_configuration.get("registered_by") == str(actor):
        raise PermissionError("A distinct reviewer must approve the integration")
    checked_endpoint(row.endpoint_url)
    row.status = "APPROVED"
    row.mcp_configuration = {**row.mcp_configuration, "approved_by": str(actor)}
    await _audit(db, row, actor, "MCP_INTEGRATION_APPROVED")
    await db.commit()
    return row


async def change_credential(db: AsyncSession, tenant_id: uuid.UUID, integration_id: uuid.UUID, actor: uuid.UUID, token: str | None) -> Integration:
    row = await get_integration(db, tenant_id, integration_id, lock=True)
    if row.status != "APPROVED":
        raise PermissionError("MCP integration is not approved")
    if token is None:
        row.config_encrypted = {}
        row.status = "REVOKED"
    else:
        _set_token(row, token)
    row.mcp_configuration = {
        **row.mcp_configuration, "credential_generation": row.mcp_configuration["credential_generation"] + 1,
        "health": "UNKNOWN" if token else "REVOKED", "candidates": {},
    }
    action = "MCP_CREDENTIAL_ROTATED" if token else "MCP_CREDENTIAL_REVOKED"
    await _audit(db, row, actor, action, generation=row.mcp_configuration["credential_generation"])
    await db.commit()
    return row


async def refresh_catalog(db: AsyncSession, tenant_id: uuid.UUID, integration_id: uuid.UUID, actor: uuid.UUID) -> Integration:
    row = await get_integration(db, tenant_id, integration_id, lock=True)
    token = _token(row)
    endpoint, generation = row.endpoint_url, row.mcp_configuration["credential_generation"]
    await _audit(db, row, actor, "MCP_DISCOVERY_AUTHORIZED", generation=generation, decision="ALLOW")
    await db.commit()
    try:
        candidates = await client.discover(tenant_id, endpoint, token)
        health = "HEALTHY"
    except client.MCPGatewayError:
        candidates, health = {}, "UNAVAILABLE"
    await bind_tenant_context(db, str(tenant_id))
    row = await get_integration(db, tenant_id, integration_id, lock=True)
    if row.status != "APPROVED" or row.mcp_configuration["credential_generation"] != generation or row.endpoint_url != endpoint:
        raise PermissionError("MCP integration changed during discovery")
    row.mcp_configuration = {
        **row.mcp_configuration, "health": health, "checked_at": datetime.now(timezone.utc).isoformat(),
        "candidates": candidates,
    }
    await _audit(db, row, actor, "MCP_DISCOVERY", health=health, count=len(candidates))
    await db.commit()
    return row


async def review_tool(db: AsyncSession, tenant_id: uuid.UUID, integration_id: uuid.UUID, actor: uuid.UUID, name: str, digest: str, risk: RiskSeverity, read_only: bool) -> Tool:
    integration = await get_integration(db, tenant_id, integration_id, lock=True)
    if integration.status != "APPROVED":
        raise PermissionError("MCP integration is not approved")
    candidate = integration.mcp_configuration.get("candidates", {}).get(name)
    if candidate is None or candidate["digest"] != digest:
        raise ValueError("Current MCP discovery digest must be reviewed")
    if read_only and not (candidate["tool"].get("annotations") or {}).get("readOnlyHint"):
        raise ValueError("Read-only approval requires a read-only upstream declaration")
    tool = await db.scalar(select(Tool).where(Tool.tenant_id == tenant_id,
                          Tool.integration_id == integration_id, Tool.name == name))
    if tool is None:
        tool = Tool(id=uuid.uuid4(), tenant_id=tenant_id, integration_id=integration_id, name=name, mcp_metadata={})
        db.add(tool)
    review = {"manifest": candidate, "risk": risk.value, "read_only": read_only, "endpoint": integration.endpoint_url}
    version_hash = hashlib.sha256(canonicalize_json(review).encode()).hexdigest()
    tool.version = "mcp-" + version_hash[:32]
    tool.mcp_metadata = {"active": review, "version_digest": version_hash, "capability": f"mcp:{tool.id}"}
    tool.description = (candidate["tool"].get("description") or "")[:500]
    tool.input_schema = candidate["tool"]["inputSchema"]
    tool.is_read_only = read_only
    tool.is_destructive = False
    tool.requires_approval = not read_only or risk != RiskSeverity.LOW
    tool.requires_dual_approval = risk == RiskSeverity.CRITICAL
    snapshot = await db.scalar(select(MCPToolReview.id).where(
        MCPToolReview.tenant_id == tenant_id, MCPToolReview.tool_id == tool.id, MCPToolReview.version == tool.version,
    ))
    if snapshot is None:
        await db.flush()
        db.add(MCPToolReview(tenant_id=tenant_id, tool_id=tool.id, version=tool.version,
                             reviewer_id=actor, definition=review))
    await _audit(db, integration, actor, "MCP_TOOL_REVIEWED", tool_id=str(tool.id), version=tool.version, digest=digest)
    await db.commit()
    return tool


async def set_capability(db: AsyncSession, tenant_id: uuid.UUID, integration_id: uuid.UUID, actor: uuid.UUID, tool_id: uuid.UUID, agent_id: uuid.UUID, enabled: bool) -> None:
    integration = await get_integration(db, tenant_id, integration_id, lock=True)
    tool = await db.scalar(select(Tool).where(Tool.id == tool_id, Tool.tenant_id == tenant_id,
                          Tool.integration_id == integration_id))
    agent = await db.scalar(select(Agent.id).where(Agent.id == agent_id, Agent.tenant_id == tenant_id))
    if tool is None or not tool.mcp_metadata or agent is None:
        raise LookupError("Reviewed tool or agent not found")
    if enabled and integration.status != "APPROVED":
        raise PermissionError("Only approved integrations can receive tool grants")
    capability = tool.mcp_metadata["capability"]
    row = await db.scalar(select(AgentCapability).where(AgentCapability.tenant_id == tenant_id,
                          AgentCapability.agent_id == agent_id, AgentCapability.capability_type == capability))
    if row is None:
        row = AgentCapability(tenant_id=tenant_id, agent_id=agent_id, capability_type=capability)
        db.add(row)
    row.is_enabled = enabled
    await _audit(db, integration, actor, "MCP_TOOL_CAPABILITY_SET", tool_id=str(tool_id), agent_id=str(agent_id), enabled=enabled)
    await db.commit()


@dataclass(frozen=True)
class ManagedTool:
    tenant_id: uuid.UUID
    integration_id: uuid.UUID
    tool_id: uuid.UUID
    version: str
    endpoint: str
    capability: str

    async def invoke(self, _name: str, arguments: dict[str, Any], destination: str | None, execution_id: str) -> dict[str, Any]:
        try:
            return await self._invoke(arguments, destination, execution_id)
        except client.MCPGatewayError:
            raise
        except Exception:
            raise client.MCPGatewayError("MCP executor is unavailable") from None

    async def _invoke(self, arguments: dict[str, Any], destination: str | None, execution_id: str) -> dict[str, Any]:
        if destination != self.endpoint:
            raise PermissionError("MCP execution destination changed")
        async with get_session_factory()() as db:
            await bind_tenant_context(db, str(self.tenant_id))
            integration = await get_integration(db, self.tenant_id, self.integration_id)
            tool = await db.scalar(select(Tool).where(Tool.id == self.tool_id, Tool.tenant_id == self.tenant_id))
            if tool is None or tool.version != self.version or integration.endpoint_url != self.endpoint:
                raise PermissionError("MCP review changed before dispatch")
            reviewed = tool.mcp_metadata["active"]["manifest"]
            token = _token(integration)
            generation = integration.mcp_configuration["credential_generation"]
        health = "HEALTHY"
        try:
            result = await client.call(self.tenant_id, self.endpoint, token, reviewed, arguments)
        except client.SchemaChanged:
            health = "SCHEMA_CHANGED"
            raise
        except client.MCPGatewayError:
            health = "UNAVAILABLE"
            raise
        finally:
            async with get_session_factory()() as db:
                await bind_tenant_context(db, str(self.tenant_id))
                integration = await get_integration(db, self.tenant_id, self.integration_id, lock=True)
                if integration.status == "APPROVED" and integration.mcp_configuration["credential_generation"] == generation:
                    integration.mcp_configuration = {
                        **integration.mcp_configuration, "health": health, "checked_at": datetime.now(timezone.utc).isoformat(),
                    }
                await _audit(db, integration, None, "MCP_UPSTREAM_CALL", execution_id=execution_id, health=health)
                await db.commit()
        return result


async def managed_tool(db: AsyncSession, tool: Tool) -> ManagedTool | None:
    integration = await db.scalar(select(Integration).where(Integration.id == tool.integration_id,
                                  Integration.tenant_id == tool.tenant_id))
    if integration is None:
        raise PermissionError("Tool integration does not belong to the tenant")
    if integration.integration_type != "MCP":
        return None
    if not integration.mcp_configuration and not tool.mcp_metadata:
        # Legacy first-party adapters still require explicit server-side registration.
        return None
    if integration.status != "APPROVED" or not tool.mcp_metadata or not integration.config_encrypted.get("mcp_bearer"):
        raise PermissionError("MCP integration or tool has no active approval")
    try:
        checked_endpoint(integration.endpoint_url)
    except MCPEgressDenied:
        raise PermissionError("MCP destination is no longer allowed") from None
    if tool.mcp_metadata["active"]["endpoint"] != integration.endpoint_url:
        raise PermissionError("MCP endpoint changed and requires tool review")
    return ManagedTool(tool.tenant_id, integration.id, tool.id, tool.version, integration.endpoint_url,
                       tool.mcp_metadata["capability"])
