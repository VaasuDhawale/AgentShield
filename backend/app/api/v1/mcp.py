"""Human MCP administration and scoped agent tool discovery."""

import uuid
from collections.abc import Awaitable, Callable
from datetime import datetime
from typing import ParamSpec, TypeVar

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, ConfigDict, Field, SecretStr
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.agents.service import authorize_run
from app.auth.dependencies import (
    AuthContext,
    authenticate_agent,
    get_current_user_and_tenant,
    require_agent_scope,
    require_permissions,
    verify_csrf_token,
)
from app.auth.roles import AgentCapabilityScope
from app.core.database import get_db
from app.integrations.mcp import registry
from app.models.agent import (
    Agent,
    AgentCapability,
    AgentCredential,
    Integration,
    MCPToolReview,
    Tool,
)
from app.models.execution import Execution
from app.schemas.risk_policy import EnforcementDecision, RiskSeverity

_Arguments = ParamSpec("_Arguments")
_Response = TypeVar("_Response")

router = APIRouter(prefix="/mcp", tags=["MCP"])
_read = Depends(require_permissions("policies:read"))
_publish = Depends(require_permissions("policies:publish"))
_credentials = Depends(require_permissions("credentials:manage"))
_grant = Depends(require_permissions("agents:write"))
_csrf = Depends(verify_csrf_token)


class IntegrationRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    name: str = Field(min_length=1, max_length=100)
    endpoint: str = Field(min_length=1, max_length=500)
    bearer: SecretStr


class CredentialRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    bearer: SecretStr


class ToolReviewRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    digest: str = Field(pattern=r"^[0-9a-f]{64}$")
    risk: RiskSeverity
    read_only: bool = False


class GrantRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    enabled: bool


class IntegrationResponse(BaseModel):
    id: uuid.UUID
    name: str
    endpoint: str
    status: str
    health: str
    checked_at: datetime | None


class ToolResponse(BaseModel):
    id: uuid.UUID
    integration_id: uuid.UUID
    name: str
    description: str
    version: str
    input_schema: dict[str, object]
    output_schema: dict[str, object]
    risk: RiskSeverity
    capability: str
    requires_approval: bool


class CandidateTool(BaseModel):
    model_config = ConfigDict(extra="allow")
    name: str
    inputSchema: dict[str, object]
    outputSchema: dict[str, object]
    annotations: dict[str, object] | None = None


class ToolCandidate(BaseModel):
    digest: str
    protocol: str
    tool: CandidateTool


class DiscoveryResponse(IntegrationResponse):
    candidates: list[ToolCandidate]


class ToolExecutionResponse(BaseModel):
    id: uuid.UUID
    tool_id: uuid.UUID
    tool_version: str
    status: str
    decision: EnforcementDecision
    created_at: datetime
    completed_at: datetime | None


async def _command(operation: Callable[_Arguments, Awaitable[_Response]], *args: _Arguments.args, **kwargs: _Arguments.kwargs) -> _Response:
    try:
        return await operation(*args, **kwargs)
    except LookupError as exc:
        raise HTTPException(404, str(exc)) from None
    except PermissionError as exc:
        raise HTTPException(403, str(exc)) from None
    except ValueError as exc:
        raise HTTPException(422, str(exc)) from None


def _integration(row: Integration) -> dict[str, object]:
    configuration = row.mcp_configuration
    return {"id": row.id, "name": row.name, "endpoint": row.endpoint_url, "status": row.status,
            "health": configuration.get("health", "UNKNOWN"), "checked_at": configuration.get("checked_at")}


def _tool(row: Tool) -> dict[str, object]:
    review = row.mcp_metadata["active"]
    return {"id": row.id, "integration_id": row.integration_id, "name": row.name,
            "description": row.description, "version": row.version, "input_schema": row.input_schema,
            "output_schema": review["manifest"]["tool"]["outputSchema"], "risk": review["risk"],
            "capability": row.mcp_metadata["capability"], "requires_approval": row.requires_approval}


@router.get("/integrations", response_model=list[IntegrationResponse], dependencies=[_read])
async def integrations(auth: AuthContext = Depends(get_current_user_and_tenant), db: AsyncSession = Depends(get_db)) -> list[dict[str, object]]:
    rows = await db.scalars(select(Integration).where(Integration.tenant_id == auth[1].id,
                            Integration.integration_type == "MCP").order_by(Integration.name).limit(100))
    return [_integration(row) for row in rows]


@router.post("/integrations", status_code=201, response_model=IntegrationResponse, dependencies=[_csrf, _credentials])
async def create_integration(body: IntegrationRequest, auth: AuthContext = Depends(get_current_user_and_tenant),
                             db: AsyncSession = Depends(get_db)) -> dict[str, object]:
    row = await _command(registry.register, db, auth[1].id, auth[0].id, body.name, body.endpoint, body.bearer.get_secret_value())
    return _integration(row)


@router.get("/integrations/{integration_id}", response_model=IntegrationResponse, dependencies=[_read])
async def integration_detail(integration_id: uuid.UUID, auth: AuthContext = Depends(get_current_user_and_tenant),
                             db: AsyncSession = Depends(get_db)) -> dict[str, object]:
    return _integration(await _command(registry.get_integration, db, auth[1].id, integration_id))


@router.get("/integrations/{integration_id}/tools", response_model=list[ToolResponse], dependencies=[_read])
async def reviewed_tools(integration_id: uuid.UUID, page: int = Query(1, ge=1),
                         auth: AuthContext = Depends(get_current_user_and_tenant), db: AsyncSession = Depends(get_db)) -> list[dict[str, object]]:
    tenant_id = auth[1].id
    await _command(registry.get_integration, db, tenant_id, integration_id)
    rows = await db.scalars(select(Tool).where(Tool.tenant_id == tenant_id, Tool.integration_id == integration_id)
                            .order_by(Tool.name, Tool.id).offset((page - 1) * 50).limit(50))
    return [_tool(row) for row in rows if "active" in row.mcp_metadata]


@router.post("/integrations/{integration_id}/approve", response_model=IntegrationResponse, dependencies=[_csrf, _publish])
async def approve_integration(integration_id: uuid.UUID, auth: AuthContext = Depends(get_current_user_and_tenant),
                              db: AsyncSession = Depends(get_db)) -> dict[str, object]:
    return _integration(await _command(registry.approve, db, auth[1].id, integration_id, auth[0].id))


@router.post("/integrations/{integration_id}/discover", response_model=DiscoveryResponse, dependencies=[_csrf, _publish])
async def discover_tools(integration_id: uuid.UUID, auth: AuthContext = Depends(get_current_user_and_tenant),
                         db: AsyncSession = Depends(get_db)) -> dict[str, object]:
    row = await _command(registry.refresh_catalog, db, auth[1].id, integration_id, auth[0].id)
    return {**_integration(row), "candidates": list(row.mcp_configuration["candidates"].values())}


@router.post("/integrations/{integration_id}/tools/{name}/review", response_model=ToolResponse, dependencies=[_csrf, _publish])
async def review_tool(integration_id: uuid.UUID, name: str, body: ToolReviewRequest,
                      auth: AuthContext = Depends(get_current_user_and_tenant), db: AsyncSession = Depends(get_db)) -> dict[str, object]:
    return _tool(await _command(registry.review_tool, db, auth[1].id, integration_id, auth[0].id,
                                name, body.digest, body.risk, body.read_only))


@router.put("/integrations/{integration_id}/tools/{tool_id}/agents/{agent_id}", response_model=GrantRequest, dependencies=[_csrf, _grant])
async def change_grant(integration_id: uuid.UUID, tool_id: uuid.UUID, agent_id: uuid.UUID, body: GrantRequest,
                       auth: AuthContext = Depends(get_current_user_and_tenant), db: AsyncSession = Depends(get_db)) -> dict[str, bool]:
    await _command(registry.set_capability, db, auth[1].id, integration_id, auth[0].id, tool_id, agent_id, body.enabled)
    return {"enabled": body.enabled}


@router.get("/integrations/{integration_id}/tools/{tool_id}/versions", response_model=None, dependencies=[_read])
async def tool_versions(integration_id: uuid.UUID, tool_id: uuid.UUID, page: int = Query(1, ge=1),
                        auth: AuthContext = Depends(get_current_user_and_tenant), db: AsyncSession = Depends(get_db)) -> list[dict[str, object]]:
    tenant_id = auth[1].id
    await _command(registry.get_integration, db, tenant_id, integration_id)
    rows = await db.scalars(select(MCPToolReview).join(Tool, Tool.id == MCPToolReview.tool_id).where(
        MCPToolReview.tenant_id == tenant_id, MCPToolReview.tool_id == tool_id,
        Tool.tenant_id == tenant_id, Tool.integration_id == integration_id,
    ).order_by(MCPToolReview.created_at.desc(), MCPToolReview.id).offset((page - 1) * 50).limit(50))
    return [{"version": row.version, "reviewer_id": row.reviewer_id,
             "definition": row.definition, "created_at": row.created_at} for row in rows]


@router.post("/integrations/{integration_id}/credentials/rotate", response_model=IntegrationResponse, dependencies=[_csrf, _credentials])
async def rotate_credential(integration_id: uuid.UUID, body: CredentialRequest,
                            auth: AuthContext = Depends(get_current_user_and_tenant), db: AsyncSession = Depends(get_db)) -> dict[str, object]:
    return _integration(await _command(registry.change_credential, db, auth[1].id, integration_id,
                                       auth[0].id, body.bearer.get_secret_value()))


@router.post("/integrations/{integration_id}/credentials/revoke", response_model=IntegrationResponse, dependencies=[_csrf, _credentials])
async def revoke_credential(integration_id: uuid.UUID, auth: AuthContext = Depends(get_current_user_and_tenant),
                            db: AsyncSession = Depends(get_db)) -> dict[str, object]:
    return _integration(await _command(registry.change_credential, db, auth[1].id, integration_id, auth[0].id, None))


@router.get("/integrations/{integration_id}/history", response_model=list[ToolExecutionResponse], dependencies=[Depends(require_permissions("audit:read"))])
async def execution_history(integration_id: uuid.UUID, page: int = Query(1, ge=1),
                            auth: AuthContext = Depends(get_current_user_and_tenant), db: AsyncSession = Depends(get_db)) -> list[dict[str, object]]:
    tenant_id = auth[1].id
    await _command(registry.get_integration, db, tenant_id, integration_id)
    rows = await db.scalars(select(Execution).join(Tool, Tool.id == Execution.tool_id).where(
        Execution.tenant_id == tenant_id, Tool.tenant_id == tenant_id, Tool.integration_id == integration_id,
    ).order_by(Execution.created_at.desc(), Execution.id).offset((page - 1) * 50).limit(50))
    return [{"id": row.id, "tool_id": row.tool_id, "tool_version": row.tool_version, "status": row.status,
             "decision": row.decision, "created_at": row.created_at, "completed_at": row.completed_at} for row in rows]


@router.get("/tools", response_model=None, dependencies=[Depends(require_agent_scope(AgentCapabilityScope.MCP_PROXY.value))])
async def agent_tools(auth: tuple[Agent, AgentCredential] = Depends(authenticate_agent),
                      db: AsyncSession = Depends(get_db)) -> list[dict[str, object]]:
    agent, credential = auth
    capabilities = set((await db.scalars(select(AgentCapability.capability_type).where(
        AgentCapability.tenant_id == agent.tenant_id, AgentCapability.agent_id == agent.id,
        AgentCapability.is_enabled.is_(True),
    ))).all())
    if credential.delegated_run_id:
        try:
            run = await authorize_run(db, credential, None, AgentCapabilityScope.MCP_PROXY.value)
        except (LookupError, PermissionError):
            raise HTTPException(403, "Delegated MCP inventory is unavailable") from None
        if run is None:
            raise HTTPException(403, "Delegated MCP inventory is unavailable")
        capabilities.intersection_update(run.capabilities)
    rows = await db.scalars(select(Tool).join(Integration, Integration.id == Tool.integration_id).where(
        Tool.tenant_id == agent.tenant_id, Integration.tenant_id == agent.tenant_id,
        Integration.integration_type == "MCP", Integration.status == "APPROVED",
    ).order_by(Tool.name))
    return [_tool(row) for row in rows if row.mcp_metadata.get("capability") in capabilities]
