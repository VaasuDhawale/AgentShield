"""Runtime Execution Evaluation & Authorized Execution API routes — Phase 8.

Endpoints:
  POST /v1/executions/evaluate
  POST /v1/executions/{execution_id}/execute
"""

from __future__ import annotations

import uuid
from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.ext.asyncio import AsyncSession

from app.agents.service import BudgetExceeded
from app.auth.dependencies import authenticate_agent, require_agent_scope
from app.auth.roles import AgentCapabilityScope
from app.core.database import get_db
from app.execution.runtime import IdempotencyConflict, evaluate_execution, execute_authorized_action
from app.models.agent import Agent, AgentCredential
from app.schemas.execution import (
    ExecutionEvaluateRequest,
    ExecutionEvaluateResponse,
    ExecutionExecuteRequest,
    ExecutionExecuteResponse,
)

_execution_scope = Depends(require_agent_scope(AgentCapabilityScope.TOOLS_EXECUTE.value))
router = APIRouter(prefix="/executions", tags=["Executions"], dependencies=[_execution_scope])
dispatch_router = APIRouter(prefix="/executions", tags=["Executions"], dependencies=[_execution_scope])
_DEFAULT_EXECUTE_REQUEST = ExecutionExecuteRequest()
AgentAuth = Annotated[tuple[Agent, AgentCredential], Depends(authenticate_agent)]
Db = Annotated[AsyncSession, Depends(get_db)]


@router.post(
    "/evaluate",
    response_model=ExecutionEvaluateResponse,
    status_code=status.HTTP_200_OK,
    summary="Evaluate a proposed agent tool execution through risk, DLP, and policy checks",
)
async def evaluate_action(
    request: ExecutionEvaluateRequest,
    auth: AgentAuth,
    db: Db,
) -> ExecutionEvaluateResponse:
    agent, credential = auth
    if request.agent_id != agent.id:
        raise HTTPException(status_code=403, detail="Credential does not authorize the requested agent")
    try:
        return await evaluate_execution(
            db,
            tenant_id=credential.tenant_id,
            requesting_principal=f"agent-credential:{credential.id}",
            request=request,
            agent_scopes=set(credential.scopes),
            credential_id=credential.id,
        )
    except LookupError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from None
    except BudgetExceeded as exc:
        raise HTTPException(status_code=429, detail=str(exc)) from None
    except PermissionError as exc:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=str(exc)) from None
    except IdempotencyConflict as exc:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(exc)) from None
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from None
    except RuntimeError:
        raise HTTPException(status_code=503, detail="Execution evaluation is unavailable") from None


@dispatch_router.post(
    "/{execution_id}/execute",
    response_model=ExecutionExecuteResponse,
    status_code=status.HTTP_200_OK,
    summary="Revalidate policy/permissions, atomically consume approval if required, and execute",
)
async def execute_action(
    execution_id: uuid.UUID,
    auth: AgentAuth,
    db: Db,
    request: ExecutionExecuteRequest = _DEFAULT_EXECUTE_REQUEST,
) -> ExecutionExecuteResponse:
    _, credential = auth
    try:
        return await execute_authorized_action(
            db,
            tenant_id=credential.tenant_id,
            execution_id=execution_id,
            request=request,
            requesting_principal=f"agent-credential:{credential.id}",
            credential_id=credential.id,
        )
    except LookupError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from None
    except BudgetExceeded as exc:
        raise HTTPException(status_code=429, detail=str(exc)) from None
    except PermissionError as exc:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=str(exc)) from None
    except RuntimeError:
        raise HTTPException(status_code=status.HTTP_502_BAD_GATEWAY, detail="Protected execution failed or is unavailable") from None
