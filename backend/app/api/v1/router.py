"""API v1 master router mounting all versioned feature routes."""

from fastapi import APIRouter

from app.api.v1.agent_credentials import router as agent_credentials_router
from app.api.v1.agents import router as agents_router
from app.api.v1.approvals import router as approvals_router
from app.api.v1.auth import router as auth_router
from app.api.v1.console import router as console_router
from app.api.v1.dlp import router as dlp_router
from app.api.v1.events import router as events_router
from app.api.v1.executions import router as executions_router
from app.api.v1.intelligence import router as intelligence_router
from app.api.v1.mcp import router as mcp_router
from app.api.v1.policies import router as policies_router
from app.api.v1.risk import router as risk_router
from app.api.v1.roles import router as roles_router
from app.api.v1.security import router as security_router
from app.api.v1.tenants import router as tenants_router

api_v1_router = APIRouter()
canonical_v1_router = APIRouter()
canonical_v1_router.include_router(policies_router)
canonical_v1_router.include_router(risk_router)
canonical_v1_router.include_router(executions_router)
canonical_v1_router.include_router(approvals_router)
canonical_v1_router.include_router(mcp_router)
canonical_v1_router.include_router(agents_router)
canonical_v1_router.include_router(agent_credentials_router)
canonical_v1_router.include_router(security_router)
canonical_v1_router.include_router(events_router)
canonical_v1_router.include_router(console_router)
canonical_v1_router.include_router(intelligence_router)

# Mount all versioned API routes
api_v1_router.include_router(auth_router)
api_v1_router.include_router(tenants_router)
api_v1_router.include_router(roles_router)
api_v1_router.include_router(dlp_router)
api_v1_router.include_router(canonical_v1_router)
