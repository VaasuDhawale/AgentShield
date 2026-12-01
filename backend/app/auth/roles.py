"""Enterprise Human Roles, Permissions, and Scopes for AgentShield.

Defines the canonical human RBAC hierarchy and explicitly separates
human administrative permissions from machine agent execution capabilities.
"""

from enum import Enum
from typing import Dict, List, Set


class HumanRole(str, Enum):
    """The 7 mandatory enterprise human roles in AgentShield."""
    TENANT_ADMIN = "Tenant Admin"
    SECURITY_ANALYST = "Security Analyst"
    POLICY_ADMIN = "Policy Admin"
    APPROVER = "Approver"
    AUDITOR = "Auditor"
    VIEWER = "Viewer"
    RESTRICTED_PLATFORM_ADMIN = "Restricted Platform Admin"


class PermissionCode(str, Enum):
    """Fine-grained permissions for human operations."""
    # Tenant & Member Management
    TENANT_READ = "tenant:read"
    TENANT_WRITE = "tenant:write"
    MEMBERS_READ = "members:read"
    MEMBERS_WRITE = "members:write"
    ROLES_READ = "roles:read"

    # Agent & Credential Management
    AGENTS_READ = "agents:read"
    AGENTS_WRITE = "agents:write"
    CREDENTIALS_MANAGE = "credentials:manage"

    # Policy Administration
    POLICIES_READ = "policies:read"
    POLICIES_WRITE = "policies:write"
    POLICIES_PUBLISH = "policies:publish"

    # Threat Triage & Incident Response
    THREATS_READ = "threats:read"
    THREATS_ACTION = "threats:action"
    INCIDENTS_READ = "incidents:read"
    INCIDENTS_WRITE = "incidents:write"

    # Human-in-the-Loop Approvals
    APPROVALS_READ = "approvals:read"
    APPROVALS_ACTION = "approvals:action"  # Approve, Deny, Edit arguments

    # Audit & Compliance
    AUDIT_READ = "audit:read"
    AUDIT_EXPORT = "audit:export"

    # System Status & Telemetry
    SYSTEM_STATUS_READ = "system:status:read"


class AgentCapabilityScope(str, Enum):
    """Scoped execution capabilities for autonomous AI agents (SEPARATED FROM HUMAN ROLES)."""
    PROMPTS_INTERCEPT = "prompts:intercept"
    TOOLS_READ = "tools:read"
    TOOLS_EXECUTE = "tools:execute"
    EXECUTIONS_LOG = "executions:log"
    MCP_PROXY = "mcp:proxy"
    LLM_GENERATE = "llm:generate"
    AGENT_DELEGATE = "agents:delegate"


# Canonical mapping of Human Roles to allowed Permissions
ROLE_PERMISSIONS_MAP: Dict[str, Set[str]] = {
    HumanRole.TENANT_ADMIN.value: {
        PermissionCode.TENANT_READ.value,
        PermissionCode.TENANT_WRITE.value,
        PermissionCode.MEMBERS_READ.value,
        PermissionCode.MEMBERS_WRITE.value,
        PermissionCode.ROLES_READ.value,
        PermissionCode.AGENTS_READ.value,
        PermissionCode.AGENTS_WRITE.value,
        PermissionCode.CREDENTIALS_MANAGE.value,
        PermissionCode.POLICIES_READ.value,
        PermissionCode.POLICIES_WRITE.value,
        PermissionCode.POLICIES_PUBLISH.value,
        PermissionCode.THREATS_READ.value,
        PermissionCode.THREATS_ACTION.value,
        PermissionCode.INCIDENTS_READ.value,
        PermissionCode.INCIDENTS_WRITE.value,
        PermissionCode.APPROVALS_READ.value,
        PermissionCode.APPROVALS_ACTION.value,
        PermissionCode.AUDIT_READ.value,
        PermissionCode.AUDIT_EXPORT.value,
        PermissionCode.SYSTEM_STATUS_READ.value,
    },
    HumanRole.SECURITY_ANALYST.value: {
        PermissionCode.TENANT_READ.value,
        PermissionCode.MEMBERS_READ.value,
        PermissionCode.AGENTS_READ.value,
        PermissionCode.POLICIES_READ.value,
        PermissionCode.THREATS_READ.value,
        PermissionCode.THREATS_ACTION.value,
        PermissionCode.INCIDENTS_READ.value,
        PermissionCode.INCIDENTS_WRITE.value,
        PermissionCode.APPROVALS_READ.value,
        PermissionCode.AUDIT_READ.value,
        PermissionCode.SYSTEM_STATUS_READ.value,
    },
    HumanRole.POLICY_ADMIN.value: {
        PermissionCode.TENANT_READ.value,
        PermissionCode.AGENTS_READ.value,
        PermissionCode.POLICIES_READ.value,
        PermissionCode.POLICIES_WRITE.value,
        PermissionCode.POLICIES_PUBLISH.value,
        PermissionCode.THREATS_READ.value,
        PermissionCode.SYSTEM_STATUS_READ.value,
    },
    HumanRole.APPROVER.value: {
        PermissionCode.TENANT_READ.value,
        PermissionCode.AGENTS_READ.value,
        PermissionCode.POLICIES_READ.value,
        PermissionCode.THREATS_READ.value,
        PermissionCode.APPROVALS_READ.value,
        PermissionCode.APPROVALS_ACTION.value,
        PermissionCode.SYSTEM_STATUS_READ.value,
    },
    HumanRole.AUDITOR.value: {
        PermissionCode.TENANT_READ.value,
        PermissionCode.MEMBERS_READ.value,
        PermissionCode.ROLES_READ.value,
        PermissionCode.AGENTS_READ.value,
        PermissionCode.POLICIES_READ.value,
        PermissionCode.THREATS_READ.value,
        PermissionCode.INCIDENTS_READ.value,
        PermissionCode.APPROVALS_READ.value,
        PermissionCode.AUDIT_READ.value,
        PermissionCode.AUDIT_EXPORT.value,
        PermissionCode.SYSTEM_STATUS_READ.value,
    },
    HumanRole.VIEWER.value: {
        PermissionCode.TENANT_READ.value,
        PermissionCode.AGENTS_READ.value,
        PermissionCode.POLICIES_READ.value,
        PermissionCode.SYSTEM_STATUS_READ.value,
    },
    HumanRole.RESTRICTED_PLATFORM_ADMIN.value: {
        PermissionCode.TENANT_READ.value,
        PermissionCode.ROLES_READ.value,
        PermissionCode.SYSTEM_STATUS_READ.value,
    },
}


def get_permissions_for_role(role_name: str) -> Set[str]:
    """Returns permission set for a given human role name."""
    return ROLE_PERMISSIONS_MAP.get(role_name, set())
