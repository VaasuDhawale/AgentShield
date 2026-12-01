"""Unit tests for SQLAlchemy models, table definitions, and constraints."""

from app.models.agent import Agent, AgentCapability, AgentCredential, Integration, Tool
from app.models.audit import AuditLog, Incident, Notification, OutboxEvent
from app.models.base import Base
from app.models.execution import Approval, Execution, SecurityEvent, SecurityScan, Threat
from app.models.policy import Policy, PolicyVersion
from app.models.tenant import Membership, Permission, Role, RolePermission, Tenant, User


def test_all_expected_tables_in_metadata():
    """Verifies that all 20 required tables are mapped in Declarative Base metadata."""
    expected_tables = {
        "tenants",
        "users",
        "memberships",
        "roles",
        "permissions",
        "role_permissions",
        "agents",
        "agent_capabilities",
        "agent_credentials",
        "integrations",
        "tools",
        "policies",
        "policy_versions",
        "executions",
        "threats",
        "security_events",
        "security_scans",
        "approvals",
        "audit_logs",
        "incidents",
        "notifications",
        "outbox_events",
    }
    actual_tables = set(Base.metadata.tables.keys())
    missing = expected_tables - actual_tables
    assert not missing, f"Missing tables in metadata: {missing}"


def test_tenant_model_columns():
    """Verifies Tenant schema attributes."""
    table = Tenant.__table__
    assert "id" in table.columns
    assert "name" in table.columns
    assert "slug" in table.columns
    assert "status" in table.columns
    assert "tier" in table.columns
    assert "settings" in table.columns
    assert "created_at" in table.columns
    assert "updated_at" in table.columns


def test_tenant_mixin_enforcement():
    """Verifies that tenant-isolated models include tenant_id foreign key."""
    tenant_models = [
        Membership,
        Agent,
        AgentCapability,
        AgentCredential,
        Integration,
        Tool,
        Policy,
        PolicyVersion,
        Execution,
        Threat,
        SecurityEvent,
        SecurityScan,
        Approval,
        AuditLog,
        Incident,
        Notification,
        OutboxEvent,
    ]
    for model in tenant_models:
        table = model.__table__
        assert "tenant_id" in table.columns, f"Model {model.__name__} missing tenant_id column"
        assert table.columns["tenant_id"].nullable is False, f"Model {model.__name__} tenant_id must be NOT NULL"
