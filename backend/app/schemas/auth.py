"""Pydantic schemas for authentication, users, memberships, roles, and agent credentials."""

import re
import uuid
from datetime import datetime
from typing import List, Optional
from pydantic import BaseModel, ConfigDict, Field, field_validator


# -----------------------------------------------------------------------------
# Auth & Session Schemas
# -----------------------------------------------------------------------------

class LoginUrlResponse(BaseModel):
    authorization_url: str = Field(description="Keycloak authorization URL with PKCE")
    state: str = Field(description="Anti-CSRF state token")


class AuthCallbackRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    code: str = Field(min_length=1, max_length=2048)
    state: str = Field(min_length=16, max_length=128)


class SwitchTenantRequest(BaseModel):
    tenant_id: uuid.UUID = Field(description="Target tenant UUID to activate in current session")


class MessageResponse(BaseModel):
    message: str


class SwitchTenantResponse(MessageResponse):
    tenant_id: uuid.UUID


class AvailableTenant(BaseModel):
    id: uuid.UUID
    name: str
    slug: str


class UserProfileResponse(BaseModel):
    id: uuid.UUID
    email: str
    full_name: str
    is_superuser: bool
    active_tenant_id: uuid.UUID
    active_tenant_name: str
    active_role: Optional[str]
    permissions: List[str]
    available_tenants: List[AvailableTenant]


# -----------------------------------------------------------------------------
# Tenant & Membership Management
# -----------------------------------------------------------------------------

class TenantResponse(BaseModel):
    id: uuid.UUID
    name: str
    slug: str
    status: str
    tier: str
    created_at: datetime


class MemberResponse(BaseModel):
    user_id: uuid.UUID
    email: str
    full_name: str
    role_id: Optional[uuid.UUID]
    role_name: Optional[str]
    status: str
    joined_at: datetime


class AddMemberRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)
    email: str = Field(max_length=255, description="User email to add to tenant")
    full_name: str = Field(min_length=1, max_length=150, description="Full name for new user if not already registered")
    role_id: uuid.UUID = Field(description="Role UUID to assign")

    @field_validator("email")
    @classmethod
    def validate_email_format(cls, v: str) -> str:
        pattern = r"^[\w\.-]+@[\w\.-]+\.\w+$"
        if not re.match(pattern, v):
            raise ValueError(f"Invalid email address format: '{v}'")
        return v.lower()


class UpdateMemberRoleRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    role_id: uuid.UUID = Field(description="Updated Role UUID")


# -----------------------------------------------------------------------------
# Roles & Permissions Schemas
# -----------------------------------------------------------------------------

class RoleResponse(BaseModel):
    id: uuid.UUID
    name: str
    description: str
    is_system: bool
    permissions: List[str]


# -----------------------------------------------------------------------------
# Agent Credential Schemas
# -----------------------------------------------------------------------------

class CreateAgentCredentialRequest(BaseModel):
    name: str = Field(description="Human-friendly label for credential")
    scopes: List[str] = Field(
        default=["tools:execute", "prompts:intercept"],
        description="Allowed agent capability scopes",
    )
    expires_in_days: Optional[int] = Field(default=90, ge=1, le=365)


class AgentCredentialCreatedResponse(BaseModel):
    id: uuid.UUID
    agent_id: uuid.UUID
    name: str
    prefix: str
    api_key: str = Field(description="Full API key — SHOWN ONLY ONCE. Securely store.")
    scopes: List[str]
    expires_at: Optional[datetime]
    created_at: datetime


class AgentCredentialResponse(BaseModel):
    id: uuid.UUID
    agent_id: uuid.UUID
    name: str
    prefix: str
    scopes: List[str]
    is_revoked: bool
    revoked_at: Optional[datetime]
    expires_at: Optional[datetime]
    last_used_at: Optional[datetime]
    created_at: datetime


class RotateAgentCredentialResponse(BaseModel):
    old_credential_id: uuid.UUID
    new_credential: AgentCredentialCreatedResponse
