"""Pydantic v2 request and response schemas for Phase 2 identity endpoints."""

from __future__ import annotations

import re
import uuid
from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from voxguard.modules.identity.rbac import Permission, PrincipalType, Role

_EMAIL_RE = re.compile(r"^[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+$")
_SLUG_RE = re.compile(r"^[a-z0-9][a-z0-9-]{1,62}[a-z0-9]$|^[a-z0-9]{2,64}$")


def _validate_email(value: str) -> str:
    normalized = value.strip().lower()
    if len(normalized) > 320 or not _EMAIL_RE.fullmatch(normalized):
        raise ValueError("Must be a valid email address")
    return normalized


class LoginRequest(BaseModel):
    """Email + password login request with optional multi-tenant selector."""

    model_config = ConfigDict(extra="forbid")

    email: str = Field(..., min_length=3, max_length=320)
    password: str = Field(..., min_length=1, max_length=128)
    tenant_slug: str | None = Field(default=None, min_length=2, max_length=64)

    @field_validator("email")
    @classmethod
    def validate_email(cls, v: str) -> str:
        return _validate_email(v)

    @field_validator("tenant_slug")
    @classmethod
    def validate_tenant_slug(cls, v: str | None) -> str | None:
        if v is None:
            return None
        cleaned = v.strip()
        if not _SLUG_RE.fullmatch(cleaned):
            raise ValueError("Invalid tenant_slug format")
        return cleaned


class RefreshRequest(BaseModel):
    """Refresh-token rotation request."""

    model_config = ConfigDict(extra="forbid")

    refresh_token: str = Field(..., min_length=16, max_length=512)


class LogoutRequest(BaseModel):
    """Logout request revoking either the current token family or all sessions."""

    model_config = ConfigDict(extra="forbid")

    refresh_token: str | None = Field(default=None, min_length=16, max_length=512)
    all_sessions: bool = Field(default=False)

    @model_validator(mode="after")
    def require_target(self) -> LogoutRequest:
        if not self.all_sessions and not self.refresh_token:
            raise ValueError("Either refresh_token or all_sessions=true must be provided")
        return self


class PrincipalProfile(BaseModel):
    """Authenticated principal identity and tenant-scoped permissions."""

    model_config = ConfigDict(extra="forbid")

    principal_type: PrincipalType
    tenant_id: uuid.UUID
    tenant_slug: str
    role: Role
    permissions: list[Permission]
    user_id: uuid.UUID | None = None
    email: str | None = None
    full_name: str | None = None
    api_key_id: uuid.UUID | None = None


class TokenResponse(BaseModel):
    """Access + refresh token bundle issued on login or rotation."""

    model_config = ConfigDict(extra="forbid")

    access_token: str
    refresh_token: str
    token_type: Literal["Bearer"] = "Bearer"
    expires_in: int
    refresh_expires_in: int
    principal: PrincipalProfile


class LogoutResponse(BaseModel):
    """Logout confirmation response."""

    model_config = ConfigDict(extra="forbid")

    revoked: bool = True


class CreateTenantUserRequest(BaseModel):
    """Tenant admin request to create a user and bind a tenant role."""

    model_config = ConfigDict(extra="forbid")

    email: str = Field(..., min_length=3, max_length=320)
    full_name: str = Field(..., min_length=1, max_length=255)
    password: str = Field(..., min_length=12, max_length=128)
    role: Literal["TENANT_ADMIN", "AUDITOR", "REVIEWER", "READ_ONLY_OPERATOR"]

    @field_validator("email")
    @classmethod
    def validate_email(cls, v: str) -> str:
        return _validate_email(v)

    @field_validator("full_name")
    @classmethod
    def validate_full_name(cls, v: str) -> str:
        cleaned = v.strip()
        if not cleaned:
            raise ValueError("full_name must not be blank")
        return cleaned


class UpdateTenantMembershipRequest(BaseModel):
    """Tenant admin request to update a member's role or status."""

    model_config = ConfigDict(extra="forbid")

    role: Literal["TENANT_ADMIN", "AUDITOR", "REVIEWER", "READ_ONLY_OPERATOR"] | None = None
    status: Literal["ACTIVE", "SUSPENDED", "REVOKED"] | None = None

    @model_validator(mode="after")
    def require_at_least_one_field(self) -> UpdateTenantMembershipRequest:
        if self.role is None and self.status is None:
            raise ValueError("At least one of role or status must be provided")
        return self


class TenantUserResponse(BaseModel):
    """Tenant-scoped operator account and membership projection."""

    model_config = ConfigDict(extra="forbid")

    user_id: uuid.UUID
    email: str
    full_name: str
    user_status: str
    membership_id: uuid.UUID
    tenant_id: uuid.UUID
    role: Role
    membership_status: str
    last_login_at: datetime | None
    created_at: datetime


class TenantUsersListResponse(BaseModel):
    """Tenant users list envelope."""

    model_config = ConfigDict(extra="forbid")

    items: list[TenantUserResponse]


class CreateApiKeyRequest(BaseModel):
    """Tenant admin request to issue a scoped M2M API key."""

    model_config = ConfigDict(extra="forbid")

    name: str = Field(..., min_length=2, max_length=128)
    role: Literal["INGEST_SERVICE", "READ_ONLY_OPERATOR"] = "INGEST_SERVICE"
    expires_in_days: int | None = Field(default=90, ge=1, le=365)

    @field_validator("name")
    @classmethod
    def validate_name(cls, v: str) -> str:
        cleaned = v.strip()
        if len(cleaned) < 2:
            raise ValueError("API key name must be at least 2 characters")
        return cleaned


class ApiKeyResponse(BaseModel):
    """Metadata view of a tenant API key (never exposes secret or hash)."""

    model_config = ConfigDict(extra="forbid")

    id: uuid.UUID
    tenant_id: uuid.UUID
    name: str
    key_prefix: str
    role: Role
    status: str
    expires_at: datetime | None
    last_used_at: datetime | None
    revoked_at: datetime | None
    created_at: datetime


class CreateApiKeyResponse(ApiKeyResponse):
    """Creation response returning the plaintext X-API-Key secret exactly once."""

    api_key: str


class ApiKeysListResponse(BaseModel):
    """Tenant API keys list envelope."""

    model_config = ConfigDict(extra="forbid")

    items: list[ApiKeyResponse]
