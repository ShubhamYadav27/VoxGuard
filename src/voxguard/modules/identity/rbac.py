"""Tenant-scoped RBAC roles, explicit permissions, and principal context."""

from __future__ import annotations

import uuid
from collections.abc import Iterable
from dataclasses import dataclass
from enum import StrEnum

from fastapi import status

from voxguard.core.errors import VoxGuardError


class PrincipalType(StrEnum):
    """Authentication credential mechanism backing the request principal."""

    USER_JWT = "USER_JWT"
    API_KEY = "API_KEY"


class Role(StrEnum):
    """Supported VoxGuard authorization roles."""

    TENANT_ADMIN = "TENANT_ADMIN"
    AUDITOR = "AUDITOR"
    REVIEWER = "REVIEWER"
    READ_ONLY_OPERATOR = "READ_ONLY_OPERATOR"
    INGEST_SERVICE = "INGEST_SERVICE"


USER_ASSIGNABLE_ROLES: frozenset[Role] = frozenset(
    {
        Role.TENANT_ADMIN,
        Role.AUDITOR,
        Role.REVIEWER,
        Role.READ_ONLY_OPERATOR,
    }
)

API_KEY_ASSIGNABLE_ROLES: frozenset[Role] = frozenset(
    {
        Role.INGEST_SERVICE,
        Role.READ_ONLY_OPERATOR,
    }
)


class Permission(StrEnum):
    """Explicit fine-grained permissions enforced at API and service boundaries."""

    IDENTITY_READ = "identity:read"
    TENANT_USERS_READ = "tenant:users:read"
    TENANT_USERS_MANAGE = "tenant:users:manage"
    TENANT_API_KEYS_READ = "tenant:api_keys:read"
    TENANT_API_KEYS_MANAGE = "tenant:api_keys:manage"

    AGENTS_READ = "agents:read"
    AGENTS_WRITE = "agents:write"

    POLICIES_READ = "policies:read"
    POLICIES_WRITE = "policies:write"
    POLICIES_PUBLISH = "policies:publish"

    CONVERSATIONS_INGEST = "conversations:ingest"
    CONVERSATIONS_READ = "conversations:read"

    AUDIT_RUNS_READ = "audit_runs:read"
    AUDIT_RUNS_REAUDIT = "audit_runs:reaudit"
    AUDIT_RUNS_RETRY = "audit_runs:retry"

    REVIEWS_READ = "reviews:read"
    REVIEWS_CLAIM = "reviews:claim"
    REVIEWS_RESOLVE = "reviews:resolve"

    ANALYTICS_READ = "analytics:read"


ROLE_PERMISSIONS: dict[Role, frozenset[Permission]] = {
    Role.TENANT_ADMIN: frozenset(Permission),
    Role.AUDITOR: frozenset(
        {
            Permission.IDENTITY_READ,
            Permission.AGENTS_READ,
            Permission.AGENTS_WRITE,
            Permission.POLICIES_READ,
            Permission.POLICIES_WRITE,
            Permission.POLICIES_PUBLISH,
            Permission.CONVERSATIONS_READ,
            Permission.AUDIT_RUNS_READ,
            Permission.AUDIT_RUNS_REAUDIT,
            Permission.REVIEWS_READ,
            Permission.ANALYTICS_READ,
        }
    ),
    Role.REVIEWER: frozenset(
        {
            Permission.IDENTITY_READ,
            Permission.AGENTS_READ,
            Permission.POLICIES_READ,
            Permission.CONVERSATIONS_READ,
            Permission.AUDIT_RUNS_READ,
            Permission.REVIEWS_READ,
            Permission.REVIEWS_CLAIM,
            Permission.REVIEWS_RESOLVE,
            Permission.ANALYTICS_READ,
        }
    ),
    Role.READ_ONLY_OPERATOR: frozenset(
        {
            Permission.IDENTITY_READ,
            Permission.AGENTS_READ,
            Permission.POLICIES_READ,
            Permission.CONVERSATIONS_READ,
            Permission.AUDIT_RUNS_READ,
            Permission.REVIEWS_READ,
            Permission.ANALYTICS_READ,
        }
    ),
    Role.INGEST_SERVICE: frozenset(
        {
            Permission.IDENTITY_READ,
            Permission.AGENTS_READ,
            Permission.CONVERSATIONS_INGEST,
            Permission.AUDIT_RUNS_READ,
        }
    ),
}


def permissions_for_role(role: Role) -> frozenset[Permission]:
    """Return immutable permission set granted to a role."""
    return ROLE_PERMISSIONS[role]


@dataclass(frozen=True, slots=True)
class AuthPrincipal:
    """Verified, tenant-scoped identity attached to a single request/task context."""

    principal_type: PrincipalType
    tenant_id: uuid.UUID
    tenant_slug: str
    role: Role
    permissions: frozenset[Permission]
    user_id: uuid.UUID | None = None
    email: str | None = None
    full_name: str | None = None
    api_key_id: uuid.UUID | None = None
    token_jti: str | None = None

    def has_permission(self, permission: Permission) -> bool:
        """Return True iff this principal holds the requested permission."""
        return permission in self.permissions

    def has_all_permissions(self, required: Iterable[Permission]) -> bool:
        """Return True iff this principal holds every permission in required."""
        return set(required).issubset(self.permissions)


def authorize(
    principal: AuthPrincipal,
    required_permissions: Iterable[Permission],
    *,
    require_user_jwt: bool = False,
) -> None:
    """Enforce RBAC permissions and credential type at service boundaries."""
    if require_user_jwt and principal.principal_type != PrincipalType.USER_JWT:
        raise VoxGuardError(
            status_code=status.HTTP_403_FORBIDDEN,
            error_code="forbidden",
            title="Insufficient Credential Scope",
            detail="This operation requires an authenticated operator JWT.",
        )

    missing = [p.value for p in required_permissions if not principal.has_permission(p)]
    if missing:
        raise VoxGuardError(
            status_code=status.HTTP_403_FORBIDDEN,
            error_code="forbidden",
            title="Permission Denied",
            detail="Authenticated principal lacks required permission(s): "
            + ", ".join(sorted(missing)),
        )
