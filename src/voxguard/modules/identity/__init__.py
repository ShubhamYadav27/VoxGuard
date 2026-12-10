"""Identity, authentication, tenant RBAC, and RLS dependency module."""

from voxguard.modules.identity.dependencies import (
    TenantContext,
    get_app_settings,
    get_session_factory,
    require_permissions,
)
from voxguard.modules.identity.rbac import (
    API_KEY_ASSIGNABLE_ROLES,
    ROLE_PERMISSIONS,
    USER_ASSIGNABLE_ROLES,
    AuthPrincipal,
    Permission,
    PrincipalType,
    Role,
    authorize,
    permissions_for_role,
)
from voxguard.modules.identity.router import router

__all__ = [
    "API_KEY_ASSIGNABLE_ROLES",
    "AuthPrincipal",
    "Permission",
    "PrincipalType",
    "ROLE_PERMISSIONS",
    "Role",
    "TenantContext",
    "USER_ASSIGNABLE_ROLES",
    "authorize",
    "get_app_settings",
    "get_session_factory",
    "permissions_for_role",
    "require_permissions",
    "router",
]
