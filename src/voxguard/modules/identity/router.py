"""FastAPI REST endpoints for Phase 2 authentication, identity, users, and API keys."""

from __future__ import annotations

import uuid
from typing import Annotated

from fastapi import APIRouter, Depends, Request, status
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from voxguard.core.config import Settings
from voxguard.db.models import ApiKey
from voxguard.modules.identity import service
from voxguard.modules.identity.dependencies import (
    TenantContext,
    get_app_settings,
    get_session_factory,
    require_permissions,
)
from voxguard.modules.identity.rbac import AuthPrincipal, Permission, Role
from voxguard.modules.identity.schemas import (
    ApiKeyResponse,
    ApiKeysListResponse,
    CreateApiKeyRequest,
    CreateApiKeyResponse,
    CreateTenantUserRequest,
    LoginRequest,
    LogoutRequest,
    LogoutResponse,
    PrincipalProfile,
    RefreshRequest,
    TenantUserResponse,
    TenantUsersListResponse,
    TokenResponse,
    UpdateTenantMembershipRequest,
)

router = APIRouter(prefix="/api/v1/auth", tags=["auth"])


def _to_principal_profile(principal: AuthPrincipal) -> PrincipalProfile:
    return PrincipalProfile(
        principal_type=principal.principal_type,
        tenant_id=principal.tenant_id,
        tenant_slug=principal.tenant_slug,
        role=principal.role,
        permissions=sorted(principal.permissions, key=lambda p: p.value),
        user_id=principal.user_id,
        email=principal.email,
        full_name=principal.full_name,
        api_key_id=principal.api_key_id,
    )


def _to_tenant_user_response(record: service.TenantUserRecord) -> TenantUserResponse:
    return TenantUserResponse(
        user_id=record.user_id,
        email=record.email,
        full_name=record.full_name,
        user_status=record.user_status,
        membership_id=record.membership_id,
        tenant_id=record.tenant_id,
        role=record.role,
        membership_status=record.membership_status,
        last_login_at=record.last_login_at,
        created_at=record.created_at,
    )


def _to_api_key_response(record: ApiKey) -> ApiKeyResponse:
    return ApiKeyResponse(
        id=record.id,
        tenant_id=record.tenant_id,
        name=record.name,
        key_prefix=record.key_prefix,
        role=Role(record.role),
        status=record.status,
        expires_at=record.expires_at,
        last_used_at=record.last_used_at,
        revoked_at=record.revoked_at,
        created_at=record.created_at,
    )


_AuthMeCtx = Annotated[
    TenantContext,
    Depends(require_permissions(Permission.IDENTITY_READ, allow_api_key=True)),
]
_AuthLogoutCtx = Annotated[TenantContext, Depends(require_permissions(Permission.IDENTITY_READ))]
_UsersReadCtx = Annotated[
    TenantContext, Depends(require_permissions(Permission.TENANT_USERS_READ))
]
_UsersManageCtx = Annotated[
    TenantContext, Depends(require_permissions(Permission.TENANT_USERS_MANAGE))
]
_ApiKeysReadCtx = Annotated[
    TenantContext, Depends(require_permissions(Permission.TENANT_API_KEYS_READ))
]
_ApiKeysManageCtx = Annotated[
    TenantContext, Depends(require_permissions(Permission.TENANT_API_KEYS_MANAGE))
]


@router.post(
    "/login",
    response_model=TokenResponse,
    status_code=status.HTTP_200_OK,
    summary="Authenticate operator user and mint tenant-scoped JWT + refresh token",
)
async def login(
    payload: LoginRequest,
    request: Request,
    session_factory: Annotated[
        async_sessionmaker[AsyncSession], Depends(get_session_factory)
    ],
    settings: Annotated[Settings, Depends(get_app_settings)],
) -> TokenResponse:
    """Verify Argon2id credentials, bind active tenant membership, and issue tokens."""
    bundle = await service.authenticate_user_and_issue_tokens(
        session_factory=session_factory,
        email=payload.email,
        password=payload.password,
        tenant_slug=payload.tenant_slug,
        issued_ip=request.client.host if request.client else None,
        user_agent=request.headers.get("user-agent"),
        settings=settings,
    )
    return TokenResponse(
        access_token=bundle.access_token,
        refresh_token=bundle.refresh_token,
        expires_in=bundle.expires_in,
        refresh_expires_in=bundle.refresh_expires_in,
        principal=_to_principal_profile(bundle.principal),
    )


@router.post(
    "/refresh",
    response_model=TokenResponse,
    status_code=status.HTTP_200_OK,
    summary="Rotate refresh token and issue a fresh tenant-scoped JWT",
)
async def refresh(
    payload: RefreshRequest,
    request: Request,
    session_factory: Annotated[
        async_sessionmaker[AsyncSession], Depends(get_session_factory)
    ],
    settings: Annotated[Settings, Depends(get_app_settings)],
) -> TokenResponse:
    """Atomically rotate refresh token; revokes entire family on replay detection."""
    bundle = await service.refresh_session_tokens(
        session_factory=session_factory,
        raw_refresh_token=payload.refresh_token,
        issued_ip=request.client.host if request.client else None,
        user_agent=request.headers.get("user-agent"),
        settings=settings,
    )
    return TokenResponse(
        access_token=bundle.access_token,
        refresh_token=bundle.refresh_token,
        expires_in=bundle.expires_in,
        refresh_expires_in=bundle.refresh_expires_in,
        principal=_to_principal_profile(bundle.principal),
    )


@router.post(
    "/logout",
    response_model=LogoutResponse,
    status_code=status.HTTP_200_OK,
    summary="Revoke refresh token family or all active operator sessions",
)
async def logout(
    payload: LogoutRequest,
    ctx: _AuthLogoutCtx,
) -> LogoutResponse:
    """Revoke refresh tokens and optionally bump user token_version to invalidate JWTs."""
    await service.logout_session(
        session=ctx.session,
        principal=ctx.principal,
        raw_refresh_token=payload.refresh_token,
        all_sessions=payload.all_sessions,
        settings=ctx.settings,
    )
    return LogoutResponse(revoked=True)


@router.get(
    "/me",
    response_model=PrincipalProfile,
    status_code=status.HTTP_200_OK,
    summary="Inspect current authenticated identity, tenant context, and RBAC permissions",
)
async def read_me(
    ctx: _AuthMeCtx,
) -> PrincipalProfile:
    """Return resolved identity derived strictly from Bearer JWT or X-API-Key."""
    return _to_principal_profile(ctx.principal)


@router.get(
    "/users",
    response_model=TenantUsersListResponse,
    status_code=status.HTTP_200_OK,
    summary="List operator memberships inside the authenticated tenant",
)
async def list_users(
    ctx: _UsersReadCtx,
) -> TenantUsersListResponse:
    """List tenant users scoped strictly by PostgreSQL RLS (TENANT_ADMIN only)."""
    records = await service.list_tenant_users(session=ctx.session, principal=ctx.principal)
    return TenantUsersListResponse(items=[_to_tenant_user_response(r) for r in records])


@router.post(
    "/users",
    response_model=TenantUserResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Provision a user and tenant role inside the authenticated tenant",
)
async def create_user(
    payload: CreateTenantUserRequest,
    ctx: _UsersManageCtx,
) -> TenantUserResponse:
    """Create a user scoped exclusively to principal.tenant_id (TENANT_ADMIN only)."""
    record = await service.create_tenant_user(
        session=ctx.session,
        principal=ctx.principal,
        email=payload.email,
        full_name=payload.full_name,
        password=payload.password,
        role=Role(payload.role),
        settings=ctx.settings,
    )
    return _to_tenant_user_response(record)


@router.patch(
    "/users/{user_id}",
    response_model=TenantUserResponse,
    status_code=status.HTTP_200_OK,
    summary="Update a tenant member role or status inside the authenticated tenant",
)
async def update_user_membership(
    user_id: uuid.UUID,
    payload: UpdateTenantMembershipRequest,
    ctx: _UsersManageCtx,
) -> TenantUserResponse:
    """Update membership strictly within principal.tenant_id; returns 404 cross-tenant."""
    record = await service.update_tenant_membership(
        session=ctx.session,
        principal=ctx.principal,
        target_user_id=user_id,
        role=Role(payload.role) if payload.role is not None else None,
        membership_status=payload.status,
    )
    return _to_tenant_user_response(record)


@router.get(
    "/api-keys",
    response_model=ApiKeysListResponse,
    status_code=status.HTTP_200_OK,
    summary="List scoped M2M API keys in the authenticated tenant",
)
async def list_tenant_api_keys(
    ctx: _ApiKeysReadCtx,
) -> ApiKeysListResponse:
    """List tenant API key metadata without secrets (TENANT_ADMIN only)."""
    keys = await service.list_api_keys(session=ctx.session, principal=ctx.principal)
    return ApiKeysListResponse(items=[_to_api_key_response(k) for k in keys])


@router.post(
    "/api-keys",
    response_model=CreateApiKeyResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Create a scoped M2M ingestion/operator API key in the authenticated tenant",
)
async def create_tenant_api_key(
    payload: CreateApiKeyRequest,
    ctx: _ApiKeysManageCtx,
) -> CreateApiKeyResponse:
    """Mint a tenant-scoped API key returning plaintext secret once (TENANT_ADMIN only)."""
    created = await service.create_api_key(
        session=ctx.session,
        principal=ctx.principal,
        name=payload.name,
        role=Role(payload.role),
        expires_in_days=payload.expires_in_days,
        settings=ctx.settings,
    )
    meta = _to_api_key_response(created.api_key)
    return CreateApiKeyResponse(
        **meta.model_dump(),
        api_key=created.plaintext_key,
    )


@router.post(
    "/api-keys/{key_id}/revoke",
    response_model=ApiKeyResponse,
    status_code=status.HTTP_200_OK,
    summary="Revoke a tenant M2M API key immediately",
)
async def revoke_tenant_api_key(
    key_id: uuid.UUID,
    ctx: _ApiKeysManageCtx,
) -> ApiKeyResponse:
    """Revoke an API key inside principal.tenant_id; returns 404 cross-tenant."""
    revoked = await service.revoke_api_key(
        session=ctx.session,
        principal=ctx.principal,
        api_key_id=key_id,
    )
    return _to_api_key_response(revoked)
