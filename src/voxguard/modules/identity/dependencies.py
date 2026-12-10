"""FastAPI authentication, tenant-RLS context, and RBAC dependencies."""

from __future__ import annotations

from collections.abc import AsyncIterator, Callable
from dataclasses import dataclass
from typing import Annotated

from fastapi import Depends, Request, status
from fastapi.security import APIKeyHeader, HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from voxguard.core.config import Settings, get_settings
from voxguard.core.db import (
    build_async_engine,
    build_async_session_factory,
    tenant_async_session,
)
from voxguard.core.errors import VoxGuardError
from voxguard.db.models import ApiKey
from voxguard.modules.identity.rbac import AuthPrincipal, Permission, authorize
from voxguard.modules.identity.security import decode_access_token
from voxguard.modules.identity.service import (
    resolve_api_key_candidate,
    verify_jwt_principal_in_tenant_tx,
)

_bearer_scheme = HTTPBearer(
    auto_error=False,
    description="Operator JWT access token via Authorization: Bearer <token>",
)
_api_key_scheme = APIKeyHeader(
    name="X-API-Key",
    auto_error=False,
    description="Machine-to-machine tenant ingestion API key",
)


@dataclass(frozen=True, slots=True)
class TenantContext:
    """Verified principal bound to a single transaction-scoped RLS AsyncSession."""

    principal: AuthPrincipal
    session: AsyncSession
    settings: Settings


def get_app_settings() -> Settings:
    """Resolve runtime Settings for FastAPI dependencies."""
    return get_settings()


def get_session_factory(
    request: Request,
    settings: Annotated[Settings, Depends(get_app_settings)],
) -> async_sessionmaker[AsyncSession]:
    """Return app-level async_sessionmaker, initializing lazily if lifespan was bypassed."""
    factory: async_sessionmaker[AsyncSession] | None = getattr(
        request.app.state, "async_session_factory", None
    )
    if factory is None:
        engine = getattr(request.app.state, "db_engine", None)
        if engine is None:
            engine = build_async_engine(settings.database_url)
            request.app.state.db_engine = engine
        factory = build_async_session_factory(engine)
        request.app.state.async_session_factory = factory
    return factory


def require_permissions(
    *required_permissions: Permission,
    allow_api_key: bool = False,
) -> Callable[..., AsyncIterator[TenantContext]]:
    """Build a FastAPI dependency enforcing auth, tenant RLS context, and RBAC."""

    async def _dependency(
        bearer: Annotated[HTTPAuthorizationCredentials | None, Depends(_bearer_scheme)],
        x_api_key: Annotated[str | None, Depends(_api_key_scheme)],
        session_factory: Annotated[
            async_sessionmaker[AsyncSession], Depends(get_session_factory)
        ],
        settings: Annotated[Settings, Depends(get_app_settings)],
    ) -> AsyncIterator[TenantContext]:
        if bearer is not None and x_api_key is not None:
            raise VoxGuardError(
                status_code=status.HTTP_401_UNAUTHORIZED,
                error_code="ambiguous-credentials",
                title="Ambiguous Credentials",
                detail="Supply either Authorization Bearer token or X-API-Key, not both.",
                headers={"WWW-Authenticate": "Bearer"},
            )

        if bearer is not None:
            claims = decode_access_token(bearer.credentials, settings)
            async with tenant_async_session(session_factory, claims.tid) as session:
                principal = await verify_jwt_principal_in_tenant_tx(
                    session=session,
                    claims=claims,
                )
                authorize(
                    principal,
                    required_permissions,
                    require_user_jwt=not allow_api_key,
                )
                yield TenantContext(principal=principal, session=session, settings=settings)
            return

        if x_api_key is not None:
            if not allow_api_key:
                raise VoxGuardError(
                    status_code=status.HTTP_403_FORBIDDEN,
                    error_code="forbidden",
                    title="Operator JWT Required",
                    detail="This endpoint requires an authenticated operator JWT.",
                )
            candidate = await resolve_api_key_candidate(
                session_factory=session_factory,
                raw_api_key=x_api_key,
                settings=settings,
            )
            async with tenant_async_session(session_factory, candidate.tenant_id) as session:
                # Re-verify key is visible and active inside RLS-bound transaction
                db_key = await session.scalar(
                    select(ApiKey).where(
                        ApiKey.tenant_id == candidate.tenant_id,
                        ApiKey.id == candidate.api_key_id,
                        ApiKey.status == "ACTIVE",
                    )
                )
                if db_key is None:
                    raise VoxGuardError(
                        status_code=status.HTTP_401_UNAUTHORIZED,
                        error_code="api-key-inactive",
                        title="API Key Inactive",
                        detail="API key is revoked or unavailable for this tenant.",
                    )
                authorize(principal=candidate, required_permissions=required_permissions)
                yield TenantContext(principal=candidate, session=session, settings=settings)
            return

        raise VoxGuardError(
            status_code=status.HTTP_401_UNAUTHORIZED,
            error_code="authentication-required",
            title="Authentication Required",
            detail="Missing valid Authorization Bearer token"
            + (" or X-API-Key header." if allow_api_key else "."),
            headers={"WWW-Authenticate": "Bearer"},
        )

    return _dependency


def require_principal(
    *required_permissions: Permission,
    allow_api_key: bool = False,
) -> Callable[..., AsyncIterator[tuple[AuthPrincipal, async_sessionmaker[AsyncSession], Settings]]]:
    """Authenticate and authorize principal in a short closed tx before route execution."""

    async def _dependency(
        bearer: Annotated[HTTPAuthorizationCredentials | None, Depends(_bearer_scheme)],
        x_api_key: Annotated[str | None, Depends(_api_key_scheme)],
        session_factory: Annotated[
            async_sessionmaker[AsyncSession], Depends(get_session_factory)
        ],
        settings: Annotated[Settings, Depends(get_app_settings)],
    ) -> AsyncIterator[tuple[AuthPrincipal, async_sessionmaker[AsyncSession], Settings]]:
        if bearer is not None and x_api_key is not None:
            raise VoxGuardError(
                status_code=status.HTTP_401_UNAUTHORIZED,
                error_code="ambiguous-credentials",
                title="Ambiguous Credentials",
                detail="Supply either Authorization Bearer token or X-API-Key, not both.",
                headers={"WWW-Authenticate": "Bearer"},
            )

        principal: AuthPrincipal
        if bearer is not None:
            claims = decode_access_token(bearer.credentials, settings)
            async with tenant_async_session(session_factory, claims.tid) as session:
                principal = await verify_jwt_principal_in_tenant_tx(
                    session=session,
                    claims=claims,
                )
        elif x_api_key is not None:
            if not allow_api_key:
                raise VoxGuardError(
                    status_code=status.HTTP_403_FORBIDDEN,
                    error_code="forbidden",
                    title="Operator JWT Required",
                    detail="This endpoint requires an authenticated operator JWT.",
                )
            candidate = await resolve_api_key_candidate(
                session_factory=session_factory,
                raw_api_key=x_api_key,
                settings=settings,
            )
            async with tenant_async_session(session_factory, candidate.tenant_id) as session:
                db_key = await session.scalar(
                    select(ApiKey).where(
                        ApiKey.tenant_id == candidate.tenant_id,
                        ApiKey.id == candidate.api_key_id,
                        ApiKey.status == "ACTIVE",
                    )
                )
                if db_key is None:
                    raise VoxGuardError(
                        status_code=status.HTTP_401_UNAUTHORIZED,
                        error_code="api-key-inactive",
                        title="API Key Inactive",
                        detail="API key is revoked or unavailable for this tenant.",
                    )
                principal = candidate
        else:
            raise VoxGuardError(
                status_code=status.HTTP_401_UNAUTHORIZED,
                error_code="authentication-required",
                title="Authentication Required",
                detail="Missing valid Authorization Bearer token"
                + (" or X-API-Key header." if allow_api_key else "."),
                headers={"WWW-Authenticate": "Bearer"},
            )

        authorize(principal, required_permissions, require_user_jwt=not allow_api_key)
        yield principal, session_factory, settings

    return _dependency
