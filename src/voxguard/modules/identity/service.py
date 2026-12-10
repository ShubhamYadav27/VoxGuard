"""Identity, authentication, token-rotation, and tenant RBAC service layer."""

from __future__ import annotations

import uuid
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

import structlog
from fastapi import status
from sqlalchemy import func, select, text, update
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from voxguard.core.config import Settings
from voxguard.core.db import tenant_async_session
from voxguard.core.errors import VoxGuardError
from voxguard.core.ids import uuid7
from voxguard.db.models import ApiKey, RefreshToken, Tenant, TenantMembership, User
from voxguard.modules.identity.rbac import (
    API_KEY_ASSIGNABLE_ROLES,
    USER_ASSIGNABLE_ROLES,
    AuthPrincipal,
    Permission,
    PrincipalType,
    Role,
    authorize,
    permissions_for_role,
)
from voxguard.modules.identity.security import (
    AccessTokenClaims,
    dummy_password_verify,
    generate_api_key,
    generate_refresh_token,
    hash_password,
    hash_refresh_token,
    issue_access_token,
    parse_api_key,
    verify_api_key_secret,
    verify_password,
)

logger = structlog.get_logger(__name__)


@dataclass(frozen=True, slots=True)
class TokenBundle:
    """Issued access + refresh token bundle and resolved principal."""

    access_token: str
    refresh_token: str
    expires_in: int
    refresh_expires_in: int
    principal: AuthPrincipal


@dataclass(frozen=True, slots=True)
class TenantUserRecord:
    """User + membership projection for a single tenant."""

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


@dataclass(frozen=True, slots=True)
class CreatedApiKeyRecord:
    """API key record returned once at creation time (contains plaintext key once)."""

    api_key: ApiKey
    plaintext_key: str


def _invalid_credentials_error() -> VoxGuardError:
    return VoxGuardError(
        status_code=status.HTTP_401_UNAUTHORIZED,
        error_code="invalid-credentials",
        title="Authentication Failed",
        detail="Invalid email, password, or tenant membership.",
        headers={"WWW-Authenticate": "Bearer"},
    )


async def authenticate_user_and_issue_tokens(
    *,
    session_factory: async_sessionmaker[AsyncSession],
    email: str,
    password: str,
    tenant_slug: str | None,
    issued_ip: str | None,
    user_agent: str | None,
    settings: Settings,
) -> TokenBundle:
    """Verify credentials, resolve authoritative tenant membership, and mint token pair."""
    normalized_email = email.strip().lower()
    async with session_factory() as pre_session, pre_session.begin():
        user = await pre_session.scalar(select(User).where(User.email == normalized_email))
        if user is None:
            dummy_password_verify(password, settings)
            raise _invalid_credentials_error()

        verified, needs_rehash = verify_password(password, user.password_hash, settings)
        if not verified or user.status != "ACTIVE":
            logger.warning(
                "auth_login_rejected",
                user_id=str(user.id),
                reason="invalid_password_or_inactive_user",
            )
            raise _invalid_credentials_error()

        membership_rows = (
            await pre_session.execute(
                text(
                    "SELECT membership_id, tenant_id, tenant_slug, tenant_name, "
                    "tenant_status, role, membership_status "
                    "FROM voxguard_resolve_user_memberships(:uid)"
                ),
                {"uid": user.id},
            )
        ).all()

        active_memberships = [
            row
            for row in membership_rows
            if row.membership_status == "ACTIVE" and row.tenant_status == "ACTIVE"
        ]
        if tenant_slug is not None:
            target_slug = tenant_slug.strip()
            selected = next(
                (row for row in active_memberships if row.tenant_slug == target_slug),
                None,
            )
            if selected is None:
                raise _invalid_credentials_error()
        else:
            if not active_memberships:
                raise _invalid_credentials_error()
            if len(active_memberships) > 1:
                raise VoxGuardError(
                    status_code=status.HTTP_409_CONFLICT,
                    error_code="multiple-tenant-memberships",
                    title="Tenant Selection Required",
                    detail=(
                        "Account belongs to multiple active tenants; specify tenant_slug."
                    ),
                )
            selected = active_memberships[0]

        selected_tenant_id: uuid.UUID = selected.tenant_id
        selected_tenant_slug: str = str(selected.tenant_slug)
        user_id = user.id
        user_email = user.email
        user_full_name = user.full_name
        token_version = user.token_version

    # Open tenant-scoped RLS transaction for token persistence and login metadata update
    now = datetime.now(UTC)
    async with tenant_async_session(session_factory, selected_tenant_id) as session:
        locked_membership = await session.scalar(
            select(TenantMembership).where(
                TenantMembership.tenant_id == selected_tenant_id,
                TenantMembership.user_id == user_id,
                TenantMembership.status == "ACTIVE",
            )
        )
        if locked_membership is None:
            raise _invalid_credentials_error()

        db_user = await session.scalar(select(User).where(User.id == user_id).with_for_update())
        if db_user is None or db_user.status != "ACTIVE":
            raise _invalid_credentials_error()

        db_user.last_login_at = now
        if needs_rehash:
            db_user.password_hash = hash_password(password, settings)

        role = Role(locked_membership.role)
        raw_refresh, refresh_hash = generate_refresh_token(settings)
        refresh_expires_at = now + timedelta(seconds=settings.refresh_token_ttl_seconds)
        rt = RefreshToken(
            id=uuid7(),
            tenant_id=selected_tenant_id,
            user_id=user_id,
            family_id=uuid7(),
            token_hash=refresh_hash,
            issued_ip=issued_ip[:64] if issued_ip else None,
            user_agent=user_agent[:255] if user_agent else None,
            expires_at=refresh_expires_at,
        )
        session.add(rt)

        access_token, jti, expires_in = issue_access_token(
            user_id=user_id,
            tenant_id=selected_tenant_id,
            role=role,
            token_version=token_version,
            settings=settings,
            now=now,
        )

    principal = AuthPrincipal(
        principal_type=PrincipalType.USER_JWT,
        tenant_id=selected_tenant_id,
        tenant_slug=selected_tenant_slug,
        role=role,
        permissions=permissions_for_role(role),
        user_id=user_id,
        email=user_email,
        full_name=user_full_name,
        token_jti=jti,
    )
    logger.info(
        "auth_login_succeeded",
        tenant_id=str(selected_tenant_id),
        user_id=str(user_id),
        role=role.value,
    )
    return TokenBundle(
        access_token=access_token,
        refresh_token=raw_refresh,
        expires_in=expires_in,
        refresh_expires_in=settings.refresh_token_ttl_seconds,
        principal=principal,
    )


async def refresh_session_tokens(
    *,
    session_factory: async_sessionmaker[AsyncSession],
    raw_refresh_token: str,
    issued_ip: str | None,
    user_agent: str | None,
    settings: Settings,
) -> TokenBundle:
    """Rotate refresh token atomically with family revocation on replay."""
    token_hash = hash_refresh_token(raw_refresh_token, settings)
    async with session_factory() as pre_session, pre_session.begin():
        resolved = (
            await pre_session.execute(
                text(
                    "SELECT token_id, tenant_id, user_id, family_id, expires_at, revoked_at, "
                    "replaced_by_id, membership_role, membership_status, user_status, "
                    "user_token_version, tenant_status "
                    "FROM voxguard_resolve_refresh_token(:token_hash)"
                ),
                {"token_hash": token_hash},
            )
        ).first()

    if resolved is None:
        raise VoxGuardError(
            status_code=status.HTTP_401_UNAUTHORIZED,
            error_code="invalid-refresh-token",
            title="Invalid Refresh Token",
            detail="Refresh token is invalid or unrecognized.",
        )

    tenant_id: uuid.UUID = resolved.tenant_id
    now = datetime.now(UTC)
    failure_error: VoxGuardError | None = None
    bundle: TokenBundle | None = None

    async with tenant_async_session(session_factory, tenant_id) as session:
        rt = await session.scalar(
            select(RefreshToken)
            .where(RefreshToken.id == resolved.token_id)
            .with_for_update()
        )
        if rt is None:
            failure_error = VoxGuardError(
                status_code=status.HTTP_401_UNAUTHORIZED,
                error_code="invalid-refresh-token",
                title="Invalid Refresh Token",
                detail="Refresh token is invalid.",
            )
        elif rt.revoked_at is not None:
            # Replay detection: revoke entire token family and persist before raising 401
            await session.execute(
                update(RefreshToken)
                .where(
                    RefreshToken.tenant_id == tenant_id,
                    RefreshToken.family_id == rt.family_id,
                    RefreshToken.revoked_at.is_(None),
                )
                .values(revoked_at=now, revocation_reason="REPLAY_DETECTED")
            )
            logger.warning(
                "auth_refresh_replay_detected",
                tenant_id=str(tenant_id),
                user_id=str(rt.user_id),
                family_id=str(rt.family_id),
            )
            failure_error = VoxGuardError(
                status_code=status.HTTP_401_UNAUTHORIZED,
                error_code="refresh-token-reused",
                title="Refresh Token Reuse Detected",
                detail="Refresh token was already used or revoked; session family invalidated.",
            )
        elif rt.expires_at <= now:
            rt.revoked_at = now
            rt.revocation_reason = "EXPIRED"
            failure_error = VoxGuardError(
                status_code=status.HTTP_401_UNAUTHORIZED,
                error_code="refresh-token-expired",
                title="Refresh Token Expired",
                detail="Refresh token has expired.",
            )
        else:
            tenant = await session.scalar(select(Tenant).where(Tenant.id == tenant_id))
            user = await session.scalar(select(User).where(User.id == rt.user_id))
            membership = await session.scalar(
                select(TenantMembership).where(
                    TenantMembership.tenant_id == tenant_id,
                    TenantMembership.user_id == rt.user_id,
                )
            )
            if (
                tenant is None
                or tenant.status != "ACTIVE"
                or user is None
                or user.status != "ACTIVE"
                or membership is None
                or membership.status != "ACTIVE"
            ):
                rt.revoked_at = now
                rt.revocation_reason = "MEMBERSHIP_SUSPENDED"
                failure_error = VoxGuardError(
                    status_code=status.HTTP_401_UNAUTHORIZED,
                    error_code="session-inactive",
                    title="Session Inactive",
                    detail="User, tenant, or membership is no longer active.",
                )
            else:
                role = Role(membership.role)
                new_raw, new_hash = generate_refresh_token(settings)
                new_rt = RefreshToken(
                    id=uuid7(),
                    tenant_id=tenant_id,
                    user_id=user.id,
                    family_id=rt.family_id,
                    token_hash=new_hash,
                    issued_ip=issued_ip[:64] if issued_ip else None,
                    user_agent=user_agent[:255] if user_agent else None,
                    expires_at=now + timedelta(seconds=settings.refresh_token_ttl_seconds),
                )
                session.add(new_rt)
                await session.flush()

                rt.revoked_at = now
                rt.revocation_reason = "ROTATED"
                rt.replaced_by_id = new_rt.id

                access_token, jti, expires_in = issue_access_token(
                    user_id=user.id,
                    tenant_id=tenant_id,
                    role=role,
                    token_version=user.token_version,
                    settings=settings,
                    now=now,
                )
                principal = AuthPrincipal(
                    principal_type=PrincipalType.USER_JWT,
                    tenant_id=tenant_id,
                    tenant_slug=tenant.slug,
                    role=role,
                    permissions=permissions_for_role(role),
                    user_id=user.id,
                    email=user.email,
                    full_name=user.full_name,
                    token_jti=jti,
                )
                bundle = TokenBundle(
                    access_token=access_token,
                    refresh_token=new_raw,
                    expires_in=expires_in,
                    refresh_expires_in=settings.refresh_token_ttl_seconds,
                    principal=principal,
                )

    if failure_error is not None:
        raise failure_error
    assert bundle is not None
    logger.info(
        "auth_refresh_rotated",
        tenant_id=str(tenant_id),
        user_id=str(bundle.principal.user_id),
    )
    return bundle


async def logout_session(
    *,
    session: AsyncSession,
    principal: AuthPrincipal,
    raw_refresh_token: str | None,
    all_sessions: bool,
    settings: Settings,
) -> None:
    """Revoke refresh token family or all sessions (+ bump user token_version)."""
    if principal.principal_type != PrincipalType.USER_JWT or principal.user_id is None:
        raise VoxGuardError(
            status_code=status.HTTP_403_FORBIDDEN,
            error_code="forbidden",
            title="Operator Session Required",
            detail="Logout applies to JWT operator sessions only.",
        )

    now = datetime.now(UTC)
    if all_sessions:
        await session.execute(
            update(RefreshToken)
            .where(
                RefreshToken.tenant_id == principal.tenant_id,
                RefreshToken.user_id == principal.user_id,
                RefreshToken.revoked_at.is_(None),
            )
            .values(revoked_at=now, revocation_reason="LOGOUT")
        )
        await session.execute(
            update(User)
            .where(User.id == principal.user_id)
            .values(token_version=User.token_version + 1)
        )
        logger.info(
            "auth_logout_all",
            tenant_id=str(principal.tenant_id),
            user_id=str(principal.user_id),
        )
        return

    if not raw_refresh_token:
        raise VoxGuardError(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            error_code="validation-error",
            title="Validation Error",
            detail="Either refresh_token or all_sessions=true is required.",
        )

    token_hash = hash_refresh_token(raw_refresh_token, settings)
    rt = await session.scalar(
        select(RefreshToken).where(
            RefreshToken.tenant_id == principal.tenant_id,
            RefreshToken.user_id == principal.user_id,
            RefreshToken.token_hash == token_hash,
        )
    )
    if rt is None:
        raise VoxGuardError(
            status_code=status.HTTP_404_NOT_FOUND,
            error_code="refresh-token-not-found",
            title="Refresh Token Not Found",
            detail="Refresh token was not found for the current session.",
        )

    await session.execute(
        update(RefreshToken)
        .where(
            RefreshToken.tenant_id == principal.tenant_id,
            RefreshToken.family_id == rt.family_id,
            RefreshToken.revoked_at.is_(None),
        )
        .values(revoked_at=now, revocation_reason="LOGOUT")
    )
    logger.info(
        "auth_logout_family",
        tenant_id=str(principal.tenant_id),
        user_id=str(principal.user_id),
        family_id=str(rt.family_id),
    )


async def verify_jwt_principal_in_tenant_tx(
    *,
    session: AsyncSession,
    claims: AccessTokenClaims,
) -> AuthPrincipal:
    """Validate active tenant, user, token_version, and membership inside RLS transaction."""
    row = (
        await session.execute(
            select(Tenant, User, TenantMembership)
            .join(TenantMembership, TenantMembership.tenant_id == Tenant.id)
            .join(User, User.id == TenantMembership.user_id)
            .where(
                Tenant.id == claims.tid,
                User.id == claims.sub,
            )
        )
    ).first()

    if row is None:
        raise VoxGuardError(
            status_code=status.HTTP_401_UNAUTHORIZED,
            error_code="invalid-token",
            title="Authentication Failed",
            detail="Session principal does not have an active tenant membership.",
            headers={"WWW-Authenticate": "Bearer"},
        )

    tenant, user, membership = row
    if (
        tenant.status != "ACTIVE"
        or user.status != "ACTIVE"
        or membership.status != "ACTIVE"
        or user.token_version != claims.tver
    ):
        raise VoxGuardError(
            status_code=status.HTTP_401_UNAUTHORIZED,
            error_code="session-revoked",
            title="Session Revoked",
            detail="Token session has been revoked or membership is inactive.",
            headers={"WWW-Authenticate": "Bearer"},
        )

    # Always derive authoritative role from DB membership rather than trusting stale JWT claims
    current_role = Role(membership.role)
    return AuthPrincipal(
        principal_type=PrincipalType.USER_JWT,
        tenant_id=tenant.id,
        tenant_slug=tenant.slug,
        role=current_role,
        permissions=permissions_for_role(current_role),
        user_id=user.id,
        email=user.email,
        full_name=user.full_name,
        token_jti=claims.jti,
    )


async def resolve_api_key_candidate(
    *,
    session_factory: async_sessionmaker[AsyncSession],
    raw_api_key: str,
    settings: Settings,
) -> AuthPrincipal:
    """Resolve and cryptographically verify X-API-Key header before binding tenant RLS."""
    parsed = parse_api_key(raw_api_key)
    if parsed is None:
        raise VoxGuardError(
            status_code=status.HTTP_401_UNAUTHORIZED,
            error_code="invalid-api-key",
            title="Invalid API Key",
            detail="API key is malformed or invalid.",
        )
    key_prefix, secret_part = parsed

    async with session_factory() as pre_session, pre_session.begin():
        row = (
            await pre_session.execute(
                text(
                    "SELECT api_key_id, tenant_id, tenant_slug, key_hash, "
                    "role, status, expires_at, tenant_status "
                    "FROM voxguard_resolve_api_key(:prefix)"
                ),
                {"prefix": key_prefix},
            )
        ).first()

    if row is None or not verify_api_key_secret(secret_part, row.key_hash, settings):
        raise VoxGuardError(
            status_code=status.HTTP_401_UNAUTHORIZED,
            error_code="invalid-api-key",
            title="Invalid API Key",
            detail="API key is unrecognized or invalid.",
        )

    now = datetime.now(UTC)
    if (
        row.status != "ACTIVE"
        or row.tenant_status != "ACTIVE"
        or (row.expires_at is not None and row.expires_at <= now)
    ):
        raise VoxGuardError(
            status_code=status.HTTP_401_UNAUTHORIZED,
            error_code="api-key-inactive",
            title="API Key Inactive",
            detail="API key is revoked, expired, or belongs to an inactive tenant.",
        )

    role = Role(row.role)
    if role not in API_KEY_ASSIGNABLE_ROLES:
        raise VoxGuardError(
            status_code=status.HTTP_403_FORBIDDEN,
            error_code="invalid-api-key-role",
            title="Invalid API Key Role",
            detail="API key holds a disallowed privilege level.",
        )

    return AuthPrincipal(
        principal_type=PrincipalType.API_KEY,
        tenant_id=row.tenant_id,
        tenant_slug=str(row.tenant_slug),
        role=role,
        permissions=permissions_for_role(role),
        api_key_id=row.api_key_id,
    )


async def list_tenant_users(
    *,
    session: AsyncSession,
    principal: AuthPrincipal,
) -> list[TenantUserRecord]:
    """List users belonging to the authenticated principal's tenant."""
    authorize(principal, {Permission.TENANT_USERS_READ}, require_user_jwt=True)
    rows = (
        await session.execute(
            select(TenantMembership, User)
            .join(User, User.id == TenantMembership.user_id)
            .order_by(TenantMembership.created_at.desc())
        )
    ).all()
    return [
        TenantUserRecord(
            user_id=user.id,
            email=user.email,
            full_name=user.full_name,
            user_status=user.status,
            membership_id=membership.id,
            tenant_id=membership.tenant_id,
            role=Role(membership.role),
            membership_status=membership.status,
            last_login_at=user.last_login_at,
            created_at=membership.created_at,
        )
        for membership, user in rows
    ]


async def create_tenant_user(
    *,
    session: AsyncSession,
    principal: AuthPrincipal,
    email: str,
    full_name: str,
    password: str,
    role: Role,
    settings: Settings,
) -> TenantUserRecord:
    """Create a user and bind an active membership solely inside principal.tenant_id."""
    authorize(principal, {Permission.TENANT_USERS_MANAGE}, require_user_jwt=True)
    if role not in USER_ASSIGNABLE_ROLES:
        raise VoxGuardError(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            error_code="invalid-role",
            title="Invalid Role",
            detail="Requested role cannot be assigned to an operator user.",
        )

    normalized_email = email.strip().lower()
    existing_user = await session.scalar(select(User).where(User.email == normalized_email))
    if existing_user is not None:
        # Reject overwriting/probing an existing global user across tenants
        raise VoxGuardError(
            status_code=status.HTTP_409_CONFLICT,
            error_code="email-already-registered",
            title="Email Already Registered",
            detail="A user account with this email already exists.",
        )

    user = User(
        id=uuid7(),
        email=normalized_email,
        full_name=full_name.strip(),
        password_hash=hash_password(password, settings),
        status="ACTIVE",
        token_version=1,
    )
    session.add(user)
    await session.flush()

    membership = TenantMembership(
        id=uuid7(),
        tenant_id=principal.tenant_id,
        user_id=user.id,
        role=role.value,
        status="ACTIVE",
        invited_by_user_id=principal.user_id,
    )
    session.add(membership)
    await session.flush()

    logger.info(
        "tenant_user_created",
        tenant_id=str(principal.tenant_id),
        actor_user_id=str(principal.user_id),
        target_user_id=str(user.id),
        role=role.value,
    )
    return TenantUserRecord(
        user_id=user.id,
        email=user.email,
        full_name=user.full_name,
        user_status=user.status,
        membership_id=membership.id,
        tenant_id=membership.tenant_id,
        role=role,
        membership_status=membership.status,
        last_login_at=user.last_login_at,
        created_at=membership.created_at,
    )


async def update_tenant_membership(
    *,
    session: AsyncSession,
    principal: AuthPrincipal,
    target_user_id: uuid.UUID,
    role: Role | None,
    membership_status: str | None,
) -> TenantUserRecord:
    """Update a user's role or status strictly within principal.tenant_id (404 cross-tenant)."""
    authorize(principal, {Permission.TENANT_USERS_MANAGE}, require_user_jwt=True)

    if role is not None and role not in USER_ASSIGNABLE_ROLES:
        raise VoxGuardError(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            error_code="invalid-role",
            title="Invalid Role",
            detail="Requested role cannot be assigned to an operator user.",
        )

    row = (
        await session.execute(
            select(TenantMembership, User)
            .join(User, User.id == TenantMembership.user_id)
            .where(
                TenantMembership.tenant_id == principal.tenant_id,
                TenantMembership.user_id == target_user_id,
            )
            .with_for_update()
        )
    ).first()

    if row is None:
        # Anti-enumeration: missing and cross-tenant IDs identically yield 404
        raise VoxGuardError(
            status_code=status.HTTP_404_NOT_FOUND,
            error_code="member-not-found",
            title="Tenant Member Not Found",
            detail="Requested user is not a member of this tenant.",
        )

    membership, user = row
    next_role = role or Role(membership.role)
    next_status = membership_status or membership.status

    was_active_admin = (
        membership.role == Role.TENANT_ADMIN.value and membership.status == "ACTIVE"
    )
    remains_active_admin = (
        next_role == Role.TENANT_ADMIN and next_status == "ACTIVE"
    )
    if was_active_admin and not remains_active_admin:
        other_admins = await session.scalar(
            select(func.count())
            .select_from(TenantMembership)
            .where(
                TenantMembership.tenant_id == principal.tenant_id,
                TenantMembership.role == Role.TENANT_ADMIN.value,
                TenantMembership.status == "ACTIVE",
                TenantMembership.user_id != target_user_id,
            )
        )
        if not other_admins:
            raise VoxGuardError(
                status_code=status.HTTP_409_CONFLICT,
                error_code="last-tenant-admin",
                title="Cannot Remove Last Tenant Admin",
                detail="Tenant must retain at least one active TENANT_ADMIN.",
            )

    membership.role = next_role.value
    membership.status = next_status
    if next_status != "ACTIVE":
        await session.execute(
            update(RefreshToken)
            .where(
                RefreshToken.tenant_id == principal.tenant_id,
                RefreshToken.user_id == target_user_id,
                RefreshToken.revoked_at.is_(None),
            )
            .values(
                revoked_at=datetime.now(UTC),
                revocation_reason="MEMBERSHIP_SUSPENDED",
            )
        )

    await session.flush()
    logger.info(
        "tenant_membership_updated",
        tenant_id=str(principal.tenant_id),
        actor_user_id=str(principal.user_id),
        target_user_id=str(target_user_id),
        role=next_role.value,
        membership_status=next_status,
    )
    return TenantUserRecord(
        user_id=user.id,
        email=user.email,
        full_name=user.full_name,
        user_status=user.status,
        membership_id=membership.id,
        tenant_id=membership.tenant_id,
        role=next_role,
        membership_status=next_status,
        last_login_at=user.last_login_at,
        created_at=membership.created_at,
    )


async def list_api_keys(
    *,
    session: AsyncSession,
    principal: AuthPrincipal,
) -> list[ApiKey]:
    """List tenant API keys scoped strictly by RLS."""
    authorize(principal, {Permission.TENANT_API_KEYS_READ}, require_user_jwt=True)
    result = await session.scalars(select(ApiKey).order_by(ApiKey.created_at.desc()))
    return list(result)


async def create_api_key(
    *,
    session: AsyncSession,
    principal: AuthPrincipal,
    name: str,
    role: Role,
    expires_in_days: int | None,
    settings: Settings,
) -> CreatedApiKeyRecord:
    """Create a scoped machine API key within principal.tenant_id."""
    authorize(principal, {Permission.TENANT_API_KEYS_MANAGE}, require_user_jwt=True)
    if role not in API_KEY_ASSIGNABLE_ROLES:
        raise VoxGuardError(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            error_code="invalid-api-key-role",
            title="Invalid API Key Role",
            detail="API keys may only be assigned INGEST_SERVICE or READ_ONLY_OPERATOR.",
        )

    plaintext_key, key_prefix, key_hash = generate_api_key(settings)
    expires_at = (
        datetime.now(UTC) + timedelta(days=expires_in_days)
        if expires_in_days is not None
        else None
    )
    api_key = ApiKey(
        id=uuid7(),
        tenant_id=principal.tenant_id,
        name=name.strip(),
        key_prefix=key_prefix,
        key_hash=key_hash,
        role=role.value,
        status="ACTIVE",
        created_by_user_id=principal.user_id,
        expires_at=expires_at,
    )
    session.add(api_key)
    await session.flush()

    logger.info(
        "tenant_api_key_created",
        tenant_id=str(principal.tenant_id),
        actor_user_id=str(principal.user_id),
        api_key_id=str(api_key.id),
        key_prefix=key_prefix,
        role=role.value,
    )
    return CreatedApiKeyRecord(api_key=api_key, plaintext_key=plaintext_key)


async def revoke_api_key(
    *,
    session: AsyncSession,
    principal: AuthPrincipal,
    api_key_id: uuid.UUID,
) -> ApiKey:
    """Revoke a tenant API key; cross-tenant/missing IDs return 404."""
    authorize(principal, {Permission.TENANT_API_KEYS_MANAGE}, require_user_jwt=True)
    api_key = await session.scalar(
        select(ApiKey)
        .where(ApiKey.tenant_id == principal.tenant_id, ApiKey.id == api_key_id)
        .with_for_update()
    )
    if api_key is None:
        raise VoxGuardError(
            status_code=status.HTTP_404_NOT_FOUND,
            error_code="api-key-not-found",
            title="API Key Not Found",
            detail="API key was not found in this tenant.",
        )

    if api_key.status != "REVOKED":
        api_key.status = "REVOKED"
        api_key.revoked_at = datetime.now(UTC)
        await session.flush()
        logger.info(
            "tenant_api_key_revoked",
            tenant_id=str(principal.tenant_id),
            actor_user_id=str(principal.user_id),
            api_key_id=str(api_key.id),
        )
    return api_key
