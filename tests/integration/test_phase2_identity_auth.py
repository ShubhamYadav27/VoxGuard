"""Phase 2 security, authentication, RBAC, and multi-tenant RLS integration tests."""

from __future__ import annotations

import asyncio
import hashlib
import io
import uuid
from collections.abc import AsyncIterator
from datetime import UTC, datetime, timedelta
from pathlib import Path

import httpx
import pytest
import structlog
from alembic import command
from alembic.config import Config
from sqlalchemy import Engine, select, text
from sqlalchemy.exc import IntegrityError, ProgrammingError
from sqlalchemy.ext.asyncio import (
    AsyncEngine,
    AsyncSession,
    async_sessionmaker,
    create_async_engine,
)
from sqlalchemy.orm import Session, sessionmaker

from voxguard.core.config import Settings
from voxguard.core.db import (
    build_async_engine,
    build_async_session_factory,
    set_tenant_context_sync,
    tenant_async_session,
    tenant_sync_session,
)
from voxguard.core.ids import uuid7
from voxguard.core.logging import scrub_sensitive_fields
from voxguard.db.models import ApiKey, RefreshToken, Tenant, TenantMembership, User
from voxguard.main import app
from voxguard.modules.identity.dependencies import get_app_settings
from voxguard.modules.identity.rbac import Role
from voxguard.modules.identity.security import hash_password, issue_access_token

REPO_ROOT = Path(__file__).resolve().parents[2]


def _sha256(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def _phase2_settings() -> Settings:
    return Settings(
        _env_file=None,  # type: ignore[call-arg]
        VOXGUARD_ENV="test",
        ARGON2_TIME_COST=1,
        ARGON2_MEMORY_COST=8192,
        ARGON2_PARALLELISM=1,
        API_KEY_PEPPER="phase2-test-api-key-pepper-0123456789",
        PASSWORD_PEPPER="phase2-test-password-pepper-0123456789",
        REFRESH_TOKEN_PEPPER="phase2-test-refresh-pepper-0123456789",
        JWT_SIGNING_KEY="phase2-test-jwt-signing-key-0123456789",
    )


@pytest.fixture()
def phase2_db(admin_engine: Engine) -> Engine:
    """Reset PostgreSQL 16 cleanly to migration head before each Phase 2 test."""
    cfg = Config(str(REPO_ROOT / "alembic.ini"))
    cfg.set_main_option("script_location", str(REPO_ROOT / "migrations"))
    cfg.attributes["sqlalchemy_url"] = admin_engine.url
    command.downgrade(cfg, "base")
    command.upgrade(cfg, "head")
    return admin_engine


@pytest.fixture()
async def api_client(
    phase2_db: Engine,
    app_engine: Engine,
) -> AsyncIterator[
    tuple[httpx.AsyncClient, async_sessionmaker[AsyncSession], AsyncEngine, Settings]
]:
    """Provide an ASGI httpx client wired to voxguard_app pooled async PostgreSQL."""
    async_url = app_engine.url.set(drivername="postgresql+asyncpg")
    # Constrain pool_size=2 to force cross-tenant connection reuse under concurrency
    small_engine = create_async_engine(
        async_url,
        pool_pre_ping=True,
        pool_size=2,
        max_overflow=2,
        pool_reset_on_return="rollback",
    )

    session_factory = build_async_session_factory(small_engine)
    test_settings = _phase2_settings()

    app.state.db_engine = small_engine
    app.state.async_session_factory = session_factory
    app.dependency_overrides[get_app_settings] = lambda: test_settings

    transport = httpx.ASGITransport(app=app)
    try:
        async with httpx.AsyncClient(
            transport=transport, base_url="http://testserver"
        ) as client:
            yield client, session_factory, small_engine, test_settings
    finally:
        app.dependency_overrides.clear()
        await small_engine.dispose()


def _seed_tenant_with_admin(
    session_factory: sessionmaker[Session],
    *,
    slug: str,
    admin_email: str,
    admin_password: str,
    settings: Settings,
) -> tuple[uuid.UUID, uuid.UUID]:
    tenant_id = uuid7()
    user_id = uuid7()
    with session_factory() as s, s.begin():
        s.add(
            Tenant(
                id=tenant_id,
                slug=slug,
                name=f"Tenant {slug}",
                status="ACTIVE",
                api_key_hash=_sha256(f"bootstrap-{slug}"),
            )
        )
        s.add(
            User(
                id=user_id,
                email=admin_email.lower(),
                full_name=f"Admin {slug}",
                password_hash=hash_password(admin_password, settings),
                status="ACTIVE",
                token_version=1,
            )
        )
        s.flush()
        set_tenant_context_sync(s, tenant_id)
        s.add(
            TenantMembership(
                id=uuid7(),
                tenant_id=tenant_id,
                user_id=user_id,
                role=Role.TENANT_ADMIN.value,
                status="ACTIVE",
            )
        )
    return tenant_id, user_id


# ---------------------------------------------------------------------------
# 1. PostgreSQL 0006 grants, immutability triggers, and sync/async RLS
# ---------------------------------------------------------------------------


def test_identity_tables_grants_rls_and_composite_fk_invariants(
    phase2_db: Engine,
    app_session_factory: sessionmaker[Session],
) -> None:
    """Verify voxguard_app has zero DELETE on identity tables and FORCE RLS blocks leaks."""
    identity_tables = ("users", "tenant_memberships", "refresh_tokens", "api_keys")

    with app_session_factory() as s, s.begin():
        for tbl in identity_tables:
            perms = s.execute(
                text(
                    "SELECT "
                    "has_table_privilege(current_user, :t, 'SELECT'), "
                    "has_table_privilege(current_user, :t, 'INSERT'), "
                    "has_table_privilege(current_user, :t, 'UPDATE'), "
                    "has_table_privilege(current_user, :t, 'DELETE')"
                ),
                {"t": tbl},
            ).one()
            assert tuple(perms) == (True, True, True, False)

            with pytest.raises(ProgrammingError), s.begin_nested():
                s.execute(text(f"DELETE FROM {tbl}"))

    settings = _phase2_settings()
    t_a, u_a = _seed_tenant_with_admin(
        app_session_factory,
        slug="db-alpha",
        admin_email="admin@db-alpha.test",
        admin_password="StrongPassword-Alpha-1!",
        settings=settings,
    )
    t_b, u_b = _seed_tenant_with_admin(
        app_session_factory,
        slug="db-beta",
        admin_email="admin@db-beta.test",
        admin_password="StrongPassword-Beta-1!",
        settings=settings,
    )

    # Missing tenant context fails closed on tenant_memberships, refresh_tokens, api_keys
    with app_session_factory() as s, s.begin():
        assert s.scalars(select(TenantMembership)).all() == []
        assert s.scalars(select(RefreshToken)).all() == []
        assert s.scalars(select(ApiKey)).all() == []

    # Composite FK + RLS prevents binding refresh_token in Tenant A to Tenant B's user
    with tenant_sync_session(app_session_factory, t_a) as s:
        assert [m.user_id for m in s.scalars(select(TenantMembership)).all()] == [u_a]
        with pytest.raises(IntegrityError), s.begin_nested():
            s.add(
                RefreshToken(
                    id=uuid7(),
                    tenant_id=t_a,
                    user_id=u_b,
                    family_id=uuid7(),
                    token_hash=_sha256("cross-tenant-user-token"),
                    expires_at=datetime.now(UTC) + timedelta(hours=1),
                )
            )
            s.flush()

        # Immutability trigger blocks changing membership tenant_id or user_id
        membership = s.scalar(select(TenantMembership).where(TenantMembership.user_id == u_a))
        assert membership is not None
        membership.tenant_id = t_b
        with pytest.raises(ProgrammingError), s.begin_nested():
            s.flush()
        s.rollback()


async def test_async_and_sync_rls_session_isolation_for_identity_tables(
    phase2_db: Engine,
    app_engine: Engine,
    app_session_factory: sessionmaker[Session],
) -> None:
    """Sync and async tenant helpers both enforce RLS isolation across identity tables."""
    settings = _phase2_settings()
    t_a, u_a = _seed_tenant_with_admin(
        app_session_factory,
        slug="rls-sync-a",
        admin_email="a@rls.test",
        admin_password="StrongPassword-A1!",
        settings=settings,
    )
    t_b, u_b = _seed_tenant_with_admin(
        app_session_factory,
        slug="rls-sync-b",
        admin_email="b@rls.test",
        admin_password="StrongPassword-B1!",
        settings=settings,
    )

    async_url = app_engine.url.set(drivername="postgresql+asyncpg")
    async_eng = build_async_engine(async_url)
    async_factory = build_async_session_factory(async_eng)
    try:
        async with tenant_async_session(async_factory, t_a) as s_a:
            rows_a = (await s_a.scalars(select(TenantMembership))).all()
            assert len(rows_a) == 1
            assert rows_a[0].user_id == u_a

        async with tenant_async_session(async_factory, t_b) as s_b:
            rows_b = (await s_b.scalars(select(TenantMembership))).all()
            assert len(rows_b) == 1
            assert rows_b[0].user_id == u_b
    finally:
        await async_eng.dispose()


# ---------------------------------------------------------------------------
# 2. HTTP authentication, token rotation, replay protection, and logout
# ---------------------------------------------------------------------------


async def test_login_invalid_credentials_refresh_rotation_replay_and_logout(
    api_client: tuple[
        httpx.AsyncClient, async_sessionmaker[AsyncSession], AsyncEngine, Settings
    ],
    app_session_factory: sessionmaker[Session],
) -> None:
    """Verify valid/invalid login, rotation chain, replay family revocation, and logout."""
    client, _, _, settings = api_client
    tenant_id, user_id = _seed_tenant_with_admin(
        app_session_factory,
        slug="acme",
        admin_email="Alice@Acme.Test",
        admin_password="VeryStrong-Password-123!",
        settings=settings,
    )

    # Missing auth returns 401 application/problem+json
    unauth = await client.get("/api/v1/auth/me")
    assert unauth.status_code == 401
    assert unauth.headers["content-type"].startswith("application/problem+json")

    # Wrong password and unknown email both fail cleanly with 401
    bad_pw = await client.post(
        "/api/v1/auth/login",
        json={"email": "alice@acme.test", "password": "wrong-password-123"},
    )
    assert bad_pw.status_code == 401

    unknown_email = await client.post(
        "/api/v1/auth/login",
        json={"email": "nobody@acme.test", "password": "VeryStrong-Password-123!"},
    )
    assert unknown_email.status_code == 401

    # Valid login (case-insensitive email)
    login_resp = await client.post(
        "/api/v1/auth/login",
        json={"email": "alice@acme.test", "password": "VeryStrong-Password-123!"},
    )
    assert login_resp.status_code == 200
    body = login_resp.json()
    assert body["token_type"] == "Bearer"
    assert body["principal"]["tenant_id"] == str(tenant_id)
    assert body["principal"]["user_id"] == str(user_id)
    assert body["principal"]["role"] == "TENANT_ADMIN"
    access_1 = body["access_token"]
    refresh_1 = body["refresh_token"]

    # Spoofed X-Tenant-ID or query ?tenant_id does NOT alter authenticated tenant context
    fake_tid = str(uuid7())
    me_resp = await client.get(
        f"/api/v1/auth/me?tenant_id={fake_tid}",
        headers={
            "Authorization": f"Bearer {access_1}",
            "X-Tenant-ID": fake_tid,
        },
    )
    assert me_resp.status_code == 200
    assert me_resp.json()["tenant_id"] == str(tenant_id)

    # Refresh token rotation: refresh_1 -> refresh_2
    rot_resp = await client.post(
        "/api/v1/auth/refresh",
        json={"refresh_token": refresh_1},
    )
    assert rot_resp.status_code == 200
    refresh_2 = rot_resp.json()["refresh_token"]
    access_2 = rot_resp.json()["access_token"]
    assert refresh_2 != refresh_1

    # Replaying rotated refresh_1 triggers 401 and revokes entire family (including refresh_2)
    replay_resp = await client.post(
        "/api/v1/auth/refresh",
        json={"refresh_token": refresh_1},
    )
    assert replay_resp.status_code == 401
    assert "refresh-token-reused" in replay_resp.json()["type"]

    after_replay = await client.post(
        "/api/v1/auth/refresh",
        json={"refresh_token": refresh_2},
    )
    assert after_replay.status_code == 401

    # Logout all_sessions bumps token_version, immediately invalidating existing access_2 JWT
    logout_resp = await client.post(
        "/api/v1/auth/logout",
        headers={"Authorization": f"Bearer {access_2}"},
        json={"all_sessions": True},
    )
    assert logout_resp.status_code == 200

    stale_me = await client.get(
        "/api/v1/auth/me",
        headers={"Authorization": f"Bearer {access_2}"},
    )
    assert stale_me.status_code == 401


async def test_malformed_and_expired_jwt_rejected_at_api_boundary(
    api_client: tuple[
        httpx.AsyncClient, async_sessionmaker[AsyncSession], AsyncEngine, Settings
    ],
    app_session_factory: sessionmaker[Session],
) -> None:
    """Expired and malformed JWTs are rejected with 401 even for an active user."""
    client, _, _, settings = api_client
    tenant_id, user_id = _seed_tenant_with_admin(
        app_session_factory,
        slug="jwt-check",
        admin_email="admin@jwt-check.test",
        admin_password="StrongPassword-JWT-1!",
        settings=settings,
    )

    expired_jwt, _, _ = issue_access_token(
        user_id=user_id,
        tenant_id=tenant_id,
        role=Role.TENANT_ADMIN,
        token_version=1,
        settings=settings,
        now=datetime.now(UTC) - timedelta(seconds=950),
    )

    r_exp = await client.get(
        "/api/v1/auth/me",
        headers={"Authorization": f"Bearer {expired_jwt}"},
    )
    assert r_exp.status_code == 401

    r_bad = await client.get(
        "/api/v1/auth/me",
        headers={"Authorization": "Bearer malformed.jwt.payload"},
    )
    assert r_bad.status_code == 401


# ---------------------------------------------------------------------------
# 3. RBAC matrix, privilege escalation, cross-tenant API isolation, API keys
# ---------------------------------------------------------------------------


async def test_rbac_enforcement_anti_escalation_and_cross_tenant_isolation(
    api_client: tuple[
        httpx.AsyncClient, async_sessionmaker[AsyncSession], AsyncEngine, Settings
    ],
    app_session_factory: sessionmaker[Session],
) -> None:
    """Verify RBAC boundaries across roles, API keys, and cross-tenant 404 isolation."""
    client, _, _, settings = api_client
    t_a, _ = _seed_tenant_with_admin(
        app_session_factory,
        slug="tenant-a",
        admin_email="admin-a@example.test",
        admin_password="AdminPassword-Alpha-1!",
        settings=settings,
    )
    t_b, _ = _seed_tenant_with_admin(
        app_session_factory,
        slug="tenant-b",
        admin_email="admin-b@example.test",
        admin_password="AdminPassword-Beta-1!",
        settings=settings,
    )

    login_a = await client.post(
        "/api/v1/auth/login",
        json={"email": "admin-a@example.test", "password": "AdminPassword-Alpha-1!"},
    )
    token_admin_a = login_a.json()["access_token"]

    login_b = await client.post(
        "/api/v1/auth/login",
        json={"email": "admin-b@example.test", "password": "AdminPassword-Beta-1!"},
    )
    token_admin_b = login_b.json()["access_token"]

    # Tenant A admin creates REVIEWER, AUDITOR, and READ_ONLY_OPERATOR in Tenant A
    created_users: dict[str, dict[str, object]] = {}
    for role in ("REVIEWER", "AUDITOR", "READ_ONLY_OPERATOR"):
        resp = await client.post(
            "/api/v1/auth/users",
            headers={"Authorization": f"Bearer {token_admin_a}"},
            json={
                "email": f"{role.lower()}@tenant-a.test",
                "full_name": f"{role} User",
                "password": f"Strong-{role}-Password-1!",
                "role": role,
            },
        )
        assert resp.status_code == 201
        created_users[role] = resp.json()
        assert created_users[role]["tenant_id"] == str(t_a)

    reviewer_user_id = str(created_users["REVIEWER"]["user_id"])

    # Tenant B admin CANNOT attach or hijack Tenant A's user email or modify Tenant A's user
    dup_resp = await client.post(
        "/api/v1/auth/users",
        headers={"Authorization": f"Bearer {token_admin_b}"},
        json={
            "email": "reviewer@tenant-a.test",
            "full_name": "Hijack Attempt",
            "password": "HijackPassword-123!",
            "role": "TENANT_ADMIN",
        },
    )
    assert dup_resp.status_code == 409

    # Cross-tenant PATCH on Tenant A user returns 404 (anti-enumeration), not 403/200
    cross_patch = await client.patch(
        f"/api/v1/auth/users/{reviewer_user_id}",
        headers={"Authorization": f"Bearer {token_admin_b}"},
        json={"role": "TENANT_ADMIN"},
    )
    assert cross_patch.status_code == 404

    # Tenant B admin lists users and sees only Tenant B's admin
    users_b = await client.get(
        "/api/v1/auth/users",
        headers={"Authorization": f"Bearer {token_admin_b}"},
    )
    assert users_b.status_code == 200
    assert len(users_b.json()["items"]) == 1
    assert users_b.json()["items"][0]["tenant_id"] == str(t_b)

    # Non-admin roles (REVIEWER, AUDITOR, READ_ONLY_OPERATOR) receive 403 on admin endpoints
    for role in ("REVIEWER", "AUDITOR", "READ_ONLY_OPERATOR"):
        r_login = await client.post(
            "/api/v1/auth/login",
            json={
                "email": f"{role.lower()}@tenant-a.test",
                "password": f"Strong-{role}-Password-1!",
            },
        )
        assert r_login.status_code == 200
        tok = r_login.json()["access_token"]

        assert (
            await client.get("/api/v1/auth/users", headers={"Authorization": f"Bearer {tok}"})
        ).status_code == 403
        assert (
            await client.patch(
                f"/api/v1/auth/users/{reviewer_user_id}",
                headers={"Authorization": f"Bearer {tok}"},
                json={"role": "TENANT_ADMIN"},
            )
        ).status_code == 403
        assert (
            await client.post(
                "/api/v1/auth/api-keys",
                headers={"Authorization": f"Bearer {tok}"},
                json={"name": "escalated-key", "role": "INGEST_SERVICE"},
            )
        ).status_code == 403

    # Tenant A admin creates and tests an INGEST_SERVICE API key
    key_resp = await client.post(
        "/api/v1/auth/api-keys",
        headers={"Authorization": f"Bearer {token_admin_a}"},
        json={"name": "prod-ingester", "role": "INGEST_SERVICE", "expires_in_days": 30},
    )
    assert key_resp.status_code == 201
    key_data = key_resp.json()
    raw_api_key = key_data["api_key"]
    key_id = key_data["id"]

    # Listing API keys never returns plaintext secret
    list_keys = await client.get(
        "/api/v1/auth/api-keys",
        headers={"Authorization": f"Bearer {token_admin_a}"},
    )
    assert list_keys.status_code == 200
    assert "api_key" not in list_keys.json()["items"][0]

    # X-API-Key authenticates /auth/me as INGEST_SERVICE for Tenant A, denied on /auth/users
    me_key = await client.get("/api/v1/auth/me", headers={"X-API-Key": raw_api_key})
    assert me_key.status_code == 200
    assert me_key.json()["principal_type"] == "API_KEY"
    assert me_key.json()["tenant_id"] == str(t_a)
    assert me_key.json()["role"] == "INGEST_SERVICE"

    denied_key = await client.get("/api/v1/auth/users", headers={"X-API-Key": raw_api_key})
    assert denied_key.status_code == 403

    # Cross-tenant API key revoke returns 404
    cross_revoke = await client.post(
        f"/api/v1/auth/api-keys/{key_id}/revoke",
        headers={"Authorization": f"Bearer {token_admin_b}"},
    )
    assert cross_revoke.status_code == 404

    # Same-tenant revoke immediately invalidates the API key
    revoke_ok = await client.post(
        f"/api/v1/auth/api-keys/{key_id}/revoke",
        headers={"Authorization": f"Bearer {token_admin_a}"},
    )
    assert revoke_ok.status_code == 200
    assert revoke_ok.json()["status"] == "REVOKED"

    after_revoke = await client.get("/api/v1/auth/me", headers={"X-API-Key": raw_api_key})
    assert after_revoke.status_code == 401


# ---------------------------------------------------------------------------
# 4. Concurrent multi-tenant requests & zero credential leakage in logs
# ---------------------------------------------------------------------------


async def test_concurrent_multi_tenant_requests_isolate_pooled_rls_contexts(
    api_client: tuple[
        httpx.AsyncClient, async_sessionmaker[AsyncSession], AsyncEngine, Settings
    ],
    app_session_factory: sessionmaker[Session],
) -> None:
    """Interleaved concurrent requests across Tenant A and Tenant B must never bleed."""
    client, _, _, settings = api_client
    t_a, _ = _seed_tenant_with_admin(
        app_session_factory,
        slug="conc-a",
        admin_email="admin@conc-a.test",
        admin_password="ConcPassword-Alpha-1!",
        settings=settings,
    )
    t_b, _ = _seed_tenant_with_admin(
        app_session_factory,
        slug="conc-b",
        admin_email="admin@conc-b.test",
        admin_password="ConcPassword-Beta-1!",
        settings=settings,
    )

    tok_a = (
        await client.post(
            "/api/v1/auth/login",
            json={"email": "admin@conc-a.test", "password": "ConcPassword-Alpha-1!"},
        )
    ).json()["access_token"]
    tok_b = (
        await client.post(
            "/api/v1/auth/login",
            json={"email": "admin@conc-b.test", "password": "ConcPassword-Beta-1!"},
        )
    ).json()["access_token"]

    async def _probe(token: str, expected_tid: uuid.UUID, expected_email: str) -> None:
        r_me, r_users = await asyncio.gather(
            client.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {token}"}),
            client.get("/api/v1/auth/users", headers={"Authorization": f"Bearer {token}"}),
        )
        assert r_me.status_code == 200
        assert r_me.json()["tenant_id"] == str(expected_tid)
        assert r_users.status_code == 200
        emails = [item["email"] for item in r_users.json()["items"]]
        assert emails == [expected_email]

    tasks = [
        _probe(tok_a, t_a, "admin@conc-a.test")
        if i % 2 == 0
        else _probe(tok_b, t_b, "admin@conc-b.test")
        for i in range(20)
    ]
    await asyncio.gather(*tasks)


async def test_concurrent_refresh_race_allows_at_most_one_rotation_and_revokes_family(
    api_client: tuple[
        httpx.AsyncClient, async_sessionmaker[AsyncSession], AsyncEngine, Settings
    ],
    app_session_factory: sessionmaker[Session],
) -> None:
    """Simultaneous /auth/refresh calls with the same token allow <=1 winner and revoke family."""
    client, _, _, settings = api_client
    _seed_tenant_with_admin(
        app_session_factory,
        slug="race-ref",
        admin_email="admin@race-ref.test",
        admin_password="RacePassword-Ref-123!",
        settings=settings,
    )
    login = await client.post(
        "/api/v1/auth/login",
        json={"email": "admin@race-ref.test", "password": "RacePassword-Ref-123!"},
    )
    rt_1 = login.json()["refresh_token"]

    r1, r2 = await asyncio.gather(
        client.post("/api/v1/auth/refresh", json={"refresh_token": rt_1}),
        client.post("/api/v1/auth/refresh", json={"refresh_token": rt_1}),
    )
    statuses = sorted([r1.status_code, r2.status_code])
    assert statuses == [200, 401]

    winner = r1 if r1.status_code == 200 else r2
    rt_2 = winner.json()["refresh_token"]
    # Because the losing concurrent attempt hit an already-rotated token, the family is revoked
    follow_up = await client.post("/api/v1/auth/refresh", json={"refresh_token": rt_2})
    assert follow_up.status_code == 401


async def test_no_credential_leakage_in_logs_or_validation_errors(
    api_client: tuple[
        httpx.AsyncClient, async_sessionmaker[AsyncSession], AsyncEngine, Settings
    ],
    app_session_factory: sessionmaker[Session],
) -> None:
    """Passwords, JWTs, refresh tokens, and API keys must never appear in logs or 422 errors."""
    client, _, _, settings = api_client
    secret_pw = "UniqueSecret-LogLeak-Test-99!"
    _seed_tenant_with_admin(
        app_session_factory,
        slug="log-safe",
        admin_email="admin@log-safe.test",
        admin_password=secret_pw,
        settings=settings,
    )

    # Validation error (invalid email) with password must not reflect password in HTTP body
    bad_val = await client.post(
        "/api/v1/auth/login",
        json={"email": "not-an-email", "password": secret_pw},
    )
    assert bad_val.status_code == 422
    assert secret_pw not in bad_val.text

    buf = io.StringIO()
    structlog.configure(
        processors=[
            structlog.processors.add_log_level,
            scrub_sensitive_fields,
            structlog.processors.JSONRenderer(),
        ],
        logger_factory=structlog.PrintLoggerFactory(file=buf),
        cache_logger_on_first_use=False,
    )

    login = await client.post(
        "/api/v1/auth/login",
        json={"email": "admin@log-safe.test", "password": secret_pw},
    )
    assert login.status_code == 200
    access_jwt = login.json()["access_token"]
    refresh_tok = login.json()["refresh_token"]

    rot = await client.post("/api/v1/auth/refresh", json={"refresh_token": refresh_tok})
    assert rot.status_code == 200
    # Replay to trigger security warning log
    await client.post("/api/v1/auth/refresh", json={"refresh_token": refresh_tok})

    key_resp = await client.post(
        "/api/v1/auth/api-keys",
        headers={"Authorization": f"Bearer {access_jwt}"},
        json={"name": "log-check-key", "role": "INGEST_SERVICE"},
    )
    assert key_resp.status_code == 201
    plaintext_key = key_resp.json()["api_key"]

    log_output = buf.getvalue()
    assert "auth_login_succeeded" in log_output
    assert "auth_refresh_replay_detected" in log_output
    assert secret_pw not in log_output
    assert access_jwt not in log_output
    assert refresh_tok not in log_output
    assert plaintext_key not in log_output
