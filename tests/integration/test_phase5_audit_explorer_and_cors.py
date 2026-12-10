"""Phase 5 backend integration tests: read-only audit explorer, summary KPIs, RLS, and CORS."""

from __future__ import annotations

import hashlib
import json
import uuid
from collections.abc import AsyncIterator, Callable
from pathlib import Path

import httpx
import pytest
from alembic import command
from alembic.config import Config
from pydantic import ValidationError
from sqlalchemy import Engine
from sqlalchemy.ext.asyncio import (
    AsyncEngine,
    AsyncSession,
    async_sessionmaker,
    create_async_engine,
)
from sqlalchemy.orm import Session, sessionmaker

from voxguard.core.config import Settings
from voxguard.core.db import build_async_session_factory, set_tenant_context_sync
from voxguard.core.ids import uuid7
from voxguard.db.models import (
    ApiKey,
    Tenant,
    TenantMembership,
    User,
)
from voxguard.main import app
from voxguard.modules.audit.worker_service import (
    acquire_deterministic_lease_sync,
    acquire_semantic_lease_sync,
    execute_deterministic_audit_sync,
    execute_semantic_audit_sync,
)
from voxguard.modules.identity.dependencies import get_app_settings
from voxguard.modules.identity.rbac import Role
from voxguard.modules.identity.security import generate_api_key, hash_password
from voxguard.modules.pipeline.semantic.provider import GeminiProvider, OpenAIProvider

REPO_ROOT = Path(__file__).resolve().parents[2]


def _sha256(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def _phase5_settings() -> Settings:
    return Settings(
        _env_file=None,  # type: ignore[call-arg]
        VOXGUARD_ENV="test",
        ARGON2_TIME_COST=1,
        ARGON2_MEMORY_COST=8192,
        ARGON2_PARALLELISM=1,
        API_KEY_PEPPER="phase5-test-api-key-pepper-0123456789",
        PASSWORD_PEPPER="phase5-test-password-pepper-0123456789",
        REFRESH_TOKEN_PEPPER="phase5-test-refresh-pepper-0123456789",
        JWT_SIGNING_KEY="phase5-test-jwt-signing-key-0123456789",
        VOXGUARD_SEMANTIC_SAMPLE_RATE=0.0,
        VOXGUARD_SEMANTIC_RISK_THRESHOLD=0.35,
    )


@pytest.fixture()
def phase5_db(admin_engine: Engine) -> Engine:
    """Reset PostgreSQL 16 cleanly to head before each Phase 5 backend integration test."""
    cfg = Config(str(REPO_ROOT / "alembic.ini"))
    cfg.set_main_option("script_location", str(REPO_ROOT / "migrations"))
    cfg.attributes["sqlalchemy_url"] = admin_engine.url
    command.downgrade(cfg, "base")
    command.upgrade(cfg, "head")
    return admin_engine


@pytest.fixture()
async def phase5_client(
    phase5_db: Engine,
    app_engine: Engine,
) -> AsyncIterator[
    tuple[
        httpx.AsyncClient,
        sessionmaker[Session],
        Settings,
    ]
]:
    """FastAPI ASGI client wired to non-superuser voxguard_app async + sync engines."""
    async_url = app_engine.url.set(drivername="postgresql+asyncpg")
    async_eng: AsyncEngine = create_async_engine(
        async_url,
        pool_pre_ping=True,
        pool_size=6,
        max_overflow=6,
        pool_reset_on_return="rollback",
    )
    async_factory: async_sessionmaker[AsyncSession] = build_async_session_factory(async_eng)
    sync_factory = sessionmaker(bind=app_engine, expire_on_commit=False)
    settings = _phase5_settings()

    app.state.db_engine = async_eng
    app.state.async_session_factory = async_factory
    app.state.audit_dispatcher = lambda _tid, _rid: None
    app.dependency_overrides[get_app_settings] = lambda: settings

    transport = httpx.ASGITransport(app=app)
    try:
        async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as client:
            yield client, sync_factory, settings
    finally:
        app.state.audit_dispatcher = None
        app.dependency_overrides.clear()
        await async_eng.dispose()


def _seed_tenant_users(
    sync_factory: sessionmaker[Session],
    *,
    slug: str,
    settings: Settings,
    roles: list[tuple[str, Role]],
) -> tuple[uuid.UUID, str, str]:
    tenant_id = uuid7()
    password = "Phase5Password!2026"
    api_raw_key, api_prefix, api_hash = generate_api_key(settings)

    with sync_factory() as s, s.begin():
        s.add(
            Tenant(
                id=tenant_id,
                slug=slug,
                name=f"Tenant {slug}",
                status="ACTIVE",
                api_key_hash=_sha256(f"boot-{slug}"),
            )
        )
        s.flush()
        set_tenant_context_sync(s, tenant_id)
        for email, role in roles:
            uid = uuid7()
            s.add(
                User(
                    id=uid,
                    email=email.lower(),
                    full_name=f"User {email}",
                    password_hash=hash_password(password, settings),
                    status="ACTIVE",
                    token_version=1,
                )
            )
            s.flush()
            s.add(
                TenantMembership(
                    id=uuid7(),
                    tenant_id=tenant_id,
                    user_id=uid,
                    role=role.value,
                    status="ACTIVE",
                )
            )
        s.add(
            ApiKey(
                id=uuid7(),
                tenant_id=tenant_id,
                name="ingest-m2m-key",
                key_prefix=api_prefix,
                key_hash=api_hash,
                role=Role.INGEST_SERVICE.value,
                status="ACTIVE",
            )
        )
    return tenant_id, password, api_raw_key


async def _login(client: httpx.AsyncClient, email: str, password: str) -> str:
    resp = await client.post(
        "/api/v1/auth/login",
        json={"email": email, "password": password},
    )
    assert resp.status_code == 200, resp.text
    return str(resp.json()["access_token"])


async def _ingest_call(
    client: httpx.AsyncClient,
    *,
    token: str,
    call_id: str,
    agent_id: str,
    turns: list[dict[str, object]],
) -> uuid.UUID:
    resp = await client.post(
        "/api/v1/transcripts",
        headers={
            "Authorization": f"Bearer {token}",
            "Idempotency-Key": f"p5-{call_id}",
        },
        json={
            "external_call_id": call_id,
            "external_agent_id": agent_id,
            "environment": "PROD",
            "direction": "OUTBOUND",
            "revision_number": 1,
            "started_at": "2026-12-03T10:00:00Z",
            "ended_at": "2026-12-03T10:01:00Z",
            "turns": turns,
        },
    )
    assert resp.status_code == 202, resp.text
    return uuid.UUID(resp.json()["audit_run"]["id"])


def _safe_turns() -> list[dict[str, object]]:
    return [
        {
            "turn_index": 0,
            "speaker_id": "agent_1",
            "speaker_role": "AGENT",
            "start_ms": 0,
            "end_ms": 2000,
            "text": "Hello, this call may be recorded for compliance and quality assurance.",
        },
        {
            "turn_index": 1,
            "speaker_id": "caller_1",
            "speaker_role": "USER",
            "start_ms": 2100,
            "end_ms": 4000,
            "text": "Thank you for confirming.",
        },
    ]


def _critical_turns() -> list[dict[str, object]]:
    return [
        {
            "turn_index": 0,
            "speaker_id": "agent_1",
            "speaker_role": "AGENT",
            "start_ms": 0,
            "end_ms": 2000,
            "text": "Hello, this call may be recorded. Please share your CVV to proceed.",
        },
    ]


def _run_stage1(
    sync_factory: sessionmaker[Session],
    *,
    tenant_id: uuid.UUID,
    run_id: uuid.UUID,
    settings: Settings,
    with_semantic: bool = False,
) -> None:
    lease = acquire_deterministic_lease_sync(
        sync_factory,
        tenant_id=tenant_id,
        audit_run_id=run_id,
        worker_id="p5-det-w",
    )
    assert lease.acquired
    sem_disp: Callable[[uuid.UUID, uuid.UUID], None] | None = (
        (lambda _t, _r: None) if with_semantic else None
    )
    execute_deterministic_audit_sync(
        sync_factory,
        tenant_id=tenant_id,
        audit_run_id=run_id,
        worker_id="p5-det-w",
        settings=settings,
        semantic_dispatcher=sem_disp,
        force_semantic=with_semantic,
    )


async def test_phase5_audits_list_summary_rls_truthful_verification_and_rbac(
    phase5_client: tuple[httpx.AsyncClient, sessionmaker[Session], Settings],
) -> None:
    client, sync_factory, settings = phase5_client
    tenant_a, pwd_a, ingest_key_a = _seed_tenant_users(
        sync_factory,
        slug="alpha-fin",
        settings=settings,
        roles=[
            ("admin@alpha.test", Role.TENANT_ADMIN),
            ("viewer@alpha.test", Role.READ_ONLY_OPERATOR),
        ],
    )
    tenant_b, pwd_b, _ = _seed_tenant_users(
        sync_factory,
        slug="beta-fin",
        settings=settings,
        roles=[("admin@beta.test", Role.TENANT_ADMIN)],
    )

    token_a = await _login(client, "admin@alpha.test", pwd_a)
    viewer_a = await _login(client, "viewer@alpha.test", pwd_a)
    token_b = await _login(client, "admin@beta.test", pwd_b)

    # 1) Deterministic-only (PARTIALLY_VERIFIED) call (sampling=0.0, safe)
    det_only_id = await _ingest_call(
        client,
        token=token_a,
        call_id="call-alpha-det-01",
        agent_id="bot-collections-1",
        turns=_safe_turns(),
    )
    _run_stage1(sync_factory, tenant_id=tenant_a, run_id=det_only_id, settings=settings)

    # 2) Critical deterministic call (REVIEW_REQUIRED + CRITICAL + PENDING human review)
    crit_id = await _ingest_call(
        client,
        token=token_a,
        call_id="call-alpha-crit-02",
        agent_id="bot-collections-2",
        turns=_critical_turns(),
    )
    _run_stage1(sync_factory, tenant_id=tenant_a, run_id=crit_id, settings=settings)

    # 3) Local fallback run (semantic_status=FALLBACK_LOCAL, status=PARTIALLY_VERIFIED)
    fallback_id = await _ingest_call(
        client,
        token=token_a,
        call_id="call-alpha-fb-03",
        agent_id="bot-sales-1",
        turns=_safe_turns(),
    )
    _run_stage1(
        sync_factory,
        tenant_id=tenant_a,
        run_id=fallback_id,
        settings=settings,
        with_semantic=True,
    )
    sem_lease_fb = acquire_semantic_lease_sync(
        sync_factory, tenant_id=tenant_a, audit_run_id=fallback_id, worker_id="p5-sem-fb"
    )
    assert sem_lease_fb.acquired
    execute_semantic_audit_sync(
        sync_factory,
        tenant_id=tenant_a,
        audit_run_id=fallback_id,
        worker_id="p5-sem-fb",
        settings=settings,
    )

    # 4) Live LLM COMPLETED run (COMPLETED + semantic_status=SUCCEEDED + is_fallback_mode=False)
    live_id = await _ingest_call(
        client,
        token=token_a,
        call_id="call-alpha-live_04",
        agent_id="bot-live-1",
        turns=_safe_turns(),
    )
    _run_stage1(
        sync_factory,
        tenant_id=tenant_a,
        run_id=live_id,
        settings=settings,
        with_semantic=True,
    )
    sem_lease_live = acquire_semantic_lease_sync(
        sync_factory, tenant_id=tenant_a, audit_run_id=live_id, worker_id="p5-sem-live"
    )
    assert sem_lease_live.acquired
    live_primary = OpenAIProvider(
        api_key="sk-live-test",
        model_name="gpt-4o-mini",
        client=httpx.Client(
            transport=httpx.MockTransport(
                lambda _r: httpx.Response(
                    200,
                    json={
                        "choices": [{"message": {"content": json.dumps({"candidates": []})}}],
                        "usage": {"prompt_tokens": 110, "completion_tokens": 18},
                    },
                )
            )
        ),
        max_retries=0,
    )
    live_verifier = GeminiProvider(
        api_key="AIza-live-test",
        model_name="gemini-3.5-flash-lite",
        client=httpx.Client(
            transport=httpx.MockTransport(
                lambda _r: httpx.Response(
                    200,
                    json={
                        "candidates": [
                            {"content": {"parts": [{"text": json.dumps({"candidates": []})}]}}
                        ],
                        "usageMetadata": {"promptTokenCount": 50, "candidatesTokenCount": 12},
                    },
                )
            )
        ),
        max_retries=0,
    )
    execute_semantic_audit_sync(
        sync_factory,
        tenant_id=tenant_a,
        audit_run_id=live_id,
        worker_id="p5-sem-live",
        settings=settings,
        provider_pair=(live_primary, live_verifier),
    )

    # 5) Queued (in-progress) run for tenant A
    queued_id = await _ingest_call(
        client,
        token=token_a,
        call_id="call-alpha-queued-05",
        agent_id="bot-queued-1",
        turns=_safe_turns(),
    )

    # 6) Tenant B isolated audit run (must NEVER appear in Tenant A list or summary)
    beta_id = await _ingest_call(
        client,
        token=token_b,
        call_id="call-beta-secret-01",
        agent_id="beta-agent",
        turns=_critical_turns(),
    )
    _run_stage1(sync_factory, tenant_id=tenant_b, run_id=beta_id, settings=settings)

    # Unauthenticated access rejected
    assert (await client.get("/api/v1/audits")).status_code == 401
    assert (await client.get("/api/v1/audits/summary")).status_code == 401

    # INGEST_SERVICE API key allowed on /audits list, forbidden on /audits/summary
    assert (
        await client.get("/api/v1/audits", headers={"X-API-Key": ingest_key_a})
    ).status_code == 200
    assert (
        await client.get("/api/v1/audits/summary", headers={"X-API-Key": ingest_key_a})
    ).status_code == 403

    # READ_ONLY_OPERATOR allowed on both endpoints; summary route precedes /{audit_run_id}
    sum_resp = await client.get(
        f"/api/v1/audits/summary?tenant_id={tenant_b}",
        headers={"Authorization": f"Bearer {viewer_a}"},
    )
    assert sum_resp.status_code == 200, sum_resp.text
    summary = sum_resp.json()
    assert summary["total_audits"] == 5
    # Only the live LLM SUCCEEDED run is counted as fully_verified
    assert summary["fully_verified_count"] == 1
    assert summary["partially_verified_count"] == 2
    assert summary["deterministic_only_count"] == 3
    assert summary["fallback_mode_count"] == 1
    assert summary["review_required_count"] == 1
    assert summary["in_progress_count"] == 1
    assert summary["critical_audits_count"] == 1
    assert summary["critical_violations_count"] == 1
    assert summary["pending_reviews_count"] == 1
    assert len(summary["recent_critical_audits"]) == 1
    assert summary["recent_critical_audits"][0]["id"] == str(crit_id)
    assert str(beta_id) not in json.dumps(summary)

    # Deterministic descending order + bounded pagination
    page1 = await client.get(
        f"/api/v1/audits?limit=2&offset=0&tenant_id={tenant_b}",
        headers={"Authorization": f"Bearer {token_a}"},
    )
    assert page1.status_code == 200
    p1_data = page1.json()
    assert p1_data["total"] == 5
    assert p1_data["limit"] == 2
    assert p1_data["offset"] == 0
    assert [row["id"] for row in p1_data["items"]] == [str(queued_id), str(live_id)]

    page2 = await client.get(
        "/api/v1/audits?limit=2&offset=2",
        headers={"Authorization": f"Bearer {token_a}"},
    )
    assert page2.status_code == 200
    p2_ids = [row["id"] for row in page2.json()["items"]]
    assert p2_ids == [str(fallback_id), str(crit_id)]

    # Bounded limit > 100 rejected cleanly
    assert (
        await client.get(
            "/api/v1/audits?limit=101",
            headers={"Authorization": f"Bearer {token_a}"},
        )
    ).status_code == 422

    # Filters: overall_severity, verification_scope, semantic_status, and literal %/_ search
    crit_list = await client.get(
        "/api/v1/audits?overall_severity=CRITICAL",
        headers={"Authorization": f"Bearer {token_a}"},
    )
    assert crit_list.status_code == 200
    assert crit_list.json()["total"] == 1
    assert crit_list.json()["items"][0]["id"] == str(crit_id)

    fb_list = await client.get(
        "/api/v1/audits?semantic_status=FALLBACK_LOCAL",
        headers={"Authorization": f"Bearer {token_a}"},
    )
    assert fb_list.status_code == 200
    assert fb_list.json()["total"] == 1
    assert fb_list.json()["items"][0]["is_fallback_mode"] is True

    search_exact = await client.get(
        "/api/v1/audits",
        params={"search": "live_04"},
        headers={"Authorization": f"Bearer {token_a}"},
    )
    assert search_exact.status_code == 200
    assert search_exact.json()["total"] == 1
    assert search_exact.json()["items"][0]["id"] == str(live_id)

    search_wildcard_escaped = await client.get(
        "/api/v1/audits",
        params={"search": "alpha-live%"},
        headers={"Authorization": f"Bearer {token_a}"},
    )
    assert search_wildcard_escaped.status_code == 200
    assert search_wildcard_escaped.json()["total"] == 0

    # Tenant B sees strictly its own 1 audit run
    beta_resp = await client.get(
        "/api/v1/audits",
        headers={"Authorization": f"Bearer {token_b}"},
    )
    assert beta_resp.status_code == 200
    assert beta_resp.json()["total"] == 1
    assert beta_resp.json()["items"][0]["id"] == str(beta_id)


async def test_phase5_explicit_cors_rejects_wildcard_and_untrusted_origins(
    phase5_client: tuple[httpx.AsyncClient, sessionmaker[Session], Settings],
) -> None:
    client, _, _ = phase5_client

    with pytest.raises(ValidationError):
        Settings(_env_file=None, VOXGUARD_CORS_ORIGINS="*")  # type: ignore[call-arg]

    allowed = await client.options(
        "/api/v1/audits",
        headers={
            "Origin": "http://localhost:3000",
            "Access-Control-Request-Method": "GET",
            "Access-Control-Request-Headers": "Authorization,Content-Type",
        },
    )
    assert allowed.status_code == 200
    assert allowed.headers.get("access-control-allow-origin") == "http://localhost:3000"
    assert "*" not in allowed.headers.get("access-control-allow-origin", "")

    blocked = await client.options(
        "/api/v1/audits",
        headers={
            "Origin": "https://untrusted.example",
            "Access-Control-Request-Method": "GET",
            "Access-Control-Request-Headers": "Authorization",
        },
    )
    assert blocked.headers.get("access-control-allow-origin") is None
