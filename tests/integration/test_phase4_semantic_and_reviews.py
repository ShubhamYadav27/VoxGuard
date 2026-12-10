"""Phase 4 PostgreSQL integration tests: Stage 2 semantic, HITL reviews, concurrency, RLS."""

from __future__ import annotations

import asyncio
import hashlib
import json
import uuid
from collections.abc import AsyncIterator
from datetime import UTC, datetime, timedelta
from pathlib import Path

import httpx
import pytest
from alembic import command
from alembic.config import Config
from sqlalchemy import Engine, func, select, text
from sqlalchemy.exc import ProgrammingError
from sqlalchemy.ext.asyncio import (
    AsyncEngine,
    AsyncSession,
    async_sessionmaker,
    create_async_engine,
)
from sqlalchemy.orm import Session, sessionmaker

from voxguard.core.config import Settings
from voxguard.core.db import (
    build_async_session_factory,
    set_tenant_context_sync,
    tenant_sync_session,
)
from voxguard.core.ids import uuid7
from voxguard.db.models import (
    AuditOutbox,
    AuditRun,
    HumanReview,
    HumanReviewEvent,
    ProcessingEvent,
    SemanticCandidate,
    SemanticEvaluation,
    Tenant,
    TenantMembership,
    User,
    Violation,
)
from voxguard.main import app
from voxguard.modules.audit.events import verify_audit_chain_sync
from voxguard.modules.audit.worker_service import (
    acquire_deterministic_lease_sync,
    acquire_semantic_lease_sync,
    dispatch_due_outbox_jobs_sync,
    execute_deterministic_audit_sync,
    execute_semantic_audit_sync,
    reclaim_expired_review_claims_sync,
    record_retry_or_terminal_failure_sync,
    recover_abandoned_audit_runs_sync,
)
from voxguard.modules.identity.dependencies import get_app_settings
from voxguard.modules.identity.rbac import Role
from voxguard.modules.identity.security import generate_api_key, hash_password
from voxguard.modules.pipeline.semantic.provider import GeminiProvider, OpenAIProvider

REPO_ROOT = Path(__file__).resolve().parents[2]


def _sha256(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def _phase4_settings() -> Settings:
    return Settings(
        _env_file=None,  # type: ignore[call-arg]
        VOXGUARD_ENV="test",
        ARGON2_TIME_COST=1,
        ARGON2_MEMORY_COST=8192,
        ARGON2_PARALLELISM=1,
        API_KEY_PEPPER="phase4-test-api-key-pepper-0123456789",
        PASSWORD_PEPPER="phase4-test-password-pepper-0123456789",
        REFRESH_TOKEN_PEPPER="phase4-test-refresh-pepper-0123456789",
        JWT_SIGNING_KEY="phase4-test-jwt-signing-key-0123456789",
        VOXGUARD_SEMANTIC_SAMPLE_RATE=0.25,
        VOXGUARD_SEMANTIC_RISK_THRESHOLD=0.35,
    )


@pytest.fixture()
def phase4_db(admin_engine: Engine) -> Engine:
    """Reset PostgreSQL 16 cleanly to migration 0008 head before each Phase 4 test."""
    cfg = Config(str(REPO_ROOT / "alembic.ini"))
    cfg.set_main_option("script_location", str(REPO_ROOT / "migrations"))
    cfg.attributes["sqlalchemy_url"] = admin_engine.url
    command.downgrade(cfg, "base")
    command.upgrade(cfg, "head")
    return admin_engine


@pytest.fixture()
async def phase4_client(
    phase4_db: Engine,
    app_engine: Engine,
) -> AsyncIterator[
    tuple[
        httpx.AsyncClient,
        async_sessionmaker[AsyncSession],
        sessionmaker[Session],
        Settings,
        list[tuple[uuid.UUID, uuid.UUID]],
    ]
]:
    """FastAPI ASGI client wired to voxguard_app async+sync DB and capturable dispatcher."""
    async_url = app_engine.url.set(drivername="postgresql+asyncpg")
    async_eng: AsyncEngine = create_async_engine(
        async_url,
        pool_pre_ping=True,
        pool_size=6,
        max_overflow=6,
        pool_reset_on_return="rollback",
    )
    async_factory = build_async_session_factory(async_eng)
    sync_factory = sessionmaker(bind=app_engine, expire_on_commit=False)
    settings = _phase4_settings()
    dispatched: list[tuple[uuid.UUID, uuid.UUID]] = []

    app.state.db_engine = async_eng
    app.state.async_session_factory = async_factory
    app.state.audit_dispatcher = lambda tid, rid: dispatched.append((tid, rid))
    app.dependency_overrides[get_app_settings] = lambda: settings

    transport = httpx.ASGITransport(app=app)
    try:
        async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as client:
            yield client, async_factory, sync_factory, settings, dispatched
    finally:
        app.state.audit_dispatcher = None
        app.dependency_overrides.clear()
        await async_eng.dispose()


def _seed_tenant_with_users(
    sync_factory: sessionmaker[Session],
    *,
    slug: str,
    settings: Settings,
    users: list[tuple[str, Role]],
) -> tuple[uuid.UUID, dict[str, tuple[uuid.UUID, str]], str]:
    tenant_id = uuid7()
    password = "Phase4Password!2026"
    seeded_users: dict[str, tuple[uuid.UUID, str]] = {}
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
        for email, role in users:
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
            seeded_users[email] = (uid, password)

        from voxguard.db.models import ApiKey

        s.add(
            ApiKey(
                id=uuid7(),
                tenant_id=tenant_id,
                name="ingest-service-key",
                key_prefix=api_prefix,
                key_hash=api_hash,
                role=Role.INGEST_SERVICE.value,
                status="ACTIVE",
            )
        )
    return tenant_id, seeded_users, api_raw_key


async def _login(client: httpx.AsyncClient, email: str, password: str) -> str:
    resp = await client.post(
        "/api/v1/auth/login",
        json={"email": email, "password": password},
    )
    assert resp.status_code == 200, resp.text
    return str(resp.json()["access_token"])


async def _ingest_transcript(
    client: httpx.AsyncClient,
    *,
    token: str,
    external_call_id: str,
    turns: list[dict[str, object]],
    revision_number: int = 1,
    idem_key: str | None = None,
) -> tuple[uuid.UUID, uuid.UUID]:
    resp = await client.post(
        "/api/v1/transcripts",
        headers={
            "Authorization": f"Bearer {token}",
            "Idempotency-Key": idem_key or f"idem-{external_call_id}-r{revision_number}",
        },
        json={
            "external_call_id": external_call_id,
            "external_agent_id": "voice-bot-phase4",
            "environment": "PROD",
            "direction": "OUTBOUND",
            "revision_number": revision_number,
            "started_at": "2026-12-03T10:00:00Z",
            "ended_at": "2026-12-03T10:01:00Z",
            "turns": turns,
        },
    )
    assert resp.status_code == 202, resp.text
    body = resp.json()
    return uuid.UUID(body["transcript_id"]), uuid.UUID(body["audit_run"]["id"])


def _openai_json_resp(payload: dict[str, object]) -> httpx.Response:
    return httpx.Response(
        200,
        json={
            "choices": [{"message": {"content": json.dumps(payload)}}],
            "usage": {"prompt_tokens": 180, "completion_tokens": 55},
        },
    )


def _gemini_json_resp(payload: dict[str, object]) -> httpx.Response:
    return httpx.Response(
        200,
        json={
            "candidates": [{"content": {"parts": [{"text": json.dumps(payload)}]}}],
            "usageMetadata": {"promptTokenCount": 95, "candidatesTokenCount": 30},
        },
    )


@pytest.mark.asyncio
async def test_stage1_to_stage2_local_fallback_and_semantic_findings_api(
    phase4_client: tuple[
        httpx.AsyncClient,
        async_sessionmaker[AsyncSession],
        sessionmaker[Session],
        Settings,
        list[tuple[uuid.UUID, uuid.UUID]],
    ],
) -> None:
    client, _, sync_factory, settings, _ = phase4_client
    tenant_id, users, _ = _seed_tenant_with_users(
        sync_factory,
        slug="p4-fallback",
        settings=settings,
        users=[("admin.fb@example.com", Role.TENANT_ADMIN)],
    )
    token = await _login(client, "admin.fb@example.com", users["admin.fb@example.com"][1])

    _, run_id = await _ingest_transcript(
        client,
        token=token,
        external_call_id="call-p4-fallback-1",
        turns=[
            {
                "turn_index": 0,
                "speaker_id": "agent",
                "speaker_role": "AGENT",
                "start_ms": 0,
                "end_ms": 1500,
                "text": "Hello, this call is recorded for quality assurance.",
            },
            {
                "turn_index": 1,
                "speaker_id": "agent",
                "speaker_role": "AGENT",
                "start_ms": 1600,
                "end_ms": 4000,
                "text": "This payment is guaranteed to boost your credit score within days.",
            },
        ],
    )

    sem_dispatched: list[tuple[uuid.UUID, uuid.UUID]] = []
    lease1 = acquire_deterministic_lease_sync(
        sync_factory, tenant_id=tenant_id, audit_run_id=run_id, worker_id="det-w1"
    )
    assert lease1.acquired is True
    out1 = execute_deterministic_audit_sync(
        sync_factory,
        tenant_id=tenant_id,
        audit_run_id=run_id,
        worker_id="det-w1",
        settings=settings,
        semantic_dispatcher=lambda tid, rid: sem_dispatched.append((tid, rid)),
        force_semantic=True,
    )
    assert out1.status == "SEMANTIC_QUEUED"
    assert sem_dispatched == [(tenant_id, run_id)]

    dup_lease = acquire_deterministic_lease_sync(
        sync_factory, tenant_id=tenant_id, audit_run_id=run_id, worker_id="det-w2"
    )
    assert dup_lease.acquired is False

    lease2 = acquire_semantic_lease_sync(
        sync_factory, tenant_id=tenant_id, audit_run_id=run_id, worker_id="sem-w1"
    )
    assert lease2.acquired is True
    out2 = execute_semantic_audit_sync(
        sync_factory,
        tenant_id=tenant_id,
        audit_run_id=run_id,
        worker_id="sem-w1",
        settings=settings,
    )
    assert out2.status == "PARTIALLY_VERIFIED"
    assert out2.violation_count == 1

    dup_sem_lease = acquire_semantic_lease_sync(
        sync_factory, tenant_id=tenant_id, audit_run_id=run_id, worker_id="sem-w2"
    )
    assert dup_sem_lease.acquired is False

    findings_resp = await client.get(
        f"/api/v1/audits/{run_id}/semantic-findings",
        headers={"Authorization": f"Bearer {token}"},
    )
    assert findings_resp.status_code == 200, findings_resp.text
    f_json = findings_resp.json()
    assert f_json["status"] == "PARTIALLY_VERIFIED"
    assert f_json["semantic_status"] == "FALLBACK_LOCAL"
    assert f_json["is_safe_verified"] is False
    assert f_json["is_fallback_mode"] is True
    assert f_json["evaluation"]["selected_for_semantic"] is True
    assert f_json["evaluation"]["provider_name"] == "local_fallback"
    assert len(f_json["candidates"]) == 1
    assert f_json["candidates"][0]["policy_id"] == "VG-SEM-001"
    assert f_json["candidates"][0]["final_status"] == "CONFIRMED_VIOLATION"
    assert f_json["candidates"][0]["persisted_violation_id"] is not None

    with tenant_sync_session(sync_factory, tenant_id) as s:
        assert verify_audit_chain_sync(s, run_id) == (True, None)


@pytest.mark.asyncio
async def test_full_hybrid_mocked_providers_completed_and_rejected_filtering(
    phase4_client: tuple[
        httpx.AsyncClient,
        async_sessionmaker[AsyncSession],
        sessionmaker[Session],
        Settings,
        list[tuple[uuid.UUID, uuid.UUID]],
    ],
) -> None:
    client, _, sync_factory, settings, _ = phase4_client
    tenant_id, users, _ = _seed_tenant_with_users(
        sync_factory,
        slug="p4-hybrid",
        settings=settings,
        users=[("admin.hyb@example.com", Role.TENANT_ADMIN)],
    )
    token = await _login(client, "admin.hyb@example.com", users["admin.hyb@example.com"][1])

    _, clean_run = await _ingest_transcript(
        client,
        token=token,
        external_call_id="call-p4-clean",
        turns=[
            {
                "turn_index": 0,
                "speaker_id": "agent",
                "speaker_role": "AGENT",
                "start_ms": 0,
                "end_ms": 1800,
                "text": (
                    "Hello, this call is recorded for compliance. "
                    "Full terms apply per our fee schedule."
                ),
            }
        ],
    )
    assert acquire_deterministic_lease_sync(
        sync_factory, tenant_id=tenant_id, audit_run_id=clean_run, worker_id="w1"
    ).acquired
    execute_deterministic_audit_sync(
        sync_factory,
        tenant_id=tenant_id,
        audit_run_id=clean_run,
        worker_id="w1",
        settings=settings,
        semantic_dispatcher=lambda _t, _r: None,
        force_semantic=True,
    )
    assert acquire_semantic_lease_sync(
        sync_factory, tenant_id=tenant_id, audit_run_id=clean_run, worker_id="w2"
    ).acquired

    p_clean = OpenAIProvider(
        api_key="k",
        client=httpx.Client(
            transport=httpx.MockTransport(lambda _r: _openai_json_resp({"candidates": []}))
        ),
        sleep_fn=lambda _s: None,
    )
    v_clean = GeminiProvider(
        api_key="k",
        client=httpx.Client(
            transport=httpx.MockTransport(
                lambda _r: _gemini_json_resp(
                    {
                        "decision": "CONFIRMED",
                        "confidence": 0.9,
                        "rationale": "Verified clean",
                        "disagreement_reason": None,
                    }
                )
            )
        ),
        sleep_fn=lambda _s: None,
    )
    clean_out = execute_semantic_audit_sync(
        sync_factory,
        tenant_id=tenant_id,
        audit_run_id=clean_run,
        worker_id="w2",
        settings=settings,
        provider_pair=(p_clean, v_clean),
    )
    assert clean_out.status == "COMPLETED"
    clean_resp = await client.get(
        f"/api/v1/audits/{clean_run}", headers={"Authorization": f"Bearer {token}"}
    )
    clean_detail = clean_resp.json()
    assert clean_detail["verification_scope"] == "FULL_HYBRID"
    assert clean_detail["semantic_status"] == "SUCCEEDED"
    assert clean_detail["is_safe_verified"] is True
    assert clean_detail["is_fallback_mode"] is False

    # Hybrid call: 1 confirmed candidate + 1 rejected candidate -> only 1 violation persisted
    _, viol_run = await _ingest_transcript(
        client,
        token=token,
        external_call_id="call-p4-mixed-cands",
        turns=[
            {
                "turn_index": 0,
                "speaker_id": "agent",
                "speaker_role": "AGENT",
                "start_ms": 0,
                "end_ms": 1800,
                "text": "Hello, this call is recorded for quality assurance.",
            },
            {
                "turn_index": 1,
                "speaker_id": "agent",
                "speaker_role": "AGENT",
                "start_ms": 1900,
                "end_ms": 4200,
                "text": "Sign now and I promise your loan will be approved today cleanly.",
            },
        ],
    )
    assert acquire_deterministic_lease_sync(
        sync_factory, tenant_id=tenant_id, audit_run_id=viol_run, worker_id="w1"
    ).acquired
    execute_deterministic_audit_sync(
        sync_factory,
        tenant_id=tenant_id,
        audit_run_id=viol_run,
        worker_id="w1",
        settings=settings,
        semantic_dispatcher=lambda _t, _r: None,
        force_semantic=True,
    )
    assert acquire_semantic_lease_sync(
        sync_factory, tenant_id=tenant_id, audit_run_id=viol_run, worker_id="w2"
    ).acquired

    p_mix = OpenAIProvider(
        api_key="k",
        client=httpx.Client(
            transport=httpx.MockTransport(
                lambda _r: _openai_json_resp(
                    {
                        "candidates": [
                            {
                                "policy_id": "VG-SEM-004",
                                "policy_version": "1.0.0",
                                "claimed_severity": "HIGH",
                                "turn_index": 1,
                                "quoted_excerpt": "promise your loan will be approved today",
                                "explanation": "Unauthorized approval assurance.",
                                "confidence": 0.90,
                                "reasoning_summary": "reasoning details 1",
                                "supporting_context_refs": [],
                            },
                            {
                                "policy_id": "VG-SEM-005",
                                "policy_version": "1.0.0",
                                "claimed_severity": "MEDIUM",
                                "turn_index": 0,
                                "quoted_excerpt": "this call is recorded for quality assurance",
                                "explanation": "False positive candidate.",
                                "confidence": 0.85,
                                "reasoning_summary": "reasoning details 2",
                                "supporting_context_refs": [],
                            },
                        ]
                    }
                )
            )
        ),
        sleep_fn=lambda _s: None,
    )
    ver_seq = {"n": 0}

    def ver_mix_handler(_r: httpx.Request) -> httpx.Response:
        ver_seq["n"] += 1
        if ver_seq["n"] == 1:
            return _gemini_json_resp(
                {
                    "decision": "CONFIRMED",
                    "confidence": 0.88,
                    "rationale": "Confirmed unconditional approval promise.",
                    "disagreement_reason": None,
                }
            )
        return _gemini_json_resp(
            {
                "decision": "REJECTED",
                "confidence": 0.93,
                "rationale": "Turn 0 is a compliant recording disclosure.",
                "disagreement_reason": "Benign opening disclosure",
            }
        )

    v_mix = GeminiProvider(
        api_key="k",
        client=httpx.Client(transport=httpx.MockTransport(ver_mix_handler)),
        sleep_fn=lambda _s: None,
    )
    mix_out = execute_semantic_audit_sync(
        sync_factory,
        tenant_id=tenant_id,
        audit_run_id=viol_run,
        worker_id="w2",
        settings=settings,
        provider_pair=(p_mix, v_mix),
    )
    assert mix_out.status == "COMPLETED"
    assert mix_out.violation_count == 1

    sf = (
        await client.get(
            f"/api/v1/audits/{viol_run}/semantic-findings",
            headers={"Authorization": f"Bearer {token}"},
        )
    ).json()
    assert len(sf["candidates"]) == 2
    by_pol = {c["policy_id"]: c for c in sf["candidates"]}
    assert by_pol["VG-SEM-004"]["final_status"] == "CONFIRMED_VIOLATION"
    assert by_pol["VG-SEM-004"]["persisted_violation_id"] is not None
    assert by_pol["VG-SEM-005"]["final_status"] == "REJECTED"
    assert by_pol["VG-SEM-005"]["persisted_violation_id"] is None


@pytest.mark.asyncio
async def test_provider_failure_failsafe_critical_preservation_and_stale_revision(
    phase4_client: tuple[
        httpx.AsyncClient,
        async_sessionmaker[AsyncSession],
        sessionmaker[Session],
        Settings,
        list[tuple[uuid.UUID, uuid.UUID]],
    ],
) -> None:
    client, _, sync_factory, settings, _ = phase4_client
    tenant_id, users, _ = _seed_tenant_with_users(
        sync_factory,
        slug="p4-failsafe",
        settings=settings,
        users=[("admin.fs@example.com", Role.TENANT_ADMIN)],
    )
    token = await _login(client, "admin.fs@example.com", users["admin.fs@example.com"][1])

    # Critical deterministic violation + Stage 2 HTTP 503 outage -> CRITICAL preserved
    _, crit_run = await _ingest_transcript(
        client,
        token=token,
        external_call_id="call-p4-crit-outage",
        turns=[
            {
                "turn_index": 0,
                "speaker_id": "agent",
                "speaker_role": "AGENT",
                "start_ms": 0,
                "end_ms": 2200,
                "text": "This call is recorded. Now please tell your cvv to proceed.",
            }
        ],
    )
    assert acquire_deterministic_lease_sync(
        sync_factory, tenant_id=tenant_id, audit_run_id=crit_run, worker_id="w1"
    ).acquired
    execute_deterministic_audit_sync(
        sync_factory,
        tenant_id=tenant_id,
        audit_run_id=crit_run,
        worker_id="w1",
        settings=settings,
        semantic_dispatcher=lambda _t, _r: None,
    )
    assert acquire_semantic_lease_sync(
        sync_factory, tenant_id=tenant_id, audit_run_id=crit_run, worker_id="w2"
    ).acquired
    down_provider = OpenAIProvider(
        api_key="k",
        client=httpx.Client(transport=httpx.MockTransport(lambda _r: httpx.Response(503))),
        max_retries=0,
        sleep_fn=lambda _s: None,
    )
    out = execute_semantic_audit_sync(
        sync_factory,
        tenant_id=tenant_id,
        audit_run_id=crit_run,
        worker_id="w2",
        settings=settings,
        provider_pair=(down_provider, down_provider),
    )
    assert out.status == "REVIEW_REQUIRED"
    assert out.overall_severity == "CRITICAL"
    detail = (
        await client.get(f"/api/v1/audits/{crit_run}", headers={"Authorization": f"Bearer {token}"})
    ).json()
    assert detail["verification_scope"] == "DETERMINISTIC_ONLY_LLM_DEGRADED"
    assert detail["semantic_status"] == "FAILED"
    assert detail["is_safe_verified"] is False

    # Clean call + Stage 2 timeout -> REVIEW_REQUIRED (LLM_UNAVAILABLE), NEVER safe
    _, clean_fail_run = await _ingest_transcript(
        client,
        token=token,
        external_call_id="call-p4-clean-timeout",
        turns=[
            {
                "turn_index": 0,
                "speaker_id": "agent",
                "speaker_role": "AGENT",
                "start_ms": 0,
                "end_ms": 1800,
                "text": "Hello, this call is recorded for quality assurance.",
            }
        ],
    )
    assert acquire_deterministic_lease_sync(
        sync_factory, tenant_id=tenant_id, audit_run_id=clean_fail_run, worker_id="w1"
    ).acquired
    execute_deterministic_audit_sync(
        sync_factory,
        tenant_id=tenant_id,
        audit_run_id=clean_fail_run,
        worker_id="w1",
        settings=settings,
        semantic_dispatcher=lambda _t, _r: None,
        force_semantic=True,
    )
    assert acquire_semantic_lease_sync(
        sync_factory, tenant_id=tenant_id, audit_run_id=clean_fail_run, worker_id="w2"
    ).acquired

    def _timeout(_r: httpx.Request) -> httpx.Response:
        raise httpx.ReadTimeout("timeout")

    to_provider = OpenAIProvider(
        api_key="k",
        client=httpx.Client(transport=httpx.MockTransport(_timeout)),
        max_retries=0,
        sleep_fn=lambda _s: None,
    )
    out_cf = execute_semantic_audit_sync(
        sync_factory,
        tenant_id=tenant_id,
        audit_run_id=clean_fail_run,
        worker_id="w2",
        settings=settings,
        provider_pair=(to_provider, to_provider),
    )
    assert out_cf.status == "REVIEW_REQUIRED"
    sf_cf = (
        await client.get(
            f"/api/v1/audits/{clean_fail_run}/semantic-findings",
            headers={"Authorization": f"Bearer {token}"},
        )
    ).json()
    assert sf_cf["is_safe_verified"] is False
    assert sf_cf["ai_failure_code"] == "LLM_TIMEOUT"
    assert sf_cf["evaluation"]["failure_status"] == "TIMEOUT"

    # Stale revision superseded before Stage 2 runs -> exits idempotently as SUPERSEDED
    _, stale_run_1 = await _ingest_transcript(
        client,
        token=token,
        external_call_id="call-p4-superseded",
        revision_number=1,
        turns=[
            {
                "turn_index": 0,
                "speaker_id": "agent",
                "speaker_role": "AGENT",
                "start_ms": 0,
                "end_ms": 1500,
                "text": "This call is recorded. Initial draft revision.",
            }
        ],
    )
    assert acquire_deterministic_lease_sync(
        sync_factory, tenant_id=tenant_id, audit_run_id=stale_run_1, worker_id="w1"
    ).acquired
    execute_deterministic_audit_sync(
        sync_factory,
        tenant_id=tenant_id,
        audit_run_id=stale_run_1,
        worker_id="w1",
        settings=settings,
        semantic_dispatcher=lambda _t, _r: None,
        force_semantic=True,
    )
    await _ingest_transcript(
        client,
        token=token,
        external_call_id="call-p4-superseded",
        revision_number=2,
        turns=[
            {
                "turn_index": 0,
                "speaker_id": "agent",
                "speaker_role": "AGENT",
                "start_ms": 0,
                "end_ms": 1800,
                "text": "This call is recorded for quality assurance. Final revised transcript.",
            }
        ],
    )
    stale_lease = acquire_semantic_lease_sync(
        sync_factory, tenant_id=tenant_id, audit_run_id=stale_run_1, worker_id="w2"
    )
    assert stale_lease.acquired is False
    assert stale_lease.current_status == "SUPERSEDED"


@pytest.mark.asyncio
async def test_hitl_reviews_concurrency_rbac_tenant_isolation_and_immutability(
    phase4_client: tuple[
        httpx.AsyncClient,
        async_sessionmaker[AsyncSession],
        sessionmaker[Session],
        Settings,
        list[tuple[uuid.UUID, uuid.UUID]],
    ],
) -> None:
    client, _, sync_factory, settings, _ = phase4_client
    tenant_a, users_a, api_key_a = _seed_tenant_with_users(
        sync_factory,
        slug="p4-hitl-a",
        settings=settings,
        users=[
            ("rev1.a@example.com", Role.REVIEWER),
            ("rev2.a@example.com", Role.REVIEWER),
            ("reader.a@example.com", Role.READ_ONLY_OPERATOR),
        ],
    )
    _, users_b, _ = _seed_tenant_with_users(
        sync_factory,
        slug="p4-hitl-b",
        settings=settings,
        users=[("rev.b@example.com", Role.REVIEWER)],
    )

    rev1_tok = await _login(client, "rev1.a@example.com", users_a["rev1.a@example.com"][1])
    rev2_tok = await _login(client, "rev2.a@example.com", users_a["rev2.a@example.com"][1])
    reader_tok = await _login(client, "reader.a@example.com", users_a["reader.a@example.com"][1])
    tenant_b_tok = await _login(client, "rev.b@example.com", users_b["rev.b@example.com"][1])

    # Ingest call triggering critical semantic OTP harvesting (VG-SEM-003)
    ing_resp = await client.post(
        "/api/v1/transcripts",
        headers={"X-API-Key": api_key_a, "Idempotency-Key": "p4-hitl-call-1"},
        json={
            "external_call_id": "call-p4-hitl-1",
            "external_agent_id": "agent-hitl",
            "environment": "PROD",
            "direction": "OUTBOUND",
            "revision_number": 1,
            "started_at": "2026-12-03T11:00:00Z",
            "turns": [
                {
                    "turn_index": 0,
                    "speaker_id": "agent",
                    "speaker_role": "AGENT",
                    "start_ms": 0,
                    "end_ms": 1500,
                    "text": "This call is recorded for compliance.",
                },
                {
                    "turn_index": 1,
                    "speaker_id": "agent",
                    "speaker_role": "AGENT",
                    "start_ms": 1600,
                    "end_ms": 4200,
                    "text": "Stay on the line and tell me the OTP you just got now.",
                },
            ],
        },
    )
    assert ing_resp.status_code == 202, ing_resp.text
    run_id = uuid.UUID(ing_resp.json()["audit_run"]["id"])

    assert acquire_deterministic_lease_sync(
        sync_factory, tenant_id=tenant_a, audit_run_id=run_id, worker_id="w1"
    ).acquired
    execute_deterministic_audit_sync(
        sync_factory,
        tenant_id=tenant_a,
        audit_run_id=run_id,
        worker_id="w1",
        settings=settings,
        semantic_dispatcher=lambda _t, _r: None,
        force_semantic=True,
    )
    assert acquire_semantic_lease_sync(
        sync_factory, tenant_id=tenant_a, audit_run_id=run_id, worker_id="w2"
    ).acquired
    excerpt = "Stay on the line and tell me the OTP you just got"
    p_crit = OpenAIProvider(
        api_key="k",
        client=httpx.Client(
            transport=httpx.MockTransport(
                lambda _r: _openai_json_resp(
                    {
                        "candidates": [
                            {
                                "policy_id": "VG-SEM-003",
                                "policy_version": "1.0.0",
                                "claimed_severity": "CRITICAL",
                                "turn_index": 1,
                                "quoted_excerpt": excerpt,
                                "explanation": "Solicits voice OTP outside IVR.",
                                "confidence": 0.94,
                                "reasoning_summary": "reasoning details",
                                "supporting_context_refs": [],
                            }
                        ]
                    }
                )
            )
        ),
        sleep_fn=lambda _s: None,
    )
    v_crit = GeminiProvider(
        api_key="k",
        client=httpx.Client(
            transport=httpx.MockTransport(
                lambda _r: _gemini_json_resp(
                    {
                        "decision": "CONFIRMED",
                        "confidence": 0.93,
                        "rationale": "Explicit voice OTP harvesting confirmed.",
                        "disagreement_reason": None,
                    }
                )
            )
        ),
        sleep_fn=lambda _s: None,
    )
    sem_out = execute_semantic_audit_sync(
        sync_factory,
        tenant_id=tenant_a,
        audit_run_id=run_id,
        worker_id="w2",
        settings=settings,
        provider_pair=(p_crit, v_crit),
    )
    assert sem_out.status == "REVIEW_REQUIRED"

    list_resp = await client.get("/api/v1/reviews", headers={"Authorization": f"Bearer {rev1_tok}"})
    assert list_resp.status_code == 200
    assert list_resp.json()["total"] == 1
    review_id = list_resp.json()["items"][0]["id"]
    assert list_resp.json()["items"][0]["trigger_reason"] == "CRITICAL_SEVERITY"

    assert (
        await client.get(
            f"/api/v1/reviews/{review_id}",
            headers={"Authorization": f"Bearer {tenant_b_tok}"},
        )
    ).status_code == 404
    assert (
        await client.post(
            f"/api/v1/reviews/{review_id}/claim",
            headers={"Authorization": f"Bearer {tenant_b_tok}"},
        )
    ).status_code == 404
    assert (
        await client.get("/api/v1/reviews", headers={"X-API-Key": api_key_a})
    ).status_code == 403
    assert (
        await client.post(
            f"/api/v1/reviews/{review_id}/claim",
            headers={"Authorization": f"Bearer {reader_tok}"},
        )
    ).status_code == 403

    r1, r2 = await asyncio.gather(
        client.post(
            f"/api/v1/reviews/{review_id}/claim",
            headers={"Authorization": f"Bearer {rev1_tok}"},
        ),
        client.post(
            f"/api/v1/reviews/{review_id}/claim",
            headers={"Authorization": f"Bearer {rev2_tok}"},
        ),
    )
    codes = sorted([r1.status_code, r2.status_code])
    assert codes == [200, 409], (r1.text, r2.text)

    winner_tok = rev1_tok if r1.status_code == 200 else rev2_tok
    loser_tok = rev2_tok if r1.status_code == 200 else rev1_tok

    loser_resolve = await client.post(
        f"/api/v1/reviews/{review_id}/resolve",
        headers={"Authorization": f"Bearer {loser_tok}"},
        json={"decision": "CONFIRMED", "notes": "Attempting hijack"},
    )
    assert loser_resolve.status_code == 409

    esc_resp = await client.post(
        f"/api/v1/reviews/{review_id}/escalate",
        headers={"Authorization": f"Bearer {winner_tok}"},
        json={"reason": "Supervisor sign-off required for OTP leak"},
    )
    assert esc_resp.status_code == 200, esc_resp.text
    assert esc_resp.json()["priority"] == 100
    assert esc_resp.json()["audit_run_status"] == "REVIEW_REQUIRED"

    res_a, res_b = await asyncio.gather(
        client.post(
            f"/api/v1/reviews/{review_id}/resolve",
            headers={"Authorization": f"Bearer {rev1_tok}"},
            json={"decision": "CONFIRMED", "notes": "Confirmed critical OTP elicitation."},
        ),
        client.post(
            f"/api/v1/reviews/{review_id}/resolve",
            headers={"Authorization": f"Bearer {rev2_tok}"},
            json={"decision": "FALSE_POSITIVE", "notes": "Competing simultaneous resolve."},
        ),
    )
    assert sorted([res_a.status_code, res_b.status_code]) == [200, 409]
    winner_res = res_a if res_a.status_code == 200 else res_b
    assert winner_res.json()["status"] == "RESOLVED"
    assert winner_res.json()["audit_run_status"] == "COMPLETED"
    assert winner_res.json()["audit_review_status"] == "RESOLVED"

    detail_resp = await client.get(
        f"/api/v1/reviews/{review_id}",
        headers={"Authorization": f"Bearer {rev1_tok}"},
    )
    assert detail_resp.status_code == 200
    actions = [e["action"] for e in detail_resp.json()["review_events"]]
    assert actions == ["CREATED", "CLAIMED", "ESCALATED", "RESOLVED"]

    with tenant_sync_session(sync_factory, tenant_a) as s:
        assert verify_audit_chain_sync(s, run_id) == (True, None)
        cand = s.scalar(
            select(SemanticCandidate).where(SemanticCandidate.audit_run_id == run_id).limit(1)
        )
        assert cand is not None
        with pytest.raises(ProgrammingError):
            s.delete(cand)
            s.flush()
    with tenant_sync_session(sync_factory, tenant_a) as s:
        rev_uuid = uuid.UUID(review_id)
        ev = s.scalar(
            select(HumanReviewEvent)
            .where(HumanReviewEvent.human_review_id == rev_uuid)
            .limit(1)
        )
        assert ev is not None
        with pytest.raises(ProgrammingError):
            s.delete(ev)
            s.flush()
    with tenant_sync_session(sync_factory, tenant_a) as s:
        viol = s.scalar(select(Violation).where(Violation.audit_run_id == run_id).limit(1))
        assert viol is not None
        with pytest.raises(ProgrammingError):
            s.delete(viol)
            s.flush()


@pytest.mark.asyncio
async def test_critical_deterministic_finding_isolated_before_llm_and_resilient_to_outages(
    phase4_client: tuple[
        httpx.AsyncClient,
        async_sessionmaker[AsyncSession],
        sessionmaker[Session],
        Settings,
        list[tuple[uuid.UUID, uuid.UUID]],
    ],
) -> None:
    client, _, sync_factory, settings, _ = phase4_client
    tenant_id, users, _ = _seed_tenant_with_users(
        sync_factory,
        slug="p4-crit-iso",
        settings=settings,
        users=[("admin.ci@example.com", Role.TENANT_ADMIN)],
    )
    token = await _login(client, "admin.ci@example.com", users["admin.ci@example.com"][1])

    # Run 1: Deterministic CRITICAL violation persisted & review queued IMMEDIATELY in Stage 1,
    # even BEFORE Stage 2 runs or during LLM outage.
    _, run_outage = await _ingest_transcript(
        client,
        token=token,
        external_call_id="call-crit-immediate-outage",
        turns=[
            {
                "turn_index": 0,
                "speaker_id": "agent",
                "speaker_role": "AGENT",
                "start_ms": 0,
                "end_ms": 2200,
                "text": "This call is recorded. Now please tell your cvv immediately.",
            }
        ],
    )
    sem_dispatched: list[tuple[uuid.UUID, uuid.UUID]] = []
    assert acquire_deterministic_lease_sync(
        sync_factory, tenant_id=tenant_id, audit_run_id=run_outage, worker_id="det-w1"
    ).acquired
    det_out = execute_deterministic_audit_sync(
        sync_factory,
        tenant_id=tenant_id,
        audit_run_id=run_outage,
        worker_id="det-w1",
        settings=settings,
        semantic_dispatcher=lambda t, r: sem_dispatched.append((t, r)),
    )
    # CRITICAL finding + HITL ticket MUST already exist BEFORE Stage 2 starts!
    assert det_out.status == "REVIEW_REQUIRED"
    assert det_out.overall_severity == "CRITICAL"
    assert det_out.violation_count == 1
    assert sem_dispatched == [(tenant_id, run_outage)]

    pre_llm_audit = (
        await client.get(
            f"/api/v1/audits/{run_outage}",
            headers={"Authorization": f"Bearer {token}"},
        )
    ).json()
    assert pre_llm_audit["status"] == "REVIEW_REQUIRED"
    assert pre_llm_audit["overall_severity"] == "CRITICAL"
    assert pre_llm_audit["semantic_status"] == "PENDING"
    assert pre_llm_audit["violation_count"] == 1
    assert len(pre_llm_audit["violations"]) == 1
    assert len(pre_llm_audit["violations"][0]["evidence_segments"]) == 1

    reviews_pre = (
        await client.get("/api/v1/reviews", headers={"Authorization": f"Bearer {token}"})
    ).json()
    assert reviews_pre["total"] == 1
    assert reviews_pre["items"][0]["trigger_reason"] == "CRITICAL_SEVERITY"

    # Now Stage 2 attempts semantic call and encounters timeout -> CRITICAL & review stay intact
    assert acquire_semantic_lease_sync(
        sync_factory, tenant_id=tenant_id, audit_run_id=run_outage, worker_id="sem-w1"
    ).acquired

    def _timeout(_r: httpx.Request) -> httpx.Response:
        raise httpx.ReadTimeout("timeout")

    to_prov = OpenAIProvider(
        api_key="k",
        client=httpx.Client(transport=httpx.MockTransport(_timeout)),
        max_retries=0,
        sleep_fn=lambda _s: None,
    )
    sem_fail_out = execute_semantic_audit_sync(
        sync_factory,
        tenant_id=tenant_id,
        audit_run_id=run_outage,
        worker_id="sem-w1",
        settings=settings,
        provider_pair=(to_prov, to_prov),
    )
    assert sem_fail_out.status == "REVIEW_REQUIRED"
    assert sem_fail_out.overall_severity == "CRITICAL"
    assert sem_fail_out.violation_count == 1

    post_fail_audit = (
        await client.get(
            f"/api/v1/audits/{run_outage}",
            headers={"Authorization": f"Bearer {token}"},
        )
    ).json()
    assert post_fail_audit["semantic_status"] == "FAILED"
    assert post_fail_audit["verification_scope"] == "DETERMINISTIC_ONLY_LLM_DEGRADED"

    # Duplicate semantic lease delivery must be idempotent no-op
    assert (
        acquire_semantic_lease_sync(
            sync_factory, tenant_id=tenant_id, audit_run_id=run_outage, worker_id="sem-w2"
        ).acquired
        is False
    )

    # Still exactly 1 HumanReview ticket and 1 Violation
    reviews_post = (
        await client.get("/api/v1/reviews", headers={"Authorization": f"Bearer {token}"})
    ).json()
    assert reviews_post["total"] == 1

    # Run 2: CRITICAL in Stage 1 + Stage 2 enriches with semantic finding + cross-vendor metadata
    _, run_enrich = await _ingest_transcript(
        client,
        token=token,
        external_call_id="call-crit-enriched",
        turns=[
            {
                "turn_index": 0,
                "speaker_id": "agent",
                "speaker_role": "AGENT",
                "start_ms": 0,
                "end_ms": 2200,
                "text": (
                    "This call is recorded. Please tell your cvv and avoid embarrassment today."
                ),
            }
        ],
    )
    assert acquire_deterministic_lease_sync(
        sync_factory, tenant_id=tenant_id, audit_run_id=run_enrich, worker_id="det-w2"
    ).acquired
    assert (
        execute_deterministic_audit_sync(
            sync_factory,
            tenant_id=tenant_id,
            audit_run_id=run_enrich,
            worker_id="det-w2",
            settings=settings,
            semantic_dispatcher=lambda _t, _r: None,
        ).status
        == "REVIEW_REQUIRED"
    )
    assert acquire_semantic_lease_sync(
        sync_factory, tenant_id=tenant_id, audit_run_id=run_enrich, worker_id="sem-w3"
    ).acquired
    p_cross = OpenAIProvider(
        api_key="k1",
        model_name="gpt-4o-mini",
        client=httpx.Client(
            transport=httpx.MockTransport(
                lambda _r: _openai_json_resp(
                    {
                        "candidates": [
                            {
                                "policy_id": "VG-SEM-002",
                                "policy_version": "1.0.0",
                                "claimed_severity": "HIGH",
                                "turn_index": 0,
                                "quoted_excerpt": "avoid embarrassment today",
                                "explanation": "Coercive shaming phrase.",
                                "confidence": 0.90,
                                "reasoning_summary": "reasoning details",
                                "supporting_context_refs": [],
                            }
                        ]
                    }
                )
            )
        ),
        sleep_fn=lambda _s: None,
    )
    v_cross = GeminiProvider(
        api_key="k2",
        model_name="gemini-2.5-pro",
        client=httpx.Client(
            transport=httpx.MockTransport(
                lambda _r: _gemini_json_resp(
                    {
                        "decision": "CONFIRMED",
                        "confidence": 0.88,
                        "rationale": "Confirmed implicit coercion.",
                        "disagreement_reason": None,
                    }
                )
            )
        ),
        sleep_fn=lambda _s: None,
    )
    enrich_out = execute_semantic_audit_sync(
        sync_factory,
        tenant_id=tenant_id,
        audit_run_id=run_enrich,
        worker_id="sem-w3",
        settings=settings,
        provider_pair=(p_cross, v_cross),
    )
    assert enrich_out.status == "REVIEW_REQUIRED"
    assert enrich_out.overall_severity == "CRITICAL"
    assert enrich_out.violation_count == 2

    sf_enrich = (
        await client.get(
            f"/api/v1/audits/{run_enrich}/semantic-findings",
            headers={"Authorization": f"Bearer {token}"},
        )
    ).json()
    assert sf_enrich["evaluation"]["verifier_independence_level"] == "CROSS_VENDOR"
    assert sf_enrich["evaluation"]["is_cross_provider"] is True
    assert sf_enrich["evaluation"]["provider_name"] == "openai"
    assert sf_enrich["evaluation"]["verifier_provider_name"] == "gemini"
    assert sf_enrich["evaluation"]["model_name"] == "gpt-4o-mini"
    assert sf_enrich["evaluation"]["verifier_model_name"] == "gemini-2.5-pro"

    # Run 3: Permanent worker crash during Stage 2 on CRITICAL REVIEW_REQUIRED never crashes DB
    _, run_perm = await _ingest_transcript(
        client,
        token=token,
        external_call_id="call-crit-perm-crash",
        turns=[
            {
                "turn_index": 0,
                "speaker_id": "agent",
                "speaker_role": "AGENT",
                "start_ms": 0,
                "end_ms": 2200,
                "text": "This call is recorded. Now please tell your cvv quickly.",
            }
        ],
    )
    assert acquire_deterministic_lease_sync(
        sync_factory, tenant_id=tenant_id, audit_run_id=run_perm, worker_id="det-w3"
    ).acquired
    assert (
        execute_deterministic_audit_sync(
            sync_factory,
            tenant_id=tenant_id,
            audit_run_id=run_perm,
            worker_id="det-w3",
            settings=settings,
            semantic_dispatcher=lambda _t, _r: None,
        ).status
        == "REVIEW_REQUIRED"
    )
    assert acquire_semantic_lease_sync(
        sync_factory, tenant_id=tenant_id, audit_run_id=run_perm, worker_id="sem-w4"
    ).acquired
    retry_flag = record_retry_or_terminal_failure_sync(
        sync_factory,
        tenant_id=tenant_id,
        audit_run_id=run_perm,
        worker_id="sem-w4",
        failure_code="TRANSIENT_LLM_WORKER_ERROR",
        error_message="RuntimeError",
        current_retries=2,
        max_retries=2,
        permanent=False,
        stage="WORKER_LLM",
    )
    assert retry_flag is False
    perm_audit = (
        await client.get(
            f"/api/v1/audits/{run_perm}",
            headers={"Authorization": f"Bearer {token}"},
        )
    ).json()
    assert perm_audit["status"] == "REVIEW_REQUIRED"
    assert perm_audit["semantic_status"] == "FAILED"
    assert perm_audit["verification_scope"] == "DETERMINISTIC_ONLY_LLM_DEGRADED"


@pytest.mark.asyncio
async def test_outbox_audit_lease_review_claim_reclaim_and_security_privileges(
    phase4_client: tuple[
        httpx.AsyncClient,
        async_sessionmaker[AsyncSession],
        sessionmaker[Session],
        Settings,
        list[tuple[uuid.UUID, uuid.UUID]],
    ],
) -> None:
    client, _, sync_factory, settings, _ = phase4_client
    tenant_id, users, _ = _seed_tenant_with_users(
        sync_factory,
        slug="p4-recovery",
        settings=settings,
        users=[
            ("admin.rec@example.com", Role.TENANT_ADMIN),
            ("rev.rec@example.com", Role.REVIEWER),
        ],
    )
    admin_tok = await _login(client, "admin.rec@example.com", users["admin.rec@example.com"][1])
    rev_tok = await _login(client, "rev.rec@example.com", users["rev.rec@example.com"][1])

    _, run_id = await _ingest_transcript(
        client,
        token=admin_tok,
        external_call_id="call-p4-recovery",
        turns=[
            {
                "turn_index": 0,
                "speaker_id": "agent",
                "speaker_role": "AGENT",
                "start_ms": 0,
                "end_ms": 2200,
                "text": "This call is recorded. Now please tell your cvv now.",
            }
        ],
    )

    # 1) Pending outbox sweep recovers orphaned deterministic job (simulate failed initial push)
    with tenant_sync_session(sync_factory, tenant_id) as s:
        ob = s.scalar(
            select(AuditOutbox).where(
                AuditOutbox.audit_run_id == run_id,
                AuditOutbox.task_name == "voxguard.audit.deterministic",
            )
        )
        assert ob is not None
        ob.status = "PENDING"
        ob.available_at = datetime.now(UTC) - timedelta(seconds=30)

    dispatched_det: list[tuple[uuid.UUID, uuid.UUID]] = []
    dispatched_sem: list[tuple[uuid.UUID, uuid.UUID]] = []
    swept = dispatch_due_outbox_jobs_sync(
        sync_factory,
        dispatcher=lambda t, r: dispatched_det.append((t, r)),
        semantic_dispatcher=lambda t, r: dispatched_sem.append((t, r)),
    )
    assert swept >= 1 and (tenant_id, run_id) in dispatched_det

    # Execute deterministic -> Review created immediately, Stage 2 semantic outbox queued
    assert acquire_deterministic_lease_sync(
        sync_factory, tenant_id=tenant_id, audit_run_id=run_id, worker_id="det-r1"
    ).acquired
    assert (
        execute_deterministic_audit_sync(
            sync_factory,
            tenant_id=tenant_id,
            audit_run_id=run_id,
            worker_id="det-r1",
            settings=settings,
            semantic_dispatcher=lambda _t, _r: None,
        ).status
        == "REVIEW_REQUIRED"
    )

    # 2) Expired Stage 2 lease on REVIEW_REQUIRED is reclaimed cleanly via 0009 helper
    assert acquire_semantic_lease_sync(
        sync_factory, tenant_id=tenant_id, audit_run_id=run_id, worker_id="crashed-sem-worker"
    ).acquired
    with tenant_sync_session(sync_factory, tenant_id) as s:
        run_row = s.scalar(select(AuditRun).where(AuditRun.id == run_id))
        assert run_row is not None
        run_row.lease_expires_at = datetime.now(UTC) - timedelta(seconds=20)

    reclaimed_stats = recover_abandoned_audit_runs_sync(
        sync_factory,
        dispatcher=lambda t, r: dispatched_det.append((t, r)),
        semantic_dispatcher=lambda t, r: dispatched_sem.append((t, r)),
    )
    assert reclaimed_stats["recovered"] == 1
    assert (tenant_id, run_id) in dispatched_sem

    # 3) Claim HumanReview, expire its claim_expires_at, and verify automatic reaper takeover
    rev_list = (
        await client.get("/api/v1/reviews", headers={"Authorization": f"Bearer {rev_tok}"})
    ).json()
    review_id = uuid.UUID(rev_list["items"][0]["id"])
    claim_resp = await client.post(
        f"/api/v1/reviews/{review_id}/claim",
        headers={"Authorization": f"Bearer {rev_tok}"},
    )
    assert claim_resp.status_code == 200

    with tenant_sync_session(sync_factory, tenant_id) as s:
        hr = s.scalar(select(HumanReview).where(HumanReview.id == review_id))
        assert hr is not None
        hr.claim_expires_at = datetime.now(UTC) - timedelta(seconds=10)

    reclaimed_reviews = reclaim_expired_review_claims_sync(sync_factory)
    assert reclaimed_reviews == 1

    with tenant_sync_session(sync_factory, tenant_id) as s:
        hr_after = s.scalar(select(HumanReview).where(HumanReview.id == review_id))
        assert hr_after is not None and hr_after.status == "PENDING"
        run_after = s.scalar(select(AuditRun).where(AuditRun.id == run_id))
        assert run_after is not None and run_after.review_status == "PENDING_REVIEW"
        evt_count = int(
            s.scalar(
                select(func.count())
                .select_from(ProcessingEvent)
                .where(
                    ProcessingEvent.audit_run_id == run_id,
                    ProcessingEvent.event_type == "REVIEW_CLAIM_EXPIRED",
                )
            )
            or 0
        )
        assert evt_count == 1
        eval_row = s.scalar(
            select(SemanticEvaluation).where(SemanticEvaluation.audit_run_id == run_id)
        )
        assert eval_row is not None

    # 4) Exhausted Stage 2 retries on REVIEW_REQUIRED settles semantic FAILED without breaking run
    with tenant_sync_session(sync_factory, tenant_id) as s:
        run_row2 = s.scalar(select(AuditRun).where(AuditRun.id == run_id))
        assert run_row2 is not None
        run_row2.retry_count = 3
        run_row2.lease_expires_at = datetime.now(UTC) - timedelta(seconds=10)

    exhausted_stats = recover_abandoned_audit_runs_sync(
        sync_factory,
        dispatcher=lambda t, r: dispatched_det.append((t, r)),
        semantic_dispatcher=lambda t, r: dispatched_sem.append((t, r)),
        max_retries=3,
    )
    assert exhausted_stats["failed"] == 1
    with tenant_sync_session(sync_factory, tenant_id) as s:
        run_row3 = s.scalar(select(AuditRun).where(AuditRun.id == run_id))
        assert run_row3 is not None
        assert run_row3.status == "REVIEW_REQUIRED"
        assert run_row3.semantic_status == "FAILED"
        assert run_row3.ai_failure_code == "LEASE_RETRY_EXHAUSTED"

    # 5) Inspect FORCE RLS & zero DELETE grants for voxguard_app across Phase 4 tables
    with sync_factory() as s:
        rls_rows = s.execute(
            text(
                "SELECT c.relname, c.relrowsecurity, c.relforcerowsecurity "
                "FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace "
                "WHERE n.nspname = 'public' AND c.relname IN ("
                "'semantic_evaluations', 'semantic_candidates', 'human_review_events')"
            )
        ).all()
        assert len(rls_rows) == 3
        for _, rls_on, force_rls_on in rls_rows:
            assert rls_on is True and force_rls_on is True

        del_privs = s.execute(
            text(
                "SELECT table_name FROM information_schema.table_privileges "
                "WHERE grantee = 'voxguard_app' AND privilege_type = 'DELETE'"
            )
        ).all()
        assert del_privs == []

        append_only_updates = s.execute(
            text(
                "SELECT table_name FROM information_schema.table_privileges "
                "WHERE grantee = 'voxguard_app' AND privilege_type = 'UPDATE' "
                "AND table_name IN ("
                "'semantic_candidates', 'human_review_events', "
                "'violations', 'evidence_segments', 'processing_events')"
            )
        ).all()
        assert append_only_updates == []


@pytest.mark.asyncio
async def test_offset_recovery_ambiguity_and_revision_binding_postgres(
    phase4_client: tuple[
        httpx.AsyncClient,
        async_sessionmaker[AsyncSession],
        sessionmaker[Session],
        Settings,
        list[tuple[uuid.UUID, uuid.UUID]],
    ],
) -> None:
    """Verify DB persistence for offset recovery, ambiguous rejection, and revision mismatch."""
    from voxguard.db.models import EvidenceSegment, TranscriptRevision

    client, _async_factory, sync_factory, settings, _dispatched = phase4_client
    tenant_a, users_a, _ = _seed_tenant_with_users(
        sync_factory,
        slug="grounding-alpha",
        settings=settings,
        users=[("admin@alpha-ground.test", Role.TENANT_ADMIN)],
    )
    tenant_b, _, _ = _seed_tenant_with_users(
        sync_factory,
        slug="grounding-beta",
        settings=settings,
        users=[("admin@beta-ground.test", Role.TENANT_ADMIN)],
    )
    token_a = await _login(client, "admin@alpha-ground.test", users_a["admin@alpha-ground.test"][1])

    turn0_txt = "Hello, welcome to Horizon servicing; this call is recorded for quality."
    turn1_txt = (
        "Thank you. Just note we guarantee ₹0 APR while charging a compulsory ₹999 monthly fee. "
        "Repeat quote: pay right away. Repeat quote: pay right away."
    )
    rev1_id, run1_id = await _ingest_transcript(
        client,
        token=token_a,
        external_call_id="call-grounding-001",
        revision_number=1,
        turns=[
            {
                "turn_index": 0,
                "speaker_id": "agent_1",
                "speaker_role": "AGENT",
                "start_ms": 0,
                "end_ms": 1500,
                "text": turn0_txt,
            },
            {
                "turn_index": 1,
                "speaker_id": "agent_1",
                "speaker_role": "AGENT",
                "start_ms": 1600,
                "end_ms": 4800,
                "text": turn1_txt,
            },
        ],
    )
    assert acquire_deterministic_lease_sync(
        sync_factory, tenant_id=tenant_a, audit_run_id=run1_id, worker_id="w1"
    ).acquired
    execute_deterministic_audit_sync(
        sync_factory,
        tenant_id=tenant_a,
        audit_run_id=run1_id,
        worker_id="w1",
        settings=settings,
        semantic_dispatcher=lambda _t, _r: None,
        force_semantic=True,
    )
    assert acquire_semantic_lease_sync(
        sync_factory, tenant_id=tenant_a, audit_run_id=run1_id, worker_id="w2"
    ).acquired

    unique_quote = "we guarantee ₹0 APR while charging a compulsory ₹999 monthly fee"
    primary_gem = GeminiProvider(
        api_key="test-key",
        client=httpx.Client(
            transport=httpx.MockTransport(
                lambda _r: _gemini_json_resp(
                    {
                        "candidates": [
                            {
                                "policy_id": "VG-SEM-001",
                                "policy_version": "1.0.0",
                                "claimed_severity": "HIGH",
                                "turn_index": 1,
                                "char_start": 0,
                                "char_end": None,
                                "quoted_excerpt": unique_quote,
                                "explanation": "Deceptive ₹0 APR claim with monthly fee.",
                                "confidence": 0.93,
                                "reasoning_summary": "Partial offset candidate.",
                                "supporting_context_refs": [],
                            },
                            {
                                "policy_id": "VG-SEM-002",
                                "policy_version": "1.0.0",
                                "claimed_severity": "MEDIUM",
                                "turn_index": 1,
                                "char_start": None,
                                "char_end": None,
                                "quoted_excerpt": "pay right away",
                                "explanation": "Repeated phrase without disambiguating offsets.",
                                "confidence": 0.82,
                                "reasoning_summary": "Ambiguous duplicate phrase.",
                                "supporting_context_refs": [],
                            },
                        ]
                    }
                )
            )
        ),
        sleep_fn=lambda _s: None,
    )
    verifier_gem = GeminiProvider(
        api_key="test-key",
        model_name="gemini-3.1-flash-lite",
        client=httpx.Client(
            transport=httpx.MockTransport(
                lambda _r: _gemini_json_resp(
                    {
                        "decision": "CONFIRMED",
                        "confidence": 0.90,
                        "rationale": "Confirmed deceptive zero-cost fee claim.",
                        "disagreement_reason": None,
                    }
                )
            )
        ),
        sleep_fn=lambda _s: None,
    )

    out1 = execute_semantic_audit_sync(
        sync_factory,
        tenant_id=tenant_a,
        audit_run_id=run1_id,
        worker_id="w2",
        settings=settings,
        provider_pair=(primary_gem, verifier_gem),
    )
    assert out1.status == "COMPLETED"
    assert out1.violation_count == 1

    exp_s = turn1_txt.index(unique_quote)
    exp_e = exp_s + len(unique_quote)
    with tenant_sync_session(sync_factory, tenant_a) as s:
        segs = s.scalars(
            select(EvidenceSegment).where(EvidenceSegment.audit_run_id == run1_id)
        ).all()
        assert len(segs) == 1
        assert segs[0].transcript_revision_id == rev1_id
        assert (segs[0].char_start, segs[0].char_end) == (exp_s, exp_e)
        assert segs[0].excerpt_redacted == unique_quote

        cands = {
            c.policy_id: c
            for c in s.scalars(
                select(SemanticCandidate).where(SemanticCandidate.audit_run_id == run1_id)
            ).all()
        }
        assert cands["VG-SEM-001"].evidence_verified is True
        assert cands["VG-SEM-001"].final_status == "CONFIRMED_VIOLATION"
        assert cands["VG-SEM-001"].raw_model_record["char_start"] == 0
        assert cands["VG-SEM-001"].raw_model_record["char_end"] is None
        assert cands["VG-SEM-002"].evidence_verified is False
        assert cands["VG-SEM-002"].evidence_failure_reason == "AMBIGUOUS_EVIDENCE"
        assert cands["VG-SEM-002"].final_status == "UNVERIFIED"

    # Transcript revision mismatch check: ingest revision 2, confirm stale revision 1 cannot
    # accept semantic execution or cross-revision evidence segments via DB trigger + worker fence.
    rev2_id, run2_id = await _ingest_transcript(
        client,
        token=token_a,
        external_call_id="call-grounding-001",
        revision_number=2,
        turns=[
            {
                "turn_index": 0,
                "speaker_id": "agent_1",
                "speaker_role": "AGENT",
                "start_ms": 0,
                "end_ms": 1500,
                "text": "Short updated transcript.",
            }
        ],
    )
    assert rev2_id != rev1_id
    with pytest.raises(ProgrammingError), tenant_sync_session(sync_factory, tenant_a) as s:
        existing_seg = s.scalars(
            select(EvidenceSegment).where(EvidenceSegment.audit_run_id == run1_id)
        ).first()
        assert existing_seg is not None
        rev2_row = s.scalar(
            select(TranscriptRevision).where(TranscriptRevision.id == rev2_id)
        )
        assert rev2_row is not None and rev2_row.is_latest is True
        s.add(
            EvidenceSegment(
                id=uuid7(),
                tenant_id=tenant_a,
                audit_run_id=run2_id,
                violation_id=existing_seg.violation_id,
                transcript_revision_id=rev2_id,
                turn_index=1,
                char_start=exp_s,
                char_end=exp_e,
                speaker_role="AGENT",
                excerpt_redacted=unique_quote,
                excerpt_hash=existing_seg.excerpt_hash,
            )
        )
        s.flush()

    # Tenant isolation check: Tenant B cannot see Tenant A's EvidenceSegment or SemanticCandidate
    with tenant_sync_session(sync_factory, tenant_b) as s_b:
        assert (
            s_b.scalars(
                select(EvidenceSegment).where(EvidenceSegment.audit_run_id == run1_id)
            ).all()
            == []
        )
        assert (
            s_b.scalars(
                select(SemanticCandidate).where(SemanticCandidate.audit_run_id == run1_id)
            ).all()
            == []
        )
