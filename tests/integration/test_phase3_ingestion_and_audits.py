"""Phase 3 PostgreSQL integration tests: ingestion, PII, rules, grounding, Celery, and RLS."""

from __future__ import annotations

import asyncio
import hashlib
import uuid
from collections.abc import AsyncIterator
from datetime import UTC, datetime, timedelta
from pathlib import Path

import httpx
import pytest
from alembic import command
from alembic.config import Config
from sqlalchemy import Engine, select, text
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
    EvidenceSegment,
    HumanReview,
    Tenant,
    TenantMembership,
    TranscriptRevision,
    User,
    Violation,
)
from voxguard.main import app
from voxguard.modules.audit.events import verify_audit_chain_sync
from voxguard.modules.audit.worker_service import (
    PermanentAuditError,
    acquire_deterministic_lease_sync,
    dispatch_due_outbox_jobs_sync,
    execute_deterministic_audit_sync,
    record_retry_or_terminal_failure_sync,
    recover_abandoned_audit_runs_sync,
)
from voxguard.modules.identity.dependencies import get_app_settings
from voxguard.modules.identity.rbac import Role
from voxguard.modules.identity.security import hash_password

REPO_ROOT = Path(__file__).resolve().parents[2]


def _sha256(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def _phase3_settings() -> Settings:
    return Settings(
        _env_file=None,  # type: ignore[call-arg]
        VOXGUARD_ENV="test",
        ARGON2_TIME_COST=1,
        ARGON2_MEMORY_COST=8192,
        ARGON2_PARALLELISM=1,
        API_KEY_PEPPER="phase3-test-api-key-pepper-0123456789",
        PASSWORD_PEPPER="phase3-test-password-pepper-0123456789",
        REFRESH_TOKEN_PEPPER="phase3-test-refresh-pepper-0123456789",
        JWT_SIGNING_KEY="phase3-test-jwt-signing-key-0123456789",
    )


@pytest.fixture()
def phase3_db(admin_engine: Engine) -> Engine:
    """Reset PostgreSQL 16 cleanly to head before each Phase 3 integration test."""
    cfg = Config(str(REPO_ROOT / "alembic.ini"))
    cfg.set_main_option("script_location", str(REPO_ROOT / "migrations"))
    cfg.attributes["sqlalchemy_url"] = admin_engine.url
    command.downgrade(cfg, "base")
    command.upgrade(cfg, "head")
    return admin_engine


@pytest.fixture()
async def phase3_client(
    phase3_db: Engine,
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
    """Provide FastAPI ASGI client wired to voxguard_app async+sync DB and capturable dispatcher."""
    async_url = app_engine.url.set(drivername="postgresql+asyncpg")
    async_eng: AsyncEngine = create_async_engine(
        async_url,
        pool_pre_ping=True,
        pool_size=4,
        max_overflow=4,
        pool_reset_on_return="rollback",
    )
    async_factory = build_async_session_factory(async_eng)
    sync_factory = sessionmaker(bind=app_engine, expire_on_commit=False)
    settings = _phase3_settings()
    dispatched: list[tuple[uuid.UUID, uuid.UUID]] = []

    app.state.db_engine = async_eng
    app.state.async_session_factory = async_factory
    app.state.audit_dispatcher = lambda tid, rid: dispatched.append((tid, rid))
    app.dependency_overrides[get_app_settings] = lambda: settings

    transport = httpx.ASGITransport(app=app)
    try:
        async with httpx.AsyncClient(
            transport=transport, base_url="http://testserver"
        ) as client:
            yield client, async_factory, sync_factory, settings, dispatched
    finally:
        app.state.audit_dispatcher = None
        app.dependency_overrides.clear()
        await async_eng.dispose()


def _seed_tenant_user(
    sync_factory: sessionmaker[Session],
    *,
    slug: str,
    email: str,
    password: str,
    role: Role,
    settings: Settings,
) -> tuple[uuid.UUID, uuid.UUID]:
    tenant_id = uuid7()
    user_id = uuid7()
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
        s.add(
            User(
                id=user_id,
                email=email.lower(),
                full_name=f"User {slug}",
                password_hash=hash_password(password, settings),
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
                role=role.value,
                status="ACTIVE",
            )
        )
    return tenant_id, user_id


async def _login(client: httpx.AsyncClient, email: str, password: str) -> str:
    resp = await client.post(
        "/api/v1/auth/login",
        json={"email": email, "password": password},
    )
    assert resp.status_code == 200
    return str(resp.json()["access_token"])


def _transcript_body(**overrides: object) -> dict[str, object]:
    payload: dict[str, object] = {
        "external_call_id": "call-e2e-100",
        "external_agent_id": "collections-bot-prod",
        "environment": "PROD",
        "direction": "OUTBOUND",
        "revision_number": 1,
        "started_at": datetime.now(UTC).isoformat(),
        "ended_at": (datetime.now(UTC) + timedelta(minutes=2)).isoformat(),
        "metadata": {"region": "ap-south-1", "contact": "caller@example.com"},
        "turns": [
            {
                "turn_index": 0,
                "speaker_id": "agent-1",
                "speaker_role": "AGENT",
                "start_ms": 0,
                "end_ms": 1800,
                "text": "Hello! Your current loan balance is INR 50,000.",
            },
            {
                "turn_index": 1,
                "speaker_id": "caller-1",
                "speaker_role": "USER",
                "start_ms": 1900,
                "end_ms": 3400,
                "text": "My phone is 9876543210 and email is caller@example.com.",
            },
        ],
    }
    payload.update(overrides)
    return payload


async def test_e2e_ingestion_redaction_deterministic_audit_and_retrieval(
    phase3_client: tuple[
        httpx.AsyncClient,
        async_sessionmaker[AsyncSession],
        sessionmaker[Session],
        Settings,
        list[tuple[uuid.UUID, uuid.UUID]],
    ],
) -> None:
    """Full pipeline: ingest -> redact PII -> outbox -> worker eval -> HTTP audit retrieval."""
    client, _, sync_factory, settings, dispatched = phase3_client
    tenant_id, _ = _seed_tenant_user(
        sync_factory,
        slug="acme-e2e",
        email="admin@acme-e2e.test",
        password="AdminPassword-Phase3-1!",
        role=Role.TENANT_ADMIN,
        settings=settings,
    )
    token = await _login(client, "admin@acme-e2e.test", "AdminPassword-Phase3-1!")

    # Ingest call containing PII + CRITICAL KYC bypass + missing recording disclosure
    ingest_resp = await client.post(
        "/api/v1/transcripts",
        headers={
            "Authorization": f"Bearer {token}",
            "Idempotency-Key": "idem-e2e-001",
        },
        json=_transcript_body(),
    )
    assert ingest_resp.status_code == 202
    assert ingest_resp.headers["x-idempotency-replayed"] == "false"
    ing = ingest_resp.json()
    transcript_id = uuid.UUID(ing["transcript_id"])
    audit_run_id = uuid.UUID(ing["audit_run"]["id"])
    assert ing["ingest_order_status"] == "ACCEPTED_LATEST"
    assert ing["is_latest"] is True
    assert ing["pii_redaction_summary"] == {"EMAIL": 2, "PHONE": 1}
    assert dispatched == [(tenant_id, audit_run_id)]

    # Run deterministic worker execution stage (mimics Celery worker executing on audit.fast)
    lease = acquire_deterministic_lease_sync(
        sync_factory,
        tenant_id=tenant_id,
        audit_run_id=audit_run_id,
        worker_id="worker-1",
    )
    assert lease.acquired is True
    outcome = execute_deterministic_audit_sync(
        sync_factory,
        tenant_id=tenant_id,
        audit_run_id=audit_run_id,
        worker_id="worker-1",
    )
    assert outcome.status == "REVIEW_REQUIRED"
    assert outcome.overall_severity == "CRITICAL"
    assert outcome.violation_count == 2  # VG-DET-001 (CRITICAL) + VG-DET-005 (MEDIUM)

    # Retrieve frozen redacted transcript via API -> zero raw PII leaked
    t_resp = await client.get(
        f"/api/v1/transcripts/{transcript_id}",
        headers={"Authorization": f"Bearer {token}"},
    )
    assert t_resp.status_code == 200
    assert "9876543210" not in t_resp.text
    assert "caller@example.com" not in t_resp.text
    assert "[REDACTED_PHONE_1]" in t_resp.json()["turns_redacted"][1]["text_redacted"]

    # Retrieve audit detail and violations via API
    a_resp = await client.get(
        f"/api/v1/audits/{audit_run_id}",
        headers={"Authorization": f"Bearer {token}"},
    )
    assert a_resp.status_code == 200
    a_json = a_resp.json()
    assert a_json["status"] == "REVIEW_REQUIRED"
    assert a_json["verification_scope"] == "DETERMINISTIC_ONLY"
    assert a_json["semantic_status"] == "SKIPPED_BY_POLICY"
    assert a_json["review_status"] == "PENDING_REVIEW"
    assert a_json["is_safe_verified"] is False
    assert a_json["overall_severity"] == "CRITICAL"
    assert a_json["violation_count"] == 2
    assert len(a_json["processing_events"]) == 4

    v_resp = await client.get(
        f"/api/v1/audits/{audit_run_id}/violations",
        headers={"Authorization": f"Bearer {token}"},
    )
    assert v_resp.status_code == 200
    v_items = v_resp.json()["items"]
    assert len(v_items) == 2
    for viol in v_items:
        for seg in viol["evidence_segments"]:
            turn_text = t_resp.json()["turns_redacted"][seg["turn_index"]]["text_redacted"]
            assert turn_text[seg["char_start"] : seg["char_end"]] == seg["excerpt_redacted"]

    # Verify PostgreSQL HITL ticket & tamper-evident event hash chain
    with tenant_sync_session(sync_factory, tenant_id) as s:
        valid_chain, broken_seq = verify_audit_chain_sync(s, audit_run_id)
        assert valid_chain is True and broken_seq is None
        reviews = s.scalars(
            select(HumanReview).where(HumanReview.audit_run_id == audit_run_id)
        ).all()
        assert len(reviews) == 1
        assert reviews[0].trigger_reason == "CRITICAL_SEVERITY"


async def test_idempotency_conflict_and_revision_ordering_preservation(
    phase3_client: tuple[
        httpx.AsyncClient,
        async_sessionmaker[AsyncSession],
        sessionmaker[Session],
        Settings,
        list[tuple[uuid.UUID, uuid.UUID]],
    ],
) -> None:
    """Verify idempotency replay/conflict, revision rotation trigger, and out-of-order safety."""
    client, _, sync_factory, settings, dispatched = phase3_client
    tenant_id, _ = _seed_tenant_user(
        sync_factory,
        slug="rev-tenant",
        email="admin@rev.test",
        password="AdminPassword-Rev-1!",
        role=Role.TENANT_ADMIN,
        settings=settings,
    )
    token = await _login(client, "admin@rev.test", "AdminPassword-Rev-1!")

    # Ingest revision 2 first
    rev2_body = _transcript_body(
        external_call_id="call-rev-order",
        revision_number=2,
        turns=[
            {
                "turn_index": 0,
                "speaker_id": "a1",
                "speaker_role": "AGENT",
                "start_ms": 0,
                "end_ms": 1000,
                "text": "Hello, this call may be recorded. How can I help?",
            }
        ],
    )
    r1 = await client.post(
        "/api/v1/transcripts",
        headers={"Authorization": f"Bearer {token}", "Idempotency-Key": "k-rev-2"},
        json=rev2_body,
    )
    assert r1.status_code == 202
    run_2_id = uuid.UUID(r1.json()["audit_run"]["id"])
    rev_2_id = uuid.UUID(r1.json()["transcript_id"])

    # Duplicate Idempotency-Key + same body -> replayed response, zero new dispatch
    r1_dup = await client.post(
        "/api/v1/transcripts",
        headers={"Authorization": f"Bearer {token}", "Idempotency-Key": "k-rev-2"},
        json=rev2_body,
    )
    assert r1_dup.status_code == 202
    assert r1_dup.headers["x-idempotency-replayed"] == "true"
    assert len(dispatched) == 1

    # Duplicate Idempotency-Key + different body -> 409 Conflict
    r1_diff = await client.post(
        "/api/v1/transcripts",
        headers={"Authorization": f"Bearer {token}", "Idempotency-Key": "k-rev-2"},
        json=_transcript_body(external_call_id="call-rev-other", revision_number=1),
    )
    assert r1_diff.status_code == 409

    # Out-of-order older revision 1 arrives after revision 2 -> preserved, is_latest=False
    rev1_stale = _transcript_body(
        external_call_id="call-rev-order",
        revision_number=1,
        turns=[
            {
                "turn_index": 0,
                "speaker_id": "a1",
                "speaker_role": "AGENT",
                "start_ms": 0,
                "end_ms": 900,
                "text": "Partial interim transcript.",
            }
        ],
    )
    r_stale = await client.post(
        "/api/v1/transcripts",
        headers={"Authorization": f"Bearer {token}", "Idempotency-Key": "k-rev-1-stale"},
        json=rev1_stale,
    )
    assert r_stale.status_code == 202
    assert r_stale.json()["ingest_order_status"] == "OUT_OF_ORDER_STALE"
    assert r_stale.json()["is_latest"] is False
    assert len(dispatched) == 1  # No redundant dispatch

    # Newer revision 3 supersedes run_2 and rotates is_latest atomically
    rev3_body = _transcript_body(
        external_call_id="call-rev-order",
        revision_number=3,
        turns=[
            {
                "turn_index": 0,
                "speaker_id": "a1",
                "speaker_role": "AGENT",
                "start_ms": 0,
                "end_ms": 1100,
                "text": "Hello, this call may be recorded. Everything is verified.",
            }
        ],
    )
    r3 = await client.post(
        "/api/v1/transcripts",
        headers={"Authorization": f"Bearer {token}", "Idempotency-Key": "k-rev-3"},
        json=rev3_body,
    )
    assert r3.status_code == 202
    assert r3.json()["ingest_order_status"] == "ACCEPTED_LATEST"
    assert r3.json()["is_latest"] is True
    rev_3_id = uuid.UUID(r3.json()["transcript_id"])
    run_3_id = uuid.UUID(r3.json()["audit_run"]["id"])

    # Clean non-critical call settles as PARTIALLY_VERIFIED (never COMPLETED / safe_verified)
    assert acquire_deterministic_lease_sync(
        sync_factory, tenant_id=tenant_id, audit_run_id=run_3_id, worker_id="w-clean"
    ).acquired
    out_3 = execute_deterministic_audit_sync(
        sync_factory, tenant_id=tenant_id, audit_run_id=run_3_id, worker_id="w-clean"
    )
    assert out_3.status == "PARTIALLY_VERIFIED"
    assert out_3.violation_count == 0

    with tenant_sync_session(sync_factory, tenant_id) as s:
        r2_db = s.get(TranscriptRevision, rev_2_id)
        r3_db = s.get(TranscriptRevision, rev_3_id)
        run2_db = s.get(AuditRun, run_2_id)
        assert r2_db is not None and r2_db.is_latest is False
        assert r3_db is not None and r3_db.is_latest is True
        assert run2_db is not None and run2_db.status == "SUPERSEDED"


async def test_tenant_isolation_rbac_and_api_key_phase3_endpoints(
    phase3_client: tuple[
        httpx.AsyncClient,
        async_sessionmaker[AsyncSession],
        sessionmaker[Session],
        Settings,
        list[tuple[uuid.UUID, uuid.UUID]],
    ],
) -> None:
    """Enforce RBAC + strict tenant isolation (404 cross-tenant) across all Phase 3 routes."""
    client, _, sync_factory, settings, _ = phase3_client
    _seed_tenant_user(
        sync_factory,
        slug="iso-a",
        email="admin-a@iso.test",
        password="IsoPassword-Alpha-1!",
        role=Role.TENANT_ADMIN,
        settings=settings,
    )
    _seed_tenant_user(
        sync_factory,
        slug="iso-b",
        email="admin-b@iso.test",
        password="IsoPassword-Beta-1!",
        role=Role.TENANT_ADMIN,
        settings=settings,
    )
    tok_a = await _login(client, "admin-a@iso.test", "IsoPassword-Alpha-1!")
    tok_b = await _login(client, "admin-b@iso.test", "IsoPassword-Beta-1!")

    # Provision INGEST_SERVICE API key + REVIEWER in Tenant A
    key_resp = await client.post(
        "/api/v1/auth/api-keys",
        headers={"Authorization": f"Bearer {tok_a}"},
        json={"name": "ingester", "role": "INGEST_SERVICE"},
    )
    assert key_resp.status_code == 201
    api_key = key_resp.json()["api_key"]

    rev_user = await client.post(
        "/api/v1/auth/users",
        headers={"Authorization": f"Bearer {tok_a}"},
        json={
            "email": "reviewer@iso.test",
            "full_name": "Reviewer",
            "password": "ReviewerPassword-123!",
            "role": "REVIEWER",
        },
    )
    assert rev_user.status_code == 201
    tok_reviewer = await _login(client, "reviewer@iso.test", "ReviewerPassword-123!")

    # REVIEWER cannot ingest transcripts (403)
    denied_ingest = await client.post(
        "/api/v1/transcripts",
        headers={"Authorization": f"Bearer {tok_reviewer}", "Idempotency-Key": "rev-denied"},
        json=_transcript_body(),
    )
    assert denied_ingest.status_code == 403

    # INGEST_SERVICE API key succeeds on POST /transcripts and ignores spoofed X-Tenant-ID
    ing = await client.post(
        "/api/v1/transcripts?tenant_id=" + str(uuid7()),
        headers={
            "X-API-Key": api_key,
            "Idempotency-Key": "api-key-ingest-1",
            "X-Tenant-ID": str(uuid7()),
        },
        json=_transcript_body(external_call_id="call-iso-1"),
    )
    assert ing.status_code == 202
    tid_a = ing.json()["transcript_id"]
    rid_a = ing.json()["audit_run"]["id"]

    # INGEST_SERVICE cannot read back transcript text (403), but can check audit status (200)
    assert (
        await client.get(f"/api/v1/transcripts/{tid_a}", headers={"X-API-Key": api_key})
    ).status_code == 403
    assert (
        await client.get(f"/api/v1/audits/{rid_a}", headers={"X-API-Key": api_key})
    ).status_code == 200

    # Tenant B admin gets 404 across ALL Tenant A transcript and audit routes
    for path in (
        f"/api/v1/transcripts/{tid_a}",
        f"/api/v1/audits/{rid_a}",
        f"/api/v1/audits/{rid_a}/violations",
    ):
        cross = await client.get(path, headers={"Authorization": f"Bearer {tok_b}"})
        assert cross.status_code == 404


async def test_concurrent_ingestion_duplicate_idempotency_and_celery_delivery(
    phase3_client: tuple[
        httpx.AsyncClient,
        async_sessionmaker[AsyncSession],
        sessionmaker[Session],
        Settings,
        list[tuple[uuid.UUID, uuid.UUID]],
    ],
) -> None:
    """Concurrent identical ingestions create 1 run; duplicate worker deliveries stay idempotent."""
    client, _, sync_factory, settings, dispatched = phase3_client
    tenant_id, _ = _seed_tenant_user(
        sync_factory,
        slug="conc-p3",
        email="admin@conc-p3.test",
        password="ConcPassword-P3-1!",
        role=Role.TENANT_ADMIN,
        settings=settings,
    )
    token = await _login(client, "admin@conc-p3.test", "ConcPassword-P3-1!")
    body = _transcript_body(external_call_id="call-conc-001")

    responses = await asyncio.gather(
        *[
            client.post(
                "/api/v1/transcripts",
                headers={"Authorization": f"Bearer {token}", "Idempotency-Key": "conc-idem-1"},
                json=body,
            )
            for _ in range(8)
        ]
    )
    assert all(r.status_code == 202 for r in responses)
    replayed_flags = [r.headers["x-idempotency-replayed"] for r in responses]
    assert replayed_flags.count("false") == 1
    assert replayed_flags.count("true") == 7
    audit_run_id = uuid.UUID(responses[0].json()["audit_run"]["id"])
    assert len(dispatched) == 1

    # Simulate duplicate Celery task deliveries executing on the same audit_run_id
    assert acquire_deterministic_lease_sync(
        sync_factory, tenant_id=tenant_id, audit_run_id=audit_run_id, worker_id="w-1"
    ).acquired
    res_1 = execute_deterministic_audit_sync(
        sync_factory, tenant_id=tenant_id, audit_run_id=audit_run_id, worker_id="w-1"
    )
    second_lease = acquire_deterministic_lease_sync(
        sync_factory, tenant_id=tenant_id, audit_run_id=audit_run_id, worker_id="w-2"
    )
    assert second_lease.acquired is False
    assert second_lease.reason == "ALREADY_SETTLED"
    res_2 = execute_deterministic_audit_sync(
        sync_factory, tenant_id=tenant_id, audit_run_id=audit_run_id, worker_id="w-2"
    )
    assert res_2.idempotent_noop is True
    assert res_2.violation_count == res_1.violation_count

    with tenant_sync_session(sync_factory, tenant_id) as s:
        v_count = len(
            s.scalars(select(Violation).where(Violation.audit_run_id == audit_run_id)).all()
        )
        ev_count = len(
            s.scalars(
                select(EvidenceSegment).where(EvidenceSegment.audit_run_id == audit_run_id)
            ).all()
        )
        assert v_count == res_1.violation_count
        assert ev_count >= v_count


async def test_outbox_recovery_abandoned_lease_reaper_and_terminal_failure(
    phase3_client: tuple[
        httpx.AsyncClient,
        async_sessionmaker[AsyncSession],
        sessionmaker[Session],
        Settings,
        list[tuple[uuid.UUID, uuid.UUID]],
    ],
) -> None:
    """Verify outbox dispatch after broker failure, abandoned lease recovery, and FAILED state."""
    client, _, sync_factory, settings, _ = phase3_client
    tenant_id, _ = _seed_tenant_user(
        sync_factory,
        slug="recover-p3",
        email="admin@recover.test",
        password="RecoverPassword-123!",
        role=Role.TENANT_ADMIN,
        settings=settings,
    )
    token = await _login(client, "admin@recover.test", "RecoverPassword-123!")

    # 1) Simulate Redis outage during immediate dispatch -> HTTP still returns 202 w/ PENDING outbox
    def _failing_dispatcher(_tid: uuid.UUID, _rid: uuid.UUID) -> None:
        raise ConnectionError("Redis unavailable")

    app.state.audit_dispatcher = _failing_dispatcher
    resp = await client.post(
        "/api/v1/transcripts",
        headers={"Authorization": f"Bearer {token}", "Idempotency-Key": "outbox-rec-1"},
        json=_transcript_body(external_call_id="call-outbox-1"),
    )
    assert resp.status_code == 202
    run_id = uuid.UUID(resp.json()["audit_run"]["id"])

    with tenant_sync_session(sync_factory, tenant_id) as s:
        outbox = s.scalar(select(AuditOutbox).where(AuditOutbox.audit_run_id == run_id))
        assert outbox is not None and outbox.status == "PENDING"
        # AuditOutbox must enforce FORCE RLS and zero DELETE privileges
        perms = s.execute(
            text(
                "SELECT has_table_privilege(current_user, 'audit_outbox', 'DELETE')"
            )
        ).scalar_one()
        assert perms is False

    # Outbox reaper recovers and dispatches pending job cleanly
    recovered_queue: list[tuple[uuid.UUID, uuid.UUID]] = []
    dispatched_count = dispatch_due_outbox_jobs_sync(
        sync_factory,
        dispatcher=lambda tid, rid: recovered_queue.append((tid, rid)),
    )
    assert dispatched_count == 1
    assert recovered_queue == [(tenant_id, run_id)]

    with tenant_sync_session(sync_factory, tenant_id) as s:
        outbox_after = s.scalar(select(AuditOutbox).where(AuditOutbox.audit_run_id == run_id))
        assert outbox_after is not None and outbox_after.status == "DISPATCHED"

    # 2) Simulate worker crash while RUNNING with expired lease -> reaper reclaims lease cleanly
    assert acquire_deterministic_lease_sync(
        sync_factory, tenant_id=tenant_id, audit_run_id=run_id, worker_id="crashed-worker"
    ).acquired
    with tenant_sync_session(sync_factory, tenant_id) as s:
        run_db = s.get(AuditRun, run_id)
        assert run_db is not None
        run_db.lease_expires_at = datetime.now(UTC) - timedelta(seconds=30)

    requeued: list[tuple[uuid.UUID, uuid.UUID]] = []
    reaper_stats = recover_abandoned_audit_runs_sync(
        sync_factory,
        dispatcher=lambda tid, rid: requeued.append((tid, rid)),
        max_retries=2,
    )
    assert reaper_stats == {"recovered": 1, "failed": 0}
    assert requeued == [(tenant_id, run_id)]

    # 3) Bounded retry exhaustion transitions cleanly to terminal FAILED state
    assert (
        record_retry_or_terminal_failure_sync(
            sync_factory,
            tenant_id=tenant_id,
            audit_run_id=run_id,
            worker_id="retry-w",
            failure_code="TRANSIENT_ERR",
            error_message="boom",
            current_retries=1,
            max_retries=2,
            permanent=False,
        )
        is True
    )
    assert (
        record_retry_or_terminal_failure_sync(
            sync_factory,
            tenant_id=tenant_id,
            audit_run_id=run_id,
            worker_id="retry-w",
            failure_code="MAX_RETRIES_EXHAUSTED",
            error_message=str(PermanentAuditError("FATAL", "exhausted")),
            current_retries=2,
            max_retries=2,
            permanent=False,
        )
        is False
    )

    with tenant_sync_session(sync_factory, tenant_id) as s:
        failed_run = s.get(AuditRun, run_id)
        assert failed_run is not None
        assert failed_run.status == "FAILED"
        assert failed_run.failure_code == "MAX_RETRIES_EXHAUSTED"
        chain_ok, _ = verify_audit_chain_sync(s, run_id)
        assert chain_ok is True
