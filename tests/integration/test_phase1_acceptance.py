"""Phase 1 acceptance tests: least-privilege DB, credential isolation, RLS, and FSM."""

from __future__ import annotations

import hashlib
from datetime import UTC, datetime
from decimal import Decimal
from pathlib import Path

import pytest
import yaml
from alembic import command
from alembic.config import Config
from sqlalchemy import Engine, create_engine, select, text
from sqlalchemy.exc import IntegrityError, ProgrammingError
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine
from sqlalchemy.orm import Session, sessionmaker

from voxguard.core.config import Settings
from voxguard.core.db import (
    build_async_engine,
    build_sync_engine,
    set_tenant_context_async,
    set_tenant_context_sync,
    tenant_async_session,
    tenant_sync_session,
)
from voxguard.core.ids import uuid7
from voxguard.db.models import (
    Agent,
    AuditRun,
    Conversation,
    EvidenceSegment,
    HumanReview,
    IdempotencyRecord,
    Policy,
    PolicyVersion,
    ProcessingEvent,
    Tenant,
    TranscriptRevision,
    Violation,
)

REPO_ROOT = Path(__file__).resolve().parents[2]

IMMUTABLE_TABLES: tuple[str, ...] = (
    "transcript_revisions",
    "violations",
    "evidence_segments",
    "processing_events",
    "idempotency_records",
)

UPDATABLE_TABLES: tuple[str, ...] = (
    "tenants",
    "agents",
    "conversations",
    "policies",
    "policy_versions",
    "audit_runs",
    "human_reviews",
)

ALL_TABLES: tuple[str, ...] = IMMUTABLE_TABLES + UPDATABLE_TABLES


def _sha256(val: str) -> str:
    return hashlib.sha256(val.encode("utf-8")).hexdigest()


@pytest.fixture()
def fresh_db(admin_engine: Engine) -> Engine:
    """Reset and migrate database cleanly through head before each acceptance test."""
    cfg = Config(str(REPO_ROOT / "alembic.ini"))
    cfg.set_main_option("script_location", str(REPO_ROOT / "migrations"))
    cfg.attributes["sqlalchemy_url"] = admin_engine.url
    command.downgrade(cfg, "base")
    command.upgrade(cfg, "head")
    return admin_engine


def _seed_audit_run(
    session: Session,
    slug: str,
    *,
    turn_text: str = "Your loan balance is INR 50,000.",
) -> tuple[Tenant, Agent, Policy, PolicyVersion, Conversation, TranscriptRevision, AuditRun]:
    """Create a complete tenant->agent->policy->conversation->revision->audit_run graph."""
    t_id = uuid7()
    tenant = Tenant(
        id=t_id,
        slug=slug,
        name=f"Tenant {slug}",
        status="ACTIVE",
        api_key_hash=_sha256(f"key-{slug}"),
    )
    session.add(tenant)
    session.flush()
    set_tenant_context_sync(session, t_id)

    agent = Agent(
        id=uuid7(),
        tenant_id=t_id,
        external_agent_id=f"bot-{slug}",
        name="Voice Bot",
        environment="PROD",
    )
    policy = Policy(
        id=uuid7(),
        tenant_id=t_id,
        policy_key=f"pol-{slug}",
        name="Policy",
    )
    session.add_all([agent, policy])
    session.flush()

    pv = PolicyVersion(
        id=uuid7(),
        tenant_id=t_id,
        policy_id=policy.id,
        version_number=1,
        status="PUBLISHED",
        rules_spec={"deterministic_rules": [], "semantic_rules": []},
        spec_checksum=_sha256(f"spec-{slug}"),
        created_by="admin",
    )
    session.add(pv)
    session.flush()
    policy.active_version_id = pv.id

    conv = Conversation(
        id=uuid7(),
        tenant_id=t_id,
        agent_id=agent.id,
        external_call_id=f"call-{slug}",
        direction="OUTBOUND",
        latest_revision_number=1,
        started_at=datetime.now(UTC),
    )
    session.add(conv)
    session.flush()

    rev = TranscriptRevision(
        id=uuid7(),
        tenant_id=t_id,
        conversation_id=conv.id,
        revision_number=1,
        content_hash=_sha256(f"{slug}:{turn_text}"),
        is_latest=True,
        ingest_order_status="ACCEPTED_LATEST",
        turn_count=1,
        turns_redacted=[{"turn_index": 0, "text_redacted": turn_text}],
    )
    session.add(rev)
    session.flush()

    run = AuditRun(
        id=uuid7(),
        tenant_id=t_id,
        conversation_id=conv.id,
        transcript_revision_id=rev.id,
        policy_version_id=pv.id,
        status="RUNNING",
    )
    session.add(run)
    session.flush()
    return tenant, agent, policy, pv, conv, rev, run


# ---------------------------------------------------------------------------
# Check 1 — Least-privilege DB role & credential isolation
# ---------------------------------------------------------------------------


def test_settings_default_runtime_urls_use_voxguard_app_not_admin() -> None:
    """Default FastAPI and Celery URLs must target voxguard_app, never voxguard_admin."""
    cfg = Settings(_env_file=None)  # type: ignore[call-arg]
    assert "voxguard_app:" in cfg.database_url
    assert "voxguard_app:" in cfg.database_sync_url
    assert "voxguard_admin" not in cfg.database_url
    assert "voxguard_admin" not in cfg.database_sync_url


def test_docker_compose_isolates_runtime_and_migration_credentials() -> None:
    """Compose must never pass .env wholesale or expose admin/migration secrets to runtime."""
    compose = yaml.safe_load((REPO_ROOT / "docker-compose.yml").read_text(encoding="utf-8"))
    services = compose["services"]

    for svc_name in ("postgres", "migrate", "api", "worker", "web"):
        assert "env_file" not in services[svc_name], (
            f"{svc_name} must not mount full .env via env_file"
        )

    forbidden_runtime_keys = {
        "POSTGRES_USER",
        "POSTGRES_PASSWORD",
        "DATABASE_MIGRATION_URL",
        "VOXGUARD_APP_DB_PASSWORD",
    }
    for runtime_svc in ("api", "worker", "web"):
        env_keys = set(services[runtime_svc].get("environment", {}).keys())
        overlap = env_keys & forbidden_runtime_keys
        assert not overlap, f"{runtime_svc} exposes forbidden credentials: {overlap}"

    assert "DATABASE_URL" in services["api"]["environment"]
    assert "DATABASE_SYNC_URL" in services["api"]["environment"]
    assert "DATABASE_URL" in services["worker"]["environment"]
    assert "DATABASE_SYNC_URL" in services["worker"]["environment"]
    assert "DATABASE_MIGRATION_URL" in services["migrate"]["environment"]


def test_least_privilege_grants_and_prohibited_mutations_as_voxguard_app(
    fresh_db: Engine,
    app_session_factory: sessionmaker[Session],
) -> None:
    """Verify 12-table privilege matrix and reject prohibited UPDATE/DELETE as voxguard_app."""
    with app_session_factory() as s, s.begin():
        role, is_super, has_bypass, can_create_public = s.execute(
            text(
                "SELECT current_user, r.rolsuper, r.rolbypassrls, "
                "has_schema_privilege(current_user, 'public', 'CREATE') "
                "FROM pg_roles r WHERE r.rolname = current_user"
            )
        ).one()
        assert role == "voxguard_app"
        assert is_super is False
        assert has_bypass is False
        assert can_create_public is False

        seqs = s.execute(
            text(
                "SELECT sequence_name FROM information_schema.sequences "
                "WHERE sequence_schema = 'public'"
            )
        ).scalars().all()
        assert seqs == []

        for tbl in IMMUTABLE_TABLES:
            perms = s.execute(
                text(
                    "SELECT "
                    "has_table_privilege(current_user, :t, 'SELECT'), "
                    "has_table_privilege(current_user, :t, 'INSERT'), "
                    "has_table_privilege(current_user, :t, 'UPDATE'), "
                    "has_table_privilege(current_user, :t, 'DELETE'), "
                    "has_table_privilege(current_user, :t, 'TRUNCATE')"
                ),
                {"t": tbl},
            ).one()
            assert tuple(perms) == (True, True, False, False, False), (
                f"Unexpected privileges on immutable table {tbl}: {perms}"
            )

        for tbl in UPDATABLE_TABLES:
            perms = s.execute(
                text(
                    "SELECT "
                    "has_table_privilege(current_user, :t, 'SELECT'), "
                    "has_table_privilege(current_user, :t, 'INSERT'), "
                    "has_table_privilege(current_user, :t, 'UPDATE'), "
                    "has_table_privilege(current_user, :t, 'DELETE'), "
                    "has_table_privilege(current_user, :t, 'TRUNCATE')"
                ),
                {"t": tbl},
            ).one()
            assert tuple(perms) == (True, True, True, False, False), (
                f"Unexpected privileges on updatable table {tbl}: {perms}"
            )

        # DDL and TRUNCATE must fail
        with pytest.raises(ProgrammingError), s.begin_nested():
            s.execute(text("CREATE TABLE unauthorized_probe (id int)"))

        for tbl in ALL_TABLES:
            # DELETE must fail on ALL 12 tables
            with pytest.raises(ProgrammingError), s.begin_nested():
                s.execute(text(f"DELETE FROM {tbl}"))

        for tbl in IMMUTABLE_TABLES:
            # UPDATE must fail on all 5 immutable/append-only tables
            with pytest.raises(ProgrammingError), s.begin_nested():
                s.execute(text(f"UPDATE {tbl} SET tenant_id = tenant_id"))

        # Permitted INSERT + SELECT works on immutable idempotency_records
        tenant, _, _, _, _, _, _ = _seed_audit_run(s, "priv-ok")
        rec = IdempotencyRecord(
            tenant_id=tenant.id,
            endpoint="/api/v1/conversations:ingest",
            idempotency_key="idem-ok",
            request_hash=_sha256("req-ok"),
            status_code=202,
            response_body={"ok": True},
            expires_at=datetime.now(UTC),
        )
        s.add(rec)
        s.flush()
        loaded = s.get(IdempotencyRecord, (tenant.id, "/api/v1/conversations:ingest", "idem-ok"))
        assert loaded is not None and loaded.status_code == 202


# ---------------------------------------------------------------------------
# Check 2 — Actual application async & sync RLS session lifecycle
# ---------------------------------------------------------------------------


async def test_async_app_session_rls_commit_rollback_and_pool_reuse(
    fresh_db: Engine,
    app_engine: Engine,
) -> None:
    """Verify FastAPI asyncpg session path enforces RLS across commit, rollback, and pool reuse."""
    async_url = app_engine.url.set(drivername="postgresql+asyncpg")
    probe_engine = build_async_engine(async_url)
    async with probe_engine.connect() as conn:
        user = (await conn.execute(text("SELECT current_user"))).scalar_one()
        assert user == "voxguard_app"
    await probe_engine.dispose()

    engine = create_async_engine(async_url, pool_size=1, max_overflow=0)
    factory: async_sessionmaker[AsyncSession] = async_sessionmaker(
        bind=engine, expire_on_commit=False
    )

    try:
        t_a = uuid7()
        t_b = uuid7()

        async with factory() as s, s.begin():
            s.add_all(
                [
                    Tenant(
                        id=t_a,
                        slug="async-a",
                        name="Async A",
                        status="ACTIVE",
                        api_key_hash=_sha256("aa"),
                    ),
                    Tenant(
                        id=t_b,
                        slug="async-b",
                        name="Async B",
                        status="ACTIVE",
                        api_key_hash=_sha256("ab"),
                    ),
                ]
            )

        async with tenant_async_session(factory, t_a) as s:
            pid_1 = (await s.execute(text("SELECT pg_backend_pid()"))).scalar_one()
            s.add(
                Agent(
                    id=uuid7(),
                    tenant_id=t_a,
                    external_agent_id="async-bot-a",
                    name="Async Bot A",
                    environment="PROD",
                )
            )

        async with factory() as s, s.begin():
            pid_2 = (await s.execute(text("SELECT pg_backend_pid()"))).scalar_one()
            assert pid_2 == pid_1
            ctx = (
                await s.execute(text("SELECT current_setting('app.current_tenant_id', true)"))
            ).scalar_one()
            assert ctx in ("", None)
            assert (await s.scalars(select(Agent))).all() == []

        with pytest.raises(RuntimeError, match="simulated failure"):
            async with tenant_async_session(factory, t_a) as s:
                s.add(
                    Agent(
                        id=uuid7(),
                        tenant_id=t_a,
                        external_agent_id="rolled-back-bot",
                        name="Rolled Back",
                        environment="PROD",
                    )
                )
                raise RuntimeError("simulated failure")

        async with tenant_async_session(factory, t_b) as s:
            pid_3 = (await s.execute(text("SELECT pg_backend_pid()"))).scalar_one()
            assert pid_3 == pid_1
            assert (await s.scalars(select(Agent))).all() == []

        async with tenant_async_session(factory, t_a) as s:
            agents_a = (await s.scalars(select(Agent))).all()
            assert [a.external_agent_id for a in agents_a] == ["async-bot-a"]

            with pytest.raises(ProgrammingError):
                await set_tenant_context_async(s, t_a)
                s.add(
                    Agent(
                        id=uuid7(),
                        tenant_id=t_b,
                        external_agent_id="forged",
                        name="Forged",
                        environment="PROD",
                    )
                )
                await s.flush()
    finally:
        await engine.dispose()


def test_sync_worker_session_rls_commit_rollback_and_pool_reuse(
    fresh_db: Engine,
    app_engine: Engine,
) -> None:
    """Verify Celery worker sync psycopg session path enforces RLS on commit/rollback/reuse."""
    sync_url = app_engine.url
    probe = build_sync_engine(sync_url)
    with probe.connect() as conn:
        assert conn.execute(text("SELECT current_user")).scalar_one() == "voxguard_app"
    probe.dispose()

    engine = create_engine(sync_url, pool_size=1, max_overflow=0)
    factory = sessionmaker(bind=engine, expire_on_commit=False)

    try:
        t_a = uuid7()
        t_b = uuid7()
        with factory() as s, s.begin():
            s.add_all(
                [
                    Tenant(
                        id=t_a,
                        slug="sync-a",
                        name="Sync A",
                        status="ACTIVE",
                        api_key_hash=_sha256("sa"),
                    ),
                    Tenant(
                        id=t_b,
                        slug="sync-b",
                        name="Sync B",
                        status="ACTIVE",
                        api_key_hash=_sha256("sb"),
                    ),
                ]
            )

        with tenant_sync_session(factory, t_a) as s:
            pid_1 = s.execute(text("SELECT pg_backend_pid()")).scalar_one()
            s.add(
                Policy(
                    id=uuid7(),
                    tenant_id=t_a,
                    policy_key="sync-pol-a",
                    name="Sync Policy A",
                )
            )

        with (
            pytest.raises(RuntimeError, match="worker crash"),
            tenant_sync_session(factory, t_a) as s,
        ):
            s.add(
                Policy(
                    id=uuid7(),
                    tenant_id=t_a,
                    policy_key="sync-pol-aborted",
                    name="Aborted",
                )
            )
            raise RuntimeError("worker crash")

        with tenant_sync_session(factory, t_b) as s:
            pid_2 = s.execute(text("SELECT pg_backend_pid()")).scalar_one()
            assert pid_2 == pid_1
            assert s.scalars(select(Policy)).all() == []
    finally:
        engine.dispose()


# ---------------------------------------------------------------------------
# Check 3 — Critical finding invariants, state transitions & preservation
# ---------------------------------------------------------------------------


def test_critical_finding_under_reporting_and_suppression_rejected(
    fresh_db: Engine,
    app_session_factory: sessionmaker[Session],
) -> None:
    """Cross-table deferred constraints must reject under-reported or unreviewed criticals."""
    # 1) Inserting a CRITICAL violation while leaving audit_runs.overall_severity='LOW' fails COMMIT
    with (
        pytest.raises(ProgrammingError, match="cannot be suppressed"),
        app_session_factory() as s,
        s.begin(),
    ):
        tenant, _, _, _, _, _, run = _seed_audit_run(s, "under-report")
        run.risk_score = Decimal("0.1000")
        run.overall_severity = "LOW"
        run.violation_count = 1
        run.semantic_status = "SUCCEEDED"
        run.status = "COMPLETED"
        s.add(
            Violation(
                id=uuid7(),
                tenant_id=tenant.id,
                audit_run_id=run.id,
                rule_id="RULE_KYC_BEFORE_BALANCE",
                category="KYC_BYPASS",
                severity="CRITICAL",
                confidence=Decimal("1.0"),
                calibrated_confidence=Decimal("1.0"),
                detector_type="DETERMINISTIC",
                verification_status="DETERMINISTIC_EXACT",
                primary_turn_index=0,
                rationale="Under-reported critical finding.",
            )
        )

    # 2) CRITICAL overall_severity in REVIEW_REQUIRED with review_status='NOT_REQUIRED' fails CHECK
    with app_session_factory() as s, s.begin():
        _, _, _, _, _, _, run = _seed_audit_run(s, "crit-no-rev")
        with pytest.raises(IntegrityError), s.begin_nested():
            run.overall_severity = "CRITICAL"
            run.status = "REVIEW_REQUIRED"
            run.review_status = "NOT_REQUIRED"
            s.flush()
        s.expire(run)

        for bad_status in ("COMPLETED", "PARTIALLY_VERIFIED"):
            with pytest.raises(IntegrityError), s.begin_nested():
                run.risk_score = Decimal("0.0500")
                run.overall_severity = "CRITICAL"
                run.violation_count = 1
                run.semantic_status = "SUCCEEDED"
                run.status = bad_status
                run.review_status = "NOT_REQUIRED"
                s.flush()
            s.expire(run)


def test_audit_run_terminal_regression_and_retry_attempt_group(
    fresh_db: Engine,
    app_session_factory: sessionmaker[Session],
) -> None:
    """Terminal audit_run states cannot regress; retries create a new attempt_group row."""
    for terminal_status, sem_status in (
        ("COMPLETED", "SUCCEEDED"),
        ("PARTIALLY_VERIFIED", "SKIPPED_BY_POLICY"),
        ("FAILED", "FAILED"),
        ("SUPERSEDED", "PENDING"),
    ):
        with app_session_factory() as s, s.begin():
            tenant, _, _, pv, conv, rev, run = _seed_audit_run(s, f"term-{terminal_status.lower()}")
            run.semantic_status = sem_status
            run.status = terminal_status
            s.flush()

            for regressed in ("QUEUED", "RUNNING"):
                with pytest.raises(Exception, match="terminal state regression"), s.begin_nested():
                    run.status = regressed
                    s.flush()
                s.expire(run)

            # Retry of a FAILED run creates a new audit_runs row with attempt_group=2
            if terminal_status == "FAILED":
                retry_run = AuditRun(
                    id=uuid7(),
                    tenant_id=tenant.id,
                    conversation_id=conv.id,
                    transcript_revision_id=rev.id,
                    policy_version_id=pv.id,
                    attempt_group=2,
                    status="QUEUED",
                )
                s.add(retry_run)
                s.flush()
                assert retry_run.attempt_group == 2


def test_human_review_transitions_audit_event_and_evidence_preservation(
    fresh_db: Engine,
    app_session_factory: sessionmaker[Session],
) -> None:
    """Review resolution requires event logging, rejects regression, and preserves evidence."""
    turn_text = "Your loan balance is INR 50,000."

    # 1) Attempting to resolve HumanReview without REVIEW_RESOLVED ProcessingEvent fails COMMIT
    with (
        pytest.raises(ProgrammingError, match="REVIEW_RESOLVED"),
        app_session_factory() as s,
        s.begin(),
    ):
        tenant, _, _, _, _, _, run = _seed_audit_run(s, "no-evt", turn_text=turn_text)
        run.overall_severity = "MEDIUM"
        run.violation_count = 0
        run.semantic_status = "SKIPPED_BY_POLICY"
        run.status = "REVIEW_REQUIRED"
        run.review_status = "PENDING_REVIEW"
        review = HumanReview(
            id=uuid7(),
            tenant_id=tenant.id,
            audit_run_id=run.id,
            violation_id=None,
            priority=75,
            trigger_reason="UNCERTAINTY_BAND",
            status="CLAIMED",
            claimed_by="reviewer_1",
        )
        s.add(review)
        s.flush()

        review.status = "RESOLVED"
        review.decision = "CONFIRMED"
        review.reviewer_id = "reviewer_1"
        review.resolved_at = datetime.now(UTC)
        run.review_status = "RESOLVED"
        run.status = "PARTIALLY_VERIFIED"

    # 2) Full valid critical workflow + regression rejection + immutability verification
    with app_session_factory() as s, s.begin():
        tenant, _, _, _, _, rev, run = _seed_audit_run(s, "valid-fsm", turn_text=turn_text)
        run.risk_score = Decimal("0.0500")
        run.overall_severity = "CRITICAL"
        run.violation_count = 1
        run.semantic_status = "SKIPPED_BY_POLICY"
        run.verification_scope = "DETERMINISTIC_ONLY"
        run.status = "REVIEW_REQUIRED"
        run.review_status = "PENDING_REVIEW"

        viol = Violation(
            id=uuid7(),
            tenant_id=tenant.id,
            audit_run_id=run.id,
            rule_id="RULE_KYC_BEFORE_BALANCE",
            category="KYC_BYPASS",
            severity="CRITICAL",
            confidence=Decimal("1.0"),
            calibrated_confidence=Decimal("1.0"),
            detector_type="DETERMINISTIC",
            verification_status="DETERMINISTIC_EXACT",
            primary_turn_index=0,
            rationale="Balance disclosed without KYC.",
        )
        s.add(viol)
        s.flush()

        ev = EvidenceSegment(
            id=uuid7(),
            tenant_id=tenant.id,
            audit_run_id=run.id,
            violation_id=viol.id,
            transcript_revision_id=rev.id,
            turn_index=0,
            char_start=0,
            char_end=len(turn_text),
            speaker_role="AGENT",
            excerpt_redacted=turn_text,
            excerpt_hash=_sha256(turn_text),
        )
        review = HumanReview(
            id=uuid7(),
            tenant_id=tenant.id,
            audit_run_id=run.id,
            violation_id=viol.id,
            priority=100,
            trigger_reason="CRITICAL_SEVERITY",
            status="PENDING",
        )
        s.add_all([ev, review])
        s.flush()

        # Resolution without decision/reviewer_id/resolved_at fails CHECK
        with pytest.raises(IntegrityError), s.begin_nested():
            review.status = "RESOLVED"
            s.flush()
        s.expire(review)

        # REVIEW_REQUIRED -> COMPLETED without review_status = 'RESOLVED' fails trigger
        with (
            pytest.raises(Exception, match="requires review_status = RESOLVED"),
            s.begin_nested(),
        ):
            run.semantic_status = "SUCCEEDED"
            run.status = "COMPLETED"
            s.flush()
        s.expire(run)

        # Claim then resolve explicitly with REVIEW_RESOLVED audit event
        review.status = "CLAIMED"
        review.claimed_by = "reviewer_007"
        s.flush()

        review.status = "RESOLVED"
        review.decision = "FALSE_POSITIVE"
        review.reviewer_id = "reviewer_007"
        review.reviewer_notes = "OTP completed earlier out-of-band."
        review.resolved_at = datetime.now(UTC)

        run.review_status = "RESOLVED"
        run.status = "PARTIALLY_VERIFIED"

        evt = ProcessingEvent(
            id=uuid7(),
            tenant_id=tenant.id,
            audit_run_id=run.id,
            seq_no=1,
            event_type="REVIEW_RESOLVED",
            stage="HITL",
            actor_type="REVIEWER",
            actor_id="reviewer_007",
            idempotency_token="rev-res-1",
            payload={"decision": "FALSE_POSITIVE", "review_id": str(review.id)},
            prev_event_hash="0" * 64,
            event_hash=_sha256("review-resolved-1"),
        )
        s.add(evt)
        s.flush()

        # Resolved human_review cannot regress to PENDING or CLAIMED
        for bad_rev_state in ("PENDING", "CLAIMED", "EXPIRED"):
            with pytest.raises(Exception, match="immutable"), s.begin_nested():
                review.status = bad_rev_state
                s.flush()
            s.expire(review)

        # Original violations and evidence remain intact and immutable under voxguard_app
        assert s.get(Violation, viol.id) is not None
        assert s.get(EvidenceSegment, ev.id) is not None
        with pytest.raises(ProgrammingError), s.begin_nested():
            s.execute(text("UPDATE violations SET severity = 'LOW'"))
        with pytest.raises(ProgrammingError), s.begin_nested():
            s.execute(text("DELETE FROM evidence_segments"))


def test_bidirectional_review_consistency_and_exact_violation_count(
    fresh_db: Engine,
    app_session_factory: sessionmaker[Session],
) -> None:
    """Verify 0004 invariants: review/run/event cross-table checks & exact violation_count."""
    turn_text = "Your loan balance is INR 50,000."

    # A) RESOLVED human_review while audit_run remains IN_REVIEW fails COMMIT
    with (
        pytest.raises(ProgrammingError, match="review_status = RESOLVED"),
        app_session_factory() as s,
        s.begin(),
    ):
        tenant, _, _, _, _, _, run = _seed_audit_run(s, "in-review-mismatch", turn_text=turn_text)
        run.semantic_status = "SKIPPED_BY_POLICY"
        run.status = "REVIEW_REQUIRED"
        run.review_status = "IN_REVIEW"
        review = HumanReview(
            id=uuid7(),
            tenant_id=tenant.id,
            audit_run_id=run.id,
            violation_id=None,
            trigger_reason="UNCERTAINTY_BAND",
            status="RESOLVED",
            decision="CONFIRMED",
            reviewer_id="reviewer_a",
            resolved_at=datetime.now(UTC),
        )
        evt = ProcessingEvent(
            id=uuid7(),
            tenant_id=tenant.id,
            audit_run_id=run.id,
            seq_no=1,
            event_type="REVIEW_RESOLVED",
            stage="HITL",
            actor_type="REVIEWER",
            actor_id="reviewer_a",
            idempotency_token="mismatch-1",
            prev_event_hash="0" * 64,
            event_hash=_sha256("mismatch-1"),
        )
        s.add_all([review, evt])

    # B) audit_run marked RESOLVED without a RESOLVED human_review fails COMMIT
    with (
        pytest.raises(ProgrammingError, match="requires resolved review"),
        app_session_factory() as s,
        s.begin(),
    ):
        tenant, _, _, _, _, _, run = _seed_audit_run(s, "run-resolved-no-hr", turn_text=turn_text)
        run.semantic_status = "SKIPPED_BY_POLICY"
        run.status = "PARTIALLY_VERIFIED"
        run.review_status = "RESOLVED"
        evt = ProcessingEvent(
            id=uuid7(),
            tenant_id=tenant.id,
            audit_run_id=run.id,
            seq_no=1,
            event_type="REVIEW_RESOLVED",
            stage="HITL",
            actor_type="REVIEWER",
            actor_id="reviewer_b",
            idempotency_token="no-hr-1",
            prev_event_hash="0" * 64,
            event_hash=_sha256("no-hr-1"),
        )
        s.add(evt)

    # C) REVIEW_RESOLVED event with wrong actor_id fails COMMIT
    with (
        pytest.raises(ProgrammingError, match="REVIEW_RESOLVED"),
        app_session_factory() as s,
        s.begin(),
    ):
        tenant, _, _, _, _, _, run = _seed_audit_run(s, "wrong-actor", turn_text=turn_text)
        run.semantic_status = "SKIPPED_BY_POLICY"
        run.status = "PARTIALLY_VERIFIED"
        run.review_status = "RESOLVED"
        review = HumanReview(
            id=uuid7(),
            tenant_id=tenant.id,
            audit_run_id=run.id,
            violation_id=None,
            trigger_reason="UNCERTAINTY_BAND",
            status="RESOLVED",
            decision="CONFIRMED",
            reviewer_id="reviewer_real",
            resolved_at=datetime.now(UTC),
        )
        evt = ProcessingEvent(
            id=uuid7(),
            tenant_id=tenant.id,
            audit_run_id=run.id,
            seq_no=1,
            event_type="REVIEW_RESOLVED",
            stage="HITL",
            actor_type="REVIEWER",
            actor_id="reviewer_impostor",
            idempotency_token="wrong-actor-1",
            prev_event_hash="0" * 64,
            event_hash=_sha256("wrong-actor-1"),
        )
        s.add_all([review, evt])

    # D) Over-reported violation_count fails COMMIT
    with (
        pytest.raises(ProgrammingError, match="must equal persisted violations"),
        app_session_factory() as s,
        s.begin(),
    ):
        _, _, _, _, _, _, run = _seed_audit_run(s, "over-count", turn_text=turn_text)
        run.semantic_status = "SKIPPED_BY_POLICY"
        run.status = "PARTIALLY_VERIFIED"
        run.violation_count = 3

    # E) Under-reported violation_count on non-critical violation also fails COMMIT
    with (
        pytest.raises(ProgrammingError, match="must equal persisted violations"),
        app_session_factory() as s,
        s.begin(),
    ):
        tenant, _, _, _, _, _, run = _seed_audit_run(s, "under-count-low", turn_text=turn_text)
        run.semantic_status = "SUCCEEDED"
        run.status = "COMPLETED"
        run.violation_count = 0
        s.add(
            Violation(
                id=uuid7(),
                tenant_id=tenant.id,
                audit_run_id=run.id,
                rule_id="RULE_MINOR_STYLE",
                category="TONE",
                severity="LOW",
                confidence=Decimal("0.9"),
                calibrated_confidence=Decimal("0.9"),
                detector_type="DETERMINISTIC",
                verification_status="DETERMINISTIC_EXACT",
                primary_turn_index=0,
                rationale="Minor phrasing issue.",
            )
        )

    # F) Valid reverse-order multi-row resolution (audit_run -> review -> event) succeeds
    with app_session_factory() as s, s.begin():
        tenant, _, _, _, _, rev, run = _seed_audit_run(s, "reverse-order-ok", turn_text=turn_text)
        viol = Violation(
            id=uuid7(),
            tenant_id=tenant.id,
            audit_run_id=run.id,
            rule_id="RULE_KYC_BEFORE_BALANCE",
            category="KYC_BYPASS",
            severity="CRITICAL",
            confidence=Decimal("1.0"),
            calibrated_confidence=Decimal("1.0"),
            detector_type="DETERMINISTIC",
            verification_status="DETERMINISTIC_EXACT",
            primary_turn_index=0,
            rationale="Balance disclosed before KYC.",
        )
        s.add(viol)
        s.flush()

        ev = EvidenceSegment(
            id=uuid7(),
            tenant_id=tenant.id,
            audit_run_id=run.id,
            violation_id=viol.id,
            transcript_revision_id=rev.id,
            turn_index=0,
            char_start=0,
            char_end=len(turn_text),
            speaker_role="AGENT",
            excerpt_redacted=turn_text,
            excerpt_hash=_sha256(turn_text),
        )
        # Update audit_run to RESOLVED before inserting RESOLVED review & event
        run.overall_severity = "CRITICAL"
        run.violation_count = 1
        run.semantic_status = "SUCCEEDED"
        run.verification_scope = "FULL_HYBRID"
        run.review_status = "RESOLVED"
        run.status = "COMPLETED"

        review = HumanReview(
            id=uuid7(),
            tenant_id=tenant.id,
            audit_run_id=run.id,
            violation_id=viol.id,
            priority=100,
            trigger_reason="CRITICAL_SEVERITY",
            status="RESOLVED",
            decision="CONFIRMED",
            reviewer_id="reviewer_reverse",
            resolved_at=datetime.now(UTC),
        )
        evt = ProcessingEvent(
            id=uuid7(),
            tenant_id=tenant.id,
            audit_run_id=run.id,
            seq_no=1,
            event_type="REVIEW_RESOLVED",
            stage="HITL",
            actor_type="REVIEWER",
            actor_id="reviewer_reverse",
            idempotency_token="rev-order-1",
            prev_event_hash="0" * 64,
            event_hash=_sha256("rev-order-1"),
        )
        s.add_all([ev, review, evt])

    # Confirm persisted records in a fresh transaction
    with tenant_sync_session(app_session_factory, tenant.id) as s:
        assert s.get(Violation, viol.id) is not None
        assert s.get(EvidenceSegment, ev.id) is not None
        final_run = s.get(AuditRun, run.id)
        assert final_run is not None
        assert final_run.status == "COMPLETED"
        assert final_run.review_status == "RESOLVED"
        assert final_run.violation_count == 1


def test_resolved_audit_run_rejects_pending_or_claimed_reviews_in_separate_tx(
    fresh_db: Engine,
    app_session_factory: sessionmaker[Session],
) -> None:
    """Separate transactions must fail at COMMIT if adding/reopening PENDING/CLAIMED reviews."""
    turn_text = "Your loan balance is INR 50,000."

    # Tx 1: Commit an audit run with review_status='RESOLVED', resolved review, and REVIEW_RESOLVED
    with app_session_factory() as s, s.begin():
        tenant, _, _, _, _, rev, run = _seed_audit_run(s, "sep-tx-res", turn_text=turn_text)
        viol1 = Violation(
            id=uuid7(),
            tenant_id=tenant.id,
            audit_run_id=run.id,
            rule_id="RULE_KYC_BEFORE_BALANCE",
            category="KYC_BYPASS",
            severity="CRITICAL",
            confidence=Decimal("1.0"),
            calibrated_confidence=Decimal("1.0"),
            detector_type="DETERMINISTIC",
            verification_status="DETERMINISTIC_EXACT",
            primary_turn_index=0,
            rationale="Balance disclosed before KYC.",
        )
        viol2 = Violation(
            id=uuid7(),
            tenant_id=tenant.id,
            audit_run_id=run.id,
            rule_id="RULE_SECOND_CHECK",
            category="TONE",
            severity="MEDIUM",
            confidence=Decimal("0.75"),
            calibrated_confidence=Decimal("0.75"),
            detector_type="DETERMINISTIC",
            verification_status="DETERMINISTIC_EXACT",
            primary_turn_index=0,
            rationale="Secondary finding for distinct human_review key.",
        )
        viol3 = Violation(
            id=uuid7(),
            tenant_id=tenant.id,
            audit_run_id=run.id,
            rule_id="RULE_EXPIRED_TICKET",
            category="TONE",
            severity="LOW",
            confidence=Decimal("0.60"),
            calibrated_confidence=Decimal("0.60"),
            detector_type="DETERMINISTIC",
            verification_status="DETERMINISTIC_EXACT",
            primary_turn_index=0,
            rationale="Third finding with an EXPIRED review.",
        )
        s.add_all([viol1, viol2, viol3])
        s.flush()

        run.overall_severity = "CRITICAL"
        run.violation_count = 3
        run.semantic_status = "SUCCEEDED"
        run.verification_scope = "FULL_HYBRID"
        run.review_status = "RESOLVED"
        run.status = "COMPLETED"

        resolved_review = HumanReview(
            id=uuid7(),
            tenant_id=tenant.id,
            audit_run_id=run.id,
            violation_id=viol1.id,
            priority=100,
            trigger_reason="CRITICAL_SEVERITY",
            status="RESOLVED",
            decision="CONFIRMED",
            reviewer_id="reviewer_sep",
            resolved_at=datetime.now(UTC),
        )
        expired_review = HumanReview(
            id=uuid7(),
            tenant_id=tenant.id,
            audit_run_id=run.id,
            violation_id=viol3.id,
            priority=30,
            trigger_reason="UNCERTAINTY_BAND",
            status="EXPIRED",
        )
        evt = ProcessingEvent(
            id=uuid7(),
            tenant_id=tenant.id,
            audit_run_id=run.id,
            seq_no=1,
            event_type="REVIEW_RESOLVED",
            stage="HITL",
            actor_type="REVIEWER",
            actor_id="reviewer_sep",
            idempotency_token="sep-tx-1",
            prev_event_hash="0" * 64,
            event_hash=_sha256("sep-tx-1"),
        )
        s.add_all([resolved_review, expired_review, evt])

    # Tx 2 & Tx 3: Separate transactions inserting PENDING and CLAIMED reviews must fail at COMMIT
    for new_status in ("PENDING", "CLAIMED"):
        with (
            pytest.raises(
                ProgrammingError,
                match=f"Cannot attach {new_status} human_review",
            ),
            tenant_sync_session(app_session_factory, tenant.id) as s,
        ):
            s.add(
                HumanReview(
                    id=uuid7(),
                    tenant_id=tenant.id,
                    audit_run_id=run.id,
                    violation_id=viol2.id,
                    priority=80,
                    trigger_reason="MANUAL_FLAG",
                    status=new_status,
                    claimed_by="reviewer_late" if new_status == "CLAIMED" else None,
                )
            )

    # Tx 4: Updating the existing RESOLVED review to PENDING or CLAIMED must fail
    for target_status in ("PENDING", "CLAIMED"):
        with (
            pytest.raises(ProgrammingError, match="immutable"),
            tenant_sync_session(app_session_factory, tenant.id) as s,
        ):
            hr = s.get(HumanReview, resolved_review.id)
            assert hr is not None
            hr.status = target_status
            s.flush()

    # Tx 5: Updating an EXPIRED review to PENDING or CLAIMED on a RESOLVED run must fail at COMMIT
    for reopen_status in ("PENDING", "CLAIMED"):
        with (
            pytest.raises(
                ProgrammingError,
                match=f"Cannot attach {reopen_status} human_review",
            ),
            tenant_sync_session(app_session_factory, tenant.id) as s,
        ):
            hr_exp = s.get(HumanReview, expired_review.id)
            assert hr_exp is not None
            hr_exp.status = reopen_status
            if reopen_status == "CLAIMED":
                hr_exp.claimed_by = "reviewer_late"

    # Confirm original resolved state and reviews remain clean
    with tenant_sync_session(app_session_factory, tenant.id) as s:
        assert s.get(HumanReview, resolved_review.id) is not None
        assert s.get(HumanReview, expired_review.id) is not None
        assert s.get(HumanReview, expired_review.id).status == "EXPIRED"  # type: ignore[union-attr]
        final_run = s.get(AuditRun, run.id)
        assert final_run is not None
        assert final_run.review_status == "RESOLVED"
