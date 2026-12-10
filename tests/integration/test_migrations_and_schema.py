"""Database correctness tests for Alembic migrations, FKs, unique indexes, and CHECKs."""

from __future__ import annotations

import hashlib
from datetime import UTC, datetime, timedelta
from decimal import Decimal
from pathlib import Path

import pytest
from alembic import command
from alembic.config import Config
from sqlalchemy import Engine, inspect, text
from sqlalchemy.engine import URL
from sqlalchemy.exc import IntegrityError, ProgrammingError
from sqlalchemy.orm import Session, sessionmaker

from voxguard.core.db import set_tenant_context_sync
from voxguard.core.ids import uuid7
from voxguard.db.models import (
    Agent,
    AuditRun,
    Conversation,
    EvidenceSegment,
    HumanReview,
    Policy,
    PolicyVersion,
    ProcessingEvent,
    Tenant,
    TranscriptRevision,
    Violation,
)

REPO_ROOT = Path(__file__).resolve().parents[2]


def _alembic_config(db_url: URL) -> Config:
    cfg = Config(str(REPO_ROOT / "alembic.ini"))
    cfg.set_main_option("script_location", str(REPO_ROOT / "migrations"))
    cfg.attributes["sqlalchemy_url"] = db_url
    return cfg


def _sha256(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


@pytest.fixture()
def clean_migrated_db(admin_engine: Engine) -> Engine:
    """Reset schema to empty, run Alembic upgrade->downgrade->upgrade, and return engine."""
    cfg = _alembic_config(admin_engine.url)
    command.downgrade(cfg, "base")
    command.upgrade(cfg, "head")
    return admin_engine


def test_alembic_empty_upgrade_downgrade_roundtrip(admin_engine: Engine) -> None:
    """Migrations must cleanly upgrade from empty DB, downgrade to base, and re-upgrade."""
    cfg = _alembic_config(admin_engine.url)

    command.downgrade(cfg, "base")
    inspector_empty = inspect(admin_engine)
    remaining = [t for t in inspector_empty.get_table_names() if t != "alembic_version"]
    assert remaining == []

    command.upgrade(cfg, "head")
    inspector = inspect(admin_engine)
    expected_tables = {
        "tenants",
        "agents",
        "conversations",
        "transcript_revisions",
        "policies",
        "policy_versions",
        "audit_runs",
        "violations",
        "evidence_segments",
        "human_reviews",
        "processing_events",
        "idempotency_records",
    }
    assert expected_tables.issubset(set(inspector.get_table_names()))

    # Verify partial indexes exist in PostgreSQL catalog
    with admin_engine.connect() as conn:
        indexes = {
            row[0]
            for row in conn.execute(
                text(
                    "SELECT indexname FROM pg_indexes "
                    "WHERE schemaname = 'public'"
                )
            )
        }
    assert {"uq_transcript_latest", "idx_audit_runs_reaper", "idx_reviews_queue"}.issubset(indexes)


def _seed_tenant_bundle(
    session: Session,
    slug: str,
) -> dict[str, object]:
    """Create a complete valid tenant->agent->policy->conversation->revision->audit_run graph."""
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
        external_agent_id=f"agent-{slug}",
        name="Collections Bot",
        domain="collections",
        environment="PROD",
    )
    policy = Policy(
        id=uuid7(),
        tenant_id=t_id,
        policy_key=f"policy-{slug}",
        name="Default Policy",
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
        spec_checksum=_sha256("spec-1"),
        created_by="system",
    )
    session.add(pv)
    session.flush()

    policy.active_version_id = pv.id

    now = datetime.now(UTC)
    conv = Conversation(
        id=uuid7(),
        tenant_id=t_id,
        agent_id=agent.id,
        external_call_id=f"call-{slug}-1",
        direction="OUTBOUND",
        latest_revision_number=1,
        started_at=now - timedelta(minutes=2),
        ended_at=now,
        duration_ms=120000,
    )
    session.add(conv)
    session.flush()

    turns = [
        {
            "turn_index": 0,
            "role": "AGENT",
            "start_ms": 0,
            "end_ms": 2000,
            "text_redacted": "Your overdue EMI balance is INR 42,500.",
            "normalized_text": "your overdue emi balance is inr 42500",
        }
    ]
    rev = TranscriptRevision(
        id=uuid7(),
        tenant_id=t_id,
        conversation_id=conv.id,
        revision_number=1,
        content_hash=_sha256(f"turns-{slug}-1"),
        is_latest=True,
        ingest_order_status="ACCEPTED_LATEST",
        turn_count=1,
        turns_redacted=turns,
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

    return {
        "tenant": tenant,
        "agent": agent,
        "policy": policy,
        "policy_version": pv,
        "conversation": conv,
        "revision": rev,
        "audit_run": run,
    }


def test_composite_fk_prevents_cross_tenant_linking(clean_migrated_db: Engine) -> None:
    """Even as owner bypassing RLS, composite (tenant_id, id) FKs must block cross-tenant links."""
    factory = sessionmaker(bind=clean_migrated_db, expire_on_commit=False)
    with factory() as s, s.begin():
        bundle_a = _seed_tenant_bundle(s, "tenant-a-fk")
        bundle_b = _seed_tenant_bundle(s, "tenant-b-fk")
        tenant_a: Tenant = bundle_a["tenant"]  # type: ignore[assignment]
        agent_b: Agent = bundle_b["agent"]  # type: ignore[assignment]

        # Attempt to attach Tenant B's agent to a conversation under Tenant A
        set_tenant_context_sync(s, tenant_a.id)
        bad_conv = Conversation(
            id=uuid7(),
            tenant_id=tenant_a.id,
            agent_id=agent_b.id,
            external_call_id="cross-tenant-call",
            direction="INBOUND",
            started_at=datetime.now(UTC),
        )
        s.add(bad_conv)
        with pytest.raises(IntegrityError):
            s.flush()


def test_unique_partial_indexes_and_review_nulls_not_distinct(
    clean_migrated_db: Engine,
    app_session_factory: sessionmaker[Session],
) -> None:
    """Verify uq_transcript_latest and NULLS NOT DISTINCT on human_reviews."""
    with app_session_factory() as s, s.begin():
        bundle = _seed_tenant_bundle(s, "tenant-uq")
        tenant: Tenant = bundle["tenant"]  # type: ignore[assignment]
        conv: Conversation = bundle["conversation"]  # type: ignore[assignment]
        run: AuditRun = bundle["audit_run"]  # type: ignore[assignment]

        # Second is_latest=True revision for same conversation must fail uq_transcript_latest
        with pytest.raises(IntegrityError), s.begin_nested():
            s.add(
                TranscriptRevision(
                    id=uuid7(),
                    tenant_id=tenant.id,
                    conversation_id=conv.id,
                    revision_number=2,
                    content_hash=_sha256("turns-rev-2"),
                    is_latest=True,
                    ingest_order_status="ACCEPTED_LATEST",
                    turn_count=1,
                    turns_redacted=[{"turn_index": 0, "text_redacted": "hello"}],
                )
            )
            s.flush()

        # Two whole-run NULL violation_id reviews on same audit_run must fail NULLS NOT DISTINCT
        s.add(
            HumanReview(
                id=uuid7(),
                tenant_id=tenant.id,
                audit_run_id=run.id,
                violation_id=None,
                trigger_reason="LLM_UNAVAILABLE",
            )
        )
        s.flush()

        with pytest.raises(IntegrityError), s.begin_nested():
            s.add(
                HumanReview(
                    id=uuid7(),
                    tenant_id=tenant.id,
                    audit_run_id=run.id,
                    violation_id=None,
                    trigger_reason="UNCERTAINTY_BAND",
                )
            )
            s.flush()


def test_audit_completeness_and_critical_check_constraints(
    clean_migrated_db: Engine,
    app_session_factory: sessionmaker[Session],
) -> None:
    """Verify DB CHECK constraints enforcing audit completeness & safe-verified invariants."""
    with app_session_factory() as s, s.begin():
        bundle = _seed_tenant_bundle(s, "tenant-chk")
        run: AuditRun = bundle["audit_run"]  # type: ignore[assignment]

        # 1) Cannot mark COMPLETED if semantic_status is SKIPPED_BY_POLICY
        with pytest.raises(IntegrityError), s.begin_nested():
            run.status = "COMPLETED"
            run.semantic_status = "SKIPPED_BY_POLICY"
            s.flush()
        s.expire(run)

        # 2) Cannot mark is_safe_verified=True if semantic_status is FAILED
        with pytest.raises(IntegrityError), s.begin_nested():
            run.status = "PARTIALLY_VERIFIED"
            run.semantic_status = "FAILED"
            run.is_safe_verified = True
            s.flush()
        s.expire(run)

        # 3) CRITICAL overall_severity cannot settle as PARTIALLY_VERIFIED without REVIEW_REQUIRED
        with pytest.raises(IntegrityError), s.begin_nested():
            run.status = "PARTIALLY_VERIFIED"
            run.semantic_status = "SKIPPED_BY_POLICY"
            run.overall_severity = "CRITICAL"
            run.review_status = "NOT_REQUIRED"
            s.flush()
        s.expire(run)

        # Valid CRITICAL escalation succeeds
        run.status = "REVIEW_REQUIRED"
        run.semantic_status = "SKIPPED_BY_POLICY"
        run.verification_scope = "DETERMINISTIC_ONLY"
        run.overall_severity = "CRITICAL"
        run.review_status = "PENDING_REVIEW"
        s.flush()


def test_evidence_revision_and_turn_bounds_consistency(
    clean_migrated_db: Engine,
    app_session_factory: sessionmaker[Session],
) -> None:
    """Evidence must match the audit_run's transcript_revision and stay within turn/char bounds."""
    with app_session_factory() as s, s.begin():
        bundle = _seed_tenant_bundle(s, "tenant-ev")
        tenant: Tenant = bundle["tenant"]  # type: ignore[assignment]
        conv: Conversation = bundle["conversation"]  # type: ignore[assignment]
        rev1: TranscriptRevision = bundle["revision"]  # type: ignore[assignment]
        run: AuditRun = bundle["audit_run"]  # type: ignore[assignment]

        rev2 = TranscriptRevision(
            id=uuid7(),
            tenant_id=tenant.id,
            conversation_id=conv.id,
            revision_number=2,
            content_hash=_sha256("rev-2-text"),
            is_latest=False,
            ingest_order_status="OUT_OF_ORDER_STALE",
            turn_count=1,
            turns_redacted=[{"turn_index": 0, "text_redacted": "short"}],
        )
        s.add(rev2)
        s.flush()

        run.overall_severity = "CRITICAL"
        run.violation_count = 1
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
            rationale="Balance disclosed before KYC.",
        )
        s.add(viol)
        s.flush()

        # 1) Cross-revision mismatch rejected by fk_evidence_tenant_run_revision
        with pytest.raises(IntegrityError), s.begin_nested():
            s.add(
                EvidenceSegment(
                    id=uuid7(),
                    tenant_id=tenant.id,
                    audit_run_id=run.id,
                    violation_id=viol.id,
                    transcript_revision_id=rev2.id,
                    turn_index=0,
                    char_start=0,
                    char_end=4,
                    speaker_role="AGENT",
                    excerpt_redacted="shor",
                    excerpt_hash=_sha256("shor"),
                )
            )
            s.flush()

        # 2) Out-of-bounds turn_index rejected by trigger trg_evidence_validate_span
        with pytest.raises(Exception, match="turn_index 5 out of bounds"), s.begin_nested():
            s.add(
                EvidenceSegment(
                    id=uuid7(),
                    tenant_id=tenant.id,
                    audit_run_id=run.id,
                    violation_id=viol.id,
                    transcript_revision_id=rev1.id,
                    turn_index=5,
                    char_start=0,
                    char_end=4,
                    speaker_role="AGENT",
                    excerpt_redacted="Your",
                    excerpt_hash=_sha256("Your"),
                )
            )
            s.flush()

        # 3) Out-of-bounds char_end rejected by trigger trg_evidence_validate_span
        with pytest.raises(Exception, match="exceeds turn text length"), s.begin_nested():
            s.add(
                EvidenceSegment(
                    id=uuid7(),
                    tenant_id=tenant.id,
                    audit_run_id=run.id,
                    violation_id=viol.id,
                    transcript_revision_id=rev1.id,
                    turn_index=0,
                    char_start=0,
                    char_end=999,
                    speaker_role="AGENT",
                    excerpt_redacted="overflow",
                    excerpt_hash=_sha256("overflow"),
                )
            )
            s.flush()

        # 4) Valid anchored evidence succeeds
        s.add(
            EvidenceSegment(
                id=uuid7(),
                tenant_id=tenant.id,
                audit_run_id=run.id,
                violation_id=viol.id,
                transcript_revision_id=rev1.id,
                turn_index=0,
                char_start=0,
                char_end=24,
                speaker_role="AGENT",
                excerpt_redacted="Your overdue EMI balance",
                excerpt_hash=_sha256("Your overdue EMI balance"),
            )
        )
        s.flush()


def test_processing_events_append_only_under_app_role(
    clean_migrated_db: Engine,
    app_session_factory: sessionmaker[Session],
) -> None:
    """Non-superuser app role can INSERT/SELECT processing_events, never UPDATE or DELETE."""
    with app_session_factory() as s, s.begin():
        bundle = _seed_tenant_bundle(s, "tenant-evlog")
        tenant: Tenant = bundle["tenant"]  # type: ignore[assignment]
        run: AuditRun = bundle["audit_run"]  # type: ignore[assignment]

        evt = ProcessingEvent(
            id=uuid7(),
            tenant_id=tenant.id,
            audit_run_id=run.id,
            seq_no=1,
            event_type="INGESTED",
            stage="API",
            actor_type="API",
            actor_id="ingest-test",
            idempotency_token="ingest-1",
            prev_event_hash="0" * 64,
            event_hash=_sha256("evt-1"),
        )
        s.add(evt)
        s.flush()

        with pytest.raises(ProgrammingError), s.begin_nested():
            s.execute(
                text("UPDATE processing_events SET event_type = 'TAMPERED' WHERE id = :id"),
                {"id": str(evt.id)},
            )

        with pytest.raises(ProgrammingError), s.begin_nested():
            s.execute(
                text("DELETE FROM processing_events WHERE id = :id"),
                {"id": str(evt.id)},
            )
