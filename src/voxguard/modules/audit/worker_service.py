"""Worker-side deterministic & semantic audit execution, fusion, and outbox/lease recovery."""

from __future__ import annotations

import uuid
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from decimal import Decimal

import structlog
from sqlalchemy import func, select, text
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.orm import Session, sessionmaker

from voxguard.core.config import Settings, get_settings
from voxguard.core.db import lock_audit_run_sync, tenant_sync_session
from voxguard.core.ids import uuid7
from voxguard.db.models import (
    AuditOutbox,
    AuditRun,
    EvidenceSegment,
    HumanReview,
    HumanReviewEvent,
    PolicyVersion,
    SemanticCandidate,
    SemanticEvaluation,
    TranscriptRevision,
    Violation,
)
from voxguard.modules.audit.events import append_processing_event_sync
from voxguard.modules.pipeline.deterministic.engine import (
    EvaluatedViolation,
    evaluate_deterministic_policy,
)
from voxguard.modules.pipeline.deterministic.grounding import EvidenceGroundingError
from voxguard.modules.pipeline.deterministic.rules import UnsafeRegexError
from voxguard.modules.pipeline.scoring import fuse_deterministic_and_semantic
from voxguard.modules.pipeline.semantic import (
    LLMProvider,
    VerifiedSemanticCandidateResult,
    build_provider_pair,
    run_semantic_and_verifier_pipeline,
    select_for_semantic_evaluation,
)

logger = structlog.get_logger(__name__)

TERMINAL_OR_SETTLED_RUN_STATUSES = frozenset(
    {"COMPLETED", "PARTIALLY_VERIFIED", "REVIEW_REQUIRED", "FAILED", "SUPERSEDED"}
)


class PermanentAuditError(RuntimeError):
    """Non-retryable audit failure that transitions the run directly to FAILED."""

    def __init__(self, failure_code: str, message: str) -> None:
        super().__init__(message)
        self.failure_code = failure_code


@dataclass(frozen=True, slots=True)
class LeaseAcquisitionResult:
    """Result of attempting to claim a deterministic audit run."""

    acquired: bool
    reason: str
    current_status: str | None = None


@dataclass(frozen=True, slots=True)
class AuditExecutionOutcome:
    """Final persisted outcome of executing Stage 1 deterministic rules on an audit run."""

    audit_run_id: uuid.UUID
    status: str
    overall_severity: str
    violation_count: int
    idempotent_noop: bool = False


def acquire_deterministic_lease_sync(
    session_factory: sessionmaker[Session],
    *,
    tenant_id: uuid.UUID,
    audit_run_id: uuid.UUID,
    worker_id: str,
    lease_seconds: int = 60,
) -> LeaseAcquisitionResult:
    """Atomically claim an audit run lease under PostgreSQL RLS."""
    now = datetime.now(UTC)
    with tenant_sync_session(session_factory, tenant_id) as session:
        run = session.scalar(
            select(AuditRun)
            .where(AuditRun.tenant_id == tenant_id, AuditRun.id == audit_run_id)
            .with_for_update()
        )
        if run is None:
            return LeaseAcquisitionResult(acquired=False, reason="NOT_FOUND")

        # Idempotent settlement & stage-2 transition guard (at-least-once safe)
        has_semantic_outbox = (
            session.scalar(
                select(AuditOutbox.id).where(
                    AuditOutbox.tenant_id == tenant_id,
                    AuditOutbox.audit_run_id == audit_run_id,
                    AuditOutbox.task_name == "voxguard.audit.semantic",
                )
            )
            is not None
        )
        if (
            run.status in TERMINAL_OR_SETTLED_RUN_STATUSES
            or run.status == "SEMANTIC_QUEUED"
            or run.semantic_status != "PENDING"
            or has_semantic_outbox
        ):
            return LeaseAcquisitionResult(
                acquired=False,
                reason="ALREADY_SETTLED",
                current_status=run.status,
            )

        # Active lease held by another healthy worker
        if (
            run.status == "RUNNING"
            and run.locked_by is not None
            and run.locked_by != worker_id
            and run.lease_expires_at is not None
            and run.lease_expires_at > now
        ):
            return LeaseAcquisitionResult(
                acquired=False,
                reason="LEASE_HELD",
                current_status=run.status,
            )

        # Mark corresponding outbox row dispatched if worker picked it up cleanly
        outbox = session.scalar(
            select(AuditOutbox).where(
                AuditOutbox.tenant_id == tenant_id,
                AuditOutbox.audit_run_id == audit_run_id,
                AuditOutbox.task_name == "voxguard.audit.deterministic",
            )
        )
        if outbox is not None and outbox.status == "PENDING":
            outbox.status = "DISPATCHED"
            outbox.dispatched_at = outbox.dispatched_at or now

        run.status = "RUNNING"
        run.locked_by = worker_id[:128]
        run.lease_expires_at = now + timedelta(seconds=lease_seconds)
        run.started_at = run.started_at or now
        run.version += 1

        append_processing_event_sync(
            session,
            tenant_id=tenant_id,
            audit_run_id=audit_run_id,
            event_type="DETERMINISTIC_STARTED",
            stage="WORKER_FAST",
            actor_type="WORKER",
            actor_id=worker_id,
            idempotency_token=f"det_start:{run.attempt_group}:{run.version}",
            payload={"worker_id": worker_id, "retry_count": run.retry_count},
        )
        return LeaseAcquisitionResult(
            acquired=True,
            reason="CLAIMED",
            current_status="RUNNING",
        )


def _persist_deterministic_violations_sync(
    session: Session,
    *,
    tenant_id: uuid.UUID,
    run: AuditRun,
    rev: TranscriptRevision,
    deterministic_violations: Sequence[EvaluatedViolation],
) -> tuple[uuid.UUID | None, uuid.UUID | None]:
    """Persist Stage 1 deterministic violations and grounded evidence idempotently."""
    first_critical_id: uuid.UUID | None = None
    first_any_id: uuid.UUID | None = None
    for v in deterministic_violations:
        stmt_v = (
            pg_insert(Violation)
            .values(
                id=uuid7(),
                tenant_id=tenant_id,
                audit_run_id=run.id,
                rule_id=v.rule_id,
                category=v.category,
                severity=v.severity,
                confidence=v.confidence,
                calibrated_confidence=v.calibrated_confidence,
                detector_type=v.detector_type,
                verification_status=v.verification_status,
                primary_turn_index=v.primary_turn_index,
                rationale=v.rationale,
                detector_metadata=v.detector_metadata,
            )
            .on_conflict_do_nothing(constraint="uq_violations_idempotent")
        )
        session.execute(stmt_v)

        persisted_v = session.scalar(
            select(Violation).where(
                Violation.audit_run_id == run.id,
                Violation.rule_id == v.rule_id,
                Violation.primary_turn_index == v.primary_turn_index,
                Violation.detector_type == v.detector_type,
            )
        )
        assert persisted_v is not None
        if first_any_id is None:
            first_any_id = persisted_v.id
        if v.severity == "CRITICAL" and first_critical_id is None:
            first_critical_id = persisted_v.id

        for seg in v.evidence_spans:
            stmt_seg = (
                pg_insert(EvidenceSegment)
                .values(
                    id=uuid7(),
                    tenant_id=tenant_id,
                    audit_run_id=run.id,
                    violation_id=persisted_v.id,
                    transcript_revision_id=rev.id,
                    turn_index=seg.turn_index,
                    char_start=seg.char_start,
                    char_end=seg.char_end,
                    speaker_role=seg.speaker_role.value,
                    excerpt_redacted=seg.excerpt_redacted,
                    excerpt_hash=seg.excerpt_hash,
                )
                .on_conflict_do_nothing(constraint="uq_evidence_span")
            )
            session.execute(stmt_seg)

    return first_critical_id, first_any_id


def _ensure_human_review_sync(
    session: Session,
    *,
    tenant_id: uuid.UUID,
    run: AuditRun,
    violation_id: uuid.UUID | None,
    priority: int,
    trigger_reason: str,
    worker_id: str,
    stage: str,
    actor_type: str = "WORKER",
) -> None:
    """Create at most one active HumanReview ticket for an escalated AuditRun and log history."""
    if run.review_status == "RESOLVED":
        return

    existing_review = session.scalar(
        select(HumanReview)
        .where(
            HumanReview.tenant_id == tenant_id,
            HumanReview.audit_run_id == run.id,
            HumanReview.status.in_(("PENDING", "CLAIMED")),
        )
        .limit(1)
    )
    if existing_review is not None:
        return

    review_id = uuid7()
    review_stmt = (
        pg_insert(HumanReview)
        .values(
            id=review_id,
            tenant_id=tenant_id,
            audit_run_id=run.id,
            violation_id=violation_id,
            priority=priority,
            trigger_reason=trigger_reason,
            status="PENDING",
        )
        .on_conflict_do_nothing(constraint="uq_human_reviews_run_violation")
    )
    session.execute(review_stmt)

    persisted_review = session.scalar(
        select(HumanReview)
        .where(
            HumanReview.tenant_id == tenant_id,
            HumanReview.audit_run_id == run.id,
            HumanReview.status.in_(("PENDING", "CLAIMED")),
        )
        .order_by(HumanReview.created_at.desc())
        .limit(1)
    )
    if persisted_review is not None:
        existing_evt = session.scalar(
            select(HumanReviewEvent.id).where(
                HumanReviewEvent.human_review_id == persisted_review.id,
                HumanReviewEvent.seq_no == 1,
            )
        )
        if existing_evt is None:
            session.add(
                HumanReviewEvent(
                    id=uuid7(),
                    tenant_id=tenant_id,
                    human_review_id=persisted_review.id,
                    audit_run_id=run.id,
                    seq_no=1,
                    action="CREATED",
                    actor_id=worker_id[:128],
                    decision=None,
                    notes=f"Review queued due to {trigger_reason}",
                    metadata_json={
                        "trigger_reason": trigger_reason,
                        "priority": priority,
                        "violation_id": str(violation_id) if violation_id else None,
                    },
                )
            )

    append_processing_event_sync(
        session,
        tenant_id=tenant_id,
        audit_run_id=run.id,
        event_type="REVIEW_CREATED",
        stage=stage,
        actor_type=actor_type,
        actor_id=worker_id,
        idempotency_token=f"review_created:{run.attempt_group}:{trigger_reason}",
        payload={
            "trigger_reason": trigger_reason,
            "priority": priority,
            "violation_id": str(violation_id) if violation_id else None,
        },
    )


def _upsert_semantic_evaluation_sync(
    session: Session,
    *,
    tenant_id: uuid.UUID,
    audit_run_id: uuid.UUID,
    selected_for_semantic: bool,
    selection_reason: str,
    configured_sample_rate: Decimal,
    provider_name: str | None = None,
    model_name: str | None = None,
    model_version: str | None = None,
    verifier_provider_name: str | None = None,
    verifier_model_name: str | None = None,
    verifier_model_version: str | None = None,
    verification_mode: str = "ON_CANDIDATE",
    verifier_independence_level: str = "NOT_APPLICABLE",
    is_cross_provider: bool = False,
    prompt_version: str = "1.0.0",
    input_tokens: int = 0,
    output_tokens: int = 0,
    verifier_input_tokens: int = 0,
    verifier_output_tokens: int = 0,
    estimated_cost_usd: Decimal = Decimal("0.000000"),
    execution_duration_ms: int = 0,
    failure_status: str | None = None,
) -> None:
    """Insert or update the single SemanticEvaluation telemetry record for an audit run."""
    stmt = (
        pg_insert(SemanticEvaluation)
        .values(
            id=uuid7(),
            tenant_id=tenant_id,
            audit_run_id=audit_run_id,
            selected_for_semantic=selected_for_semantic,
            selection_reason=selection_reason[:64],
            configured_sample_rate=configured_sample_rate,
            provider_name=provider_name[:64] if provider_name else None,
            model_name=model_name[:128] if model_name else None,
            model_version=model_version[:64] if model_version else None,
            verifier_provider_name=(
                verifier_provider_name[:64] if verifier_provider_name else None
            ),
            verifier_model_name=verifier_model_name[:128] if verifier_model_name else None,
            verifier_model_version=(
                verifier_model_version[:64] if verifier_model_version else None
            ),
            verification_mode=verification_mode[:32],
            verifier_independence_level=verifier_independence_level[:48],
            is_cross_provider=is_cross_provider,
            prompt_version=prompt_version[:32],
            input_tokens=input_tokens,
            output_tokens=output_tokens,
            verifier_input_tokens=verifier_input_tokens,
            verifier_output_tokens=verifier_output_tokens,
            estimated_cost_usd=estimated_cost_usd,
            execution_duration_ms=execution_duration_ms,
            failure_status=failure_status[:64] if failure_status else None,
        )
        .on_conflict_do_update(
            constraint="uq_semantic_evaluations_audit_run",
            set_={
                "selected_for_semantic": selected_for_semantic,
                "selection_reason": selection_reason[:64],
                "configured_sample_rate": configured_sample_rate,
                "provider_name": provider_name[:64] if provider_name else None,
                "model_name": model_name[:128] if model_name else None,
                "model_version": model_version[:64] if model_version else None,
                "verifier_provider_name": (
                    verifier_provider_name[:64] if verifier_provider_name else None
                ),
                "verifier_model_name": verifier_model_name[:128] if verifier_model_name else None,
                "verifier_model_version": (
                    verifier_model_version[:64] if verifier_model_version else None
                ),
                "verification_mode": verification_mode[:32],
                "verifier_independence_level": verifier_independence_level[:48],
                "is_cross_provider": is_cross_provider,
                "prompt_version": prompt_version[:32],
                "input_tokens": input_tokens,
                "output_tokens": output_tokens,
                "verifier_input_tokens": verifier_input_tokens,
                "verifier_output_tokens": verifier_output_tokens,
                "estimated_cost_usd": estimated_cost_usd,
                "execution_duration_ms": execution_duration_ms,
                "failure_status": failure_status[:64] if failure_status else None,
            },
        )
    )
    session.execute(stmt)


def execute_deterministic_audit_sync(
    session_factory: sessionmaker[Session],
    *,
    tenant_id: uuid.UUID,
    audit_run_id: uuid.UUID,
    worker_id: str,
    settings: Settings | None = None,
    semantic_dispatcher: Callable[[uuid.UUID, uuid.UUID], None] | None = None,
    force_semantic: bool = False,
) -> AuditExecutionOutcome:
    """Evaluate Stage 1 deterministic rules and either settle or queue Stage 2 semantic audit."""
    now = datetime.now(UTC)
    dispatch_semantic_after_commit = False

    with tenant_sync_session(session_factory, tenant_id) as session:
        locked_id = lock_audit_run_sync(session, audit_run_id)
        if locked_id is None:
            raise PermanentAuditError("AUDIT_RUN_NOT_FOUND", "Audit run not found under tenant.")

        run = session.scalar(
            select(AuditRun).where(AuditRun.tenant_id == tenant_id, AuditRun.id == audit_run_id)
        )
        assert run is not None

        if run.status in TERMINAL_OR_SETTLED_RUN_STATUSES or run.status == "SEMANTIC_QUEUED":
            return AuditExecutionOutcome(
                audit_run_id=run.id,
                status=run.status,
                overall_severity=run.overall_severity,
                violation_count=run.violation_count,
                idempotent_noop=True,
            )
        if run.status != "RUNNING":
            raise PermanentAuditError(
                "INVALID_RUN_STATE",
                f"Expected RUNNING audit_run prior to execution, found {run.status}",
            )

        rev = session.scalar(
            select(TranscriptRevision).where(
                TranscriptRevision.tenant_id == tenant_id,
                TranscriptRevision.id == run.transcript_revision_id,
            )
        )
        pv = session.scalar(
            select(PolicyVersion).where(
                PolicyVersion.tenant_id == tenant_id,
                PolicyVersion.id == run.policy_version_id,
            )
        )
        if rev is None or pv is None:
            raise PermanentAuditError(
                "MISSING_AUDIT_REFERENCES",
                "Transcript revision or policy version missing for audit run.",
            )

        if not rev.is_latest:
            run.status = "SUPERSEDED"
            run.locked_by = None
            run.lease_expires_at = None
            run.completed_at = now
            run.version += 1
            append_processing_event_sync(
                session,
                tenant_id=tenant_id,
                audit_run_id=run.id,
                event_type="SUPERSEDED",
                stage="WORKER_FAST",
                actor_type="WORKER",
                actor_id=worker_id,
                idempotency_token=f"stale_rev_superseded:{run.attempt_group}",
                payload={"reason": "STALE_TRANSCRIPT_REVISION", "revision_id": str(rev.id)},
            )
            return AuditExecutionOutcome(
                audit_run_id=run.id,
                status=run.status,
                overall_severity=run.overall_severity,
                violation_count=run.violation_count,
                idempotent_noop=True,
            )

        try:
            eval_result = evaluate_deterministic_policy(rev.turns_redacted, pv.rules_spec)
        except (UnsafeRegexError, EvidenceGroundingError, KeyError, ValueError, TypeError) as exc:
            raise PermanentAuditError("POLICY_OR_GROUNDING_ERROR", str(exc)) from exc

        selection = None
        if semantic_dispatcher is not None:
            app_settings = settings or get_settings()
            selection = select_for_semantic_evaluation(
                audit_run_id=run.id,
                policy_llm_mode=pv.llm_mode,
                rules_spec=pv.rules_spec,
                settings=app_settings,
                deterministic_violations=eval_result.violations,
                risk_score=eval_result.risk_score,
                force_semantic=force_semantic,
            )

        if selection is not None and selection.selected:
            # Always persist Stage 1 deterministic findings & CRITICAL HITL tickets
            # immediately so deterministic safety enforcement never waits on external LLM I/O.
            first_critical_violation_id, _ = _persist_deterministic_violations_sync(
                session,
                tenant_id=tenant_id,
                run=run,
                rev=rev,
                deterministic_violations=eval_result.violations,
            )
            actual_count = int(
                session.scalar(
                    select(func.count())
                    .select_from(Violation)
                    .where(Violation.audit_run_id == run.id)
                )
                or 0
            )

            run.verification_scope = "PENDING"
            run.semantic_status = "PENDING"
            run.is_safe_verified = False
            run.is_fallback_mode = False
            run.llm_invoked = False
            run.overall_severity = eval_result.overall_severity
            run.violation_count = actual_count
            run.risk_score = eval_result.risk_score
            run.locked_by = None
            run.lease_expires_at = None
            run.failure_code = None
            run.version += 1

            if eval_result.has_critical:
                run.status = "REVIEW_REQUIRED"
                run.review_status = "PENDING_REVIEW"
                run.completed_at = now
                _ensure_human_review_sync(
                    session,
                    tenant_id=tenant_id,
                    run=run,
                    violation_id=first_critical_violation_id,
                    priority=100,
                    trigger_reason="CRITICAL_SEVERITY",
                    worker_id=worker_id,
                    stage="SCORING",
                )
            else:
                run.status = "SEMANTIC_QUEUED"
                run.review_status = "NOT_REQUIRED"

            _upsert_semantic_evaluation_sync(
                session,
                tenant_id=tenant_id,
                audit_run_id=run.id,
                selected_for_semantic=True,
                selection_reason=selection.selection_reason,
                configured_sample_rate=selection.configured_sample_rate,
                verification_mode=pv.verification_mode,
            )

            sem_outbox_stmt = (
                pg_insert(AuditOutbox)
                .values(
                    id=uuid7(),
                    tenant_id=tenant_id,
                    audit_run_id=run.id,
                    task_name="voxguard.audit.semantic",
                    status="PENDING",
                    available_at=now + timedelta(seconds=10),
                )
                .on_conflict_do_nothing(constraint="uq_audit_outbox_run_task")
            )
            session.execute(sem_outbox_stmt)

            append_processing_event_sync(
                session,
                tenant_id=tenant_id,
                audit_run_id=run.id,
                event_type="DETERMINISTIC_DONE",
                stage="WORKER_FAST",
                actor_type="WORKER",
                actor_id=worker_id,
                idempotency_token=f"det_done:{run.attempt_group}",
                payload={
                    "status": run.status,
                    "overall_severity": run.overall_severity,
                    "risk_score": str(run.risk_score),
                    "violation_count": actual_count,
                    "critical_persisted_immediately": eval_result.has_critical,
                    "queued_semantic": True,
                    "selection_reason": selection.selection_reason,
                    "configured_sample_rate": str(selection.configured_sample_rate),
                },
            )
            dispatch_semantic_after_commit = True
            outcome = AuditExecutionOutcome(
                audit_run_id=run.id,
                status=run.status,
                overall_severity=run.overall_severity,
                violation_count=actual_count,
                idempotent_noop=False,
            )
        else:
            first_critical_violation_id, _ = _persist_deterministic_violations_sync(
                session,
                tenant_id=tenant_id,
                run=run,
                rev=rev,
                deterministic_violations=eval_result.violations,
            )
            actual_count = int(
                session.scalar(
                    select(func.count())
                    .select_from(Violation)
                    .where(Violation.audit_run_id == run.id)
                )
                or 0
            )

            run.verification_scope = "DETERMINISTIC_ONLY"
            run.semantic_status = "SKIPPED_BY_POLICY"
            run.is_safe_verified = False
            run.is_fallback_mode = False
            run.llm_invoked = False
            run.violation_count = actual_count
            run.overall_severity = eval_result.overall_severity
            run.risk_score = eval_result.risk_score
            run.locked_by = None
            run.lease_expires_at = None
            run.failure_code = None
            run.completed_at = now
            run.version += 1

            if selection is not None:
                _upsert_semantic_evaluation_sync(
                    session,
                    tenant_id=tenant_id,
                    audit_run_id=run.id,
                    selected_for_semantic=False,
                    selection_reason=selection.selection_reason,
                    configured_sample_rate=selection.configured_sample_rate,
                    verification_mode=pv.verification_mode,
                )

            if eval_result.has_critical:
                run.status = "REVIEW_REQUIRED"
                run.review_status = "PENDING_REVIEW"
                _ensure_human_review_sync(
                    session,
                    tenant_id=tenant_id,
                    run=run,
                    violation_id=first_critical_violation_id,
                    priority=100,
                    trigger_reason="CRITICAL_SEVERITY",
                    worker_id=worker_id,
                    stage="SCORING",
                )
            else:
                run.status = "PARTIALLY_VERIFIED"
                run.review_status = "NOT_REQUIRED"

            append_processing_event_sync(
                session,
                tenant_id=tenant_id,
                audit_run_id=run.id,
                event_type="DETERMINISTIC_DONE",
                stage="WORKER_FAST",
                actor_type="WORKER",
                actor_id=worker_id,
                idempotency_token=f"det_done:{run.attempt_group}",
                payload={
                    "status": run.status,
                    "overall_severity": run.overall_severity,
                    "risk_score": str(run.risk_score),
                    "violation_count": actual_count,
                    "verification_scope": run.verification_scope,
                    "semantic_status": run.semantic_status,
                    "queued_semantic": False,
                    "selection_reason": selection.selection_reason if selection else None,
                },
            )
            outcome = AuditExecutionOutcome(
                audit_run_id=run.id,
                status=run.status,
                overall_severity=run.overall_severity,
                violation_count=actual_count,
                idempotent_noop=False,
            )

    if dispatch_semantic_after_commit and semantic_dispatcher is not None:
        try:
            semantic_dispatcher(tenant_id, audit_run_id)
        except Exception as exc:
            logger.warning(
                "semantic_dispatch_deferred_to_outbox",
                tenant_id=str(tenant_id),
                audit_run_id=str(audit_run_id),
                error=type(exc).__name__,
            )

    logger.info(
        "deterministic_audit_completed",
        tenant_id=str(tenant_id),
        audit_run_id=str(audit_run_id),
        status=outcome.status,
        overall_severity=outcome.overall_severity,
        violation_count=outcome.violation_count,
    )
    return outcome


def acquire_semantic_lease_sync(
    session_factory: sessionmaker[Session],
    *,
    tenant_id: uuid.UUID,
    audit_run_id: uuid.UUID,
    worker_id: str,
    lease_seconds: int = 90,
) -> LeaseAcquisitionResult:
    """Atomically claim a Stage 2 semantic lease, preserving already-settled REVIEW_REQUIRED."""
    now = datetime.now(UTC)
    with tenant_sync_session(session_factory, tenant_id) as session:
        run = session.scalar(
            select(AuditRun)
            .where(AuditRun.tenant_id == tenant_id, AuditRun.id == audit_run_id)
            .with_for_update()
        )
        if run is None:
            return LeaseAcquisitionResult(acquired=False, reason="NOT_FOUND")

        if run.status in ("FAILED", "SUPERSEDED") or run.semantic_status != "PENDING":
            return LeaseAcquisitionResult(
                acquired=False,
                reason="ALREADY_SETTLED",
                current_status=run.status,
            )

        if run.status == "QUEUED":
            return LeaseAcquisitionResult(
                acquired=False,
                reason="DETERMINISTIC_NOT_FINISHED",
                current_status=run.status,
            )

        if (
            run.locked_by is not None
            and run.locked_by != worker_id
            and run.lease_expires_at is not None
            and run.lease_expires_at > now
        ):
            return LeaseAcquisitionResult(
                acquired=False,
                reason="LEASE_HELD",
                current_status=run.status,
            )

        outbox = session.scalar(
            select(AuditOutbox).where(
                AuditOutbox.tenant_id == tenant_id,
                AuditOutbox.audit_run_id == audit_run_id,
                AuditOutbox.task_name == "voxguard.audit.semantic",
            )
        )
        if outbox is not None and outbox.status == "PENDING":
            outbox.status = "DISPATCHED"
            outbox.dispatched_at = outbox.dispatched_at or now

        if run.status == "SEMANTIC_QUEUED":
            run.status = "RUNNING"
        run.locked_by = worker_id[:128]
        run.lease_expires_at = now + timedelta(seconds=lease_seconds)
        run.version += 1

        append_processing_event_sync(
            session,
            tenant_id=tenant_id,
            audit_run_id=audit_run_id,
            event_type="SEMANTIC_STARTED",
            stage="WORKER_LLM",
            actor_type="WORKER",
            actor_id=worker_id,
            idempotency_token=f"sem_start:{run.attempt_group}:{run.version}",
            payload={
                "worker_id": worker_id,
                "retry_count": run.retry_count,
                "preserved_status": run.status,
            },
        )
        return LeaseAcquisitionResult(
            acquired=True,
            reason="CLAIMED",
            current_status=run.status,
        )


def _persist_semantic_candidates_and_violations_sync(
    session: Session,
    *,
    tenant_id: uuid.UUID,
    run: AuditRun,
    rev: TranscriptRevision,
    policy_version_id: uuid.UUID,
    all_candidates: Sequence[VerifiedSemanticCandidateResult],
    provider_name: str,
    model_name: str,
) -> tuple[uuid.UUID | None, uuid.UUID | None]:
    """Persist confirmed semantic violations and append EVERY semantic candidate audit record."""
    first_critical_sem_id: uuid.UUID | None = None
    first_any_sem_id: uuid.UUID | None = None

    for cand in all_candidates:
        persisted_violation_id: uuid.UUID | None = None
        if (
            cand.evidence_verified
            and cand.final_status == "CONFIRMED_VIOLATION"
            and cand.grounded_span is not None
        ):
            stmt_v = (
                pg_insert(Violation)
                .values(
                    id=uuid7(),
                    tenant_id=tenant_id,
                    audit_run_id=run.id,
                    rule_id=cand.policy_id,
                    category=cand.category,
                    severity=cand.claimed_severity,
                    confidence=cand.confidence,
                    calibrated_confidence=cand.calibrated_confidence,
                    detector_type="LLM_SEMANTIC",
                    verification_status="VERIFIER_CONFIRMED",
                    primary_turn_index=cand.turn_index,
                    rationale=cand.explanation,
                    detector_metadata={
                        "policy_version": cand.policy_version,
                        "provider": provider_name,
                        "model": model_name,
                        "verifier_decision": cand.verifier_decision,
                        "verifier_confidence": (
                            str(cand.verifier_confidence)
                            if cand.verifier_confidence is not None
                            else None
                        ),
                    },
                )
                .on_conflict_do_nothing(constraint="uq_violations_idempotent")
            )
            session.execute(stmt_v)

            persisted_v = session.scalar(
                select(Violation).where(
                    Violation.audit_run_id == run.id,
                    Violation.rule_id == cand.policy_id,
                    Violation.primary_turn_index == cand.turn_index,
                    Violation.detector_type == "LLM_SEMANTIC",
                )
            )
            assert persisted_v is not None
            persisted_violation_id = persisted_v.id
            if first_any_sem_id is None:
                first_any_sem_id = persisted_v.id
            if cand.claimed_severity == "CRITICAL" and first_critical_sem_id is None:
                first_critical_sem_id = persisted_v.id

            seg = cand.grounded_span
            stmt_seg = (
                pg_insert(EvidenceSegment)
                .values(
                    id=uuid7(),
                    tenant_id=tenant_id,
                    audit_run_id=run.id,
                    violation_id=persisted_v.id,
                    transcript_revision_id=rev.id,
                    turn_index=seg.turn_index,
                    char_start=seg.char_start,
                    char_end=seg.char_end,
                    speaker_role=seg.speaker_role.value,
                    excerpt_redacted=seg.excerpt_redacted,
                    excerpt_hash=seg.excerpt_hash,
                )
                .on_conflict_do_nothing(constraint="uq_evidence_span")
            )
            session.execute(stmt_seg)

        session.add(
            SemanticCandidate(
                id=uuid7(),
                tenant_id=tenant_id,
                audit_run_id=run.id,
                transcript_revision_id=rev.id,
                policy_version_id=policy_version_id,
                policy_id=cand.policy_id[:128],
                policy_version_str=cand.policy_version[:32],
                claimed_severity=cand.claimed_severity,
                confidence=cand.confidence,
                turn_index=cand.turn_index,
                char_start=cand.char_start,
                char_end=cand.char_end,
                quoted_excerpt=cand.quoted_excerpt,
                explanation=cand.explanation,
                reasoning_summary=cand.reasoning_summary,
                supporting_context_refs=cand.supporting_context_refs,
                raw_model_record=cand.raw_model_record,
                evidence_verified=cand.evidence_verified,
                evidence_failure_reason=(
                    cand.evidence_failure_reason[:128] if cand.evidence_failure_reason else None
                ),
                verifier_decision=cand.verifier_decision,
                verifier_confidence=cand.verifier_confidence,
                verifier_reason=cand.verifier_reason,
                disagreement_reason=cand.disagreement_reason,
                final_status=cand.final_status,
                persisted_violation_id=persisted_violation_id,
            )
        )

    return first_critical_sem_id, first_any_sem_id


def execute_semantic_audit_sync(
    session_factory: sessionmaker[Session],
    *,
    tenant_id: uuid.UUID,
    audit_run_id: uuid.UUID,
    worker_id: str,
    settings: Settings | None = None,
    provider_pair: tuple[LLMProvider, LLMProvider] | None = None,
) -> AuditExecutionOutcome:
    """Run Stage 2 semantic + verifier outside DB locks, then fuse atomically."""
    now = datetime.now(UTC)
    app_settings = settings or get_settings()

    # Phase A: Read immutable transcript & policy snapshot (no lock held across LLM I/O)
    with tenant_sync_session(session_factory, tenant_id) as session:
        run = session.scalar(
            select(AuditRun).where(AuditRun.tenant_id == tenant_id, AuditRun.id == audit_run_id)
        )
        if run is None:
            raise PermanentAuditError("AUDIT_RUN_NOT_FOUND", "Audit run not found under tenant.")
        if run.status in ("FAILED", "SUPERSEDED") or run.semantic_status != "PENDING":
            return AuditExecutionOutcome(
                audit_run_id=run.id,
                status=run.status,
                overall_severity=run.overall_severity,
                violation_count=run.violation_count,
                idempotent_noop=True,
            )
        if run.status == "QUEUED":
            raise PermanentAuditError(
                "INVALID_RUN_STATE",
                "Cannot execute semantic stage before Stage 1 deterministic evaluation completes.",
            )

        rev = session.scalar(
            select(TranscriptRevision).where(
                TranscriptRevision.tenant_id == tenant_id,
                TranscriptRevision.id == run.transcript_revision_id,
            )
        )
        pv = session.scalar(
            select(PolicyVersion).where(
                PolicyVersion.tenant_id == tenant_id,
                PolicyVersion.id == run.policy_version_id,
            )
        )
        if rev is None or pv is None:
            raise PermanentAuditError(
                "MISSING_AUDIT_REFERENCES",
                "Transcript revision or policy version missing for semantic audit.",
            )

        existing_eval = session.scalar(
            select(SemanticEvaluation).where(
                SemanticEvaluation.tenant_id == tenant_id,
                SemanticEvaluation.audit_run_id == run.id,
            )
        )
        turns_snapshot = list(rev.turns_redacted)
        rules_spec_snapshot = dict(pv.rules_spec)
        verification_mode_snapshot = str(pv.verification_mode or "ON_CANDIDATE")
        rev_is_latest_snapshot = bool(rev.is_latest)
        selection_reason = (
            existing_eval.selection_reason if existing_eval is not None else "SEMANTIC_STAGE"
        )
        configured_rate = (
            existing_eval.configured_sample_rate
            if existing_eval is not None
            else Decimal(str(round(app_settings.semantic_sample_rate, 4)))
        )

    if not rev_is_latest_snapshot:
        with tenant_sync_session(session_factory, tenant_id) as session:
            locked = lock_audit_run_sync(session, audit_run_id)
            if locked is None:
                raise PermanentAuditError("AUDIT_RUN_NOT_FOUND", "Audit run not found.")
            run = session.scalar(
                select(AuditRun).where(AuditRun.tenant_id == tenant_id, AuditRun.id == audit_run_id)
            )
            assert run is not None
            if (
                run.status in ("COMPLETED", "PARTIALLY_VERIFIED", "FAILED", "SUPERSEDED")
                or run.semantic_status != "PENDING"
            ):
                run.locked_by = None
                run.lease_expires_at = None
                return AuditExecutionOutcome(
                    audit_run_id=run.id,
                    status=run.status,
                    overall_severity=run.overall_severity,
                    violation_count=run.violation_count,
                    idempotent_noop=True,
                )
            run.status = "SUPERSEDED"
            run.locked_by = None
            run.lease_expires_at = None
            run.completed_at = now
            run.version += 1
            append_processing_event_sync(
                session,
                tenant_id=tenant_id,
                audit_run_id=run.id,
                event_type="SUPERSEDED",
                stage="WORKER_LLM",
                actor_type="WORKER",
                actor_id=worker_id,
                idempotency_token=f"sem_stale_superseded:{run.attempt_group}",
                payload={"reason": "STALE_TRANSCRIPT_REVISION"},
            )
            return AuditExecutionOutcome(
                audit_run_id=run.id,
                status="SUPERSEDED",
                overall_severity=run.overall_severity,
                violation_count=run.violation_count,
                idempotent_noop=True,
            )

    # Phase B: Deterministic baseline + Semantic Primary + Independent Verifier (zero DB locks)
    try:
        det_eval = evaluate_deterministic_policy(turns_snapshot, rules_spec_snapshot)
    except (UnsafeRegexError, EvidenceGroundingError, KeyError, ValueError, TypeError) as exc:
        raise PermanentAuditError("POLICY_OR_GROUNDING_ERROR", str(exc)) from exc

    primary_provider, verifier_provider = provider_pair or build_provider_pair(app_settings)
    sem_res = run_semantic_and_verifier_pipeline(
        turns_redacted=turns_snapshot,
        rules_spec=rules_spec_snapshot,
        primary_provider=primary_provider,
        verifier_provider=verifier_provider,
    )

    sampling_cfg = rules_spec_snapshot.get("sampling")
    fail_closed = (
        bool(sampling_cfg.get("fail_closed_on_llm_error", False))
        if isinstance(sampling_cfg, dict)
        else False
    )
    fusion = fuse_deterministic_and_semantic(
        deterministic_violations=det_eval.violations,
        semantic_status=sem_res.semantic_status,
        is_fallback_mode=sem_res.is_fallback_mode,
        semantic_candidates=sem_res.candidates,
        ai_failure_code=sem_res.failure_code,
        fail_closed_on_llm_error=fail_closed,
    )

    # Phase C: Re-lock audit run atomically, discard stale revisions, or fuse & commit
    commit_now = datetime.now(UTC)
    with tenant_sync_session(session_factory, tenant_id) as session:
        locked_id = lock_audit_run_sync(session, audit_run_id)
        if locked_id is None:
            raise PermanentAuditError("AUDIT_RUN_NOT_FOUND", "Audit run not found under tenant.")

        run = session.scalar(
            select(AuditRun).where(AuditRun.tenant_id == tenant_id, AuditRun.id == audit_run_id)
        )
        assert run is not None
        rev = session.scalar(
            select(TranscriptRevision).where(
                TranscriptRevision.tenant_id == tenant_id,
                TranscriptRevision.id == run.transcript_revision_id,
            )
        )
        assert rev is not None

        if run.status in ("FAILED", "SUPERSEDED") or run.semantic_status != "PENDING":
            return AuditExecutionOutcome(
                audit_run_id=run.id,
                status=run.status,
                overall_severity=run.overall_severity,
                violation_count=run.violation_count,
                idempotent_noop=True,
            )

        if not rev.is_latest:
            if run.status in ("COMPLETED", "PARTIALLY_VERIFIED"):
                run.locked_by = None
                run.lease_expires_at = None
                return AuditExecutionOutcome(
                    audit_run_id=run.id,
                    status=run.status,
                    overall_severity=run.overall_severity,
                    violation_count=run.violation_count,
                    idempotent_noop=True,
                )
            run.status = "SUPERSEDED"
            run.locked_by = None
            run.lease_expires_at = None
            run.completed_at = commit_now
            run.version += 1
            append_processing_event_sync(
                session,
                tenant_id=tenant_id,
                audit_run_id=run.id,
                event_type="SUPERSEDED",
                stage="WORKER_LLM",
                actor_type="WORKER",
                actor_id=worker_id,
                idempotency_token=f"sem_commit_stale_superseded:{run.attempt_group}",
                payload={"reason": "SUPERSEDED_DURING_LLM_IO"},
            )
            return AuditExecutionOutcome(
                audit_run_id=run.id,
                status="SUPERSEDED",
                overall_severity=run.overall_severity,
                violation_count=run.violation_count,
                idempotent_noop=True,
            )

        det_crit_id, det_any_id = _persist_deterministic_violations_sync(
            session,
            tenant_id=tenant_id,
            run=run,
            rev=rev,
            deterministic_violations=det_eval.violations,
        )
        sem_crit_id, sem_any_id = _persist_semantic_candidates_and_violations_sync(
            session,
            tenant_id=tenant_id,
            run=run,
            rev=rev,
            policy_version_id=run.policy_version_id,
            all_candidates=sem_res.candidates,
            provider_name=sem_res.provider_name,
            model_name=sem_res.model_name,
        )

        actual_count = int(
            session.scalar(
                select(func.count())
                .select_from(Violation)
                .where(Violation.audit_run_id == run.id)
            )
            or 0
        )

        total_in = sem_res.input_tokens + sem_res.verifier_input_tokens
        total_out = sem_res.output_tokens + sem_res.verifier_output_tokens

        _upsert_semantic_evaluation_sync(
            session,
            tenant_id=tenant_id,
            audit_run_id=run.id,
            selected_for_semantic=True,
            selection_reason=selection_reason,
            configured_sample_rate=configured_rate,
            provider_name=sem_res.provider_name,
            model_name=sem_res.model_name,
            model_version=sem_res.model_version,
            verifier_provider_name=sem_res.verifier_provider_name,
            verifier_model_name=sem_res.verifier_model_name,
            verifier_model_version=sem_res.verifier_model_version,
            verification_mode=verification_mode_snapshot,
            verifier_independence_level=sem_res.verifier_independence_level,
            is_cross_provider=sem_res.is_cross_provider,
            prompt_version=sem_res.prompt_version,
            input_tokens=sem_res.input_tokens,
            output_tokens=sem_res.output_tokens,
            verifier_input_tokens=sem_res.verifier_input_tokens,
            verifier_output_tokens=sem_res.verifier_output_tokens,
            estimated_cost_usd=sem_res.estimated_cost_usd,
            execution_duration_ms=sem_res.execution_duration_ms,
            failure_status=sem_res.failure_status,
        )

        existing_status = run.status
        existing_review_status = run.review_status
        run.verification_scope = fusion.verification_scope
        run.semantic_status = fusion.semantic_status
        run.is_fallback_mode = fusion.is_fallback_mode
        run.overall_severity = fusion.overall_severity
        run.risk_score = fusion.risk_score
        run.violation_count = actual_count
        run.llm_invoked = True
        run.llm_provider = sem_res.provider_name[:32]
        run.llm_tokens_in = total_in
        run.llm_tokens_out = total_out
        run.ai_failure_code = fusion.ai_failure_code
        run.locked_by = None
        run.lease_expires_at = None
        run.completed_at = run.completed_at or commit_now
        run.version += 1

        if existing_status in ("COMPLETED", "PARTIALLY_VERIFIED"):
            # Review was already resolved concurrently prior to Stage 2 completion; preserve
            # monotonic terminal status & RESOLVED review_status without opening a new ticket.
            run.is_safe_verified = bool(
                existing_status == "COMPLETED"
                and actual_count == 0
                and sem_res.semantic_status == "SUCCEEDED"
                and run.is_safe_verified
            )
            run.failure_code = None
        elif existing_status == "REVIEW_REQUIRED":
            # Deterministic CRITICAL review already exists; keep REVIEW_REQUIRED and active
            # review_status cleanly without regressing or creating duplicate review tickets.
            run.status = "REVIEW_REQUIRED"
            if existing_review_status in ("PENDING_REVIEW", "IN_REVIEW"):
                run.review_status = existing_review_status
            else:
                run.review_status = "PENDING_REVIEW"
            run.is_safe_verified = False
            run.failure_code = None
        else:
            run.status = fusion.status
            run.review_status = fusion.review_status
            run.is_safe_verified = fusion.is_safe_verified
            run.failure_code = fusion.failure_code
            if fusion.review_needed and fusion.review_trigger_reason is not None:
                anchor_violation_id = det_crit_id or sem_crit_id or det_any_id or sem_any_id
                _ensure_human_review_sync(
                    session,
                    tenant_id=tenant_id,
                    run=run,
                    violation_id=anchor_violation_id,
                    priority=fusion.review_priority,
                    trigger_reason=fusion.review_trigger_reason,
                    worker_id=worker_id,
                    stage="SCORING",
                )

        sem_event_type = (
            "SEMANTIC_DONE" if sem_res.semantic_status != "FAILED" else "SEMANTIC_FAILED"
        )
        append_processing_event_sync(
            session,
            tenant_id=tenant_id,
            audit_run_id=run.id,
            event_type=sem_event_type,
            stage="WORKER_LLM",
            actor_type="WORKER",
            actor_id=worker_id,
            idempotency_token=f"sem_done:{run.attempt_group}",
            payload={
                "status": run.status,
                "verification_scope": run.verification_scope,
                "semantic_status": run.semantic_status,
                "is_safe_verified": run.is_safe_verified,
                "is_fallback_mode": run.is_fallback_mode,
                "overall_severity": run.overall_severity,
                "risk_score": str(run.risk_score),
                "violation_count": actual_count,
                "provider_name": sem_res.provider_name,
                "model_name": sem_res.model_name,
                "verifier_provider_name": sem_res.verifier_provider_name,
                "verifier_model_name": sem_res.verifier_model_name,
                "verifier_independence_level": sem_res.verifier_independence_level,
                "is_cross_provider": sem_res.is_cross_provider,
                "candidate_count": len(sem_res.candidates),
                "confirmed_semantic_count": len(fusion.confirmed_semantic_candidates),
                "failure_code": fusion.ai_failure_code,
            },
        )

        logger.info(
            "semantic_audit_completed",
            tenant_id=str(tenant_id),
            audit_run_id=str(run.id),
            status=run.status,
            verification_scope=run.verification_scope,
            semantic_status=run.semantic_status,
            overall_severity=run.overall_severity,
            violation_count=actual_count,
        )
        return AuditExecutionOutcome(
            audit_run_id=run.id,
            status=run.status,
            overall_severity=run.overall_severity,
            violation_count=actual_count,
            idempotent_noop=False,
        )


def record_retry_or_terminal_failure_sync(
    session_factory: sessionmaker[Session],
    *,
    tenant_id: uuid.UUID,
    audit_run_id: uuid.UUID,
    worker_id: str,
    failure_code: str,
    error_message: str,
    current_retries: int,
    max_retries: int,
    permanent: bool = False,
    stage: str = "WORKER_FAST",
) -> bool:
    """Persist either retryable state (staying RUNNING w/ released lease) or terminal FAILED."""
    now = datetime.now(UTC)
    sanitized_err = error_message[:256]
    with tenant_sync_session(session_factory, tenant_id) as session:
        run = session.scalar(
            select(AuditRun)
            .where(AuditRun.tenant_id == tenant_id, AuditRun.id == audit_run_id)
            .with_for_update()
        )
        if (
            run is None
            or run.status in ("COMPLETED", "PARTIALLY_VERIFIED", "FAILED", "SUPERSEDED")
            or (stage == "WORKER_LLM" and run.semantic_status != "PENDING")
            or (stage != "WORKER_LLM" and run.status == "REVIEW_REQUIRED")
        ):
            return False

        if not permanent and current_retries < max_retries:
            run.retry_count = current_retries + 1
            run.locked_by = None
            run.lease_expires_at = now
            if run.status == "REVIEW_REQUIRED":
                run.ai_failure_code = failure_code[:64]
            else:
                run.failure_code = failure_code[:64]
            run.version += 1
            append_processing_event_sync(
                session,
                tenant_id=tenant_id,
                audit_run_id=run.id,
                event_type="RETRY_SCHEDULED",
                stage=stage,
                actor_type="WORKER",
                actor_id=worker_id,
                idempotency_token=f"retry:{stage}:{run.attempt_group}:{run.retry_count}",
                payload={
                    "retry_count": run.retry_count,
                    "failure_code": failure_code[:64],
                },
            )
            return True

        run.locked_by = None
        run.lease_expires_at = None
        run.version += 1
        if run.status == "REVIEW_REQUIRED":
            # Deterministic CRITICAL finding already requires HITL review; record semantic
            # degradation cleanly without illegal REVIEW_REQUIRED -> FAILED regression.
            run.semantic_status = "FAILED"
            run.verification_scope = "DETERMINISTIC_ONLY_LLM_DEGRADED"
            run.ai_failure_code = failure_code[:64]
            append_processing_event_sync(
                session,
                tenant_id=tenant_id,
                audit_run_id=run.id,
                event_type="SEMANTIC_FAILED",
                stage=stage,
                actor_type="WORKER",
                actor_id=worker_id,
                idempotency_token=f"failed:{stage}:{run.attempt_group}:{run.version}",
                payload={
                    "failure_code": failure_code[:64],
                    "error": sanitized_err,
                    "retry_count": run.retry_count,
                    "preserved_status": run.status,
                },
            )
            return False

        run.status = "FAILED"
        run.failure_code = failure_code[:64]
        run.completed_at = now
        append_processing_event_sync(
            session,
            tenant_id=tenant_id,
            audit_run_id=run.id,
            event_type="FAILED",
            stage=stage,
            actor_type="WORKER",
            actor_id=worker_id,
            idempotency_token=f"failed:{stage}:{run.attempt_group}:{run.version}",
            payload={
                "failure_code": failure_code[:64],
                "error": sanitized_err,
                "retry_count": run.retry_count,
            },
        )
        return False


def dispatch_due_outbox_jobs_sync(
    session_factory: sessionmaker[Session],
    *,
    dispatcher: Callable[[uuid.UUID, uuid.UUID], None],
    semantic_dispatcher: Callable[[uuid.UUID, uuid.UUID], None] | None = None,
    limit: int = 100,
    max_dispatch_attempts: int = 5,
) -> int:
    """Sweep pending audit_outbox rows via SECURITY DEFINER discovery and dispatch safely."""
    with session_factory() as pre_session, pre_session.begin():
        due_rows = pre_session.execute(
            text(
                "SELECT outbox_id, tenant_id, audit_run_id, task_name, dispatch_attempts "
                "FROM voxguard_fetch_due_outbox_jobs(:limit)"
            ),
            {"limit": limit},
        ).all()

    dispatched_count = 0
    for row in due_rows:
        outbox_id: uuid.UUID = row.outbox_id
        tenant_id: uuid.UUID = row.tenant_id
        audit_run_id: uuid.UUID = row.audit_run_id

        with tenant_sync_session(session_factory, tenant_id) as session:
            db_now = session.execute(select(func.now())).scalar_one()
            entry = session.scalar(
                select(AuditOutbox)
                .where(AuditOutbox.tenant_id == tenant_id, AuditOutbox.id == outbox_id)
                .with_for_update()
            )
            if entry is None or entry.status != "PENDING":
                continue

            target_dispatcher = (
                semantic_dispatcher
                if entry.task_name == "voxguard.audit.semantic"
                else dispatcher
            )
            if target_dispatcher is None:
                continue

            try:
                target_dispatcher(tenant_id, audit_run_id)
            except Exception as exc:
                entry.dispatch_attempts += 1
                entry.last_error = str(exc)[:256]
                if entry.dispatch_attempts >= max_dispatch_attempts:
                    entry.status = "DEAD_LETTER"
                else:
                    entry.available_at = db_now + timedelta(seconds=15 * entry.dispatch_attempts)
            else:
                entry.dispatch_attempts += 1
                entry.status = "DISPATCHED"
                entry.dispatched_at = db_now
                entry.last_error = None
                dispatched_count += 1
    return dispatched_count


def recover_abandoned_audit_runs_sync(
    session_factory: sessionmaker[Session],
    *,
    dispatcher: Callable[[uuid.UUID, uuid.UUID], None],
    semantic_dispatcher: Callable[[uuid.UUID, uuid.UUID], None] | None = None,
    limit: int = 100,
    max_retries: int = 3,
) -> dict[str, int]:
    """Reclaim expired RUNNING leases or transition exhausted jobs to FAILED."""
    with session_factory() as pre_session, pre_session.begin():
        expired = pre_session.execute(
            text(
                "SELECT audit_run_id, tenant_id, retry_count "
                "FROM voxguard_fetch_expired_audit_leases(:limit)"
            ),
            {"limit": limit},
        ).all()

    recovered = 0
    failed = 0
    for row in expired:
        tenant_id: uuid.UUID = row.tenant_id
        audit_run_id: uuid.UUID = row.audit_run_id
        requeue_semantic = False
        requeue_deterministic = False

        with tenant_sync_session(session_factory, tenant_id) as session:
            db_now = session.execute(select(func.now())).scalar_one()
            run = session.scalar(
                select(AuditRun)
                .where(AuditRun.tenant_id == tenant_id, AuditRun.id == audit_run_id)
                .with_for_update()
            )
            is_reclaimable = (
                run is not None
                and run.lease_expires_at is not None
                and run.lease_expires_at < db_now
                and (
                    run.status == "RUNNING"
                    or (run.status == "REVIEW_REQUIRED" and run.semantic_status == "PENDING")
                )
            )
            if not is_reclaimable or run is None:
                continue

            has_semantic_outbox = (
                session.scalar(
                    select(AuditOutbox.id).where(
                        AuditOutbox.tenant_id == tenant_id,
                        AuditOutbox.audit_run_id == run.id,
                        AuditOutbox.task_name == "voxguard.audit.semantic",
                    )
                )
                is not None
            )

            if run.retry_count < max_retries:
                run.retry_count += 1
                run.locked_by = None
                run.lease_expires_at = db_now
                run.version += 1
                append_processing_event_sync(
                    session,
                    tenant_id=tenant_id,
                    audit_run_id=run.id,
                    event_type="LEASE_RECLAIMED",
                    stage="REAPER",
                    actor_type="REAPER",
                    actor_id="lease-reaper",
                    idempotency_token=f"reclaim:{run.attempt_group}:{run.version}",
                    payload={"retry_count": run.retry_count, "semantic": has_semantic_outbox},
                )
                if has_semantic_outbox and semantic_dispatcher is not None:
                    requeue_semantic = True
                else:
                    requeue_deterministic = True
            elif run.status == "REVIEW_REQUIRED":
                run.semantic_status = "FAILED"
                run.verification_scope = "DETERMINISTIC_ONLY_LLM_DEGRADED"
                run.ai_failure_code = "LEASE_RETRY_EXHAUSTED"
                run.locked_by = None
                run.lease_expires_at = None
                run.version += 1
                append_processing_event_sync(
                    session,
                    tenant_id=tenant_id,
                    audit_run_id=run.id,
                    event_type="SEMANTIC_FAILED",
                    stage="REAPER",
                    actor_type="REAPER",
                    actor_id="lease-reaper",
                    idempotency_token=f"reaper_sem_fail:{run.attempt_group}:{run.version}",
                    payload={
                        "failure_code": "LEASE_RETRY_EXHAUSTED",
                        "retry_count": run.retry_count,
                        "preserved_status": run.status,
                    },
                )
                failed += 1
            else:
                run.status = "FAILED"
                run.failure_code = "LEASE_RETRY_EXHAUSTED"
                run.locked_by = None
                run.lease_expires_at = None
                run.completed_at = db_now
                run.version += 1
                append_processing_event_sync(
                    session,
                    tenant_id=tenant_id,
                    audit_run_id=run.id,
                    event_type="FAILED",
                    stage="REAPER",
                    actor_type="REAPER",
                    actor_id="lease-reaper",
                    idempotency_token=f"reaper_fail:{run.attempt_group}:{run.version}",
                    payload={
                        "failure_code": "LEASE_RETRY_EXHAUSTED",
                        "retry_count": run.retry_count,
                    },
                )
                failed += 1

        if requeue_semantic and semantic_dispatcher is not None:
            semantic_dispatcher(tenant_id, audit_run_id)
            recovered += 1
        elif requeue_deterministic:
            dispatcher(tenant_id, audit_run_id)
            recovered += 1

    return {"recovered": recovered, "failed": failed}


def reclaim_expired_review_claims_sync(
    session_factory: sessionmaker[Session],
    *,
    limit: int = 100,
) -> int:
    """Reclaim expired CLAIMED leases on human_reviews so tickets re-enter PENDING queue."""
    with session_factory() as pre_session, pre_session.begin():
        expired_claims = pre_session.execute(
            text(
                "SELECT review_id, tenant_id, audit_run_id, claimed_by "
                "FROM voxguard_fetch_expired_review_claims(:limit)"
            ),
            {"limit": limit},
        ).all()

    reclaimed = 0
    now = datetime.now(UTC)
    for row in expired_claims:
        review_id: uuid.UUID = row.review_id
        tenant_id: uuid.UUID = row.tenant_id
        audit_run_id: uuid.UUID = row.audit_run_id

        with tenant_sync_session(session_factory, tenant_id) as session:
            locked_run_id = lock_audit_run_sync(session, audit_run_id)
            if locked_run_id is None:
                continue
            review = session.scalar(
                select(HumanReview)
                .where(HumanReview.tenant_id == tenant_id, HumanReview.id == review_id)
                .with_for_update()
            )
            run = session.scalar(
                select(AuditRun).where(AuditRun.tenant_id == tenant_id, AuditRun.id == audit_run_id)
            )
            if (
                review is None
                or run is None
                or review.status != "CLAIMED"
                or review.claim_expires_at is None
                or review.claim_expires_at >= now
            ):
                continue

            previous_claimant = review.claimed_by or "unknown"
            review.status = "PENDING"
            review.claimed_by = None
            review.claim_expires_at = None
            if run.review_status == "IN_REVIEW":
                run.review_status = "PENDING_REVIEW"
                run.version += 1

            max_seq = int(
                session.scalar(
                    select(func.max(HumanReviewEvent.seq_no)).where(
                        HumanReviewEvent.human_review_id == review.id
                    )
                )
                or 0
            )
            session.add(
                HumanReviewEvent(
                    id=uuid7(),
                    tenant_id=tenant_id,
                    human_review_id=review.id,
                    audit_run_id=run.id,
                    seq_no=max_seq + 1,
                    action="CLAIM_EXPIRED",
                    actor_id=previous_claimant[:128],
                    decision=None,
                    notes="Claim lease expired automatically; returned to PENDING queue.",
                    metadata_json={"reclaimed_by": "lease-reaper"},
                )
            )
            append_processing_event_sync(
                session,
                tenant_id=tenant_id,
                audit_run_id=run.id,
                event_type="REVIEW_CLAIM_EXPIRED",
                stage="REAPER",
                actor_type="REAPER",
                actor_id="lease-reaper",
                idempotency_token=f"review_claim_expired:{review.id}:{max_seq + 1}",
                payload={"review_id": str(review.id), "previous_claimant": previous_claimant},
            )
            reclaimed += 1

    return reclaimed
