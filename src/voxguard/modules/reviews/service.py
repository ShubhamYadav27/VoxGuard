"""Async tenant-scoped service layer for human-in-the-loop review operations."""

from __future__ import annotations

import uuid
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

from fastapi import status
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from voxguard.core.db import lock_audit_run_async
from voxguard.core.errors import VoxGuardError
from voxguard.core.ids import uuid7
from voxguard.db.models import (
    AuditRun,
    EvidenceSegment,
    HumanReview,
    HumanReviewEvent,
    SemanticCandidate,
    SemanticEvaluation,
    Violation,
)
from voxguard.modules.audit.events import append_processing_event_async
from voxguard.modules.identity.rbac import AuthPrincipal, Permission, authorize

CLAIM_LEASE_MINUTES = 15


@dataclass(frozen=True, slots=True)
class ReviewQueueItem:
    """Paired HumanReview and AuditRun snapshot."""

    review: HumanReview
    audit_run: AuditRun


@dataclass(frozen=True, slots=True)
class ReviewDetailRecord:
    """Complete authorized review context including violations and history."""

    review: HumanReview
    audit_run: AuditRun
    violations: list[tuple[Violation, list[EvidenceSegment]]]
    semantic_evaluation: SemanticEvaluation | None
    semantic_candidates: list[SemanticCandidate]
    review_events: list[HumanReviewEvent]


def _actor_identifier(principal: AuthPrincipal) -> str:
    return str(principal.user_id or principal.api_key_id or principal.role.value)[:128]


async def _next_review_event_seq(session: AsyncSession, review_id: uuid.UUID) -> int:
    max_seq = await session.scalar(
        select(func.max(HumanReviewEvent.seq_no)).where(
            HumanReviewEvent.human_review_id == review_id
        )
    )
    return int(max_seq or 0) + 1


async def list_reviews(
    *,
    session: AsyncSession,
    principal: AuthPrincipal,
    status_filter: str | None = None,
    trigger_reason: str | None = None,
    limit: int = 50,
    offset: int = 0,
) -> tuple[list[ReviewQueueItem], int]:
    """List tenant-scoped reviews prioritized cleanly by priority DESC, created_at ASC."""
    authorize(principal, {Permission.REVIEWS_READ})

    conditions = [HumanReview.tenant_id == principal.tenant_id]
    if status_filter is not None:
        conditions.append(HumanReview.status == status_filter)
    if trigger_reason is not None:
        conditions.append(HumanReview.trigger_reason == trigger_reason)

    total = int(
        await session.scalar(select(func.count()).select_from(HumanReview).where(*conditions)) or 0
    )

    rows = (
        await session.execute(
            select(HumanReview, AuditRun)
            .join(
                AuditRun,
                (AuditRun.tenant_id == HumanReview.tenant_id)
                & (AuditRun.id == HumanReview.audit_run_id),
            )
            .where(*conditions)
            .order_by(HumanReview.priority.desc(), HumanReview.created_at.asc())
            .limit(limit)
            .offset(offset)
        )
    ).all()

    return [ReviewQueueItem(review=r, audit_run=run) for r, run in rows], total


async def get_review_detail(
    *,
    session: AsyncSession,
    principal: AuthPrincipal,
    review_id: uuid.UUID,
) -> ReviewDetailRecord:
    """Fetch complete review ticket context under tenant RLS; cross-tenant returns 404."""
    authorize(principal, {Permission.REVIEWS_READ})

    row = (
        await session.execute(
            select(HumanReview, AuditRun)
            .join(
                AuditRun,
                (AuditRun.tenant_id == HumanReview.tenant_id)
                & (AuditRun.id == HumanReview.audit_run_id),
            )
            .where(HumanReview.tenant_id == principal.tenant_id, HumanReview.id == review_id)
        )
    ).first()
    if row is None:
        raise VoxGuardError(
            status_code=status.HTTP_404_NOT_FOUND,
            error_code="review-not-found",
            title="Human Review Not Found",
            detail="Human review was not found under this tenant.",
        )

    review, run = row
    violations = list(
        await session.scalars(
            select(Violation)
            .where(Violation.tenant_id == principal.tenant_id, Violation.audit_run_id == run.id)
            .order_by(Violation.primary_turn_index.asc(), Violation.created_at.asc())
        )
    )
    evidences = list(
        await session.scalars(
            select(EvidenceSegment)
            .where(
                EvidenceSegment.tenant_id == principal.tenant_id,
                EvidenceSegment.audit_run_id == run.id,
            )
            .order_by(EvidenceSegment.turn_index.asc(), EvidenceSegment.char_start.asc())
        )
    )
    ev_by_v: dict[uuid.UUID, list[EvidenceSegment]] = {}
    for seg in evidences:
        ev_by_v.setdefault(seg.violation_id, []).append(seg)

    sem_eval = await session.scalar(
        select(SemanticEvaluation).where(
            SemanticEvaluation.tenant_id == principal.tenant_id,
            SemanticEvaluation.audit_run_id == run.id,
        )
    )
    sem_cands = list(
        await session.scalars(
            select(SemanticCandidate)
            .where(
                SemanticCandidate.tenant_id == principal.tenant_id,
                SemanticCandidate.audit_run_id == run.id,
            )
            .order_by(SemanticCandidate.created_at.asc())
        )
    )
    review_events = list(
        await session.scalars(
            select(HumanReviewEvent)
            .where(
                HumanReviewEvent.tenant_id == principal.tenant_id,
                HumanReviewEvent.human_review_id == review.id,
            )
            .order_by(HumanReviewEvent.seq_no.asc())
        )
    )
    return ReviewDetailRecord(
        review=review,
        audit_run=run,
        violations=[(v, ev_by_v.get(v.id, [])) for v in violations],
        semantic_evaluation=sem_eval,
        semantic_candidates=sem_cands,
        review_events=review_events,
    )


async def claim_review(
    *,
    session: AsyncSession,
    principal: AuthPrincipal,
    review_id: uuid.UUID,
) -> tuple[HumanReview, AuditRun]:
    """Acquire an exclusive 15-minute review lease atomically under row locks."""
    authorize(principal, {Permission.REVIEWS_CLAIM})
    actor_id = _actor_identifier(principal)
    now = datetime.now(UTC)

    audit_run_id = await session.scalar(
        select(HumanReview.audit_run_id).where(
            HumanReview.tenant_id == principal.tenant_id,
            HumanReview.id == review_id,
        )
    )
    if audit_run_id is None:
        raise VoxGuardError(
            status_code=status.HTTP_404_NOT_FOUND,
            error_code="review-not-found",
            title="Human Review Not Found",
            detail="Human review was not found under this tenant.",
        )

    await lock_audit_run_async(session, audit_run_id)
    review = await session.scalar(
        select(HumanReview)
        .where(HumanReview.tenant_id == principal.tenant_id, HumanReview.id == review_id)
        .with_for_update()
    )
    run = await session.scalar(
        select(AuditRun).where(
            AuditRun.tenant_id == principal.tenant_id,
            AuditRun.id == audit_run_id,
        )
    )
    if review is None or run is None:
        raise VoxGuardError(
            status_code=status.HTTP_404_NOT_FOUND,
            error_code="review-not-found",
            title="Human Review Not Found",
            detail="Human review was not found under this tenant.",
        )

    if review.status == "RESOLVED":
        raise VoxGuardError(
            status_code=status.HTTP_409_CONFLICT,
            error_code="review-already-resolved",
            title="Review Already Resolved",
            detail="Resolved reviews cannot be claimed.",
        )

    next_seq = await _next_review_event_seq(session, review.id)
    if review.status == "CLAIMED":
        if review.claim_expires_at is not None and review.claim_expires_at > now:
            raise VoxGuardError(
                status_code=status.HTTP_409_CONFLICT,
                error_code="review-already-claimed",
                title="Review Already Claimed",
                detail="Review currently has an active claim lease.",
            )
        # Previous claim lease expired -> record CLAIM_EXPIRED cleanly before new claim
        session.add(
            HumanReviewEvent(
                id=uuid7(),
                tenant_id=principal.tenant_id,
                human_review_id=review.id,
                audit_run_id=run.id,
                seq_no=next_seq,
                action="CLAIM_EXPIRED",
                actor_id=review.claimed_by or actor_id,
                decision=None,
                notes="Previous review lease expired before re-claim.",
                metadata_json={},
            )
        )
        next_seq += 1

    lease_expires = now + timedelta(minutes=CLAIM_LEASE_MINUTES)
    review.status = "CLAIMED"
    review.claimed_by = actor_id
    review.claim_expires_at = lease_expires
    if run.review_status == "PENDING_REVIEW":
        run.review_status = "IN_REVIEW"
        run.version += 1

    session.add(
        HumanReviewEvent(
            id=uuid7(),
            tenant_id=principal.tenant_id,
            human_review_id=review.id,
            audit_run_id=run.id,
            seq_no=next_seq,
            action="CLAIMED",
            actor_id=actor_id,
            decision=None,
            notes="Claimed for human review.",
            metadata_json={"claim_expires_at": lease_expires.isoformat()},
        )
    )
    await append_processing_event_async(
        session,
        tenant_id=principal.tenant_id,
        audit_run_id=run.id,
        event_type="REVIEW_CLAIMED",
        stage="REVIEW",
        actor_type="REVIEWER",
        actor_id=actor_id,
        idempotency_token=f"review_claimed:{review.id}:{next_seq}",
        payload={"review_id": str(review.id), "claim_expires_at": lease_expires.isoformat()},
    )
    return review, run


async def resolve_review(
    *,
    session: AsyncSession,
    principal: AuthPrincipal,
    review_id: uuid.UUID,
    decision: str,
    notes: str,
    override_severity: str | None = None,
) -> tuple[HumanReview, AuditRun]:
    """Resolve an active review atomically and update AuditRun cleanly."""
    authorize(principal, {Permission.REVIEWS_RESOLVE})
    actor_id = _actor_identifier(principal)
    now = datetime.now(UTC)

    audit_run_id = await session.scalar(
        select(HumanReview.audit_run_id).where(
            HumanReview.tenant_id == principal.tenant_id,
            HumanReview.id == review_id,
        )
    )
    if audit_run_id is None:
        raise VoxGuardError(
            status_code=status.HTTP_404_NOT_FOUND,
            error_code="review-not-found",
            title="Human Review Not Found",
            detail="Human review was not found under this tenant.",
        )

    await lock_audit_run_async(session, audit_run_id)
    review = await session.scalar(
        select(HumanReview)
        .where(HumanReview.tenant_id == principal.tenant_id, HumanReview.id == review_id)
        .with_for_update()
    )
    run = await session.scalar(
        select(AuditRun).where(
            AuditRun.tenant_id == principal.tenant_id,
            AuditRun.id == audit_run_id,
        )
    )
    if review is None or run is None:
        raise VoxGuardError(
            status_code=status.HTTP_404_NOT_FOUND,
            error_code="review-not-found",
            title="Human Review Not Found",
            detail="Human review was not found under this tenant.",
        )

    if review.status == "RESOLVED":
        raise VoxGuardError(
            status_code=status.HTTP_409_CONFLICT,
            error_code="review-already-resolved",
            title="Review Already Resolved",
            detail="Human review has already been resolved.",
        )

    if (
        review.status == "CLAIMED"
        and review.claim_expires_at is not None
        and review.claim_expires_at > now
        and review.claimed_by != actor_id
    ):
        raise VoxGuardError(
            status_code=status.HTTP_409_CONFLICT,
            error_code="review-claimed-by-other",
            title="Review Claimed By Another Reviewer",
            detail="Review is currently claimed by another active reviewer.",
        )

    formatted_notes = (
        f"[override_severity={override_severity}] {notes}"
        if override_severity is not None
        else notes
    )
    review.status = "RESOLVED"
    review.decision = decision
    review.reviewer_id = actor_id
    review.reviewer_notes = formatted_notes
    review.resolved_at = now
    review.claimed_by = None
    review.claim_expires_at = None

    run.review_status = "RESOLVED"
    run.version += 1
    if run.status == "REVIEW_REQUIRED":
        if run.semantic_status == "SUCCEEDED":
            run.status = "COMPLETED"
            run.is_safe_verified = decision == "FALSE_POSITIVE" and run.violation_count == 0
        else:
            run.status = "PARTIALLY_VERIFIED"
            run.is_safe_verified = False

    next_seq = await _next_review_event_seq(session, review.id)
    meta: dict[str, str | None] = {"override_severity": override_severity}
    session.add(
        HumanReviewEvent(
            id=uuid7(),
            tenant_id=principal.tenant_id,
            human_review_id=review.id,
            audit_run_id=run.id,
            seq_no=next_seq,
            action="RESOLVED",
            actor_id=actor_id,
            decision=decision,
            notes=formatted_notes,
            metadata_json=meta,
        )
    )
    await append_processing_event_async(
        session,
        tenant_id=principal.tenant_id,
        audit_run_id=run.id,
        event_type="REVIEW_RESOLVED",
        stage="REVIEW",
        actor_type="REVIEWER",
        actor_id=actor_id,
        idempotency_token=f"review_resolved:{review.id}:{run.version}",
        payload={
            "review_id": str(review.id),
            "decision": decision,
            "override_severity": override_severity,
            "audit_run_status": run.status,
        },
    )
    return review, run


async def escalate_review(
    *,
    session: AsyncSession,
    principal: AuthPrincipal,
    review_id: uuid.UUID,
    reason: str,
) -> tuple[HumanReview, AuditRun]:
    """Escalate a pending or claimed review to priority 100 while keeping run REVIEW_REQUIRED."""
    authorize(principal, {Permission.REVIEWS_CLAIM})
    actor_id = _actor_identifier(principal)
    now = datetime.now(UTC)

    audit_run_id = await session.scalar(
        select(HumanReview.audit_run_id).where(
            HumanReview.tenant_id == principal.tenant_id,
            HumanReview.id == review_id,
        )
    )
    if audit_run_id is None:
        raise VoxGuardError(
            status_code=status.HTTP_404_NOT_FOUND,
            error_code="review-not-found",
            title="Human Review Not Found",
            detail="Human review was not found under this tenant.",
        )

    await lock_audit_run_async(session, audit_run_id)
    review = await session.scalar(
        select(HumanReview)
        .where(HumanReview.tenant_id == principal.tenant_id, HumanReview.id == review_id)
        .with_for_update()
    )
    run = await session.scalar(
        select(AuditRun).where(
            AuditRun.tenant_id == principal.tenant_id,
            AuditRun.id == audit_run_id,
        )
    )
    if review is None or run is None:
        raise VoxGuardError(
            status_code=status.HTTP_404_NOT_FOUND,
            error_code="review-not-found",
            title="Human Review Not Found",
            detail="Human review was not found under this tenant.",
        )

    if review.status == "RESOLVED":
        raise VoxGuardError(
            status_code=status.HTTP_409_CONFLICT,
            error_code="review-already-resolved",
            title="Review Already Resolved",
            detail="Resolved reviews cannot be escalated.",
        )

    if (
        review.status == "CLAIMED"
        and review.claim_expires_at is not None
        and review.claim_expires_at > now
        and review.claimed_by != actor_id
    ):
        raise VoxGuardError(
            status_code=status.HTTP_409_CONFLICT,
            error_code="review-claimed-by-other",
            title="Review Claimed By Another Reviewer",
            detail="Review is currently claimed by another active reviewer.",
        )

    review.priority = 100
    review.status = "PENDING"
    review.claimed_by = None
    review.claim_expires_at = None
    if run.review_status == "IN_REVIEW":
        run.review_status = "PENDING_REVIEW"
        run.version += 1

    next_seq = await _next_review_event_seq(session, review.id)
    session.add(
        HumanReviewEvent(
            id=uuid7(),
            tenant_id=principal.tenant_id,
            human_review_id=review.id,
            audit_run_id=run.id,
            seq_no=next_seq,
            action="ESCALATED",
            actor_id=actor_id,
            decision="ESCALATED",
            notes=reason,
            metadata_json={"escalated_to_priority": 100},
        )
    )
    await append_processing_event_async(
        session,
        tenant_id=principal.tenant_id,
        audit_run_id=run.id,
        event_type="REVIEW_ESCALATED",
        stage="REVIEW",
        actor_type="REVIEWER",
        actor_id=actor_id,
        idempotency_token=f"review_escalated:{review.id}:{next_seq}",
        payload={"review_id": str(review.id), "priority": 100},
    )
    return review, run
