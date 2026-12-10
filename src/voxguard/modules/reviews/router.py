"""FastAPI REST routes for Phase 4 human-in-the-loop review operations."""

from __future__ import annotations

import uuid
from typing import Annotated

from fastapi import APIRouter, Depends, Query, status

from voxguard.modules.audit.router import _to_violation_response
from voxguard.modules.audit.schemas import (
    SemanticCandidateResponse,
    SemanticEvaluationResponse,
)
from voxguard.modules.identity.dependencies import TenantContext, require_permissions
from voxguard.modules.identity.rbac import Permission
from voxguard.modules.reviews.schemas import (
    HumanReviewDetailResponse,
    HumanReviewEventResponse,
    HumanReviewListResponse,
    HumanReviewSummaryResponse,
    ReviewClaimResponse,
    ReviewEscalateRequest,
    ReviewEscalateResponse,
    ReviewResolveRequest,
    ReviewResolveResponse,
)
from voxguard.modules.reviews.service import (
    claim_review,
    escalate_review,
    get_review_detail,
    list_reviews,
    resolve_review,
)

router = APIRouter(prefix="/api/v1/reviews", tags=["reviews"])

_ReviewReadCtx = Annotated[
    TenantContext,
    Depends(require_permissions(Permission.REVIEWS_READ, allow_api_key=False)),
]
_ReviewClaimCtx = Annotated[
    TenantContext,
    Depends(require_permissions(Permission.REVIEWS_CLAIM, allow_api_key=False)),
]
_ReviewResolveCtx = Annotated[
    TenantContext,
    Depends(require_permissions(Permission.REVIEWS_RESOLVE, allow_api_key=False)),
]


def _to_summary(review: object, run: object) -> HumanReviewSummaryResponse:
    from voxguard.db.models import AuditRun, HumanReview

    assert isinstance(review, HumanReview)
    assert isinstance(run, AuditRun)
    return HumanReviewSummaryResponse(
        id=review.id,
        audit_run_id=review.audit_run_id,
        violation_id=review.violation_id,
        priority=review.priority,
        trigger_reason=review.trigger_reason,
        status=review.status,
        claimed_by=review.claimed_by,
        claim_expires_at=review.claim_expires_at,
        decision=review.decision,
        reviewer_id=review.reviewer_id,
        reviewer_notes=review.reviewer_notes,
        resolved_at=review.resolved_at,
        created_at=review.created_at,
        updated_at=review.updated_at,
        audit_run_status=run.status,
        overall_severity=run.overall_severity,
        verification_scope=run.verification_scope,
        semantic_status=run.semantic_status,
    )


@router.get(
    "",
    response_model=HumanReviewListResponse,
    status_code=status.HTTP_200_OK,
    summary="List prioritized tenant human review queue items",
)
async def list_reviews_endpoint(
    ctx: _ReviewReadCtx,
    status_filter: str | None = Query(default=None, alias="status"),
    trigger_reason: str | None = Query(default=None),
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
) -> HumanReviewListResponse:
    """List reviews under tenant RLS ordered by priority DESC, created_at ASC."""
    items, total = await list_reviews(
        session=ctx.session,
        principal=ctx.principal,
        status_filter=status_filter,
        trigger_reason=trigger_reason,
        limit=limit,
        offset=offset,
    )
    return HumanReviewListResponse(
        items=[_to_summary(i.review, i.audit_run) for i in items],
        total=total,
        limit=limit,
        offset=offset,
    )


@router.get(
    "/{review_id}",
    response_model=HumanReviewDetailResponse,
    status_code=status.HTTP_200_OK,
    summary="Inspect human review ticket, grounded evidence, semantic candidates, and history",
)
async def get_review_detail_endpoint(
    review_id: uuid.UUID,
    ctx: _ReviewReadCtx,
) -> HumanReviewDetailResponse:
    """Return full review ticket under tenant RLS; cross-tenant IDs return 404."""
    detail = await get_review_detail(
        session=ctx.session,
        principal=ctx.principal,
        review_id=review_id,
    )
    run = detail.audit_run
    ev = detail.semantic_evaluation
    sem_eval_resp = (
        SemanticEvaluationResponse(
            id=ev.id,
            selected_for_semantic=ev.selected_for_semantic,
            selection_reason=ev.selection_reason,
            configured_sample_rate=ev.configured_sample_rate,
            provider_name=ev.provider_name,
            model_name=ev.model_name,
            model_version=ev.model_version,
            verifier_provider_name=ev.verifier_provider_name,
            verifier_model_name=ev.verifier_model_name,
            verifier_model_version=ev.verifier_model_version,
            verification_mode=ev.verification_mode,
            verifier_independence_level=ev.verifier_independence_level,
            is_cross_provider=ev.is_cross_provider,
            prompt_version=ev.prompt_version,
            input_tokens=ev.input_tokens,
            output_tokens=ev.output_tokens,
            verifier_input_tokens=ev.verifier_input_tokens,
            verifier_output_tokens=ev.verifier_output_tokens,
            estimated_cost_usd=ev.estimated_cost_usd,
            execution_duration_ms=ev.execution_duration_ms,
            failure_status=ev.failure_status,
            created_at=ev.created_at,
        )
        if ev is not None
        else None
    )
    return HumanReviewDetailResponse(
        review=_to_summary(detail.review, run),
        risk_score=run.risk_score,
        violation_count=run.violation_count,
        ai_failure_code=run.ai_failure_code,
        violations=[_to_violation_response(v, segs) for v, segs in detail.violations],
        semantic_evaluation=sem_eval_resp,
        semantic_candidates=[
            SemanticCandidateResponse(
                id=c.id,
                policy_id=c.policy_id,
                policy_version=c.policy_version_str,
                claimed_severity=c.claimed_severity,
                confidence=c.confidence,
                turn_index=c.turn_index,
                char_start=c.char_start,
                char_end=c.char_end,
                quoted_excerpt=c.quoted_excerpt,
                explanation=c.explanation,
                reasoning_summary=c.reasoning_summary,
                supporting_context_refs=list(c.supporting_context_refs),
                evidence_verified=c.evidence_verified,
                evidence_failure_reason=c.evidence_failure_reason,
                verifier_decision=c.verifier_decision,
                verifier_confidence=c.verifier_confidence,
                verifier_reason=c.verifier_reason,
                disagreement_reason=c.disagreement_reason,
                final_status=c.final_status,
                persisted_violation_id=c.persisted_violation_id,
                created_at=c.created_at,
            )
            for c in detail.semantic_candidates
        ],
        review_events=[
            HumanReviewEventResponse(
                id=e.id,
                seq_no=e.seq_no,
                action=e.action,
                actor_id=e.actor_id,
                decision=e.decision,
                notes=e.notes,
                created_at=e.created_at,
            )
            for e in detail.review_events
        ],
    )


@router.post(
    "/{review_id}/claim",
    response_model=ReviewClaimResponse,
    status_code=status.HTTP_200_OK,
    summary="Acquire exclusive 15-minute lease on a pending human review ticket",
)
async def claim_review_endpoint(
    review_id: uuid.UUID,
    ctx: _ReviewClaimCtx,
) -> ReviewClaimResponse:
    """Atomically claim review ticket or return 409 if actively claimed/resolved."""
    review, run = await claim_review(
        session=ctx.session,
        principal=ctx.principal,
        review_id=review_id,
    )
    assert review.claimed_by is not None and review.claim_expires_at is not None
    return ReviewClaimResponse(
        id=review.id,
        audit_run_id=review.audit_run_id,
        status=review.status,
        claimed_by=review.claimed_by,
        claim_expires_at=review.claim_expires_at,
        audit_review_status=run.review_status,
    )


@router.post(
    "/{review_id}/resolve",
    response_model=ReviewResolveResponse,
    status_code=status.HTTP_200_OK,
    summary="Record final human review decision and settle audit run cleanly",
)
async def resolve_review_endpoint(
    review_id: uuid.UUID,
    body: ReviewResolveRequest,
    ctx: _ReviewResolveCtx,
) -> ReviewResolveResponse:
    """Resolve review atomically with immutable audit trail."""
    review, run = await resolve_review(
        session=ctx.session,
        principal=ctx.principal,
        review_id=review_id,
        decision=body.decision,
        notes=body.notes,
        override_severity=body.override_severity,
    )
    assert review.decision is not None
    assert review.reviewer_id is not None
    assert review.resolved_at is not None
    return ReviewResolveResponse(
        id=review.id,
        audit_run_id=review.audit_run_id,
        status=review.status,
        decision=review.decision,
        reviewer_id=review.reviewer_id,
        reviewer_notes=review.reviewer_notes,
        resolved_at=review.resolved_at,
        audit_run_status=run.status,
        audit_review_status=run.review_status,
        is_safe_verified=run.is_safe_verified,
    )


@router.post(
    "/{review_id}/escalate",
    response_model=ReviewEscalateResponse,
    status_code=status.HTTP_200_OK,
    summary="Escalate a pending or claimed review to priority 100 supervisor queue",
)
async def escalate_review_endpoint(
    review_id: uuid.UUID,
    body: ReviewEscalateRequest,
    ctx: _ReviewClaimCtx,
) -> ReviewEscalateResponse:
    """Escalate review priority and append escalation history without closing run."""
    review, run = await escalate_review(
        session=ctx.session,
        principal=ctx.principal,
        review_id=review_id,
        reason=body.reason,
    )
    return ReviewEscalateResponse(
        id=review.id,
        audit_run_id=review.audit_run_id,
        status=review.status,
        priority=review.priority,
        audit_run_status=run.status,
        audit_review_status=run.review_status,
    )
