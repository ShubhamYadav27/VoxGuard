"""FastAPI REST endpoints for Phase 3 audit results and grounded violations."""

from __future__ import annotations

import uuid
from typing import Annotated, Literal

from fastapi import APIRouter, Depends, Query, status

from voxguard.db.models import EvidenceSegment, Violation
from voxguard.modules.audit.schemas import (
    AuditRunDetailResponse,
    AuditRunListResponse,
    AuditRunSummaryItem,
    AuditSummaryResponse,
    AuditViolationsListResponse,
    EvidenceSegmentResponse,
    ProcessingEventResponse,
    SemanticCandidateResponse,
    SemanticEvaluationResponse,
    SemanticFindingsResponse,
    ViolationResponse,
)
from voxguard.modules.audit.service import (
    AuditRunListItemRecord,
    get_audit_run_detail,
    get_audit_summary,
    get_semantic_findings,
    list_audit_runs,
)
from voxguard.modules.identity.dependencies import TenantContext, require_permissions
from voxguard.modules.identity.rbac import Permission

router = APIRouter(prefix="/api/v1/audits", tags=["audits"])

_AuditReadCtx = Annotated[
    TenantContext,
    Depends(require_permissions(Permission.AUDIT_RUNS_READ, allow_api_key=True)),
]
_AuditSummaryCtx = Annotated[
    TenantContext,
    Depends(
        require_permissions(
            Permission.AUDIT_RUNS_READ,
            Permission.ANALYTICS_READ,
            allow_api_key=True,
        )
    ),
]

AuditStatusFilter = Literal[
    "QUEUED",
    "RUNNING",
    "SEMANTIC_QUEUED",
    "COMPLETED",
    "PARTIALLY_VERIFIED",
    "REVIEW_REQUIRED",
    "FAILED",
    "SUPERSEDED",
]
VerificationScopeFilter = Literal[
    "PENDING",
    "FULL_HYBRID",
    "DETERMINISTIC_ONLY",
    "DETERMINISTIC_ONLY_LLM_DEGRADED",
]
SemanticStatusFilter = Literal[
    "PENDING",
    "SKIPPED_BY_POLICY",
    "SUCCEEDED",
    "FALLBACK_LOCAL",
    "FAILED",
]
ReviewStatusFilter = Literal["NOT_REQUIRED", "PENDING_REVIEW", "IN_REVIEW", "RESOLVED"]
SeverityFilter = Literal["NONE", "LOW", "MEDIUM", "HIGH", "CRITICAL"]


def _to_summary_item(rec: AuditRunListItemRecord) -> AuditRunSummaryItem:
    run = rec.audit_run
    return AuditRunSummaryItem(
        id=run.id,
        conversation_id=run.conversation_id,
        transcript_revision_id=run.transcript_revision_id,
        policy_version_id=run.policy_version_id,
        external_call_id=rec.external_call_id,
        external_agent_id=rec.external_agent_id,
        revision_number=rec.revision_number,
        attempt_group=run.attempt_group,
        status=run.status,
        verification_scope=run.verification_scope,
        semantic_status=run.semantic_status,
        review_status=run.review_status,
        is_safe_verified=run.is_safe_verified,
        is_fallback_mode=run.is_fallback_mode,
        overall_severity=run.overall_severity,
        risk_score=run.risk_score,
        violation_count=run.violation_count,
        llm_invoked=run.llm_invoked,
        failure_code=run.failure_code,
        started_at=run.started_at,
        completed_at=run.completed_at,
        created_at=run.created_at,
    )


def _to_violation_response(
    violation: Violation,
    segments: list[EvidenceSegment],
) -> ViolationResponse:
    return ViolationResponse(
        id=violation.id,
        rule_id=violation.rule_id,
        category=violation.category,
        severity=violation.severity,
        confidence=violation.confidence,
        calibrated_confidence=violation.calibrated_confidence,
        detector_type=violation.detector_type,
        verification_status=violation.verification_status,
        primary_turn_index=violation.primary_turn_index,
        rationale=violation.rationale,
        detector_metadata=violation.detector_metadata,
        evidence_segments=[
            EvidenceSegmentResponse(
                id=s.id,
                turn_index=s.turn_index,
                char_start=s.char_start,
                char_end=s.char_end,
                speaker_role=s.speaker_role,
                excerpt_redacted=s.excerpt_redacted,
                excerpt_hash=s.excerpt_hash,
            )
            for s in segments
        ],
        created_at=violation.created_at,
    )


@router.get(
    "",
    response_model=AuditRunListResponse,
    status_code=status.HTTP_200_OK,
    summary="List, filter, and search tenant audit runs deterministically",
)
async def list_audits_endpoint(
    ctx: _AuditReadCtx,
    status_filter: Annotated[AuditStatusFilter | None, Query(alias="status")] = None,
    verification_scope: Annotated[VerificationScopeFilter | None, Query()] = None,
    semantic_status: Annotated[SemanticStatusFilter | None, Query()] = None,
    review_status: Annotated[ReviewStatusFilter | None, Query()] = None,
    overall_severity: Annotated[SeverityFilter | None, Query()] = None,
    search: Annotated[str | None, Query(max_length=128)] = None,
    limit: Annotated[int, Query(ge=1, le=100)] = 25,
    offset: Annotated[int, Query(ge=0, le=10000)] = 0,
) -> AuditRunListResponse:
    """List tenant audit runs under PostgreSQL RLS with bounded pagination."""
    items, total = await list_audit_runs(
        session=ctx.session,
        principal=ctx.principal,
        status_filter=status_filter,
        verification_scope=verification_scope,
        semantic_status=semantic_status,
        review_status=review_status,
        overall_severity=overall_severity,
        search=search,
        limit=limit,
        offset=offset,
    )
    return AuditRunListResponse(
        items=[_to_summary_item(item) for item in items],
        total=total,
        limit=limit,
        offset=offset,
    )


@router.get(
    "/summary",
    response_model=AuditSummaryResponse,
    status_code=status.HTTP_200_OK,
    summary="Aggregate tenant operational KPIs, status distribution, and review backlog",
)
async def get_audits_summary_endpoint(
    ctx: _AuditSummaryCtx,
) -> AuditSummaryResponse:
    """Return tenant-scoped operational counts distinguishing verified vs. partial audits."""
    summary = await get_audit_summary(session=ctx.session, principal=ctx.principal)
    return AuditSummaryResponse(
        total_audits=summary.total_audits,
        fully_verified_count=summary.fully_verified_count,
        partially_verified_count=summary.partially_verified_count,
        deterministic_only_count=summary.deterministic_only_count,
        fallback_mode_count=summary.fallback_mode_count,
        review_required_count=summary.review_required_count,
        in_progress_count=summary.in_progress_count,
        failed_count=summary.failed_count,
        critical_audits_count=summary.critical_audits_count,
        critical_violations_count=summary.critical_violations_count,
        pending_reviews_count=summary.pending_reviews_count,
        claimed_reviews_count=summary.claimed_reviews_count,
        status_counts=summary.status_counts,
        severity_counts=summary.severity_counts,
        verification_scope_counts=summary.verification_scope_counts,
        semantic_status_counts=summary.semantic_status_counts,
        recent_critical_audits=[_to_summary_item(item) for item in summary.recent_critical_audits],
    )


@router.get(
    "/{audit_run_id}",
    response_model=AuditRunDetailResponse,
    status_code=status.HTTP_200_OK,
    summary="Inspect audit run status, completeness fields, violations, and event timeline",
)
async def get_audit_endpoint(
    audit_run_id: uuid.UUID,
    ctx: _AuditReadCtx,
) -> AuditRunDetailResponse:
    """Return full audit result under tenant RLS; cross-tenant/missing IDs return 404."""
    detail = await get_audit_run_detail(
        session=ctx.session,
        principal=ctx.principal,
        audit_run_id=audit_run_id,
    )
    run = detail.audit_run
    return AuditRunDetailResponse(
        id=run.id,
        conversation_id=run.conversation_id,
        transcript_revision_id=run.transcript_revision_id,
        policy_version_id=run.policy_version_id,
        attempt_group=run.attempt_group,
        status=run.status,
        verification_scope=run.verification_scope,
        semantic_status=run.semantic_status,
        review_status=run.review_status,
        is_safe_verified=run.is_safe_verified,
        is_fallback_mode=run.is_fallback_mode,
        overall_severity=run.overall_severity,
        risk_score=run.risk_score,
        violation_count=run.violation_count,
        llm_invoked=run.llm_invoked,
        retry_count=run.retry_count,
        failure_code=run.failure_code,
        started_at=run.started_at,
        completed_at=run.completed_at,
        created_at=run.created_at,
        updated_at=run.updated_at,
        violations=[_to_violation_response(v, segs) for v, segs in detail.violations],
        processing_events=[
            ProcessingEventResponse(
                id=e.id,
                seq_no=e.seq_no,
                event_type=e.event_type,
                stage=e.stage,
                actor_type=e.actor_type,
                actor_id=e.actor_id,
                payload=e.payload,
                prev_event_hash=e.prev_event_hash,
                event_hash=e.event_hash,
                created_at=e.created_at,
            )
            for e in detail.events
        ],
    )


@router.get(
    "/{audit_run_id}/violations",
    response_model=AuditViolationsListResponse,
    status_code=status.HTTP_200_OK,
    summary="List grounded violations and evidence spans for an audit run",
)
async def get_audit_violations_endpoint(
    audit_run_id: uuid.UUID,
    ctx: _AuditReadCtx,
) -> AuditViolationsListResponse:
    """Return grounded violations for an audit run; cross-tenant/missing IDs return 404."""
    detail = await get_audit_run_detail(
        session=ctx.session,
        principal=ctx.principal,
        audit_run_id=audit_run_id,
    )
    run = detail.audit_run
    return AuditViolationsListResponse(
        audit_run_id=run.id,
        status=run.status,
        overall_severity=run.overall_severity,
        violation_count=run.violation_count,
        items=[_to_violation_response(v, segs) for v, segs in detail.violations],
    )


@router.get(
    "/{audit_run_id}/semantic-findings",
    response_model=SemanticFindingsResponse,
    status_code=status.HTTP_200_OK,
    summary="Inspect semantic analysis selection, telemetry, candidates, and verifier decisions",
)
async def get_semantic_findings_endpoint(
    audit_run_id: uuid.UUID,
    ctx: _AuditReadCtx,
) -> SemanticFindingsResponse:
    """Return semantic findings & verifier audit trail under tenant RLS (404 cross-tenant)."""
    rec = await get_semantic_findings(
        session=ctx.session,
        principal=ctx.principal,
        audit_run_id=audit_run_id,
    )
    run = rec.audit_run
    ev = rec.evaluation
    eval_resp = (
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
    return SemanticFindingsResponse(
        audit_run_id=run.id,
        status=run.status,
        verification_scope=run.verification_scope,
        semantic_status=run.semantic_status,
        is_safe_verified=run.is_safe_verified,
        is_fallback_mode=run.is_fallback_mode,
        ai_failure_code=run.ai_failure_code,
        evaluation=eval_resp,
        candidates=[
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
            for c in rec.candidates
        ],
    )
