"""Read service for Phase 3 audit runs, grounded violations, and event timelines."""

from __future__ import annotations

import uuid
from dataclasses import dataclass

from fastapi import status
from sqlalchemy import String, cast, func, or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from voxguard.core.errors import VoxGuardError
from voxguard.db.models import (
    Agent,
    AuditRun,
    Conversation,
    EvidenceSegment,
    HumanReview,
    ProcessingEvent,
    SemanticCandidate,
    SemanticEvaluation,
    TranscriptRevision,
    Violation,
)
from voxguard.modules.identity.rbac import AuthPrincipal, Permission, authorize


@dataclass(frozen=True, slots=True)
class AuditRunDetailRecord:
    """Authorized audit run with violations, evidence segments, and processing events."""

    audit_run: AuditRun
    violations: list[tuple[Violation, list[EvidenceSegment]]]
    events: list[ProcessingEvent]


@dataclass(frozen=True, slots=True)
class SemanticFindingsRecord:
    """Authorized audit run with Stage 2 semantic telemetry and candidate claims."""

    audit_run: AuditRun
    evaluation: SemanticEvaluation | None
    candidates: list[SemanticCandidate]


@dataclass(frozen=True, slots=True)
class AuditRunListItemRecord:
    """Authorized audit run joined with conversation, agent, and revision metadata."""

    audit_run: AuditRun
    external_call_id: str
    external_agent_id: str
    revision_number: int


@dataclass(frozen=True, slots=True)
class AuditSummaryRecord:
    """Tenant-scoped operational summary across audits, violations, and reviews."""

    total_audits: int
    fully_verified_count: int
    partially_verified_count: int
    deterministic_only_count: int
    fallback_mode_count: int
    review_required_count: int
    in_progress_count: int
    failed_count: int
    critical_audits_count: int
    critical_violations_count: int
    pending_reviews_count: int
    claimed_reviews_count: int
    status_counts: dict[str, int]
    severity_counts: dict[str, int]
    verification_scope_counts: dict[str, int]
    semantic_status_counts: dict[str, int]
    recent_critical_audits: list[AuditRunListItemRecord]


def _escape_like(term: str) -> str:
    return term.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


async def list_audit_runs(
    *,
    session: AsyncSession,
    principal: AuthPrincipal,
    status_filter: str | None = None,
    verification_scope: str | None = None,
    semantic_status: str | None = None,
    review_status: str | None = None,
    overall_severity: str | None = None,
    search: str | None = None,
    limit: int = 25,
    offset: int = 0,
) -> tuple[list[AuditRunListItemRecord], int]:
    """List tenant audit runs deterministically under PostgreSQL RLS with accurate totals."""
    authorize(principal, {Permission.AUDIT_RUNS_READ})
    base_from = (
        select(
            AuditRun,
            Conversation.external_call_id,
            Agent.external_agent_id,
            TranscriptRevision.revision_number,
        )
        .join(
            Conversation,
            (Conversation.tenant_id == AuditRun.tenant_id)
            & (Conversation.id == AuditRun.conversation_id),
        )
        .join(
            Agent,
            (Agent.tenant_id == Conversation.tenant_id) & (Agent.id == Conversation.agent_id),
        )
        .join(
            TranscriptRevision,
            (TranscriptRevision.tenant_id == AuditRun.tenant_id)
            & (TranscriptRevision.id == AuditRun.transcript_revision_id),
        )
    )
    filters = [AuditRun.tenant_id == principal.tenant_id]
    if status_filter is not None:
        filters.append(AuditRun.status == status_filter)
    if verification_scope is not None:
        filters.append(AuditRun.verification_scope == verification_scope)
    if semantic_status is not None:
        filters.append(AuditRun.semantic_status == semantic_status)
    if review_status is not None:
        filters.append(AuditRun.review_status == review_status)
    if overall_severity is not None:
        filters.append(AuditRun.overall_severity == overall_severity)
    if search is not None and search.strip():
        pattern = f"%{_escape_like(search.strip())}%"
        filters.append(
            or_(
                Conversation.external_call_id.ilike(pattern, escape="\\"),
                Agent.external_agent_id.ilike(pattern, escape="\\"),
                cast(AuditRun.id, String).ilike(pattern, escape="\\"),
            )
        )

    total_stmt = (
        select(func.count(AuditRun.id))
        .select_from(AuditRun)
        .join(
            Conversation,
            (Conversation.tenant_id == AuditRun.tenant_id)
            & (Conversation.id == AuditRun.conversation_id),
        )
        .join(
            Agent,
            (Agent.tenant_id == Conversation.tenant_id) & (Agent.id == Conversation.agent_id),
        )
        .where(*filters)
    )
    total = int(await session.scalar(total_stmt) or 0)

    rows = (
        await session.execute(
            base_from.where(*filters)
            .order_by(AuditRun.created_at.desc(), AuditRun.id.desc())
            .limit(limit)
            .offset(offset)
        )
    ).all()
    items = [
        AuditRunListItemRecord(
            audit_run=run,
            external_call_id=str(call_id),
            external_agent_id=str(agent_id),
            revision_number=int(rev_num),
        )
        for run, call_id, agent_id, rev_num in rows
    ]
    return items, total


async def get_audit_summary(
    *,
    session: AsyncSession,
    principal: AuthPrincipal,
) -> AuditSummaryRecord:
    """Aggregate operational audit, violation, and review counts under tenant RLS."""
    authorize(principal, {Permission.AUDIT_RUNS_READ, Permission.ANALYTICS_READ})

    status_rows = (
        await session.execute(
            select(AuditRun.status, func.count(AuditRun.id))
            .where(AuditRun.tenant_id == principal.tenant_id)
            .group_by(AuditRun.status)
        )
    ).all()
    status_counts: dict[str, int] = {str(st): int(cnt) for st, cnt in status_rows}

    severity_rows = (
        await session.execute(
            select(AuditRun.overall_severity, func.count(AuditRun.id))
            .where(AuditRun.tenant_id == principal.tenant_id)
            .group_by(AuditRun.overall_severity)
        )
    ).all()
    severity_counts: dict[str, int] = {str(sev): int(cnt) for sev, cnt in severity_rows}

    scope_rows = (
        await session.execute(
            select(AuditRun.verification_scope, func.count(AuditRun.id))
            .where(AuditRun.tenant_id == principal.tenant_id)
            .group_by(AuditRun.verification_scope)
        )
    ).all()
    verification_scope_counts: dict[str, int] = {str(sc): int(cnt) for sc, cnt in scope_rows}

    sem_rows = (
        await session.execute(
            select(AuditRun.semantic_status, func.count(AuditRun.id))
            .where(AuditRun.tenant_id == principal.tenant_id)
            .group_by(AuditRun.semantic_status)
        )
    ).all()
    semantic_status_counts: dict[str, int] = {str(ss): int(cnt) for ss, cnt in sem_rows}

    total_audits = sum(status_counts.values())
    # Never classify fallback or non-SUCCEEDED semantic runs as fully verified.
    fully_verified_count = int(
        await session.scalar(
            select(func.count(AuditRun.id)).where(
                AuditRun.tenant_id == principal.tenant_id,
                AuditRun.status == "COMPLETED",
                AuditRun.semantic_status == "SUCCEEDED",
                AuditRun.is_fallback_mode.is_(False),
            )
        )
        or 0
    )
    fallback_mode_count = int(
        await session.scalar(
            select(func.count(AuditRun.id)).where(
                AuditRun.tenant_id == principal.tenant_id,
                or_(
                    AuditRun.is_fallback_mode.is_(True),
                    AuditRun.semantic_status == "FALLBACK_LOCAL",
                ),
            )
        )
        or 0
    )
    critical_violations_count = int(
        await session.scalar(
            select(func.count(Violation.id)).where(
                Violation.tenant_id == principal.tenant_id,
                Violation.severity == "CRITICAL",
            )
        )
        or 0
    )
    review_rows = (
        await session.execute(
            select(HumanReview.status, func.count(HumanReview.id))
            .where(
                HumanReview.tenant_id == principal.tenant_id,
                HumanReview.status.in_(("PENDING", "CLAIMED")),
            )
            .group_by(HumanReview.status)
        )
    ).all()
    review_map = {str(st): int(cnt) for st, cnt in review_rows}

    recent_crit_items, _ = await list_audit_runs(
        session=session,
        principal=principal,
        overall_severity="CRITICAL",
        limit=5,
        offset=0,
    )

    return AuditSummaryRecord(
        total_audits=total_audits,
        fully_verified_count=fully_verified_count,
        partially_verified_count=status_counts.get("PARTIALLY_VERIFIED", 0),
        deterministic_only_count=(
            verification_scope_counts.get("DETERMINISTIC_ONLY", 0)
            + verification_scope_counts.get("DETERMINISTIC_ONLY_LLM_DEGRADED", 0)
        ),
        fallback_mode_count=fallback_mode_count,
        review_required_count=status_counts.get("REVIEW_REQUIRED", 0),
        in_progress_count=(
            status_counts.get("QUEUED", 0)
            + status_counts.get("RUNNING", 0)
            + status_counts.get("SEMANTIC_QUEUED", 0)
        ),
        failed_count=status_counts.get("FAILED", 0),
        critical_audits_count=severity_counts.get("CRITICAL", 0),
        critical_violations_count=critical_violations_count,
        pending_reviews_count=review_map.get("PENDING", 0),
        claimed_reviews_count=review_map.get("CLAIMED", 0),
        status_counts=status_counts,
        severity_counts=severity_counts,
        verification_scope_counts=verification_scope_counts,
        semantic_status_counts=semantic_status_counts,
        recent_critical_audits=recent_crit_items,
    )


async def get_audit_run_detail(
    *,
    session: AsyncSession,
    principal: AuthPrincipal,
    audit_run_id: uuid.UUID,
) -> AuditRunDetailRecord:
    """Fetch audit run details strictly under tenant RLS (404 cross-tenant)."""
    authorize(principal, {Permission.AUDIT_RUNS_READ})
    run = await session.scalar(
        select(AuditRun).where(
            AuditRun.tenant_id == principal.tenant_id,
            AuditRun.id == audit_run_id,
        )
    )
    if run is None:
        raise VoxGuardError(
            status_code=status.HTTP_404_NOT_FOUND,
            error_code="audit-run-not-found",
            title="Audit Run Not Found",
            detail="Audit run was not found under this tenant.",
        )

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
    ev_by_violation: dict[uuid.UUID, list[EvidenceSegment]] = {}
    for seg in evidences:
        ev_by_violation.setdefault(seg.violation_id, []).append(seg)

    events = list(
        await session.scalars(
            select(ProcessingEvent)
            .where(
                ProcessingEvent.tenant_id == principal.tenant_id,
                ProcessingEvent.audit_run_id == run.id,
            )
            .order_by(ProcessingEvent.seq_no.asc())
        )
    )
    return AuditRunDetailRecord(
        audit_run=run,
        violations=[(v, ev_by_violation.get(v.id, [])) for v in violations],
        events=events,
    )


async def get_semantic_findings(
    *,
    session: AsyncSession,
    principal: AuthPrincipal,
    audit_run_id: uuid.UUID,
) -> SemanticFindingsRecord:
    """Fetch Stage 2 semantic telemetry and all semantic candidates under tenant RLS."""
    authorize(principal, {Permission.AUDIT_RUNS_READ})
    run = await session.scalar(
        select(AuditRun).where(
            AuditRun.tenant_id == principal.tenant_id,
            AuditRun.id == audit_run_id,
        )
    )
    if run is None:
        raise VoxGuardError(
            status_code=status.HTTP_404_NOT_FOUND,
            error_code="audit-run-not-found",
            title="Audit Run Not Found",
            detail="Audit run was not found under this tenant.",
        )

    evaluation = await session.scalar(
        select(SemanticEvaluation).where(
            SemanticEvaluation.tenant_id == principal.tenant_id,
            SemanticEvaluation.audit_run_id == run.id,
        )
    )
    candidates = list(
        await session.scalars(
            select(SemanticCandidate)
            .where(
                SemanticCandidate.tenant_id == principal.tenant_id,
                SemanticCandidate.audit_run_id == run.id,
            )
            .order_by(SemanticCandidate.created_at.asc(), SemanticCandidate.turn_index.asc())
        )
    )
    return SemanticFindingsRecord(
        audit_run=run,
        evaluation=evaluation,
        candidates=candidates,
    )
