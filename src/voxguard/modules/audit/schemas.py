"""Pydantic v2 response schemas for Phase 3 audit runs, violations, and evidence."""

from __future__ import annotations

import uuid
from datetime import datetime
from decimal import Decimal
from typing import Any

from pydantic import BaseModel, ConfigDict


class EvidenceSegmentResponse(BaseModel):
    """Exact grounded span on stored redacted transcript turns."""

    model_config = ConfigDict(extra="forbid")

    id: uuid.UUID
    turn_index: int
    char_start: int
    char_end: int
    speaker_role: str
    excerpt_redacted: str
    excerpt_hash: str


class ViolationResponse(BaseModel):
    """Detected policy violation anchored to grounded redacted evidence segments."""

    model_config = ConfigDict(extra="forbid")

    id: uuid.UUID
    rule_id: str
    category: str
    severity: str
    confidence: Decimal
    calibrated_confidence: Decimal
    detector_type: str
    verification_status: str
    primary_turn_index: int
    rationale: str
    detector_metadata: dict[str, Any]
    evidence_segments: list[EvidenceSegmentResponse]
    created_at: datetime


class ProcessingEventResponse(BaseModel):
    """Append-only hash-chained processing event entry."""

    model_config = ConfigDict(extra="forbid")

    id: uuid.UUID
    seq_no: int
    event_type: str
    stage: str
    actor_type: str
    actor_id: str
    payload: dict[str, Any]
    prev_event_hash: str
    event_hash: str
    created_at: datetime


class AuditRunDetailResponse(BaseModel):
    """Detailed audit execution status, completeness invariants, findings, and timeline."""

    model_config = ConfigDict(extra="forbid")

    id: uuid.UUID
    conversation_id: uuid.UUID
    transcript_revision_id: uuid.UUID
    policy_version_id: uuid.UUID
    attempt_group: int
    status: str
    verification_scope: str
    semantic_status: str
    review_status: str
    is_safe_verified: bool
    is_fallback_mode: bool
    overall_severity: str
    risk_score: Decimal
    violation_count: int
    llm_invoked: bool
    retry_count: int
    failure_code: str | None
    started_at: datetime | None
    completed_at: datetime | None
    created_at: datetime
    updated_at: datetime
    violations: list[ViolationResponse]
    processing_events: list[ProcessingEventResponse]


class AuditViolationsListResponse(BaseModel):
    """Violations list response for GET /api/v1/audits/{audit_run_id}/violations."""

    model_config = ConfigDict(extra="forbid")

    audit_run_id: uuid.UUID
    status: str
    overall_severity: str
    violation_count: int
    items: list[ViolationResponse]


class SemanticEvaluationResponse(BaseModel):
    """Telemetry, selection rationale, and cost metadata for Stage 2 semantic evaluation."""

    model_config = ConfigDict(extra="forbid")

    id: uuid.UUID
    selected_for_semantic: bool
    selection_reason: str
    configured_sample_rate: Decimal
    provider_name: str | None
    model_name: str | None
    model_version: str | None
    verifier_provider_name: str | None
    verifier_model_name: str | None
    verifier_model_version: str | None = None
    verification_mode: str = "ON_CANDIDATE"
    verifier_independence_level: str = "NOT_APPLICABLE"
    is_cross_provider: bool = False
    prompt_version: str = "1.0.0"
    input_tokens: int
    output_tokens: int
    verifier_input_tokens: int
    verifier_output_tokens: int
    estimated_cost_usd: Decimal
    execution_duration_ms: int
    failure_status: str | None
    created_at: datetime


class SemanticCandidateResponse(BaseModel):
    """Append-only claim, evidence check, and independent verifier disposition."""

    model_config = ConfigDict(extra="forbid")

    id: uuid.UUID
    policy_id: str
    policy_version: str
    claimed_severity: str
    confidence: Decimal
    turn_index: int
    char_start: int | None
    char_end: int | None
    quoted_excerpt: str
    explanation: str
    reasoning_summary: str
    supporting_context_refs: list[dict[str, Any]]
    evidence_verified: bool
    evidence_failure_reason: str | None
    verifier_decision: str
    verifier_confidence: Decimal | None
    verifier_reason: str | None
    disagreement_reason: str | None
    final_status: str
    persisted_violation_id: uuid.UUID | None
    created_at: datetime


class SemanticFindingsResponse(BaseModel):
    """Response for GET /api/v1/audits/{audit_run_id}/semantic-findings."""

    model_config = ConfigDict(extra="forbid")

    audit_run_id: uuid.UUID
    status: str
    verification_scope: str
    semantic_status: str
    is_safe_verified: bool
    is_fallback_mode: bool
    ai_failure_code: str | None
    evaluation: SemanticEvaluationResponse | None
    candidates: list[SemanticCandidateResponse]


class AuditRunSummaryItem(BaseModel):
    """Summary row for paginated tenant audit list and dashboard critical highlights."""

    model_config = ConfigDict(extra="forbid")

    id: uuid.UUID
    conversation_id: uuid.UUID
    transcript_revision_id: uuid.UUID
    policy_version_id: uuid.UUID
    external_call_id: str
    external_agent_id: str
    revision_number: int
    attempt_group: int
    status: str
    verification_scope: str
    semantic_status: str
    review_status: str
    is_safe_verified: bool
    is_fallback_mode: bool
    overall_severity: str
    risk_score: Decimal
    violation_count: int
    llm_invoked: bool
    failure_code: str | None
    started_at: datetime | None
    completed_at: datetime | None
    created_at: datetime


class AuditRunListResponse(BaseModel):
    """Paginated tenant-scoped list of audit runs returned by GET /api/v1/audits."""

    model_config = ConfigDict(extra="forbid")

    items: list[AuditRunSummaryItem]
    total: int
    limit: int
    offset: int


class AuditSummaryResponse(BaseModel):
    """Tenant-scoped operational KPIs, verification breakdown, and review backlog counts."""

    model_config = ConfigDict(extra="forbid")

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
    recent_critical_audits: list[AuditRunSummaryItem]
