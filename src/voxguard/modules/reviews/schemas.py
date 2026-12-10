"""Pydantic v2 request and response schemas for Phase 4 human-in-the-loop review endpoints."""

from __future__ import annotations

import uuid
from datetime import datetime
from decimal import Decimal
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, model_validator

from voxguard.modules.audit.schemas import (
    SemanticCandidateResponse,
    SemanticEvaluationResponse,
    ViolationResponse,
)

ReviewDecisionInput = Literal["CONFIRMED", "FALSE_POSITIVE", "SEVERITY_OVERRIDDEN"]
SeverityOverrideInput = Literal["LOW", "MEDIUM", "HIGH", "CRITICAL"]


class HumanReviewEventResponse(BaseModel):
    """Append-only lifecycle action recorded against a human review ticket."""

    model_config = ConfigDict(extra="forbid")

    id: uuid.UUID
    seq_no: int
    action: str
    actor_id: str
    decision: str | None
    notes: str | None
    created_at: datetime


class HumanReviewSummaryResponse(BaseModel):
    """Queue item summary returned by GET /api/v1/reviews."""

    model_config = ConfigDict(extra="forbid")

    id: uuid.UUID
    audit_run_id: uuid.UUID
    violation_id: uuid.UUID | None
    priority: int
    trigger_reason: str
    status: str
    claimed_by: str | None
    claim_expires_at: datetime | None
    decision: str | None
    reviewer_id: str | None
    reviewer_notes: str | None
    resolved_at: datetime | None
    created_at: datetime
    updated_at: datetime
    audit_run_status: str
    overall_severity: str
    verification_scope: str
    semantic_status: str


class HumanReviewListResponse(BaseModel):
    """Paginated tenant-scoped list of human review items."""

    model_config = ConfigDict(extra="forbid")

    items: list[HumanReviewSummaryResponse]
    total: int
    limit: int
    offset: int


class HumanReviewDetailResponse(BaseModel):
    """Complete review ticket view with audit run summary, grounded evidence, and history."""

    model_config = ConfigDict(extra="forbid")

    review: HumanReviewSummaryResponse
    risk_score: Decimal
    violation_count: int
    ai_failure_code: str | None
    violations: list[ViolationResponse]
    semantic_evaluation: SemanticEvaluationResponse | None
    semantic_candidates: list[SemanticCandidateResponse]
    review_events: list[HumanReviewEventResponse]


class ReviewClaimResponse(BaseModel):
    """Response after claiming an active 15-minute lease on a review ticket."""

    model_config = ConfigDict(extra="forbid")

    id: uuid.UUID
    audit_run_id: uuid.UUID
    status: str
    claimed_by: str
    claim_expires_at: datetime
    audit_review_status: str


class ReviewResolveRequest(BaseModel):
    """Resolution decision payload for POST /api/v1/reviews/{review_id}/resolve."""

    model_config = ConfigDict(extra="forbid")

    decision: ReviewDecisionInput
    notes: str = Field(min_length=1, max_length=2000)
    override_severity: SeverityOverrideInput | None = None

    @model_validator(mode="after")
    def _validate_override(self) -> ReviewResolveRequest:
        if self.decision == "SEVERITY_OVERRIDDEN" and self.override_severity is None:
            raise ValueError("override_severity is required when decision is SEVERITY_OVERRIDDEN")
        return self


class ReviewResolveResponse(BaseModel):
    """Response after resolving a human review ticket and updating audit run status."""

    model_config = ConfigDict(extra="forbid")

    id: uuid.UUID
    audit_run_id: uuid.UUID
    status: str
    decision: str
    reviewer_id: str
    reviewer_notes: str | None
    resolved_at: datetime
    audit_run_status: str
    audit_review_status: str
    is_safe_verified: bool


class ReviewEscalateRequest(BaseModel):
    """Escalation payload for POST /api/v1/reviews/{review_id}/escalate."""

    model_config = ConfigDict(extra="forbid")

    reason: str = Field(min_length=1, max_length=1000)


class ReviewEscalateResponse(BaseModel):
    """Response after escalating a review ticket to priority 100 supervisor queue."""

    model_config = ConfigDict(extra="forbid")

    id: uuid.UUID
    audit_run_id: uuid.UUID
    status: str
    priority: int
    audit_run_status: str
    audit_review_status: str
