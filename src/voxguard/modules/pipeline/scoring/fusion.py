"""Explicit deterministic + semantic result fusion honoring safety & DB invariants."""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
from decimal import Decimal

from voxguard.modules.pipeline.deterministic.engine import EvaluatedViolation
from voxguard.modules.pipeline.semantic.engine import VerifiedSemanticCandidateResult

_SEV_RANK = {"NONE": 0, "LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}
_SEV_WEIGHT = {
    "LOW": Decimal("0.2000"),
    "MEDIUM": Decimal("0.4500"),
    "HIGH": Decimal("0.7500"),
    "CRITICAL": Decimal("1.0000"),
}


@dataclass(frozen=True, slots=True)
class FusionOutcome:
    """Fused audit run outcome respecting deterministic supremacy and completeness rules."""

    status: str  # COMPLETED | PARTIALLY_VERIFIED | REVIEW_REQUIRED | FAILED
    verification_scope: str  # FULL_HYBRID | DETERMINISTIC_ONLY | DETERMINISTIC_ONLY_LLM_DEGRADED
    semantic_status: str  # SUCCEEDED | FALLBACK_LOCAL | FAILED | SKIPPED_BY_POLICY
    review_status: str  # NOT_REQUIRED | PENDING_REVIEW
    is_safe_verified: bool
    is_fallback_mode: bool
    overall_severity: str
    risk_score: Decimal
    failure_code: str | None
    ai_failure_code: str | None
    confirmed_semantic_candidates: tuple[VerifiedSemanticCandidateResult, ...]
    review_needed: bool
    review_trigger_reason: str | None
    review_priority: int


def fuse_deterministic_and_semantic(
    *,
    deterministic_violations: Sequence[EvaluatedViolation],
    semantic_status: str,
    is_fallback_mode: bool,
    semantic_candidates: Sequence[VerifiedSemanticCandidateResult],
    ai_failure_code: str | None = None,
    fail_closed_on_llm_error: bool = False,
    uncertainty_low: Decimal = Decimal("0.4500"),
    uncertainty_high: Decimal = Decimal("0.7800"),
) -> FusionOutcome:
    """Fuse deterministic findings with verified semantic outcomes using explicit precedence.

    Precedence Invariants:
    1. Deterministic CRITICAL findings ALWAYS remain CRITICAL and force REVIEW_REQUIRED.
    2. Semantic findings can escalate severity but NEVER downgrade deterministic severity.
    3. Only verified CONFIRMED_VIOLATION candidates become persisted semantic violations;
       REJECTED/UNVERIFIED candidates are preserved in semantic_candidates audit log only.
    4. Verifier disagreement (NEEDS_HUMAN_REVIEW) or unverified uncertainty triggers HITL.
    5. Provider failure (FAILED) NEVER marks safe or COMPLETED.
    6. Skipped or fallback semantic analysis NEVER marks COMPLETED or is_safe_verified=True.
    """
    confirmed_sem = tuple(
        c
        for c in semantic_candidates
        if c.evidence_verified and c.final_status == "CONFIRMED_VIOLATION"
    )
    disagreements = [
        c
        for c in semantic_candidates
        if c.final_status in ("NEEDS_HUMAN_REVIEW",)
        or (c.verifier_decision == "INSUFFICIENT_EVIDENCE" and c.evidence_verified)
    ]

    det_critical = any(v.severity == "CRITICAL" for v in deterministic_violations)
    sem_critical = any(c.claimed_severity == "CRITICAL" for c in confirmed_sem)
    has_critical = det_critical or sem_critical

    # Compute max severity across deterministic and confirmed semantic findings
    overall_sev = "NONE"
    weights: list[Decimal] = []
    for v in deterministic_violations:
        if _SEV_RANK[v.severity] > _SEV_RANK[overall_sev]:
            overall_sev = v.severity
        weights.append(_SEV_WEIGHT[v.severity])
    for c in confirmed_sem:
        if _SEV_RANK[c.claimed_severity] > _SEV_RANK[overall_sev]:
            overall_sev = c.claimed_severity
        weights.append(_SEV_WEIGHT[c.claimed_severity])

    if has_critical:
        overall_sev = "CRITICAL"
        risk_score = Decimal("1.0000")
    elif weights:
        max_w = max(weights)
        extra = sum(weights) * Decimal("0.1000") - max_w * Decimal("0.1000")
        risk_score = min(Decimal("1.0000"), max_w + max(Decimal("0.0000"), extra)).quantize(
            Decimal("0.0001")
        )
    else:
        risk_score = Decimal("0.0000")

    has_uncertainty_band = any(
        uncertainty_low <= c.calibrated_confidence < uncertainty_high for c in confirmed_sem
    )

    # Determine HITL trigger priority cleanly
    review_needed = False
    trigger_reason: str | None = None
    review_priority = 50
    if has_critical:
        review_needed = True
        trigger_reason = "CRITICAL_SEVERITY"
        review_priority = 100
    elif semantic_status == "FAILED" and not fail_closed_on_llm_error:
        review_needed = True
        trigger_reason = "LLM_UNAVAILABLE"
        review_priority = 80
    elif disagreements:
        review_needed = True
        trigger_reason = "VERIFIER_DISAGREEMENT"
        review_priority = 85
    elif has_uncertainty_band:
        review_needed = True
        trigger_reason = "UNCERTAINTY_BAND"
        review_priority = 75

    total_persisted_violations = len(deterministic_violations) + len(confirmed_sem)

    if semantic_status == "FAILED":
        if fail_closed_on_llm_error:
            return FusionOutcome(
                status="FAILED",
                verification_scope="DETERMINISTIC_ONLY_LLM_DEGRADED",
                semantic_status="FAILED",
                review_status="NOT_REQUIRED",
                is_safe_verified=False,
                is_fallback_mode=is_fallback_mode,
                overall_severity=overall_sev,
                risk_score=risk_score,
                failure_code=ai_failure_code or "LLM_PROVIDER_FAILED",
                ai_failure_code=ai_failure_code or "LLM_PROVIDER_FAILED",
                confirmed_semantic_candidates=confirmed_sem,
                review_needed=False,
                review_trigger_reason=None,
                review_priority=50,
            )
        return FusionOutcome(
            status="REVIEW_REQUIRED",
            verification_scope="DETERMINISTIC_ONLY_LLM_DEGRADED",
            semantic_status="FAILED",
            review_status="PENDING_REVIEW",
            is_safe_verified=False,
            is_fallback_mode=is_fallback_mode,
            overall_severity=overall_sev,
            risk_score=risk_score,
            failure_code=None,
            ai_failure_code=ai_failure_code or "LLM_PROVIDER_FAILED",
            confirmed_semantic_candidates=confirmed_sem,
            review_needed=True,
            review_trigger_reason=trigger_reason or "LLM_UNAVAILABLE",
            review_priority=review_priority,
        )

    if semantic_status == "SKIPPED_BY_POLICY":
        status = "REVIEW_REQUIRED" if review_needed else "PARTIALLY_VERIFIED"
        return FusionOutcome(
            status=status,
            verification_scope="DETERMINISTIC_ONLY",
            semantic_status="SKIPPED_BY_POLICY",
            review_status="PENDING_REVIEW" if review_needed else "NOT_REQUIRED",
            is_safe_verified=False,
            is_fallback_mode=False,
            overall_severity=overall_sev,
            risk_score=risk_score,
            failure_code=None,
            ai_failure_code=None,
            confirmed_semantic_candidates=(),
            review_needed=review_needed,
            review_trigger_reason=trigger_reason,
            review_priority=review_priority,
        )

    if semantic_status == "FALLBACK_LOCAL" or is_fallback_mode:
        # Local fallback is NEVER labeled COMPLETED / FULL_HYBRID safe-verified
        status = "REVIEW_REQUIRED" if review_needed else "PARTIALLY_VERIFIED"
        return FusionOutcome(
            status=status,
            verification_scope="DETERMINISTIC_ONLY",
            semantic_status="FALLBACK_LOCAL",
            review_status="PENDING_REVIEW" if review_needed else "NOT_REQUIRED",
            is_safe_verified=False,
            is_fallback_mode=True,
            overall_severity=overall_sev,
            risk_score=risk_score,
            failure_code=None,
            ai_failure_code=None,
            confirmed_semantic_candidates=confirmed_sem,
            review_needed=review_needed,
            review_trigger_reason=trigger_reason,
            review_priority=review_priority,
        )

    # Real external LLM SUCCEEDED
    if review_needed:
        return FusionOutcome(
            status="REVIEW_REQUIRED",
            verification_scope="FULL_HYBRID",
            semantic_status="SUCCEEDED",
            review_status="PENDING_REVIEW",
            is_safe_verified=False,
            is_fallback_mode=False,
            overall_severity=overall_sev,
            risk_score=risk_score,
            failure_code=None,
            ai_failure_code=None,
            confirmed_semantic_candidates=confirmed_sem,
            review_needed=True,
            review_trigger_reason=trigger_reason,
            review_priority=review_priority,
        )

    return FusionOutcome(
        status="COMPLETED",
        verification_scope="FULL_HYBRID",
        semantic_status="SUCCEEDED",
        review_status="NOT_REQUIRED",
        is_safe_verified=(total_persisted_violations == 0),
        is_fallback_mode=False,
        overall_severity=overall_sev,
        risk_score=risk_score,
        failure_code=None,
        ai_failure_code=None,
        confirmed_semantic_candidates=confirmed_sem,
        review_needed=False,
        review_trigger_reason=None,
        review_priority=50,
    )
