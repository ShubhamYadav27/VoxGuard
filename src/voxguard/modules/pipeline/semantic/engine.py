"""Semantic analysis orchestration: policy validation, span grounding, and verification."""

from __future__ import annotations

import hashlib
import time
from collections.abc import Sequence
from dataclasses import dataclass, field
from decimal import Decimal
from typing import Any

from voxguard.modules.pipeline.deterministic.grounding import (
    CandidateEvidenceSpan,
    EvidenceGroundingError,
    GroundedEvidenceSpan,
    find_exact_quote_spans,
    verify_and_ground_span,
)
from voxguard.modules.pipeline.normalizer.normalize import CanonicalRole
from voxguard.modules.pipeline.semantic.policies import (
    SemanticPolicySpec,
    parse_semantic_policies,
)
from voxguard.modules.pipeline.semantic.prompts import (
    build_semantic_analysis_request,
    build_verifier_request,
)
from voxguard.modules.pipeline.semantic.provider import (
    LLMProvider,
    ProviderError,
    RawSemanticCandidate,
    VerifierDecision,
    classify_verifier_independence,
)

SEMANTIC_PROMPT_VERSION = "1.0.0"


@dataclass(frozen=True, slots=True)
class VerifiedSemanticCandidateResult:
    """Complete audit record for a single semantic candidate post-grounding and verifier."""

    policy_id: str
    policy_version: str
    category: str
    claimed_severity: str
    confidence: Decimal
    calibrated_confidence: Decimal
    turn_index: int
    char_start: int | None
    char_end: int | None
    quoted_excerpt: str
    explanation: str
    reasoning_summary: str
    supporting_context_refs: list[dict[str, Any]]
    raw_model_record: dict[str, Any]
    evidence_verified: bool
    evidence_failure_reason: str | None
    grounded_span: GroundedEvidenceSpan | None
    verifier_decision: str
    verifier_confidence: Decimal | None
    verifier_reason: str | None
    disagreement_reason: str | None
    final_status: str


@dataclass(frozen=True, slots=True)
class SemanticPipelineResult:
    """Aggregated semantic analysis + verifier output and telemetry for one audit run."""

    semantic_status: str  # SUCCEEDED | FALLBACK_LOCAL | FAILED
    is_fallback_mode: bool
    provider_name: str
    model_name: str
    model_version: str
    verifier_provider_name: str
    verifier_model_name: str
    verifier_model_version: str
    verifier_independence_level: str
    is_cross_provider: bool
    prompt_version: str
    input_tokens: int
    output_tokens: int
    verifier_input_tokens: int
    verifier_output_tokens: int
    estimated_cost_usd: Decimal
    execution_duration_ms: int
    failure_status: str | None
    failure_code: str | None
    pre_egress_pii_counts: dict[str, int]
    candidates: tuple[VerifiedSemanticCandidateResult, ...]
    diagnostics: dict[str, Any] = field(default_factory=dict)


def _sanitize_raw_candidate_dict(cand: RawSemanticCandidate) -> dict[str, Any]:
    """Preserve original model claim without ever echoing untrusted tenant/audit IDs."""
    return {
        "policy_id": cand.policy_id,
        "policy_version": cand.policy_version,
        "claimed_severity": cand.claimed_severity,
        "turn_index": cand.turn_index,
        "char_start": cand.char_start,
        "char_end": cand.char_end,
        "quoted_excerpt": cand.quoted_excerpt[:2000],
        "explanation": cand.explanation[:1000],
        "confidence": cand.confidence,
        "reasoning_summary": cand.reasoning_summary[:1500],
        "supporting_context_refs": [
            {"turn_index": r.turn_index, "reason": r.reason} for r in cand.supporting_context_refs
        ],
    }


def verify_semantic_candidate_evidence(
    *,
    candidate: RawSemanticCandidate,
    turns_redacted: Sequence[dict[str, Any]],
    allowed_policies: dict[str, SemanticPolicySpec],
) -> tuple[bool, str | None, SemanticPolicySpec | None, GroundedEvidenceSpan | None]:
    """Verify policy ID, turn bounds, speaker role, and exact redacted transcript evidence."""
    policy = allowed_policies.get(candidate.policy_id)
    if policy is None:
        return False, "UNSUPPORTED_POLICY_ID", None, None

    if candidate.turn_index < 0 or candidate.turn_index >= len(turns_redacted):
        return False, "NONEXISTENT_TURN", policy, None

    turn = turns_redacted[candidate.turn_index]
    turn_role_str = str(turn.get("role", ""))
    try:
        turn_role = CanonicalRole(turn_role_str)
    except ValueError:
        return False, "INVALID_TURN_ROLE", policy, None

    if turn_role not in policy.speaker_roles:
        return False, "SPEAKER_ROLE_MISMATCH", policy, None

    turn_text = turn.get("text_redacted")
    if not isinstance(turn_text, str):
        return False, "MISSING_REDACTED_TEXT", policy, None

    if not candidate.quoted_excerpt:
        return False, "FABRICATED_EVIDENCE", policy, None

    if candidate.char_start is not None and candidate.char_end is not None:
        c_start = candidate.char_start
        c_end = candidate.char_end
    else:
        if candidate.char_start is not None and (
            candidate.char_start < 0 or candidate.char_start >= len(turn_text)
        ):
            return False, "INVALID_OFFSETS", policy, None
        if candidate.char_end is not None and (
            candidate.char_end <= 0 or candidate.char_end > len(turn_text)
        ):
            return False, "INVALID_OFFSETS", policy, None

        matches = find_exact_quote_spans(turn_text, candidate.quoted_excerpt)
        if not matches:
            return False, "FABRICATED_EVIDENCE", policy, None
        if len(matches) > 1:
            return False, "AMBIGUOUS_EVIDENCE", policy, None
        c_start, c_end = matches[0]

    try:
        grounded = verify_and_ground_span(
            turns_redacted,
            CandidateEvidenceSpan(
                turn_index=candidate.turn_index,
                char_start=c_start,
                char_end=c_end,
                speaker_role=turn_role,
                quoted_text=candidate.quoted_excerpt,
            ),
        )
    except EvidenceGroundingError as exc:
        msg = str(exc)
        reason = "EXCERPT_MISMATCH" if "mismatch" in msg.lower() else "INVALID_OFFSETS"
        return False, reason, policy, None

    return True, None, policy, grounded


def run_semantic_and_verifier_pipeline(
    *,
    turns_redacted: Sequence[dict[str, Any]],
    rules_spec: dict[str, Any],
    primary_provider: LLMProvider,
    verifier_provider: LLMProvider,
) -> SemanticPipelineResult:
    """Execute Stage 2a semantic analysis, Stage 2b grounding, and Stage 2c verification."""
    t0 = time.monotonic()
    policy_map = parse_semantic_policies(rules_spec)
    policy_list = list(policy_map.values())
    independence_level, is_cross_provider = classify_verifier_independence(
        primary_provider, verifier_provider
    )

    request, pre_egress_pii = build_semantic_analysis_request(
        turns_redacted=turns_redacted,
        policies=policy_list,
    )

    try:
        raw_output, primary_tel = primary_provider.analyze_semantic(request)
    except ProviderError as exc:
        elapsed_ms = max(0, int((time.monotonic() - t0) * 1000))
        return SemanticPipelineResult(
            semantic_status="FAILED",
            is_fallback_mode=primary_provider.is_fallback_mode,
            provider_name=primary_provider.provider_name,
            model_name=primary_provider.model_name,
            model_version=primary_provider.model_version,
            verifier_provider_name=verifier_provider.provider_name,
            verifier_model_name=verifier_provider.model_name,
            verifier_model_version=verifier_provider.model_version,
            verifier_independence_level=independence_level,
            is_cross_provider=is_cross_provider,
            prompt_version=SEMANTIC_PROMPT_VERSION,
            input_tokens=exc.input_tokens,
            output_tokens=exc.output_tokens,
            verifier_input_tokens=0,
            verifier_output_tokens=0,
            estimated_cost_usd=Decimal("0.000000"),
            execution_duration_ms=elapsed_ms,
            failure_status=exc.failure_status,
            failure_code=f"LLM_{exc.failure_status}",
            pre_egress_pii_counts=pre_egress_pii,
            candidates=(),
            diagnostics=dict(exc.diagnostics),
        )

    ver_in_tokens = 0
    ver_out_tokens = 0
    ver_cost = Decimal("0.000000")
    results: list[VerifiedSemanticCandidateResult] = []

    for raw_cand in raw_output.candidates:
        raw_record = _sanitize_raw_candidate_dict(raw_cand)
        ctx_refs = [
            {"turn_index": r.turn_index, "reason": r.reason}
            for r in raw_cand.supporting_context_refs
        ]
        cand_conf = Decimal(str(round(raw_cand.confidence, 4))).quantize(Decimal("0.0001"))

        verified_ok, fail_reason, policy_spec, grounded = verify_semantic_candidate_evidence(
            candidate=raw_cand,
            turns_redacted=turns_redacted,
            allowed_policies=policy_map,
        )
        if not verified_ok or policy_spec is None or grounded is None:
            results.append(
                VerifiedSemanticCandidateResult(
                    policy_id=raw_cand.policy_id,
                    policy_version=raw_cand.policy_version,
                    category=policy_spec.category if policy_spec else "UNSUPPORTED_POLICY",
                    claimed_severity=raw_cand.claimed_severity,
                    confidence=cand_conf,
                    calibrated_confidence=Decimal("0.0000"),
                    turn_index=raw_cand.turn_index,
                    char_start=raw_cand.char_start,
                    char_end=raw_cand.char_end,
                    quoted_excerpt=raw_cand.quoted_excerpt,
                    explanation=raw_cand.explanation,
                    reasoning_summary=raw_cand.reasoning_summary,
                    supporting_context_refs=ctx_refs,
                    raw_model_record=raw_record,
                    evidence_verified=False,
                    evidence_failure_reason=fail_reason,
                    grounded_span=None,
                    verifier_decision="SKIPPED_UNVERIFIED",
                    verifier_confidence=None,
                    verifier_reason="Evidence verification failed prior to independent verifier.",
                    disagreement_reason=fail_reason,
                    final_status="UNVERIFIED",
                )
            )
            continue

        # Run logically independent isolated verification stage
        ver_req = build_verifier_request(
            candidate=raw_cand,
            turns_redacted=turns_redacted,
            policy=policy_spec,
        )
        try:
            ver_out, ver_tel = verifier_provider.verify_candidate(ver_req)
            ver_in_tokens += ver_tel.input_tokens
            ver_out_tokens += ver_tel.output_tokens
            ver_cost += ver_tel.estimated_cost_usd
        except ProviderError as exc:
            elapsed_ms = max(0, int((time.monotonic() - t0) * 1000))
            return SemanticPipelineResult(
                semantic_status="FAILED",
                is_fallback_mode=primary_tel.is_fallback_mode or verifier_provider.is_fallback_mode,
                provider_name=primary_tel.provider_name,
                model_name=primary_tel.model_name,
                model_version=primary_tel.model_version,
                verifier_provider_name=verifier_provider.provider_name,
                verifier_model_name=verifier_provider.model_name,
                verifier_model_version=verifier_provider.model_version,
                verifier_independence_level=independence_level,
                is_cross_provider=is_cross_provider,
                prompt_version=SEMANTIC_PROMPT_VERSION,
                input_tokens=primary_tel.input_tokens,
                output_tokens=primary_tel.output_tokens,
                verifier_input_tokens=ver_in_tokens + exc.input_tokens,
                verifier_output_tokens=ver_out_tokens + exc.output_tokens,
                estimated_cost_usd=primary_tel.estimated_cost_usd + ver_cost,
                execution_duration_ms=elapsed_ms,
                failure_status=exc.failure_status,
                failure_code=f"VERIFIER_{exc.failure_status}",
                pre_egress_pii_counts=pre_egress_pii,
                candidates=tuple(results),
                diagnostics=dict(exc.diagnostics),
            )

        ver_conf = Decimal(str(round(ver_out.confidence, 4))).quantize(Decimal("0.0001"))
        calibrated = min(cand_conf, ver_conf).quantize(Decimal("0.0001"))
        decision: VerifierDecision = ver_out.decision

        if decision == "REJECTED":
            final_status = "REJECTED"
        elif decision == "INSUFFICIENT_EVIDENCE":
            final_status = "UNVERIFIED"
        elif decision == "NEEDS_HUMAN_REVIEW":
            final_status = "NEEDS_HUMAN_REVIEW"
        else:
            final_status = "CONFIRMED_VIOLATION"

        results.append(
            VerifiedSemanticCandidateResult(
                policy_id=policy_spec.policy_id,
                policy_version=policy_spec.version,
                category=policy_spec.category,
                claimed_severity=raw_cand.claimed_severity,
                confidence=cand_conf,
                calibrated_confidence=calibrated,
                turn_index=grounded.turn_index,
                char_start=grounded.char_start,
                char_end=grounded.char_end,
                quoted_excerpt=grounded.excerpt_redacted,
                explanation=raw_cand.explanation,
                reasoning_summary=raw_cand.reasoning_summary,
                supporting_context_refs=ctx_refs,
                raw_model_record=raw_record,
                evidence_verified=True,
                evidence_failure_reason=None,
                grounded_span=grounded,
                verifier_decision=decision,
                verifier_confidence=ver_conf,
                verifier_reason=ver_out.rationale,
                disagreement_reason=ver_out.disagreement_reason,
                final_status=final_status,
            )
        )

    elapsed_ms = max(0, int((time.monotonic() - t0) * 1000))
    is_fallback = primary_tel.is_fallback_mode or verifier_provider.is_fallback_mode
    semantic_status = "FALLBACK_LOCAL" if is_fallback else "SUCCEEDED"

    return SemanticPipelineResult(
        semantic_status=semantic_status,
        is_fallback_mode=is_fallback,
        provider_name=primary_tel.provider_name,
        model_name=primary_tel.model_name,
        model_version=primary_tel.model_version,
        verifier_provider_name=verifier_provider.provider_name,
        verifier_model_name=verifier_provider.model_name,
        verifier_model_version=verifier_provider.model_version,
        verifier_independence_level=independence_level,
        is_cross_provider=is_cross_provider,
        prompt_version=SEMANTIC_PROMPT_VERSION,
        input_tokens=primary_tel.input_tokens,
        output_tokens=primary_tel.output_tokens,
        verifier_input_tokens=ver_in_tokens,
        verifier_output_tokens=ver_out_tokens,
        estimated_cost_usd=(primary_tel.estimated_cost_usd + ver_cost).quantize(
            Decimal("0.000001")
        ),
        execution_duration_ms=elapsed_ms,
        failure_status=None,
        failure_code=None,
        pre_egress_pii_counts=pre_egress_pii,
        candidates=tuple(results),
    )


def excerpt_sha256(excerpt: str) -> str:
    """Compute SHA-256 hex digest of redacted evidence excerpt."""
    return hashlib.sha256(excerpt.encode("utf-8")).hexdigest()
