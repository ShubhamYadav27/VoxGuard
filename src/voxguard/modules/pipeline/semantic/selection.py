"""Risk-stratified deterministic sampling & policy-driven semantic selection."""

from __future__ import annotations

import hashlib
import uuid
from collections.abc import Sequence
from dataclasses import dataclass
from decimal import Decimal
from typing import Any

from voxguard.core.config import Settings
from voxguard.modules.pipeline.deterministic.engine import EvaluatedViolation


@dataclass(frozen=True, slots=True)
class SemanticSelectionDecision:
    """Recorded selection or skip decision with exact configured sample rate and rationale."""

    selected: bool
    selection_reason: str
    configured_sample_rate: Decimal


def deterministic_sample_score(
    audit_run_id: uuid.UUID,
    *,
    seed: str = "voxguard-semantic-sampling-v1",
) -> float:
    """Map (seed, audit_run_id) deterministically onto [0.0, 1.0) for reproducible sampling."""
    digest = hashlib.sha256(f"{seed}:{audit_run_id}".encode()).digest()
    numerator = int.from_bytes(digest[:8], byteorder="big")
    return numerator / float(1 << 64)


def select_for_semantic_evaluation(
    *,
    audit_run_id: uuid.UUID,
    policy_llm_mode: str,
    rules_spec: dict[str, Any],
    settings: Settings,
    deterministic_violations: Sequence[EvaluatedViolation],
    risk_score: Decimal,
    force_semantic: bool = False,
) -> SemanticSelectionDecision:
    """Decide whether semantic LLM evaluation runs for a call and explain why."""
    sampling_cfg = rules_spec.get("sampling", {})
    raw_rate = (
        sampling_cfg.get("baseline_llm_sample_rate")
        if isinstance(sampling_cfg, dict)
        else None
    )
    effective_rate = float(settings.semantic_sample_rate if raw_rate is None else raw_rate)
    effective_rate = max(0.0, min(1.0, effective_rate))
    rate_dec = Decimal(str(round(effective_rate, 4))).quantize(Decimal("0.0001"))

    if policy_llm_mode == "DISABLED":
        return SemanticSelectionDecision(
            selected=False,
            selection_reason="SKIPPED_POLICY_DISABLED",
            configured_sample_rate=Decimal("0.0000"),
        )

    if force_semantic or policy_llm_mode == "ALWAYS":
        return SemanticSelectionDecision(
            selected=True,
            selection_reason="FORCED_POLICY",
            configured_sample_rate=rate_dec,
        )

    # Forced escalation for designated high-risk deterministic findings
    if any(v.severity in ("CRITICAL", "HIGH") for v in deterministic_violations):
        return SemanticSelectionDecision(
            selected=True,
            selection_reason="FORCED_HIGH_RISK",
            configured_sample_rate=rate_dec,
        )

    raw_threshold = (
        sampling_cfg.get("escalate_risk_threshold")
        if isinstance(sampling_cfg, dict)
        else None
    )
    risk_threshold = Decimal(
        str(settings.semantic_risk_threshold if raw_threshold is None else raw_threshold)
    )
    if risk_score >= risk_threshold:
        return SemanticSelectionDecision(
            selected=True,
            selection_reason="RISK_THRESHOLD",
            configured_sample_rate=rate_dec,
        )

    if effective_rate <= 0.0:
        return SemanticSelectionDecision(
            selected=False,
            selection_reason="SKIPPED_SAMPLING",
            configured_sample_rate=rate_dec,
        )

    if deterministic_sample_score(audit_run_id) < effective_rate:
        return SemanticSelectionDecision(
            selected=True,
            selection_reason="DETERMINISTIC_SAMPLE",
            configured_sample_rate=rate_dec,
        )

    return SemanticSelectionDecision(
        selected=False,
        selection_reason="SKIPPED_SAMPLING",
        configured_sample_rate=rate_dec,
    )
