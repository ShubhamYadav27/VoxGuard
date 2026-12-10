"""Deterministic policy rules, evaluation engine, and evidence span grounding."""

from voxguard.modules.pipeline.deterministic.engine import (
    DeterministicEvaluationResult,
    EvaluatedViolation,
    compute_deterministic_outcome,
    evaluate_deterministic_policy,
)
from voxguard.modules.pipeline.deterministic.grounding import (
    CandidateEvidenceSpan,
    EvidenceGroundingError,
    GroundedEvidenceSpan,
    verify_and_ground_span,
)
from voxguard.modules.pipeline.deterministic.rules import (
    DEFAULT_CORE_POLICY_KEY,
    DEFAULT_CORE_POLICY_NAME,
    DEFAULT_CORE_RULESET_VERSION,
    DEFAULT_DETERMINISTIC_RULES,
    DeterministicRuleSpec,
    UnsafeRegexError,
    compute_rules_spec_checksum,
    default_core_rules_spec_dict,
    parse_deterministic_rules,
    validate_regex_safety,
)

__all__ = [
    "CandidateEvidenceSpan",
    "DEFAULT_CORE_POLICY_KEY",
    "DEFAULT_CORE_POLICY_NAME",
    "DEFAULT_CORE_RULESET_VERSION",
    "DEFAULT_DETERMINISTIC_RULES",
    "DeterministicEvaluationResult",
    "DeterministicRuleSpec",
    "EvaluatedViolation",
    "EvidenceGroundingError",
    "GroundedEvidenceSpan",
    "UnsafeRegexError",
    "compute_deterministic_outcome",
    "compute_rules_spec_checksum",
    "default_core_rules_spec_dict",
    "evaluate_deterministic_policy",
    "parse_deterministic_rules",
    "validate_regex_safety",
    "verify_and_ground_span",
]
