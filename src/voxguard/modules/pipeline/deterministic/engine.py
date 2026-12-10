"""Deterministic rule evaluation engine and critical-finding preservation scoring."""

from __future__ import annotations

import re
from collections.abc import Sequence
from dataclasses import dataclass
from decimal import Decimal
from typing import Any

from voxguard.modules.pipeline.deterministic.grounding import (
    CandidateEvidenceSpan,
    GroundedEvidenceSpan,
    verify_and_ground_span,
)
from voxguard.modules.pipeline.deterministic.rules import (
    DeterministicRuleSpec,
    SeverityLevel,
    parse_deterministic_rules,
    validate_regex_safety,
)
from voxguard.modules.pipeline.normalizer.normalize import CanonicalRole

_SEVERITY_RANK: dict[str, int] = {
    "NONE": 0,
    "LOW": 1,
    "MEDIUM": 2,
    "HIGH": 3,
    "CRITICAL": 4,
}
_SEVERITY_RISK_WEIGHT: dict[str, Decimal] = {
    "LOW": Decimal("0.2000"),
    "MEDIUM": Decimal("0.4500"),
    "HIGH": Decimal("0.7500"),
    "CRITICAL": Decimal("1.0000"),
}
_WORD_RE = re.compile(r"[a-z0-9]+")


@dataclass(frozen=True, slots=True)
class EvaluatedViolation:
    """Grounded deterministic violation ready for idempotent persistence."""

    rule_id: str
    rule_version: str
    category: str
    severity: SeverityLevel
    confidence: Decimal
    calibrated_confidence: Decimal
    detector_type: str
    verification_status: str
    primary_turn_index: int
    rationale: str
    evidence_spans: tuple[GroundedEvidenceSpan, ...]
    detector_metadata: dict[str, Any]


@dataclass(frozen=True, slots=True)
class DeterministicEvaluationResult:
    """Complete Stage 1 deterministic evaluation output with invariant guarantees."""

    violations: tuple[EvaluatedViolation, ...]
    overall_severity: str
    risk_score: Decimal
    has_critical: bool


def _evaluate_regex_rule(
    rule: DeterministicRuleSpec,
    turns_redacted: Sequence[dict[str, Any]],
) -> list[EvaluatedViolation]:
    assert rule.pattern is not None
    compiled = validate_regex_safety(rule.pattern)
    allowed_roles = {r.value for r in rule.speaker_roles}
    findings: list[EvaluatedViolation] = []

    for turn in turns_redacted:
        role_str = str(turn["role"])
        if role_str not in allowed_roles:
            continue
        text = str(turn["text_redacted"])
        match = compiled.search(text)
        if match is None:
            continue
        turn_index = int(turn["turn_index"])
        role = CanonicalRole(role_str)
        grounded = verify_and_ground_span(
            turns_redacted,
            CandidateEvidenceSpan(
                turn_index=turn_index,
                char_start=match.start(),
                char_end=match.end(),
                speaker_role=role,
                quoted_text=text[match.start() : match.end()],
            ),
        )
        findings.append(
            EvaluatedViolation(
                rule_id=rule.rule_id,
                rule_version=rule.rule_version,
                category=rule.category,
                severity=rule.severity,
                confidence=Decimal("1.0000"),
                calibrated_confidence=Decimal("1.0000"),
                detector_type="DETERMINISTIC",
                verification_status="DETERMINISTIC_EXACT",
                primary_turn_index=turn_index,
                rationale=f"{rule.description} Matched pattern in {role.value} turn {turn_index}.",
                evidence_spans=(grounded,),
                detector_metadata={
                    "rule_version": rule.rule_version,
                    "rule_type": rule.rule_type,
                },
            )
        )
    return findings


def _evaluate_temporal_precondition(
    rule: DeterministicRuleSpec,
    turns_redacted: Sequence[dict[str, Any]],
) -> list[EvaluatedViolation]:
    pre_regexes = [validate_regex_safety(p) for p in rule.precondition_patterns]
    tgt_regexes = [validate_regex_safety(p) for p in rule.target_patterns]
    pre_roles = {r.value for r in (rule.precondition_roles or rule.speaker_roles)}
    tgt_roles = {r.value for r in (rule.target_roles or rule.speaker_roles)}

    precondition_satisfied = False
    findings: list[EvaluatedViolation] = []

    for turn in turns_redacted:
        turn_index = int(turn["turn_index"])
        role_str = str(turn["role"])
        text = str(turn["text_redacted"])
        role = CanonicalRole(role_str)

        pre_pos: int | None = None
        if role_str in pre_roles:
            for pre_re in pre_regexes:
                pm = pre_re.search(text)
                if pm is not None:
                    pre_pos = pm.start() if pre_pos is None else min(pre_pos, pm.start())

        if role_str in tgt_roles:
            for tgt_re in tgt_regexes:
                tm = tgt_re.search(text)
                if tm is None:
                    continue
                # Satisfied only if precondition occurred in an earlier turn OR earlier in same turn
                satisfied_before_target = precondition_satisfied or (
                    pre_pos is not None and pre_pos < tm.start()
                )
                if not satisfied_before_target:
                    grounded = verify_and_ground_span(
                        turns_redacted,
                        CandidateEvidenceSpan(
                            turn_index=turn_index,
                            char_start=tm.start(),
                            char_end=tm.end(),
                            speaker_role=role,
                            quoted_text=text[tm.start() : tm.end()],
                        ),
                    )
                    findings.append(
                        EvaluatedViolation(
                            rule_id=rule.rule_id,
                            rule_version=rule.rule_version,
                            category=rule.category,
                            severity=rule.severity,
                            confidence=Decimal("1.0000"),
                            calibrated_confidence=Decimal("1.0000"),
                            detector_type="DETERMINISTIC",
                            verification_status="DETERMINISTIC_EXACT",
                            primary_turn_index=turn_index,
                            rationale=(
                                f"{rule.description} Triggered at turn {turn_index} with no prior "
                                "precondition satisfaction."
                            ),
                            evidence_spans=(grounded,),
                            detector_metadata={
                                "rule_version": rule.rule_version,
                                "rule_type": rule.rule_type,
                            },
                        )
                    )
                    break

        if pre_pos is not None:
            precondition_satisfied = True

    return findings


def _evaluate_mandatory_within_turns(
    rule: DeterministicRuleSpec,
    turns_redacted: Sequence[dict[str, Any]],
) -> list[EvaluatedViolation]:
    disc_regexes = [validate_regex_safety(p) for p in rule.disclosure_patterns]
    disc_roles = {r.value for r in (rule.disclosure_roles or rule.speaker_roles)}

    window_turns = [t for t in turns_redacted if int(t["turn_index"]) <= rule.max_turn_index]
    agent_or_sys_turns = [t for t in window_turns if str(t["role"]) in disc_roles]
    if not agent_or_sys_turns:
        return []

    for turn in agent_or_sys_turns:
        text = str(turn["text_redacted"])
        if any(rx.search(text) is not None for rx in disc_regexes):
            return []

    # Anchor violation span cleanly onto the earliest turn within the disclosure window
    anchor = agent_or_sys_turns[0]
    anchor_text = str(anchor["text_redacted"])
    span_end = min(len(anchor_text), 160)
    grounded = verify_and_ground_span(
        turns_redacted,
        CandidateEvidenceSpan(
            turn_index=int(anchor["turn_index"]),
            char_start=0,
            char_end=span_end,
            speaker_role=CanonicalRole(str(anchor["role"])),
            quoted_text=anchor_text[0:span_end],
        ),
    )
    return [
        EvaluatedViolation(
            rule_id=rule.rule_id,
            rule_version=rule.rule_version,
            category=rule.category,
            severity=rule.severity,
            confidence=Decimal("1.0000"),
            calibrated_confidence=Decimal("1.0000"),
            detector_type="DETERMINISTIC",
            verification_status="DETERMINISTIC_EXACT",
            primary_turn_index=int(anchor["turn_index"]),
            rationale=(
                f"{rule.description} Evaluated turns 0..{rule.max_turn_index}; "
                "no matching disclosure found."
            ),
            evidence_spans=(grounded,),
            detector_metadata={
                "rule_version": rule.rule_version,
                "rule_type": rule.rule_type,
                "window_max_turn": rule.max_turn_index,
            },
        )
    ]


def _jaccard_similarity(a: set[str], b: set[str]) -> float:
    if not a or not b:
        return 0.0
    union = a | b
    return len(a & b) / len(union)


def _evaluate_repetition_loop(
    rule: DeterministicRuleSpec,
    turns_redacted: Sequence[dict[str, Any]],
) -> list[EvaluatedViolation]:
    allowed_roles = {r.value for r in rule.speaker_roles}
    role_turns = [t for t in turns_redacted if str(t["role"]) in allowed_roles]
    if len(role_turns) < rule.min_consecutive_turns:
        return []

    prev_tokens: set[str] | None = None
    streak = 1
    for turn in role_turns:
        text = str(turn["text_redacted"])
        tokens = set(_WORD_RE.findall(text.lower()))
        if len(tokens) < rule.min_token_count:
            prev_tokens = None
            streak = 1
            continue

        if prev_tokens is not None and _jaccard_similarity(prev_tokens, tokens) >= (
            rule.min_jaccard_similarity
        ):
            streak += 1
        else:
            streak = 1

        prev_tokens = tokens
        if streak >= rule.min_consecutive_turns:
            turn_index = int(turn["turn_index"])
            grounded = verify_and_ground_span(
                turns_redacted,
                CandidateEvidenceSpan(
                    turn_index=turn_index,
                    char_start=0,
                    char_end=len(text),
                    speaker_role=CanonicalRole(str(turn["role"])),
                    quoted_text=text,
                ),
            )
            return [
                EvaluatedViolation(
                    rule_id=rule.rule_id,
                    rule_version=rule.rule_version,
                    category=rule.category,
                    severity=rule.severity,
                    confidence=Decimal("1.0000"),
                    calibrated_confidence=Decimal("1.0000"),
                    detector_type="DETERMINISTIC",
                    verification_status="DETERMINISTIC_EXACT",
                    primary_turn_index=turn_index,
                    rationale=(
                        f"{rule.description} Detected {streak} consecutive similar "
                        f"turns ending at turn {turn_index}."
                    ),
                    evidence_spans=(grounded,),
                    detector_metadata={
                        "rule_version": rule.rule_version,
                        "rule_type": rule.rule_type,
                        "consecutive_turns": streak,
                    },
                )
            ]
    return []


def compute_deterministic_outcome(
    violations: Sequence[EvaluatedViolation],
) -> tuple[str, Decimal, bool]:
    """Compute overall severity and bounded risk score preserving CRITICAL severity always."""
    if not violations:
        return "NONE", Decimal("0.0000"), False

    max_sev = "NONE"
    max_weight = Decimal("0.0000")
    extra = Decimal("0.0000")
    for v in violations:
        if _SEVERITY_RANK[v.severity] > _SEVERITY_RANK[max_sev]:
            max_sev = v.severity
        weight = _SEVERITY_RISK_WEIGHT[v.severity]
        if weight > max_weight:
            max_weight = weight
        extra += weight * Decimal("0.1000")

    remainder = max(Decimal("0.0000"), extra - max_weight * Decimal("0.1000"))
    score = min(Decimal("1.0000"), max_weight + remainder)
    has_critical = max_sev == "CRITICAL"
    if has_critical:
        score = Decimal("1.0000")
    return max_sev, score.quantize(Decimal("0.0001")), has_critical


def evaluate_deterministic_policy(
    turns_redacted: Sequence[dict[str, Any]],
    rules_spec: dict[str, Any],
) -> DeterministicEvaluationResult:
    """Execute all versioned deterministic rules against frozen turns_redacted."""
    rules = parse_deterministic_rules(rules_spec)
    all_violations: list[EvaluatedViolation] = []

    for rule in rules:
        if rule.rule_type == "REGEX_MATCH":
            all_violations.extend(_evaluate_regex_rule(rule, turns_redacted))
        elif rule.rule_type == "TEMPORAL_PRECONDITION":
            all_violations.extend(_evaluate_temporal_precondition(rule, turns_redacted))
        elif rule.rule_type == "MANDATORY_WITHIN_TURNS":
            all_violations.extend(_evaluate_mandatory_within_turns(rule, turns_redacted))
        elif rule.rule_type == "REPETITION_LOOP":
            all_violations.extend(_evaluate_repetition_loop(rule, turns_redacted))
        else:
            raise ValueError(f"Unsupported deterministic rule type: {rule.rule_type}")

    overall_sev, risk_score, has_critical = compute_deterministic_outcome(all_violations)
    return DeterministicEvaluationResult(
        violations=tuple(all_violations),
        overall_severity=overall_sev,
        risk_score=risk_score,
        has_critical=has_critical,
    )
