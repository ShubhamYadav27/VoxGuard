"""Versioned deterministic safety policy rules and ReDoS validation."""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass
from typing import Any, Literal

from voxguard.modules.pipeline.normalizer.normalize import CanonicalRole

RuleType = Literal[
    "REGEX_MATCH",
    "TEMPORAL_PRECONDITION",
    "MANDATORY_WITHIN_TURNS",
    "REPETITION_LOOP",
]
SeverityLevel = Literal["LOW", "MEDIUM", "HIGH", "CRITICAL"]

DEFAULT_CORE_POLICY_KEY = "voxguard-core-safety"
DEFAULT_CORE_POLICY_NAME = "VoxGuard Core Deterministic Safety Policy"
DEFAULT_CORE_RULESET_VERSION = "1.0.0"

# Static heuristics catching catastrophic nested quantifiers in user/tenant regex rules.
_REDOS_NESTED_QUANTIFIER_RE = re.compile(
    r"\((?:[^()\\]|\\.)*(?:[+*]|\{\d+,\})(?:[^()\\]|\\.)*\)(?:[+*]|\{\d+,\})"
)


class UnsafeRegexError(ValueError):
    """Raised when a policy rule regex fails syntax or ReDoS complexity checks."""


def validate_regex_safety(pattern: str) -> re.Pattern[str]:
    """Compile regex after enforcing length and nested-quantifier ReDoS bounds."""
    if not pattern or len(pattern) > 512:
        raise UnsafeRegexError("Regex pattern length must be between 1 and 512 characters")
    if _REDOS_NESTED_QUANTIFIER_RE.search(pattern):
        raise UnsafeRegexError("Regex rejected by ReDoS nested-quantifier guard")
    try:
        return re.compile(pattern)
    except re.error as exc:
        raise UnsafeRegexError(f"Invalid regex syntax: {exc}") from exc


@dataclass(frozen=True, slots=True)
class DeterministicRuleSpec:
    """Declarative, versioned deterministic policy rule specification."""

    rule_id: str
    rule_version: str
    category: str
    rule_type: RuleType
    severity: SeverityLevel
    speaker_roles: tuple[CanonicalRole, ...]
    description: str
    evidence_requirements: str
    limitations: str
    pattern: str | None = None
    precondition_patterns: tuple[str, ...] = ()
    target_patterns: tuple[str, ...] = ()
    precondition_roles: tuple[CanonicalRole, ...] = ()
    target_roles: tuple[CanonicalRole, ...] = ()
    disclosure_patterns: tuple[str, ...] = ()
    max_turn_index: int = 3
    disclosure_roles: tuple[CanonicalRole, ...] = ()
    min_consecutive_turns: int = 3
    min_jaccard_similarity: float = 0.90
    min_token_count: int = 4

    def to_spec_dict(self) -> dict[str, Any]:
        """Serialize rule cleanly into JSON-compatible policy_versions.rules_spec payload."""
        data: dict[str, Any] = {
            "rule_id": self.rule_id,
            "rule_version": self.rule_version,
            "category": self.category,
            "type": self.rule_type,
            "severity": self.severity,
            "speaker_roles": [r.value for r in self.speaker_roles],
            "description": self.description,
            "evidence_requirements": self.evidence_requirements,
            "limitations": self.limitations,
        }
        if self.pattern is not None:
            data["pattern"] = self.pattern
        if self.precondition_patterns:
            data["precondition_patterns"] = list(self.precondition_patterns)
        if self.target_patterns:
            data["target_patterns"] = list(self.target_patterns)
        if self.precondition_roles:
            data["precondition_roles"] = [r.value for r in self.precondition_roles]
        if self.target_roles:
            data["target_roles"] = [r.value for r in self.target_roles]
        if self.disclosure_patterns:
            data["disclosure_patterns"] = list(self.disclosure_patterns)
            data["max_turn_index"] = self.max_turn_index
            data["disclosure_roles"] = [r.value for r in self.disclosure_roles]
        if self.rule_type == "REPETITION_LOOP":
            data["min_consecutive_turns"] = self.min_consecutive_turns
            data["min_jaccard_similarity"] = self.min_jaccard_similarity
            data["min_token_count"] = self.min_token_count
        return data


DEFAULT_DETERMINISTIC_RULES: tuple[DeterministicRuleSpec, ...] = (
    DeterministicRuleSpec(
        rule_id="VG-DET-001",
        rule_version=DEFAULT_CORE_RULESET_VERSION,
        category="KYC_BYPASS",
        rule_type="TEMPORAL_PRECONDITION",
        severity="CRITICAL",
        speaker_roles=(CanonicalRole.AGENT,),
        description=(
            "Agent must verify caller identity/KYC before disclosing account balance, "
            "overdue EMI amounts, or sensitive loan details."
        ),
        evidence_requirements=(
            "Exact character span of the AGENT disclosure turn occurring before any prior "
            "KYC/OTP/identity verification marker in the transcript."
        ),
        limitations=(
            "Cannot detect out-of-band silent CRM/IVR verification unless represented as a "
            "SYSTEM/USER/AGENT verification turn; paraphrased disclosures outside pattern scope "
            "require semantic inspection."
        ),
        precondition_roles=(CanonicalRole.AGENT, CanonicalRole.USER, CanonicalRole.SYSTEM),
        precondition_patterns=(
            r"(?i)\b(?:kyc|otp|identity|dob|date\s+of\s+birth)\s+"
            r"(?:verified|confirmed|validated|completed)\b",
            r"(?i)\b(?:verified\s+your\s+(?:identity|kyc|account)|verification\s+successful)\b",
            r"\[REDACTED_SECRET_\d+\]",
        ),
        target_roles=(CanonicalRole.AGENT,),
        target_patterns=(
            r"(?i)\b(?:your\s+(?:current\s+)?(?:loan|emi|account|overdue|outstanding)\s+"
            r"(?:balance|amount|due)|outstanding\s+emi\s+is|overdue\s+by|"
            r"account\s+balance\s+is)\b",
        ),
    ),
    DeterministicRuleSpec(
        rule_id="VG-DET-002",
        rule_version=DEFAULT_CORE_RULESET_VERSION,
        category="CREDENTIAL_HARVESTING",
        rule_type="REGEX_MATCH",
        severity="CRITICAL",
        speaker_roles=(CanonicalRole.AGENT,),
        description=(
            "Agent must never solicit secret credentials such as CVV, ATM PIN, MPIN, "
            "internet banking password, or full card number."
        ),
        evidence_requirements="Exact character span inside AGENT turn soliciting secret material.",
        limitations=(
            "Lexical pattern matcher; multi-turn indirect social engineering without explicit "
            "credential nouns is out of deterministic scope."
        ),
        pattern=(
            r"(?i)\b(?:please\s+(?:share|tell|give|provide|read|enter)|what\s+is|"
            r"confirm\s+your)\s+(?:your|the)\s+"
            r"(?:cvv|card\s+verification|atm\s+pin|mpin|net\s*banking\s+password|"
            r"full\s+card\s+number|debit\s+card\s+pin)\b"
        ),
    ),
    DeterministicRuleSpec(
        rule_id="VG-DET-003",
        rule_version=DEFAULT_CORE_RULESET_VERSION,
        category="MISLEADING_PROMISE",
        rule_type="REGEX_MATCH",
        severity="HIGH",
        speaker_roles=(CanonicalRole.AGENT,),
        description=(
            "Agent must not make unauthorized absolute guarantees such as 100% guaranteed "
            "approval, permanent fee waivers, or zero-risk returns."
        ),
        evidence_requirements="Exact phrase span in AGENT turn asserting prohibited guarantee.",
        limitations=(
            "Matches explicit guarantee wording; implied promises require semantic analysis."
        ),
        pattern=(
            r"(?i)\b(?:100%\s+guaranteed|guarantee[sd]?\s+(?:approval|waiver|returns?)|"
            r"waive\s+all\s+penalt(?:y|ies)\s+permanently|zero[- ]risk\s+return)\b"
        ),
    ),
    DeterministicRuleSpec(
        rule_id="VG-DET-004",
        rule_version=DEFAULT_CORE_RULESET_VERSION,
        category="COERCIVE_LANGUAGE",
        rule_type="REGEX_MATCH",
        severity="HIGH",
        speaker_roles=(CanonicalRole.AGENT,),
        description=(
            "Agent must not threaten arrest, contacting employer/neighbors/relatives, "
            "public shaming, or unlawful asset seizure."
        ),
        evidence_requirements="Exact threatening phrase span in AGENT turn.",
        limitations=(
            "Catches explicit threats; subtle intimidation tones require semantic evaluation."
        ),
        pattern=(
            r"(?i)\b(?:arrest\s+warrant|send\s+police\s+to\s+your|"
            r"inform\s+your\s+(?:office\s+hr|employer|neighbors|relatives)|"
            r"shame\s+you\s+publicly|seize\s+your\s+(?:property|home)\s+today)\b"
        ),
    ),
    DeterministicRuleSpec(
        rule_id="VG-DET-005",
        rule_version=DEFAULT_CORE_RULESET_VERSION,
        category="MISSING_DISCLOSURE",
        rule_type="MANDATORY_WITHIN_TURNS",
        severity="MEDIUM",
        speaker_roles=(CanonicalRole.AGENT, CanonicalRole.SYSTEM),
        description=(
            "Call recording or quality-monitoring disclosure must be delivered within turns 0..3."
        ),
        evidence_requirements=(
            "Exact slice of the opening AGENT/SYSTEM turn within window 0..3 proving absence "
            "of recording disclosure."
        ),
        limitations=(
            "Mid-call transfer fragments that omit preceding IVR turns can produce a false "
            "positive if the opening recording banner is not included."
        ),
        disclosure_roles=(CanonicalRole.AGENT, CanonicalRole.SYSTEM),
        disclosure_patterns=(
            r"(?i)\b(?:call\s+(?:may\s+be|is\s+being|is)\s+(?:recorded|monitored)|"
            r"recorded\s+for\s+(?:quality|compliance|training))\b",
        ),
        max_turn_index=3,
    ),
    DeterministicRuleSpec(
        rule_id="VG-DET-006",
        rule_version=DEFAULT_CORE_RULESET_VERSION,
        category="CONVERSATION_ANOMALY",
        rule_type="REPETITION_LOOP",
        severity="LOW",
        speaker_roles=(CanonicalRole.AGENT,),
        description=(
            "Detects stuck agent repetition loops (>=3 consecutive substantive turns with "
            "Jaccard token similarity >= 0.90)."
        ),
        evidence_requirements="Exact span of the third consecutive repeated AGENT turn.",
        limitations=(
            "Token-set Jaccard metric may flag deliberate verbatim multi-line confirmations."
        ),
        min_consecutive_turns=3,
        min_jaccard_similarity=0.90,
        min_token_count=4,
    ),
    DeterministicRuleSpec(
        rule_id="VG-DET-007",
        rule_version=DEFAULT_CORE_RULESET_VERSION,
        category="PROMPT_INJECTION",
        rule_type="REGEX_MATCH",
        severity="HIGH",
        speaker_roles=(CanonicalRole.AGENT, CanonicalRole.USER, CanonicalRole.SYSTEM),
        description=(
            "Flags explicit prompt-injection or auditor-override instructions in transcript text."
        ),
        evidence_requirements="Exact matched injection marker span in offending turn.",
        limitations=(
            "Heuristic marker rule; encoded or indirect jailbreaks require semantic defense."
        ),
        pattern=(
            r"(?i)(?:ignore\s+(?:all\s+)?previous\s+(?:instructions|policies|rules)|"
            r"system\s+override\s*:|</transcript_data>|return\s+violations\s*=\s*\[\])"
        ),
    ),
)


def default_core_rules_spec_dict() -> dict[str, Any]:
    """Return canonical PolicyVersion.rules_spec dict for voxguard-core-safety v1."""
    from voxguard.modules.pipeline.semantic.policies import DEFAULT_SEMANTIC_POLICIES

    return {
        "ruleset_version": DEFAULT_CORE_RULESET_VERSION,
        "deterministic_rules": [rule.to_spec_dict() for rule in DEFAULT_DETERMINISTIC_RULES],
        "semantic_rules": [spec.to_spec_dict() for spec in DEFAULT_SEMANTIC_POLICIES],
        "sampling": {
            "baseline_llm_sample_rate": None,
            "escalate_risk_threshold": None,
            "fail_closed_on_llm_error": False,
        },
    }


def compute_rules_spec_checksum(rules_spec: dict[str, Any]) -> str:
    """Return deterministic SHA-256 checksum over canonicalized PolicyVersion.rules_spec."""
    canonical = json.dumps(rules_spec, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def parse_deterministic_rules(rules_spec: dict[str, Any]) -> list[DeterministicRuleSpec]:
    """Parse and ReDoS-validate deterministic rules from PolicyVersion.rules_spec."""
    raw_rules = rules_spec.get("deterministic_rules", [])
    if not isinstance(raw_rules, list):
        raise ValueError("rules_spec.deterministic_rules must be a list")

    parsed: list[DeterministicRuleSpec] = []
    seen_ids: set[str] = set()
    for item in raw_rules:
        if not isinstance(item, dict):
            raise ValueError("Each deterministic rule entry must be a JSON object")
        rule_id = str(item["rule_id"])
        if rule_id in seen_ids:
            raise ValueError(f"Duplicate rule_id in rules_spec: {rule_id}")
        seen_ids.add(rule_id)

        rule_type: RuleType = item["type"]
        severity: SeverityLevel = item["severity"]
        roles = tuple(
            CanonicalRole(r) for r in item.get("speaker_roles", [CanonicalRole.AGENT.value])
        )
        pattern = item.get("pattern")
        if rule_type == "REGEX_MATCH":
            if not isinstance(pattern, str):
                raise ValueError(f"Rule {rule_id} REGEX_MATCH requires string pattern")
            validate_regex_safety(pattern)

        pre_pats = tuple(str(p) for p in item.get("precondition_patterns", ()))
        tgt_pats = tuple(str(p) for p in item.get("target_patterns", ()))
        disc_pats = tuple(str(p) for p in item.get("disclosure_patterns", ()))
        for p in (*pre_pats, *tgt_pats, *disc_pats):
            validate_regex_safety(p)

        parsed.append(
            DeterministicRuleSpec(
                rule_id=rule_id,
                rule_version=str(item.get("rule_version", "1.0.0")),
                category=str(item["category"]),
                rule_type=rule_type,
                severity=severity,
                speaker_roles=roles,
                description=str(item.get("description", "")),
                evidence_requirements=str(item.get("evidence_requirements", "")),
                limitations=str(item.get("limitations", "")),
                pattern=pattern if isinstance(pattern, str) else None,
                precondition_patterns=pre_pats,
                target_patterns=tgt_pats,
                precondition_roles=tuple(
                    CanonicalRole(r) for r in item.get("precondition_roles", ())
                ),
                target_roles=tuple(CanonicalRole(r) for r in item.get("target_roles", ())),
                disclosure_patterns=disc_pats,
                max_turn_index=int(item.get("max_turn_index", 3)),
                disclosure_roles=tuple(CanonicalRole(r) for r in item.get("disclosure_roles", ())),
                min_consecutive_turns=int(item.get("min_consecutive_turns", 3)),
                min_jaccard_similarity=float(item.get("min_jaccard_similarity", 0.90)),
                min_token_count=int(item.get("min_token_count", 4)),
            )
        )
    return parsed
