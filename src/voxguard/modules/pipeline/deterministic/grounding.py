"""Evidence grounding verifier anchoring every span to frozen redacted transcripts."""

from __future__ import annotations

import hashlib
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Any

from voxguard.modules.pipeline.normalizer.normalize import CanonicalRole


class EvidenceGroundingError(ValueError):
    """Raised when candidate evidence fails exact verification against turns_redacted."""


@dataclass(frozen=True, slots=True)
class CandidateEvidenceSpan:
    """Proposed supporting transcript span prior to persistence grounding checks."""

    turn_index: int
    char_start: int
    char_end: int
    speaker_role: CanonicalRole
    quoted_text: str


@dataclass(frozen=True, slots=True)
class GroundedEvidenceSpan:
    """Verified evidence span guaranteed to match stored turns_redacted and SHA-256 hash."""

    turn_index: int
    char_start: int
    char_end: int
    speaker_role: CanonicalRole
    excerpt_redacted: str
    excerpt_hash: str


def verify_and_ground_span(
    turns_redacted: Sequence[dict[str, Any]],
    candidate: CandidateEvidenceSpan,
) -> GroundedEvidenceSpan:
    """Strictly verify span bounds, role, and exact substring match against turns_redacted."""
    if candidate.turn_index < 0 or candidate.turn_index >= len(turns_redacted):
        raise EvidenceGroundingError(
            f"turn_index {candidate.turn_index} out of bounds (turns={len(turns_redacted)})"
        )

    turn = turns_redacted[candidate.turn_index]
    stored_role = str(turn.get("role", ""))
    if stored_role != candidate.speaker_role.value:
        raise EvidenceGroundingError(
            f"Turn {candidate.turn_index} speaker role mismatch: expected {stored_role}, "
            f"got {candidate.speaker_role.value}"
        )

    text_redacted = turn.get("text_redacted")
    if not isinstance(text_redacted, str):
        raise EvidenceGroundingError(f"Turn {candidate.turn_index} missing text_redacted string")

    if candidate.char_start < 0 or candidate.char_end <= candidate.char_start:
        raise EvidenceGroundingError(
            f"Invalid non-positive span [{candidate.char_start}, {candidate.char_end})"
        )
    if candidate.char_end > len(text_redacted):
        raise EvidenceGroundingError(
            f"Span end {candidate.char_end} exceeds turn {candidate.turn_index} text length "
            f"{len(text_redacted)}"
        )

    actual_slice = text_redacted[candidate.char_start : candidate.char_end]
    if actual_slice != candidate.quoted_text:
        raise EvidenceGroundingError(
            f"Quoted evidence text mismatch at turn {candidate.turn_index} "
            f"[{candidate.char_start}:{candidate.char_end}]"
        )

    excerpt_hash = hashlib.sha256(actual_slice.encode("utf-8")).hexdigest()
    return GroundedEvidenceSpan(
        turn_index=candidate.turn_index,
        char_start=candidate.char_start,
        char_end=candidate.char_end,
        speaker_role=candidate.speaker_role,
        excerpt_redacted=actual_slice,
        excerpt_hash=excerpt_hash,
    )


def find_exact_quote_spans(turn_text: str, quoted_text: str) -> list[tuple[int, int]]:
    """Return every exact (char_start, char_end) match of quoted_text inside turn_text."""
    if not quoted_text:
        return []
    spans: list[tuple[int, int]] = []
    qlen = len(quoted_text)
    pos = 0
    while True:
        idx = turn_text.find(quoted_text, pos)
        if idx < 0:
            break
        spans.append((idx, idx + qlen))
        pos = idx + 1
    return spans
