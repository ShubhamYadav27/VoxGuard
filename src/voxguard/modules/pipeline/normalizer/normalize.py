"""Canonical transcript normalization and structural validation."""

from __future__ import annotations

import re
import unicodedata
from collections.abc import Sequence
from dataclasses import dataclass
from enum import StrEnum

_WHITESPACE_RUN_RE = re.compile(r"[ \t\r\n\f\v]+")

_AGENT_ALIASES = frozenset({"agent", "bot", "assistant", "ai", "representative", "rep", "advisor"})
_USER_ALIASES = frozenset({"user", "caller", "customer", "borrower", "client", "human"})
_SYSTEM_ALIASES = frozenset({"system", "tool", "ivr", "dtmf", "platform"})


class CanonicalRole(StrEnum):
    """Canonical speaker roles persisted in transcript_revisions and evidence_segments."""

    AGENT = "AGENT"
    USER = "USER"
    SYSTEM = "SYSTEM"


@dataclass(frozen=True, slots=True)
class RawTurnInput:
    """Validated caller turn input prior to canonical normalization and PII redaction."""

    turn_index: int
    speaker_id: str
    speaker_role: str
    start_ms: int
    end_ms: int
    text: str


@dataclass(frozen=True, slots=True)
class NormalizedTurn:
    """Normalized turn preserving speaker_id and millisecond timestamps prior to PII masking."""

    turn_index: int
    speaker_id: str
    role: CanonicalRole
    start_ms: int
    end_ms: int
    text: str


def canonicalize_speaker_role(raw_role: str) -> CanonicalRole:
    """Map supported speaker role labels onto CanonicalRole."""
    cleaned = raw_role.strip().lower()
    if cleaned in _AGENT_ALIASES:
        return CanonicalRole.AGENT
    if cleaned in _USER_ALIASES:
        return CanonicalRole.USER
    if cleaned in _SYSTEM_ALIASES:
        return CanonicalRole.SYSTEM
    raise ValueError(f"Unsupported speaker_role: {raw_role!r}")


def normalize_turn_text(raw_text: str) -> str:
    """Normalize Unicode NFKC, remove unsafe control characters, and collapse whitespace."""
    nfkc = unicodedata.normalize("NFKC", raw_text)
    filtered = "".join(
        ch for ch in nfkc if ch != "\x00" and (unicodedata.category(ch)[0] != "C" or ch in "\r\n\t")
    )
    collapsed = _WHITESPACE_RUN_RE.sub(" ", filtered).strip()
    if not collapsed:
        raise ValueError("Turn text must not be empty after Unicode/control normalization")
    if len(collapsed) > 8000:
        raise ValueError("Normalized turn text exceeds 8000 characters")
    return collapsed


def normalize_turns(turns: Sequence[RawTurnInput]) -> list[NormalizedTurn]:
    """Validate turn index contiguity, chronological monotonicity, and normalize each turn."""
    if not turns:
        raise ValueError("Transcript must contain at least one turn")
    if len(turns) > 2000:
        raise ValueError("Transcript exceeds maximum of 2000 turns")

    normalized: list[NormalizedTurn] = []
    prev_start_ms = -1
    for expected_idx, turn in enumerate(turns):
        if turn.turn_index != expected_idx:
            raise ValueError(
                f"Turn indices must be contiguous 0..N-1 (expected {expected_idx}, "
                f"got {turn.turn_index})"
            )
        speaker_id = turn.speaker_id.strip()
        if not speaker_id or len(speaker_id) > 64:
            raise ValueError(f"Turn {expected_idx} has invalid speaker_id length")
        if turn.start_ms < 0 or turn.end_ms < turn.start_ms:
            raise ValueError(
                f"Turn {expected_idx} has invalid timestamp range "
                f"[{turn.start_ms}, {turn.end_ms}]"
            )
        if turn.start_ms < prev_start_ms:
            raise ValueError(
                f"Turn {expected_idx} start_ms ({turn.start_ms}) precedes previous turn "
                f"start_ms ({prev_start_ms})"
            )
        prev_start_ms = turn.start_ms

        role = canonicalize_speaker_role(turn.speaker_role)
        text = normalize_turn_text(turn.text)
        normalized.append(
            NormalizedTurn(
                turn_index=turn.turn_index,
                speaker_id=speaker_id,
                role=role,
                start_ms=turn.start_ms,
                end_ms=turn.end_ms,
                text=text,
            )
        )
    return normalized
