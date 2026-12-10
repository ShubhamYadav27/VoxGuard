"""Modular deterministic PII redaction producing frozen offset-stable transcripts.

Explicit Scope & Known Limitations (Do NOT claim comprehensive PII protection):
- Supports deterministic pattern + checksum recognition for:
  1. Payment cards (13-19 digits passing Luhn checksum) -> [REDACTED_CARD_n]
  2. Aadhaar numbers (12 digits passing Verhoeff checksum) -> [REDACTED_AADHAAR_n]
  3. US SSNs (XXX-XX-XXXX, non-zero/non-666/non-9XX area) -> [REDACTED_SSN_n]
  4. Indian PAN identifiers ([A-Z]{5}[0-9]{4}[A-Z]) -> [REDACTED_PAN_n]
  5. Email addresses -> [REDACTED_EMAIL_n]
  6. Numeric OTP/PIN/CVV/MPIN codes adjacent to explicit secret keywords -> [REDACTED_SECRET_n]
  7. Telephone numbers (E.164, 10-digit IN mobile, formatted US/CA numbers) -> [REDACTED_PHONE_n]
- False-negative risks: cannot reliably catch spoken/spelled-out digits ("four two one zero"),
  free-form person names, physical street addresses, bank account numbers lacking standard
  formats, or ASR-corrupted punctuation/digits without NER/ML redaction.
- False-positive risks: synthetic 10-digit order/reference numbers beginning with 6-9 or
  alphanumeric codes matching `[A-Z]{5}[0-9]{4}[A-Z]` may be redacted as PHONE or PAN.
"""

from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Sequence
from dataclasses import dataclass
from enum import StrEnum
from typing import Any

from voxguard.modules.pipeline.normalizer.normalize import CanonicalRole, NormalizedTurn

PII_REDACTION_LIMITATIONS: tuple[str, ...] = (
    "Pattern+checksum detectors only; zero free-form NER coverage for names or street addresses.",
    "Spelled-out spoken numbers (e.g. 'nine eight seven...') and ASR splits are not redacted.",
    "Synthetic 10-digit IDs starting 6-9 or PAN-shaped tokens may trigger false positives.",
)

_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_CARD_RE = re.compile(r"(?<!\d)(?:\d[ -]?){12,18}\d(?!\d)")
_AADHAAR_RE = re.compile(r"(?<!\d)([2-9]\d{3})[\s-]?(\d{4})[\s-]?(\d{4})(?!\d)")
_PAN_RE = re.compile(r"\b[A-Za-z]{5}[0-9]{4}[A-Za-z]\b")
_SSN_RE = re.compile(r"\b(?!000|666|9\d{2})\d{3}-(?!00)\d{2}-(?!0000)\d{4}\b")
_SECRET_CODE_RE = re.compile(
    r"(?i)\b(?:otp|pin|cvv|mpin|passcode)\b(?:\s*(?:is|:|=|-|#)?\s*)(\d{3,8})\b"
)
_PHONE_E164_RE = re.compile(r"(?<!\w)\+\d{1,3}(?:[\s.-]?\(?\d{2,5}\)?){2,4}\b")
_PHONE_NA_RE = re.compile(r"(?<!\d)(?:\(\d{3}\)\s*|\d{3}[-.])\d{3}[-.]\d{4}(?!\d)")
_PHONE_IN_RE = re.compile(r"(?<!\d)[6-9]\d{9}(?!\d)")

_VERHOEFF_D = (
    (0, 1, 2, 3, 4, 5, 6, 7, 8, 9),
    (1, 2, 3, 4, 0, 6, 7, 8, 9, 5),
    (2, 3, 4, 0, 1, 7, 8, 9, 5, 6),
    (3, 4, 0, 1, 2, 8, 9, 5, 6, 7),
    (4, 0, 1, 2, 3, 9, 5, 6, 7, 8),
    (5, 9, 8, 7, 6, 0, 4, 3, 2, 1),
    (6, 5, 9, 8, 7, 1, 0, 4, 3, 2),
    (7, 6, 5, 9, 8, 2, 1, 0, 4, 3),
    (8, 7, 6, 5, 9, 3, 2, 1, 0, 4),
    (9, 8, 7, 6, 5, 4, 3, 2, 1, 0),
)
_VERHOEFF_P = (
    (0, 1, 2, 3, 4, 5, 6, 7, 8, 9),
    (1, 5, 7, 6, 2, 8, 3, 0, 9, 4),
    (5, 8, 0, 3, 7, 9, 6, 1, 4, 2),
    (8, 9, 1, 6, 0, 4, 3, 5, 2, 7),
    (9, 4, 5, 3, 1, 2, 6, 8, 7, 0),
    (4, 2, 8, 6, 5, 7, 3, 9, 0, 1),
    (2, 7, 9, 3, 8, 0, 6, 4, 1, 5),
    (7, 0, 4, 6, 9, 1, 3, 2, 5, 8),
)


class PiiEntityType(StrEnum):
    """Explicit PII entity categories recognized by the boundary redactor."""

    CARD = "CARD"
    AADHAAR = "AADHAAR"
    SSN = "SSN"
    PAN = "PAN"
    EMAIL = "EMAIL"
    SECRET = "SECRET"
    PHONE = "PHONE"


@dataclass(frozen=True, slots=True)
class _MatchSpan:
    start: int
    end: int
    entity_type: PiiEntityType
    canonical_key: str
    priority: int


@dataclass(frozen=True, slots=True)
class FrozenRedactedTurn:
    """Immutable turn snapshot stored in PostgreSQL; all evidence spans anchor to text_redacted."""

    turn_index: int
    speaker_id: str
    role: CanonicalRole
    start_ms: int
    end_ms: int
    text_redacted: str
    normalized_text: str

    def to_storage_dict(self) -> dict[str, Any]:
        """Serialize to PostgreSQL JSONB structure."""
        return {
            "turn_index": self.turn_index,
            "speaker_id": self.speaker_id,
            "role": self.role.value,
            "start_ms": self.start_ms,
            "end_ms": self.end_ms,
            "text_redacted": self.text_redacted,
            "normalized_text": self.normalized_text,
        }


@dataclass(frozen=True, slots=True)
class RedactedTranscriptResult:
    """Complete frozen redacted transcript snapshot, PII counts, and SHA-256 content hash."""

    turns: list[FrozenRedactedTurn]
    summary: dict[str, int]
    content_hash: str


def luhn_is_valid(digits: str) -> bool:
    """Return True iff numeric string passes Luhn mod-10 checksum."""
    if not digits.isdigit() or not (13 <= len(digits) <= 19):
        return False
    total = 0
    parity = len(digits) % 2
    for idx, ch in enumerate(digits):
        val = int(ch)
        if idx % 2 == parity:
            val *= 2
            if val > 9:
                val -= 9
        total += val
    return total % 10 == 0


def verhoeff_is_valid(digits: str) -> bool:
    """Return True iff 12-digit string passes Verhoeff checksum (Aadhaar)."""
    if not digits.isdigit() or len(digits) != 12 or digits[0] in ("0", "1"):
        return False
    c = 0
    for idx, ch in enumerate(reversed(digits)):
        c = _VERHOEFF_D[c][_VERHOEFF_P[idx % 8][int(ch)]]
    return c == 0


def _collect_candidates(text: str) -> list[_MatchSpan]:
    candidates: list[_MatchSpan] = []

    for m in _CARD_RE.finditer(text):
        digits = re.sub(r"[ -]", "", m.group(0))
        if luhn_is_valid(digits):
            candidates.append(
                _MatchSpan(m.start(), m.end(), PiiEntityType.CARD, digits, priority=100)
            )

    for m in _AADHAAR_RE.finditer(text):
        digits = "".join(m.groups())
        if verhoeff_is_valid(digits):
            candidates.append(
                _MatchSpan(m.start(), m.end(), PiiEntityType.AADHAAR, digits, priority=95)
            )

    for m in _SSN_RE.finditer(text):
        digits = re.sub(r"-", "", m.group(0))
        candidates.append(_MatchSpan(m.start(), m.end(), PiiEntityType.SSN, digits, priority=90))

    for m in _PAN_RE.finditer(text):
        candidates.append(
            _MatchSpan(m.start(), m.end(), PiiEntityType.PAN, m.group(0).upper(), priority=85)
        )

    for m in _EMAIL_RE.finditer(text):
        candidates.append(
            _MatchSpan(m.start(), m.end(), PiiEntityType.EMAIL, m.group(0).lower(), priority=80)
        )

    for m in _SECRET_CODE_RE.finditer(text):
        candidates.append(
            _MatchSpan(m.start(1), m.end(1), PiiEntityType.SECRET, m.group(1), priority=75)
        )

    for m in _PHONE_E164_RE.finditer(text):
        digits = re.sub(r"\D", "", m.group(0))
        if 8 <= len(digits) <= 15:
            candidates.append(
                _MatchSpan(m.start(), m.end(), PiiEntityType.PHONE, digits, priority=70)
            )

    for m in _PHONE_NA_RE.finditer(text):
        digits = re.sub(r"\D", "", m.group(0))
        if len(digits) == 10:
            candidates.append(
                _MatchSpan(m.start(), m.end(), PiiEntityType.PHONE, digits, priority=68)
            )

    for m in _PHONE_IN_RE.finditer(text):
        candidates.append(
            _MatchSpan(m.start(), m.end(), PiiEntityType.PHONE, m.group(0), priority=65)
        )

    return candidates


def _resolve_non_overlapping(candidates: list[_MatchSpan]) -> list[_MatchSpan]:
    """Select greedy non-overlapping spans ordered by priority then length, returning sorted."""
    ordered = sorted(candidates, key=lambda c: (-c.priority, -(c.end - c.start), c.start))
    chosen: list[_MatchSpan] = []
    for cand in ordered:
        overlaps = any(not (cand.end <= ext.start or cand.start >= ext.end) for ext in chosen)
        if not overlaps:
            chosen.append(cand)
    chosen.sort(key=lambda c: c.start)
    return chosen


def _redact_string_with_registry(
    text: str,
    *,
    registry: dict[tuple[PiiEntityType, str], str],
    counters: dict[str, int],
) -> str:
    chosen = _resolve_non_overlapping(_collect_candidates(text))
    if not chosen:
        return text

    chunks: list[str] = []
    cursor = 0
    for span in chosen:
        chunks.append(text[cursor : span.start])
        key = (span.entity_type, span.canonical_key)
        placeholder = registry.get(key)
        if placeholder is None:
            next_idx = counters.get(span.entity_type.value, 0) + 1
            counters[span.entity_type.value] = next_idx
            placeholder = f"[REDACTED_{span.entity_type.value}_{next_idx}]"
            registry[key] = placeholder
        chunks.append(placeholder)
        cursor = span.end
    chunks.append(text[cursor:])
    return "".join(chunks)


def redact_turns(normalized_turns: Sequence[NormalizedTurn]) -> RedactedTranscriptResult:
    """Redact supported PII deterministically across a full transcript and compute SHA-256."""
    registry: dict[tuple[PiiEntityType, str], str] = {}
    counters: dict[str, int] = {}
    frozen_turns: list[FrozenRedactedTurn] = []

    for turn in normalized_turns:
        text_redacted = _redact_string_with_registry(
            turn.text,
            registry=registry,
            counters=counters,
        )
        frozen_turns.append(
            FrozenRedactedTurn(
                turn_index=turn.turn_index,
                speaker_id=turn.speaker_id,
                role=turn.role,
                start_ms=turn.start_ms,
                end_ms=turn.end_ms,
                text_redacted=text_redacted,
                normalized_text=text_redacted.lower(),
            )
        )

    canonical_payload = json.dumps(
        [t.to_storage_dict() for t in frozen_turns],
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
    )
    content_hash = hashlib.sha256(canonical_payload.encode("utf-8")).hexdigest()
    return RedactedTranscriptResult(
        turns=frozen_turns,
        summary=dict(sorted(counters.items())),
        content_hash=content_hash,
    )


def redact_metadata_values(metadata: dict[str, Any]) -> tuple[dict[str, Any], dict[str, int]]:
    """Scrub string metadata values at the ingestion boundary using the same PII recognizers."""
    registry: dict[tuple[PiiEntityType, str], str] = {}
    counters: dict[str, int] = {}
    sanitized: dict[str, Any] = {}
    for key, value in metadata.items():
        if isinstance(value, str):
            sanitized[key] = _redact_string_with_registry(
                value, registry=registry, counters=counters
            )
        else:
            sanitized[key] = value
    return sanitized, dict(sorted(counters.items()))
