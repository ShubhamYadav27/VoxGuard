"""Pydantic v2 request and response schemas for Phase 3 transcript ingestion."""

from __future__ import annotations

import re
import uuid
from datetime import datetime
from typing import Any, Literal

from pydantic import (
    AliasChoices,
    BaseModel,
    ConfigDict,
    Field,
    StrictInt,
    field_validator,
    model_validator,
)

_CALL_ID_RE = re.compile(r"^[a-zA-Z0-9._:-]{1,128}$")
_AGENT_ID_RE = re.compile(r"^[a-zA-Z0-9._-]{3,128}$")
_SPEAKER_ID_RE = re.compile(r"^[a-zA-Z0-9._:-]{1,64}$")


class TranscriptTurnInput(BaseModel):
    """Single diarized transcript turn with strict speaker ID and millisecond bounds."""

    model_config = ConfigDict(extra="forbid")

    turn_index: StrictInt = Field(..., ge=0, le=10000)
    speaker_id: str = Field(..., min_length=1, max_length=64)
    speaker_role: str = Field(
        ...,
        min_length=2,
        max_length=24,
        validation_alias=AliasChoices("speaker_role", "role"),
    )
    start_ms: StrictInt = Field(..., ge=0)
    end_ms: StrictInt = Field(..., ge=0)
    text: str = Field(..., min_length=1, max_length=8000)

    @field_validator("speaker_id")
    @classmethod
    def validate_speaker_id(cls, value: str) -> str:
        cleaned = value.strip()
        if not _SPEAKER_ID_RE.fullmatch(cleaned):
            raise ValueError("speaker_id must match ^[a-zA-Z0-9._:-]{1,64}$")
        return cleaned

    @model_validator(mode="after")
    def validate_turn_bounds(self) -> TranscriptTurnInput:
        if self.end_ms < self.start_ms:
            raise ValueError("end_ms must be greater than or equal to start_ms")
        return self


class IngestTranscriptRequest(BaseModel):
    """Structured speaker-diarized transcript ingestion payload (caller tenant_id forbidden)."""

    model_config = ConfigDict(extra="forbid")

    external_call_id: str = Field(..., min_length=1, max_length=128)
    external_agent_id: str = Field(..., min_length=3, max_length=128)
    environment: Literal["PROD", "STAGING", "SANDBOX"] = "PROD"
    direction: Literal["INBOUND", "OUTBOUND"] = "OUTBOUND"
    revision_number: StrictInt = Field(default=1, ge=1)
    external_revision_id: str | None = Field(default=None, min_length=1, max_length=128)
    started_at: datetime
    ended_at: datetime | None = None
    policy_version_id: uuid.UUID | None = None
    metadata: dict[str, str | int | float | bool] = Field(default_factory=dict)
    turns: list[TranscriptTurnInput] = Field(..., min_length=1, max_length=2000)

    @field_validator("external_call_id")
    @classmethod
    def validate_external_call_id(cls, value: str) -> str:
        if not _CALL_ID_RE.fullmatch(value):
            raise ValueError("external_call_id contains unsupported characters")
        return value

    @field_validator("external_agent_id")
    @classmethod
    def validate_external_agent_id(cls, value: str) -> str:
        if not _AGENT_ID_RE.fullmatch(value):
            raise ValueError("external_agent_id must match ^[a-zA-Z0-9._-]{3,128}$")
        return value

    @field_validator("started_at", "ended_at")
    @classmethod
    def validate_timezone_aware(cls, value: datetime | None) -> datetime | None:
        if value is not None and (value.tzinfo is None or value.utcoffset() is None):
            raise ValueError("Timestamps must include explicit timezone offset (e.g. Z)")
        return value

    @field_validator("metadata")
    @classmethod
    def validate_metadata_size(
        cls, value: dict[str, str | int | float | bool]
    ) -> dict[str, str | int | float | bool]:
        if len(value) > 32:
            raise ValueError("metadata supports at most 32 keys")
        for k, v in value.items():
            if len(k) > 64 or (isinstance(v, str) and len(v) > 512):
                raise ValueError("metadata keys (<=64) or string values (<=512) exceed size limit")
        return value

    @model_validator(mode="after")
    def validate_call_consistency(self) -> IngestTranscriptRequest:
        if self.ended_at is not None and self.ended_at < self.started_at:
            raise ValueError("ended_at must be greater than or equal to started_at")

        total_chars = 0
        prev_start = -1
        for expected_idx, turn in enumerate(self.turns):
            if turn.turn_index != expected_idx:
                raise ValueError(
                    f"turns must have contiguous turn_index 0..N-1 "
                    f"(expected {expected_idx}, got {turn.turn_index})"
                )
            if turn.start_ms < prev_start:
                raise ValueError(
                    f"turns[{expected_idx}].start_ms ({turn.start_ms}) breaks "
                    f"chronological ordering (previous start_ms={prev_start})"
                )
            prev_start = turn.start_ms
            total_chars += len(turn.text)
            if total_chars > 2_000_000:
                raise ValueError("Total transcript text exceeds 2,000,000 characters")
        return self


class AuditRunSummary(BaseModel):
    """Audit run reference embedded in transcript ingestion/read responses."""

    model_config = ConfigDict(extra="forbid")

    id: uuid.UUID
    policy_version_id: uuid.UUID
    status: str
    verification_scope: str
    semantic_status: str
    created_at: datetime


class IngestTranscriptResponse(BaseModel):
    """Response returned by POST /api/v1/transcripts (202 Accepted)."""

    model_config = ConfigDict(extra="forbid")

    transcript_id: uuid.UUID
    conversation_id: uuid.UUID
    revision_number: int
    ingest_order_status: str
    is_latest: bool
    content_hash: str
    pii_redaction_summary: dict[str, int]
    audit_run: AuditRunSummary | None = None


class RedactedTurnResponse(BaseModel):
    """Frozen redacted turn stored in PostgreSQL and safe for operator API reads."""

    model_config = ConfigDict(extra="forbid")

    turn_index: int
    speaker_id: str
    role: str
    start_ms: int
    end_ms: int
    text_redacted: str


class TranscriptRevisionResponse(BaseModel):
    """Response returned by GET /api/v1/transcripts/{transcript_id}."""

    model_config = ConfigDict(extra="forbid")

    transcript_id: uuid.UUID
    conversation_id: uuid.UUID
    external_call_id: str
    agent_id: uuid.UUID
    external_agent_id: str
    revision_number: int
    external_revision_id: str | None
    ingest_order_status: str
    is_latest: bool
    content_hash: str
    turn_count: int
    pii_redaction_summary: dict[str, int]
    metadata: dict[str, Any]
    turns_redacted: list[RedactedTurnResponse]
    latest_audit_run: AuditRunSummary | None = None
    created_at: datetime
