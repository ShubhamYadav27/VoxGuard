"""FastAPI endpoints for Phase 3 transcript ingestion and retrieval."""

from __future__ import annotations

import re
import uuid
from collections.abc import Callable
from typing import Annotated

from fastapi import APIRouter, Depends, Header, Request, Response, status
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from voxguard.core.config import Settings
from voxguard.core.errors import VoxGuardError
from voxguard.modules.identity.dependencies import (
    TenantContext,
    require_permissions,
    require_principal,
)
from voxguard.modules.identity.rbac import AuthPrincipal, Permission
from voxguard.modules.ingestion import service
from voxguard.modules.ingestion.schemas import (
    AuditRunSummary,
    IngestTranscriptRequest,
    IngestTranscriptResponse,
    RedactedTurnResponse,
    TranscriptRevisionResponse,
)
from voxguard.worker import dispatch_deterministic_audit_task

router = APIRouter(prefix="/api/v1/transcripts", tags=["transcripts"])

_IDEMPOTENCY_KEY_RE = re.compile(r"^[\x21-\x7e]{1,128}$")

_IngestAuth = Annotated[
    tuple[AuthPrincipal, async_sessionmaker[AsyncSession], Settings],
    Depends(require_principal(Permission.CONVERSATIONS_INGEST, allow_api_key=True)),
]
_ReadTranscriptCtx = Annotated[
    TenantContext,
    Depends(require_permissions(Permission.CONVERSATIONS_READ)),
]


def get_audit_dispatcher(request: Request) -> Callable[[uuid.UUID, uuid.UUID], None]:
    """Resolve post-commit Celery dispatcher (overridable in integration tests)."""
    custom: Callable[[uuid.UUID, uuid.UUID], None] | None = getattr(
        request.app.state, "audit_dispatcher", None
    )
    if custom is not None:
        return custom
    return dispatch_deterministic_audit_task


@router.post(
    "",
    response_model=IngestTranscriptResponse,
    status_code=status.HTTP_202_ACCEPTED,
    summary="Ingest diarized voice transcript, redact PII, persist revision, and queue audit",
)
async def ingest_transcript_endpoint(
    payload: IngestTranscriptRequest,
    response: Response,
    idempotency_key: Annotated[str, Header(alias="Idempotency-Key", min_length=1, max_length=128)],
    auth: _IngestAuth,
    dispatcher: Annotated[Callable[[uuid.UUID, uuid.UUID], None], Depends(get_audit_dispatcher)],
) -> IngestTranscriptResponse:
    """Validate, normalize, redact PII, persist immutable revision + outbox, and dispatch."""
    principal, session_factory, settings = auth
    del settings
    if not _IDEMPOTENCY_KEY_RE.fullmatch(idempotency_key):
        raise VoxGuardError(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            error_code="invalid-idempotency-key",
            title="Invalid Idempotency-Key",
            detail="Idempotency-Key must be 1..128 printable ASCII characters.",
        )

    result = await service.ingest_transcript(
        session_factory=session_factory,
        principal=principal,
        idempotency_key=idempotency_key,
        payload=payload,
        dispatcher=dispatcher,
    )
    response.headers["X-Idempotency-Replayed"] = "true" if result.replayed else "false"
    return IngestTranscriptResponse.model_validate(result.response_payload)


@router.get(
    "/{transcript_id}",
    response_model=TranscriptRevisionResponse,
    status_code=status.HTTP_200_OK,
    summary="Retrieve a frozen redacted transcript revision scoped to the authenticated tenant",
)
async def get_transcript_endpoint(
    transcript_id: uuid.UUID,
    ctx: _ReadTranscriptCtx,
) -> TranscriptRevisionResponse:
    """Return frozen redacted transcript snapshot; cross-tenant/missing IDs return 404."""
    detail = await service.get_transcript_revision(
        session=ctx.session,
        principal=ctx.principal,
        transcript_id=transcript_id,
    )
    rev = detail.revision
    run_summary = (
        AuditRunSummary(
            id=detail.latest_audit_run.id,
            policy_version_id=detail.latest_audit_run.policy_version_id,
            status=detail.latest_audit_run.status,
            verification_scope=detail.latest_audit_run.verification_scope,
            semantic_status=detail.latest_audit_run.semantic_status,
            created_at=detail.latest_audit_run.created_at,
        )
        if detail.latest_audit_run is not None
        else None
    )
    turns = [
        RedactedTurnResponse(
            turn_index=int(t["turn_index"]),
            speaker_id=str(t.get("speaker_id", str(t["role"]).lower())),
            role=str(t["role"]),
            start_ms=int(t["start_ms"]),
            end_ms=int(t["end_ms"]),
            text_redacted=str(t["text_redacted"]),
        )
        for t in rev.turns_redacted
    ]
    return TranscriptRevisionResponse(
        transcript_id=rev.id,
        conversation_id=rev.conversation_id,
        external_call_id=detail.conversation.external_call_id,
        agent_id=detail.agent.id,
        external_agent_id=detail.agent.external_agent_id,
        revision_number=rev.revision_number,
        external_revision_id=rev.external_revision_id,
        ingest_order_status=rev.ingest_order_status,
        is_latest=rev.is_latest,
        content_hash=rev.content_hash,
        turn_count=rev.turn_count,
        pii_redaction_summary=rev.pii_redaction_summary,
        metadata=detail.conversation.metadata_json,
        turns_redacted=turns,
        latest_audit_run=run_summary,
        created_at=rev.created_at,
    )
