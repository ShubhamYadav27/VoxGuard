"""Transactional transcript ingestion, idempotency, revision management, and outbox."""

from __future__ import annotations

import hashlib
import json
import uuid
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any

import structlog
from fastapi import status
from sqlalchemy import select, text
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from voxguard.core.db import lock_audit_run_async, tenant_async_session
from voxguard.core.errors import VoxGuardError
from voxguard.core.ids import uuid7
from voxguard.db.models import (
    Agent,
    AuditOutbox,
    AuditRun,
    Conversation,
    IdempotencyRecord,
    Policy,
    PolicyVersion,
    Tenant,
    TranscriptRevision,
)
from voxguard.modules.audit.events import append_processing_event_async
from voxguard.modules.identity.rbac import AuthPrincipal, Permission, authorize
from voxguard.modules.ingestion.schemas import IngestTranscriptRequest
from voxguard.modules.pipeline.deterministic.rules import (
    DEFAULT_CORE_POLICY_KEY,
    DEFAULT_CORE_POLICY_NAME,
    compute_rules_spec_checksum,
    default_core_rules_spec_dict,
)
from voxguard.modules.pipeline.normalizer import (
    RawTurnInput,
    normalize_turns,
    redact_metadata_values,
    redact_turns,
)

logger = structlog.get_logger(__name__)

TRANSCRIPT_INGEST_ENDPOINT = "/api/v1/transcripts"


@dataclass(frozen=True, slots=True)
class IngestionDispatchResult:
    """HTTP response envelope paired with replay/dispatch metadata."""

    response_payload: dict[str, Any]
    replayed: bool
    outbox_audit_run_id: uuid.UUID | None


@dataclass(frozen=True, slots=True)
class TranscriptRevisionDetail:
    """Authorized frozen transcript revision read model."""

    revision: TranscriptRevision
    conversation: Conversation
    agent: Agent
    latest_audit_run: AuditRun | None


def _compute_request_hash(payload: IngestTranscriptRequest) -> str:
    canonical = json.dumps(
        payload.model_dump(mode="json"),
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _serialize_audit_run_summary(run: AuditRun | None) -> dict[str, Any] | None:
    if run is None:
        return None
    return {
        "id": str(run.id),
        "policy_version_id": str(run.policy_version_id),
        "status": run.status,
        "verification_scope": run.verification_scope,
        "semantic_status": run.semantic_status,
        "created_at": run.created_at.isoformat(),
    }


async def _resolve_or_provision_agent(
    session: AsyncSession,
    *,
    tenant: Tenant,
    external_agent_id: str,
    environment: str,
) -> Agent:
    agent = await session.scalar(
        select(Agent).where(
            Agent.tenant_id == tenant.id,
            Agent.external_agent_id == external_agent_id,
            Agent.environment == environment,
        )
    )
    if agent is not None:
        return agent

    auto_register = bool(tenant.settings.get("auto_register_agents", True))
    if not auto_register:
        raise VoxGuardError(
            status_code=status.HTTP_404_NOT_FOUND,
            error_code="agent-not-found",
            title="Agent Not Found",
            detail="Voice agent is not registered under this tenant.",
        )

    stmt = (
        pg_insert(Agent)
        .values(
            id=uuid7(),
            tenant_id=tenant.id,
            external_agent_id=external_agent_id,
            name=external_agent_id,
            domain="general",
            environment=environment,
            is_active=True,
        )
        .on_conflict_do_nothing(constraint="uq_agents_ext_env")
    )
    await session.execute(stmt)
    agent = await session.scalar(
        select(Agent).where(
            Agent.tenant_id == tenant.id,
            Agent.external_agent_id == external_agent_id,
            Agent.environment == environment,
        )
    )
    assert agent is not None
    return agent


async def _resolve_or_provision_policy_version(
    session: AsyncSession,
    *,
    tenant_id: uuid.UUID,
    agent: Agent,
    requested_policy_version_id: uuid.UUID | None,
) -> PolicyVersion:
    if requested_policy_version_id is not None:
        pv = await session.scalar(
            select(PolicyVersion).where(
                PolicyVersion.tenant_id == tenant_id,
                PolicyVersion.id == requested_policy_version_id,
            )
        )
        if pv is None:
            raise VoxGuardError(
                status_code=status.HTTP_404_NOT_FOUND,
                error_code="policy-version-not-found",
                title="Policy Version Not Found",
                detail="Requested policy_version_id was not found under this tenant.",
            )
        if pv.status != "PUBLISHED":
            raise VoxGuardError(
                status_code=status.HTTP_409_CONFLICT,
                error_code="policy-version-not-published",
                title="Policy Version Not Published",
                detail="Only PUBLISHED policy versions can govern transcript audits.",
            )
        return pv

    if agent.default_policy_id is not None:
        policy = await session.scalar(
            select(Policy).where(
                Policy.tenant_id == tenant_id,
                Policy.id == agent.default_policy_id,
            )
        )
        if policy is not None and policy.active_version_id is not None:
            pv = await session.scalar(
                select(PolicyVersion).where(
                    PolicyVersion.tenant_id == tenant_id,
                    PolicyVersion.id == policy.active_version_id,
                    PolicyVersion.status == "PUBLISHED",
                )
            )
            if pv is not None:
                return pv

    existing_published = await session.scalar(
        select(PolicyVersion)
        .where(PolicyVersion.tenant_id == tenant_id, PolicyVersion.status == "PUBLISHED")
        .order_by(PolicyVersion.created_at.desc())
        .limit(1)
    )
    if existing_published is not None:
        return existing_published

    # Serialize baseline policy auto-provisioning per tenant cleanly
    await session.execute(
        text("SELECT pg_advisory_xact_lock(hashtextextended(:lock_key, 0))"),
        {"lock_key": f"{tenant_id}:default_policy"},
    )
    existing_published = await session.scalar(
        select(PolicyVersion)
        .where(PolicyVersion.tenant_id == tenant_id, PolicyVersion.status == "PUBLISHED")
        .order_by(PolicyVersion.created_at.desc())
        .limit(1)
    )
    if existing_published is not None:
        return existing_published

    rules_spec = default_core_rules_spec_dict()
    policy = Policy(
        id=uuid7(),
        tenant_id=tenant_id,
        policy_key=DEFAULT_CORE_POLICY_KEY,
        name=DEFAULT_CORE_POLICY_NAME,
        description="Built-in VoxGuard deterministic safety policy v1.",
    )
    session.add(policy)
    await session.flush()

    pv = PolicyVersion(
        id=uuid7(),
        tenant_id=tenant_id,
        policy_id=policy.id,
        version_number=1,
        status="PUBLISHED",
        llm_mode="RISK_STRATIFIED",
        verification_mode="ON_CANDIDATE",
        rules_spec=rules_spec,
        spec_checksum=compute_rules_spec_checksum(rules_spec),
        published_at=datetime.now(UTC),
        created_by="system",
    )
    session.add(pv)
    await session.flush()
    policy.active_version_id = pv.id
    await session.flush()
    return pv


async def ingest_transcript(
    *,
    session_factory: async_sessionmaker[AsyncSession],
    principal: AuthPrincipal,
    idempotency_key: str,
    payload: IngestTranscriptRequest,
    dispatcher: Callable[[uuid.UUID, uuid.UUID], None] | None,
) -> IngestionDispatchResult:
    """Validate, normalize, redact PII, persist immutable revision + outbox, and dispatch."""
    authorize(principal, {Permission.CONVERSATIONS_INGEST})

    # Stage 1 & 2 (pure in-memory, prior to DB write): normalization and PII boundary redaction
    raw_turns = [
        RawTurnInput(
            turn_index=t.turn_index,
            speaker_id=t.speaker_id,
            speaker_role=t.speaker_role,
            start_ms=t.start_ms,
            end_ms=t.end_ms,
            text=t.text,
        )
        for t in payload.turns
    ]
    try:
        normalized_turns = normalize_turns(raw_turns)
    except ValueError as exc:
        raise VoxGuardError(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            error_code="invalid-transcript-structure",
            title="Invalid Transcript Structure",
            detail=str(exc),
        ) from exc

    redacted = redact_turns(normalized_turns)
    clean_metadata, meta_pii_counts = redact_metadata_values(dict(payload.metadata))
    combined_pii_summary: dict[str, int] = dict(redacted.summary)
    for k, count in meta_pii_counts.items():
        combined_pii_summary[k] = combined_pii_summary.get(k, 0) + count

    request_hash = _compute_request_hash(payload)
    now = datetime.now(UTC)
    tenant_id = principal.tenant_id
    outbox_audit_run_id: uuid.UUID | None = None
    response_body: dict[str, Any] | None = None

    async with tenant_async_session(session_factory, tenant_id) as session:
        # Serialize concurrent duplicates sharing the exact same (tenant_id, idempotency_key)
        await session.execute(
            text("SELECT pg_advisory_xact_lock(hashtextextended(:lock_key, 0))"),
            {"lock_key": f"{tenant_id}:idem:{idempotency_key}"},
        )

        existing_idem = await session.scalar(
            select(IdempotencyRecord).where(
                IdempotencyRecord.tenant_id == tenant_id,
                IdempotencyRecord.endpoint == TRANSCRIPT_INGEST_ENDPOINT,
                IdempotencyRecord.idempotency_key == idempotency_key,
            )
        )
        if existing_idem is not None and existing_idem.expires_at > now:
            if existing_idem.request_hash != request_hash:
                raise VoxGuardError(
                    status_code=status.HTTP_409_CONFLICT,
                    error_code="idempotency-conflict",
                    title="Idempotency Key Conflict",
                    detail="Idempotency-Key was previously used with a different payload.",
                )
            return IngestionDispatchResult(
                response_payload=dict(existing_idem.response_body),
                replayed=True,
                outbox_audit_run_id=None,
            )

        tenant = await session.scalar(select(Tenant).where(Tenant.id == tenant_id))
        if tenant is None or tenant.status != "ACTIVE":
            raise VoxGuardError(
                status_code=status.HTTP_403_FORBIDDEN,
                error_code="tenant-inactive",
                title="Tenant Inactive",
                detail="Tenant is not active.",
            )

        agent = await _resolve_or_provision_agent(
            session,
            tenant=tenant,
            external_agent_id=payload.external_agent_id,
            environment=payload.environment,
        )
        policy_version = await _resolve_or_provision_policy_version(
            session,
            tenant_id=tenant_id,
            agent=agent,
            requested_policy_version_id=payload.policy_version_id,
        )

        duration_ms: int | None = None
        if payload.ended_at is not None:
            duration_ms = int((payload.ended_at - payload.started_at).total_seconds() * 1000)

        conv_stmt = (
            pg_insert(Conversation)
            .values(
                id=uuid7(),
                tenant_id=tenant_id,
                agent_id=agent.id,
                external_call_id=payload.external_call_id,
                channel="VOICE",
                direction=payload.direction,
                latest_revision_number=0,
                started_at=payload.started_at,
                ended_at=payload.ended_at,
                duration_ms=duration_ms,
                metadata=clean_metadata,
            )
            .on_conflict_do_update(
                constraint="uq_conversations_ext_call",
                set_={"updated_at": now},
            )
        )
        await session.execute(conv_stmt)

        conv = await session.scalar(
            select(Conversation)
            .where(
                Conversation.tenant_id == tenant_id,
                Conversation.external_call_id == payload.external_call_id,
            )
            .with_for_update()
        )
        assert conv is not None

        # 1) Exact content deduplication within conversation
        dup_rev = await session.scalar(
            select(TranscriptRevision).where(
                TranscriptRevision.tenant_id == tenant_id,
                TranscriptRevision.conversation_id == conv.id,
                TranscriptRevision.content_hash == redacted.content_hash,
            )
        )
        if dup_rev is not None:
            existing_run = await session.scalar(
                select(AuditRun)
                .where(
                    AuditRun.tenant_id == tenant_id,
                    AuditRun.transcript_revision_id == dup_rev.id,
                )
                .order_by(AuditRun.attempt_group.desc())
                .limit(1)
            )
            response_body = {
                "transcript_id": str(dup_rev.id),
                "conversation_id": str(conv.id),
                "revision_number": dup_rev.revision_number,
                "ingest_order_status": dup_rev.ingest_order_status,
                "is_latest": dup_rev.is_latest,
                "content_hash": dup_rev.content_hash,
                "pii_redaction_summary": dup_rev.pii_redaction_summary,
                "audit_run": _serialize_audit_run_summary(existing_run),
            }
        else:
            # 2) Prevent silent overwrite of existing revision_number with different content
            conflict_rev = await session.scalar(
                select(TranscriptRevision).where(
                    TranscriptRevision.conversation_id == conv.id,
                    TranscriptRevision.revision_number == payload.revision_number,
                )
            )
            if conflict_rev is not None:
                raise VoxGuardError(
                    status_code=status.HTTP_409_CONFLICT,
                    error_code="revision-immutable-conflict",
                    title="Transcript Revision Conflict",
                    detail=(
                        f"Revision {payload.revision_number} already exists with different "
                        "content; submit a higher revision_number."
                    ),
                )

            turns_json = [t.to_storage_dict() for t in redacted.turns]
            actor_id = str(principal.user_id or principal.api_key_id or principal.role.value)

            if payload.revision_number > conv.latest_revision_number:
                # Supersede any in-flight audit runs for older revisions before inserting latest
                prior_runs = list(
                    await session.scalars(
                        select(AuditRun)
                        .where(
                            AuditRun.tenant_id == tenant_id,
                            AuditRun.conversation_id == conv.id,
                            AuditRun.status.in_(
                                ("QUEUED", "RUNNING", "SEMANTIC_QUEUED", "REVIEW_REQUIRED")
                            ),
                        )
                        .order_by(AuditRun.created_at.asc())
                        .with_for_update()
                    )
                )
                for old_run in prior_runs:
                    old_run.status = "SUPERSEDED"
                    old_run.locked_by = None
                    old_run.lease_expires_at = None
                    old_run.completed_at = now
                    old_run.version += 1
                    await append_processing_event_async(
                        session,
                        tenant_id=tenant_id,
                        audit_run_id=old_run.id,
                        event_type="SUPERSEDED",
                        stage="API",
                        actor_type="API",
                        actor_id=actor_id,
                        idempotency_token=f"superseded:{payload.revision_number}",
                        payload={"superseded_by_revision": payload.revision_number},
                    )

                conv.latest_revision_number = payload.revision_number
                if payload.ended_at is not None:
                    conv.ended_at = payload.ended_at
                    conv.duration_ms = duration_ms

                await session.execute(
                    text(
                        "SELECT voxguard_demote_prior_latest_revisions(:tid, :cid, :rev)"
                    ),
                    {
                        "tid": tenant_id,
                        "cid": conv.id,
                        "rev": payload.revision_number,
                    },
                )

                rev = TranscriptRevision(
                    id=uuid7(),
                    tenant_id=tenant_id,
                    conversation_id=conv.id,
                    revision_number=payload.revision_number,
                    external_revision_id=payload.external_revision_id,
                    content_hash=redacted.content_hash,
                    is_latest=True,
                    ingest_order_status="ACCEPTED_LATEST",
                    turn_count=len(turns_json),
                    pii_redaction_summary=combined_pii_summary,
                    turns_redacted=turns_json,
                )
                session.add(rev)
                await session.flush()

                run = AuditRun(
                    id=uuid7(),
                    tenant_id=tenant_id,
                    conversation_id=conv.id,
                    transcript_revision_id=rev.id,
                    policy_version_id=policy_version.id,
                    attempt_group=1,
                    status="QUEUED",
                    verification_scope="PENDING",
                    semantic_status="PENDING",
                    review_status="NOT_REQUIRED",
                )
                session.add(run)
                await session.flush()

                await append_processing_event_async(
                    session,
                    tenant_id=tenant_id,
                    audit_run_id=run.id,
                    event_type="INGESTED",
                    stage="API",
                    actor_type="API",
                    actor_id=actor_id,
                    idempotency_token=f"ingested:{rev.id}",
                    payload={
                        "revision_number": rev.revision_number,
                        "turn_count": rev.turn_count,
                        "pii_redaction_summary": combined_pii_summary,
                        "policy_version_id": str(policy_version.id),
                    },
                )

                # Let PostgreSQL server_default=now() populate available_at so immediate outbox
                # sweeps using PG NOW() never miss jobs due to host-vs-DB clock skew.
                outbox = AuditOutbox(
                    id=uuid7(),
                    tenant_id=tenant_id,
                    audit_run_id=run.id,
                    task_name="voxguard.audit.deterministic",
                    payload={"tenant_id": str(tenant_id), "audit_run_id": str(run.id)},
                    status="PENDING",
                )
                session.add(outbox)
                await session.flush()

                outbox_audit_run_id = run.id
                response_body = {
                    "transcript_id": str(rev.id),
                    "conversation_id": str(conv.id),
                    "revision_number": rev.revision_number,
                    "ingest_order_status": "ACCEPTED_LATEST",
                    "is_latest": True,
                    "content_hash": rev.content_hash,
                    "pii_redaction_summary": combined_pii_summary,
                    "audit_run": _serialize_audit_run_summary(run),
                }
            else:
                # Out-of-order stale revision: freeze and preserve without overwriting latest
                stale_rev = TranscriptRevision(
                    id=uuid7(),
                    tenant_id=tenant_id,
                    conversation_id=conv.id,
                    revision_number=payload.revision_number,
                    external_revision_id=payload.external_revision_id,
                    content_hash=redacted.content_hash,
                    is_latest=False,
                    ingest_order_status="OUT_OF_ORDER_STALE",
                    turn_count=len(turns_json),
                    pii_redaction_summary=combined_pii_summary,
                    turns_redacted=turns_json,
                )
                session.add(stale_rev)
                await session.flush()

                latest_run = await session.scalar(
                    select(AuditRun)
                    .where(
                        AuditRun.tenant_id == tenant_id,
                        AuditRun.conversation_id == conv.id,
                    )
                    .order_by(AuditRun.created_at.desc())
                    .limit(1)
                )
                response_body = {
                    "transcript_id": str(stale_rev.id),
                    "conversation_id": str(conv.id),
                    "revision_number": stale_rev.revision_number,
                    "ingest_order_status": "OUT_OF_ORDER_STALE",
                    "is_latest": False,
                    "content_hash": stale_rev.content_hash,
                    "pii_redaction_summary": combined_pii_summary,
                    "audit_run": _serialize_audit_run_summary(latest_run),
                }

        assert response_body is not None
        idem_stmt = (
            pg_insert(IdempotencyRecord)
            .values(
                tenant_id=tenant_id,
                endpoint=TRANSCRIPT_INGEST_ENDPOINT,
                idempotency_key=idempotency_key,
                request_hash=request_hash,
                status_code=status.HTTP_202_ACCEPTED,
                response_body=response_body,
                expires_at=now + timedelta(hours=24),
            )
            .on_conflict_do_nothing(constraint="pk_idempotency_records")
        )
        await session.execute(idem_stmt)

    # Transaction is now durably COMMITTED in PostgreSQL; dispatch task asynchronously
    if outbox_audit_run_id is not None and dispatcher is not None:
        try:
            dispatcher(tenant_id, outbox_audit_run_id)
        except Exception as exc:
            logger.warning(
                "outbox_immediate_dispatch_deferred",
                tenant_id=str(tenant_id),
                audit_run_id=str(outbox_audit_run_id),
                error=type(exc).__name__,
            )
        else:
            async with tenant_async_session(session_factory, tenant_id) as outbox_sess:
                await lock_audit_run_async(outbox_sess, outbox_audit_run_id)
                outbox_row = await outbox_sess.scalar(
                    select(AuditOutbox).where(
                        AuditOutbox.tenant_id == tenant_id,
                        AuditOutbox.audit_run_id == outbox_audit_run_id,
                        AuditOutbox.task_name == "voxguard.audit.deterministic",
                    )
                )
                if outbox_row is not None and outbox_row.status == "PENDING":
                    outbox_row.status = "DISPATCHED"
                    outbox_row.dispatch_attempts += 1
                    outbox_row.dispatched_at = datetime.now(UTC)

    logger.info(
        "transcript_ingested",
        tenant_id=str(tenant_id),
        transcript_id=response_body["transcript_id"],
        ingest_order_status=response_body["ingest_order_status"],
        replayed=False,
    )
    return IngestionDispatchResult(
        response_payload=response_body,
        replayed=False,
        outbox_audit_run_id=outbox_audit_run_id,
    )


async def get_transcript_revision(
    *,
    session: AsyncSession,
    principal: AuthPrincipal,
    transcript_id: uuid.UUID,
) -> TranscriptRevisionDetail:
    """Fetch frozen redacted transcript revision strictly under tenant RLS (404 cross-tenant)."""
    authorize(principal, {Permission.CONVERSATIONS_READ})
    row = (
        await session.execute(
            select(TranscriptRevision, Conversation, Agent)
            .join(Conversation, Conversation.id == TranscriptRevision.conversation_id)
            .join(Agent, Agent.id == Conversation.agent_id)
            .where(
                TranscriptRevision.tenant_id == principal.tenant_id,
                TranscriptRevision.id == transcript_id,
            )
        )
    ).first()
    if row is None:
        raise VoxGuardError(
            status_code=status.HTTP_404_NOT_FOUND,
            error_code="transcript-not-found",
            title="Transcript Revision Not Found",
            detail="Transcript revision was not found under this tenant.",
        )
    rev, conv, agent = row
    latest_run = await session.scalar(
        select(AuditRun)
        .where(
            AuditRun.tenant_id == principal.tenant_id,
            AuditRun.transcript_revision_id == rev.id,
        )
        .order_by(AuditRun.attempt_group.desc())
        .limit(1)
    )
    return TranscriptRevisionDetail(
        revision=rev,
        conversation=conv,
        agent=agent,
        latest_audit_run=latest_run,
    )
