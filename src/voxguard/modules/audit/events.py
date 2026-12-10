"""Append-only hash-chained processing_events recording and chain verification."""

from __future__ import annotations

import hashlib
import json
import uuid
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import Session

from voxguard.core.ids import uuid7
from voxguard.db.models import ProcessingEvent

GENESIS_EVENT_HASH = "0" * 64


def compute_event_hash(
    *,
    prev_event_hash: str,
    tenant_id: uuid.UUID,
    audit_run_id: uuid.UUID,
    seq_no: int,
    event_type: str,
    payload: dict[str, Any],
) -> str:
    """Compute deterministic SHA-256 chain hash over canonical event attributes."""
    canonical_payload = json.dumps(
        payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True
    )
    material = (
        f"{prev_event_hash}|{tenant_id}|{audit_run_id}|{seq_no}|{event_type}|{canonical_payload}"
    )
    return hashlib.sha256(material.encode("utf-8")).hexdigest()


async def append_processing_event_async(
    session: AsyncSession,
    *,
    tenant_id: uuid.UUID,
    audit_run_id: uuid.UUID,
    event_type: str,
    stage: str,
    actor_type: str,
    actor_id: str,
    payload: dict[str, Any] | None = None,
    idempotency_token: str | None = None,
) -> ProcessingEvent:
    """Append a hash-chained processing_event idempotently inside an async tenant tx."""
    clean_payload = payload or {}
    if idempotency_token is not None:
        existing = await session.scalar(
            select(ProcessingEvent).where(
                ProcessingEvent.audit_run_id == audit_run_id,
                ProcessingEvent.idempotency_token == idempotency_token,
            )
        )
        if existing is not None:
            return existing

    latest = (
        await session.execute(
            select(ProcessingEvent.seq_no, ProcessingEvent.event_hash)
            .where(ProcessingEvent.audit_run_id == audit_run_id)
            .order_by(ProcessingEvent.seq_no.desc())
            .limit(1)
        )
    ).first()
    seq_no = 1 if latest is None else int(latest.seq_no) + 1
    prev_hash = GENESIS_EVENT_HASH if latest is None else str(latest.event_hash)
    event_hash = compute_event_hash(
        prev_event_hash=prev_hash,
        tenant_id=tenant_id,
        audit_run_id=audit_run_id,
        seq_no=seq_no,
        event_type=event_type,
        payload=clean_payload,
    )
    evt = ProcessingEvent(
        id=uuid7(),
        tenant_id=tenant_id,
        audit_run_id=audit_run_id,
        seq_no=seq_no,
        event_type=event_type,
        stage=stage,
        actor_type=actor_type,
        actor_id=actor_id[:128],
        idempotency_token=idempotency_token[:128] if idempotency_token else None,
        payload=clean_payload,
        prev_event_hash=prev_hash,
        event_hash=event_hash,
        created_at=datetime.now(UTC),
    )
    session.add(evt)
    await session.flush()
    return evt


def append_processing_event_sync(
    session: Session,
    *,
    tenant_id: uuid.UUID,
    audit_run_id: uuid.UUID,
    event_type: str,
    stage: str,
    actor_type: str,
    actor_id: str,
    payload: dict[str, Any] | None = None,
    idempotency_token: str | None = None,
) -> ProcessingEvent:
    """Append a hash-chained processing_event idempotently inside a sync tenant tx."""
    clean_payload = payload or {}
    if idempotency_token is not None:
        existing = session.scalar(
            select(ProcessingEvent).where(
                ProcessingEvent.audit_run_id == audit_run_id,
                ProcessingEvent.idempotency_token == idempotency_token,
            )
        )
        if existing is not None:
            return existing

    latest = session.execute(
        select(ProcessingEvent.seq_no, ProcessingEvent.event_hash)
        .where(ProcessingEvent.audit_run_id == audit_run_id)
        .order_by(ProcessingEvent.seq_no.desc())
        .limit(1)
    ).first()
    seq_no = 1 if latest is None else int(latest.seq_no) + 1
    prev_hash = GENESIS_EVENT_HASH if latest is None else str(latest.event_hash)
    event_hash = compute_event_hash(
        prev_event_hash=prev_hash,
        tenant_id=tenant_id,
        audit_run_id=audit_run_id,
        seq_no=seq_no,
        event_type=event_type,
        payload=clean_payload,
    )
    evt = ProcessingEvent(
        id=uuid7(),
        tenant_id=tenant_id,
        audit_run_id=audit_run_id,
        seq_no=seq_no,
        event_type=event_type,
        stage=stage,
        actor_type=actor_type,
        actor_id=actor_id[:128],
        idempotency_token=idempotency_token[:128] if idempotency_token else None,
        payload=clean_payload,
        prev_event_hash=prev_hash,
        event_hash=event_hash,
        created_at=datetime.now(UTC),
    )
    session.add(evt)
    session.flush()
    return evt


def verify_audit_chain_sync(session: Session, audit_run_id: uuid.UUID) -> tuple[bool, int | None]:
    """Verify hash chain continuity for an audit_run; returns (valid, broken_seq_no)."""
    events = list(
        session.scalars(
            select(ProcessingEvent)
            .where(ProcessingEvent.audit_run_id == audit_run_id)
            .order_by(ProcessingEvent.seq_no.asc())
        )
    )
    expected_prev = GENESIS_EVENT_HASH
    expected_seq = 1
    for evt in events:
        if evt.seq_no != expected_seq or evt.prev_event_hash != expected_prev:
            return False, evt.seq_no
        recomputed = compute_event_hash(
            prev_event_hash=evt.prev_event_hash,
            tenant_id=evt.tenant_id,
            audit_run_id=evt.audit_run_id,
            seq_no=evt.seq_no,
            event_type=evt.event_type,
            payload=evt.payload,
        )
        if evt.event_hash != recomputed:
            return False, evt.seq_no
        expected_prev = evt.event_hash
        expected_seq += 1
    return True, None
